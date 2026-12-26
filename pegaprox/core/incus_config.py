# -*- coding: utf-8 -*-
"""
Incus guest config and devices - Layer 5
The config writes of an Incus guest, in the shapes the PegaProx routes know from Proxmox VE.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager:

  update_vm_config   limits, boot, snapshot and user keys and the description; the keys of
                     Proxmox VE that Incus has (cores, memory in MB, onboot, protection),
                     `delete` as a comma list of keys; another name alone is a rename
                     (rename_vm); the profile list is an admin's
  resize_vm_disk     the root disk (rootfs, root or its device name) or a custom volume
                     grows, never shrinks: '+10G' by that much, '50G' to that size, read as
                     Proxmox VE reads a size (K, M, G, T binary, no unit bytes)
  add_disk           a custom volume: one that exists (volume) or a new one of `size` GB,
                     made for the guest (user.pegaprox.owner its uuid) and deleted again
                     when the attach does not go through
  remove_disk        the disk device goes, with delete_data its volume after it
  set_cdrom          an ISO volume ('pool/volume') into the CD-ROM device, None ejects
  add_network, update_network, remove_network
                     a NIC on a managed network: network or bridge, name, hwaddr or macaddr,
                     mtu, ipv4.address or ip, ipv6.address or ip6, limits.*, rate in MB/s as
                     Proxmox VE has it. An update keeps the fields it is not given, '' takes
                     one away
  guest_footprint, config_growth, resize_growth, add_disk_growth, rollback_growth
                     what the tenant quota counts of a guest, and what a write adds

Each write is refused without a Caller before anything is read (403, fail closed). Then it
reads the instance with its ETag (after the uuid check of _fetch_guest), builds the whole
InstancePut, runs it past core/incus_policy.py and PUTs it with If-Match. A 412 reads it
again and tries once more; a second one is a 409 INCUS_CHANGED. A key or a device goes by
that PUT, never by a PATCH: Incus merges back what a PATCH leaves out (instance_patch.go),
and a PATCH cannot take a device away, a null device is a 400 (lab, Incus 7.0.2). The
volatile keys go back as they were read: the PUT replaces the local config whole, and a
container whose idmap keys go missing is refused.

The PUT is an operation: a write waits CONFIG_WAIT for it and answers then, or keeps it as
a task and says so. A device of a profile is changed by a local one of its name, as
`incus config device override` does; hiding one is a device of type none, an admin's.
"""

import re
import uuid
from typing import NamedTuple

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import (
    IncusError, IncusNameError, instance_path, network_path, pool_path, profile_path, snapshot_path,
    valid_instance_name, valid_member, valid_name, valid_network_name, volume_path,
)
from pegaprox.core.incus_guests import (
    VM_DEFAULT_CPUS, VM_DEFAULT_MEM, _failure, _requester, _text, cpu_count, parse_bytes, parse_percent,
)

CONFIG_WAIT = 30.0          # what a write waits for its operation, then it is a task
CDROM_DEVICE = 'cdrom'      # the device set_cdrom puts an ISO into
DEFAULT_DISK_GB = 32        # a new disk without a size, as add_disk of Proxmox VE makes it
MAX_CORES = 4096
CHANGED = 'INCUS_CHANGED'
MIB = 1 << 20
GIB = 1 << 30
FOOTPRINT_CORES, FOOTPRINT_MEM = 1, 512 * MIB   # a container's when its member is not known
# the add_disk that made a volume, by a token of its own: the guest's uuid as owner is no
# proof, an unused volume of the guest from before has it too
ATTEMPT_KEY = 'user.pegaprox.attempt'
_RUNNING = ('Running', 'Frozen')

_PVE_KEYS = {'cores': 'limits.cpu', 'memory': 'limits.memory', 'onboot': 'boot.autostart',
             'protection': 'security.protection.delete'}
_IGNORED = ('digest',)
# PVE::JSONSchema::parse_size: + grows by it, K/M/G/T binary, no unit bytes
_RESIZE_RE = re.compile(r'^\s*(\+)?\s*(\d+(?:\.\d+)?)\s*([KMGT]?)(?:i?B)?\s*$', re.I)
_RESIZE_UNITS = {'': 1, 'K': 1 << 10, 'M': 1 << 20, 'G': 1 << 30, 'T': 1 << 40}
_PVE_CDROM_RE = re.compile(r'(?:ide|sata|scsi)[0-9]{1,2}')
_PVE_DRIVE_RE = re.compile(r'(?:ide|sata|scsi|virtio|mp|unused)[0-9]{1,2}|rootfs')
_MOUNT_RE = re.compile(r'^/(?:[A-Za-z0-9._-]+/?)*\Z')
_MAC_RE = re.compile(r'^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\Z')
_IFNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{1,15}\Z')
_IPV4_RE = re.compile(r'^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\Z')
_IPV6_RE = re.compile(r'^[0-9A-Fa-f:.]{2,45}\Z')
_RATE_RE = re.compile(r'^\d+(?:\.\d+)?[kMGT]?bit\Z')
_DISK_SPEC = ('storage', 'volume', 'size', 'disk_id', 'name', 'path', 'mountpoint', 'readonly', 'boot_priority',
              'volume_name')
# what the disk dialog of Proxmox VE sends that Incus decides on its own
_DISK_PVE_ONLY = ('cache', 'iothread', 'ssd', 'discard', 'backup', 'format')
_NIC_ALIASES = {'bridge': 'network', 'macaddr': 'hwaddr', 'ip': 'ipv4.address', 'ip6': 'ipv6.address',
                'tag': 'vlan'}
_NIC_SPEC = ('network', 'name', 'hwaddr', 'mtu', 'ipv4.address', 'ipv6.address', 'vlan', 'limits.ingress',
             'limits.egress', 'limits.max', 'limits.priority')
# what the NIC dialog of Proxmox VE sends that an Incus NIC has nothing for: only a value
# that asks for one is refused (the model always comes, Incus picks it)
_NIC_PVE_ONLY = ('model', 'firewall', 'queues', 'link_down', 'gw', 'gw6', 'trunks')
_NIC_SHAPES = {
    'network': valid_network_name, 'name': _IFNAME_RE.match, 'hwaddr': _MAC_RE.match,
    'mtu': lambda v: v.isdigit() and 68 <= int(v) <= 65535,
    'ipv4.address': _IPV4_RE.match, 'ipv6.address': lambda v: ':' in v and bool(_IPV6_RE.match(v)),
    'vlan': lambda v: v.isdigit() and 0 < int(v) < 4095,
    'limits.priority': lambda v: v.isdigit() and int(v) <= 4294967295,
}


class Change(NamedTuple):
    """A config change as update_vm_config reads it."""
    set: dict
    remove: frozenset
    description: object = None
    name: object = None
    profiles: object = None

    def empty(self):
        return not self.set and not self.remove and self.description is None and self.profiles is None


def _stop_first(name, ref):
    # Incus answers "In use" to the new size of a block volume a running VM has (lab, 7.0.2)
    return dict(_failure(f'{name} is a block volume of a running VM: Incus grows it only while no running VM '
                         f'uses it, stop VM {ref["vmid"]} first', 409), code='INCUS_RUNNING')


def _as_text(key, value):
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return value
    raise ValueError(f'{key}: a config value is text, a number or true/false')


def _pve_value(pve, value):
    """The Incus value of a key of Proxmox VE."""
    if pve == 'cores':
        n = value if isinstance(value, int) and not isinstance(value, bool) else (
            int(value) if isinstance(value, str) and value.strip().isdigit() else None)
        if n is None or not 1 <= n <= MAX_CORES:
            raise ValueError(f'cores is a whole number from 1 to {MAX_CORES}')
        return str(n)
    if pve == 'memory':
        text = str(value).strip() if isinstance(value, (int, str)) and not isinstance(value, bool) else ''
        text = text[len('current='):] if text.startswith('current=') else text
        if not text.isdigit() or not 16 <= int(text) <= 64 * 1024 * 1024:
            raise ValueError('memory is a whole number of MB')
        return f'{int(text)}MiB'
    if value in (True, 1, '1', 'true', 'on', 'yes'):
        return 'true'
    if value in (False, 0, '0', 'false', 'off', 'no'):
        return 'false'
    raise ValueError(f'{pve} is 0 or 1')


def config_change(updates):
    """The Change of a config body, or ValueError with what is wrong with it. Incus keys go
    as they are (None or '' removes the key), the keys of Proxmox VE that Incus has are
    translated, `delete` lists keys of either kind to remove."""
    if not isinstance(updates, dict):
        raise ValueError('Expected an object of config keys')
    sets, remove = {}, set()
    description = name = profiles = None
    for key, value in updates.items():
        if not isinstance(key, str) or key in _IGNORED:
            continue
        if key == 'delete':
            names = value.split(',') if isinstance(value, str) else value
            if not isinstance(names, (list, tuple)) or not all(isinstance(n, str) for n in names):
                raise ValueError('delete is a comma list of keys')
            for n in (n.strip() for n in names):
                if n:
                    remove.add(_PVE_KEYS.get(n, n))
            continue
        if key == 'description':
            if value is not None and not isinstance(value, str):
                raise ValueError('description is text')
            description = (value or '')[:2000]
        elif key == 'name':
            if not isinstance(value, str):
                raise ValueError('name is text')
            name = value.strip()
        elif key == 'profiles':
            if not isinstance(value, list):
                raise ValueError('profiles is a list of profile names')
            profiles = list(value)
        elif key in _PVE_KEYS:
            if value is None or value == '':
                remove.add(_PVE_KEYS[key])
            else:
                sets[_PVE_KEYS[key]] = _pve_value(key, value)
        elif key == 'devices':
            raise ValueError('Devices go through the disk, CD-ROM and network routes')
        elif '.' not in key or not pol.valid_key(key):
            raise ValueError(f'{key[:80]} is no config key of an Incus guest')
        elif value is None or value == '':
            remove.add(key)
        else:
            sets[key] = _as_text(key, value)
    clash = remove & set(sets)
    if clash:
        raise ValueError(f'{sorted(clash)[0]} is set and removed at once')
    return Change(sets, frozenset(remove), description, name, profiles)


def resize_size(size):
    """(grows by it, bytes) of a size as Proxmox VE takes it, None for one it would not."""
    if isinstance(size, int) and not isinstance(size, bool):
        size = str(size)
    m = _RESIZE_RE.match(size) if isinstance(size, str) else None
    if not m:
        return None
    n = int(float(m.group(2)) * _RESIZE_UNITS[m.group(3).upper()])
    return (bool(m.group(1)), n) if n > 0 else None


def _mib(n):
    """Bytes as an Incus size in whole MiB, rounded up."""
    return f'{-(-int(n) // MIB)}MiB'


def _free_name(taken, stem):
    i = 0 if stem == 'eth' else 1
    while f'{stem}{i}' in taken:
        i += 1
    return f'{stem}{i}'


def _guest_of(ref):
    return {'name': ref['name'], 'project': ref['project'], 'uuid': ref['uuid']}


def _local(inst):
    cfg = inst.get('config') if isinstance(inst.get('config'), dict) else {}
    devs = inst.get('devices') if isinstance(inst.get('devices'), dict) else {}
    return dict(cfg), {k: dict(v) for k, v in devs.items() if isinstance(v, dict)}


def _expanded(inst):
    cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
    devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
    return dict(cfg), {k: dict(v) for k, v in devs.items() if isinstance(v, dict)}


def _profiles(inst):
    return [p for p in (inst.get('profiles') or []) if isinstance(p, str)]


def instance_put(inst, config=None, devices=None, profiles=None, description=None):
    """The whole InstancePut of `inst` (as GET /1.0/instances/<name> answers it) with what
    changes; what is not given goes back as it was read."""
    cfg, devs = _local(inst)
    return {'architecture': inst.get('architecture') or '',
            'config': cfg if config is None else config,
            'devices': devs if devices is None else devices,
            'ephemeral': inst.get('ephemeral') is True,
            'profiles': _profiles(inst) if profiles is None else profiles,
            'description': (inst.get('description') or '') if description is None else description}


def _disk_spec(cfg):
    """What add_disk is asked for, checked: {pool, volume, volume_name, size_gb, name, path,
    readonly, boot}, or ValueError."""
    if not isinstance(cfg, dict):
        raise ValueError('Expected an object')
    odd = [k for k in cfg if k not in _DISK_SPEC and k not in _DISK_PVE_ONLY]
    if odd:
        raise ValueError(f'An Incus disk takes no {str(odd[0])[:40]}')
    pool = cfg.get('storage')
    if not valid_name(pool):
        raise ValueError('storage names a storage pool')
    volume = cfg.get('volume') or None
    if volume is not None and not valid_name(volume):
        raise ValueError('volume names a custom volume of the pool')
    size_gb = None
    if volume is None:
        raw = cfg.get('size', DEFAULT_DISK_GB)
        text = str(raw).strip().rstrip('Gg') if isinstance(raw, (int, str)) and not isinstance(raw, bool) else ''
        try:
            size_gb = float(text)
        except ValueError:
            size_gb = 0
        if not 0 < size_gb <= 1024 * 1024:
            raise ValueError('Disk size is a number of GB')
    vname = cfg.get('volume_name') or None
    if vname is not None and (volume is not None or not valid_name(vname)):
        raise ValueError('volume_name names the new volume')
    name = cfg.get('name') or cfg.get('disk_id') or None
    if isinstance(name, str) and _PVE_DRIVE_RE.fullmatch(name):
        name = None             # a drive key of Proxmox VE: the next free diskN
    if name is not None and not pol.valid_device_name(name):
        raise ValueError('Invalid device name')
    path = cfg.get('path') or cfg.get('mountpoint') or None
    if path is not None and (not isinstance(path, str) or not _MOUNT_RE.match(path) or path == '/'
                             or any(p in ('.', '..') for p in path.split('/'))):
        raise ValueError('path is where the volume is mounted in the guest, not /')
    boot = cfg.get('boot_priority')
    if boot in (None, ''):
        boot = None
    elif isinstance(boot, bool) or not str(boot).isdigit() or int(boot) > 1000:
        raise ValueError('boot_priority is a whole number')
    else:
        boot = str(int(boot))
    return {'pool': pool, 'volume': volume, 'volume_name': vname, 'size_gb': size_gb, 'name': name,
            'path': path, 'readonly': cfg.get('readonly') in (True, 1, '1', 'true'), 'boot': boot}


def _nic_fields(cfg, update=False):
    """(device name or None, {field: value}) of a NIC body, or ValueError. With update a
    field given as None or '' maps to None: it goes."""
    if not isinstance(cfg, dict):
        raise ValueError('Expected an object')
    name, out = None, {}
    for key, value in cfg.items():
        if key == 'net_id':
            name = value
            continue
        if key in _NIC_PVE_ONLY:
            if value in (None, '', 0, False, '0') or (key == 'model' and isinstance(value, str)):
                continue
            raise ValueError(f'An Incus NIC has no {key}')
        if key == 'rate':
            if value in (None, ''):
                out['limits.max'] = None
                continue
            try:
                mbit = float(value) * 8
            except (TypeError, ValueError):
                raise ValueError('rate is MB/s') from None
            if not 0 < mbit <= 10 ** 6:
                raise ValueError('rate is MB/s')
            out['limits.max'] = f'{int(mbit) or 1}Mbit'
            continue
        field = _NIC_ALIASES.get(key, key)
        if field not in _NIC_SPEC:
            raise ValueError(f'An Incus NIC takes no {str(key)[:40]}')
        if value is None or value == '':
            out[field] = None
            continue
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise ValueError(f'Invalid {key}')
        text = str(value).strip()
        if field in ('ipv4.address', 'ipv6.address'):
            text = text.split('/', 1)[0]
            if text.lower() in ('dhcp', 'auto', 'manual'):
                out[field] = None
                continue
        if not _NIC_SHAPES.get(field, _RATE_RE.match)(text):
            raise ValueError(f'Invalid {key}')
        out[field] = text
    if name is not None and not pol.valid_device_name(name):
        raise ValueError('net_id names a device of the guest')
    if not update:
        out = {k: v for k, v in out.items() if v is not None}
    return name, out


def policy_lookups(client, project, target=None, planned=None):
    """(volume(pool, name), network(name)) as incus_policy.check_devices and check_create
    ask them: a custom volume and a network of `project` (and on the member `target`) as
    Incus has them. None for one that is missing or whose name goes into no path; any other
    failure raises IncusError. planned: {(pool, name): volume} of one not made yet."""
    def volume(pool, name):
        if planned and (pool, name) in planned:
            return planned[(pool, name)]
        try:
            got = client.get(volume_path(pool, 'custom', name), project=project, target=target)
        except IncusNameError:
            return None
        except IncusError as e:
            if e.status == 404:
                return None
            raise
        return got if isinstance(got, dict) else None

    def network(name):
        try:
            got = client.get(network_path(name), project=project)
        except IncusNameError:
            return None
        except IncusError as e:
            if e.status == 404:
                return None
            raise
        return got if isinstance(got, dict) else None
    return volume, network


class IncusConfigMixin:
    """Config and device writes of an Incus guest, and what the tenant quota counts of
    them (see the module docstring)."""

    # -- the write path ------------------------------------------------------------------

    def _cfg_client(self):
        """The client, or IncusError when the cluster went offline meanwhile."""
        client = self._client
        if client is None:
            raise IncusError('The Incus cluster is not connected', code='INCUS_UNREACHABLE')
        return client

    def _cfg_target(self, inst):
        """?target= for a volume on the guest's member, None on a standalone server."""
        loc = inst.get('location')
        return self._target(loc) if valid_member(loc) else None

    def _cfg_lookups(self, ref, inst, planned=None):
        """policy_lookups() in the guest's project and on its member. planned: {(pool,
        name): volume} of one not made yet."""
        return policy_lookups(self._cfg_client(), ref['project'], self._cfg_target(inst), planned)

    def _cfg_devices_refusal(self, caller, ref, inst, new_local, planned=None):
        volume, network = self._cfg_lookups(ref, inst, planned)
        old = _local(inst)[1]
        # a local device that goes uncovers the one of a profile under its name, if any
        profile = self._cfg_profile_devices(ref, inst) if any(n not in new_local for n in old) else None
        return pol.check_devices(caller, old, new_local, itype=ref['itype'], base=_expanded(inst)[1],
                                 guest=_guest_of(ref), volume=volume, network=network, profile=profile)

    def _cfg_profile_devices(self, ref, inst):
        """The devices the guest's profiles give it, a later profile over an earlier one, as
        Incus expands them. A project without profiles of its own takes those of default.
        Raises IncusError when one does not answer."""
        client, devs = self._cfg_client(), {}
        for name in _profiles(inst):
            prof = None
            for p in (ref['project'], 'default') if ref['project'] != 'default' else ('default',):
                try:
                    prof = client.get(profile_path(name), project=p)
                    break
                except IncusError as e:
                    if e.status != 404:
                        raise
            if not isinstance(prof, dict):
                raise IncusError(f'Profile {name} of the guest was not found', status=404)
            for dname, dev in (prof.get('devices') if isinstance(prof.get('devices'), dict) else {}).items():
                if isinstance(dev, dict):
                    devs[dname] = dict(dev)
        return devs

    def _cfg_write(self, vmid, vm_type, caller, build, action='config', extra=None):
        """The write path of every method here. build(inst, ref) answers (InstancePut, or
        None when nothing changes, and the message) or a result dict that ends it (a
        refusal, a failure). After a 412 it runs once more on what was read anew. extra:
        what a done-hook needs of a write that goes on as a task (_track_op)."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        for attempt in (1, 2):
            inst, etag, ref, err = self._fetch_guest(vmid, vm_type)
            if err:
                return err
            try:
                got = build(inst, ref)
            except IncusError as e:
                return _failure(f'Could not check the write: {e.message}', 403 if e.status == 403 else 502)
            if isinstance(got, dict):
                return got
            body, message = got
            if body is None:
                return {'success': True, 'message': message}
            client = self._client
            if client is None:
                return _failure('The Incus cluster is not connected', 503)
            try:
                resp = client.put(instance_path(ref['name']), body, project=ref['project'], etag=etag or None)
            except IncusError as e:
                if e.status != 412:
                    return _failure(e.message, e.status if e.status in (400, 403, 404, 409) else 502)
                if attempt == 1:
                    self.logger.info(f"{vm_type}/{ref['vmid']} changed while it was written, reading it again")
                    continue
                return {'success': False, 'code': CHANGED, 'http_status': 409,
                        'error': f"VM {ref['vmid']} changed twice while it was written: read it again and retry"}
            return self._cfg_landed(client, resp, ref, inst, etag, message, action, extra)
        return _failure('The write did not go through', 502)

    def _cfg_landed(self, client, resp, ref, inst, etag, message, action, extra=None):
        """The PUT went out: its operation waited for, CONFIG_WAIT at most."""
        upid = resp.operation if resp.kind == 'async' else None
        if upid:
            try:
                client.wait(resp, timeout=CONFIG_WAIT)
            except IncusError as e:
                self.invalidate('instances')
                if e.code in ('INCUS_OP_FAILED', 'INCUS_OP_CANCELLED'):
                    return _failure(e.message, 400)
                # still running, or the wait broke off: Incus has it, the task list follows it
                user, ip = _requester()
                task = self._track_op(resp, action, ref, self.node_of(inst.get('location')), user=user, ip=ip,
                                      extra=extra)
                return {'success': True, 'message': f'{message}, Incus is still applying it', 'task': task}
        self.invalidate('instances')
        if not etag:
            # PEG-FD-42: without an ETag the PUT went by the name alone; another instance
            # under it now is said and audited
            user, _ip = _requester()
            self._guest_landed(ref, upid, user)
        return {'success': True, 'message': message}

    # -- config --------------------------------------------------------------------------

    def update_vm_config(self, node, vmid, vm_type, config_updates, *, caller=None):
        """Set and remove config keys of a guest (see the module docstring), as
        PegaProxManager.update_vm_config: {'success': True, 'message'} ('task' as well when
        Incus is still at it), or {'success': False, 'error', 'http_status', 'code'?}."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        try:
            ch = config_change(config_updates)
        except ValueError as e:
            return _failure(str(e), 400)
        if ch.name is not None:
            renamed = self._cfg_rename(node, vmid, vm_type, ch, caller)
            if renamed is not None:
                return renamed

        def build(inst, ref):
            old = _local(inst)[0]
            new = dict(old)
            new.update(ch.set)
            for key in ch.remove:
                new.pop(key, None)
            cur = _profiles(inst)
            refused = pol.check_config(caller, old, new, itype=ref['itype']) \
                or pol.check_profiles(caller, cur, ch.profiles)
            if refused:
                return refused.result()
            profiles = cur if ch.profiles is None else ch.profiles
            if new == old and profiles == cur and ch.description in (None, inst.get('description') or ''):
                return None, 'Nothing to change'
            keys = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k))
            self.logger.info(f"Config of {vm_type}/{ref['vmid']} ({ref['project']}/{ref['name']}): "
                             f"{', '.join(keys) or 'description or profiles'}")
            return instance_put(inst, config=new, profiles=profiles, description=ch.description), 'Config updated'
        return self._cfg_write(vmid, vm_type, caller, build)

    def _cfg_rename(self, node, vmid, vm_type, ch, caller):
        """A config body with a name: its own name is no change, another one goes alone to
        rename_vm. None when the rest of the body is to be written."""
        _inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        if ch.name == ref['name']:
            return None
        if not ch.empty():
            return _failure('A rename goes on its own, without other changes', 400)
        if not valid_instance_name(ch.name):
            return _failure('The name of a guest is a host name', 400)
        rename = getattr(self, 'rename_vm', None)
        if rename is None:
            return _failure('Renaming an Incus guest is not available yet', 501)
        return rename(node, vmid, vm_type, ch.name, caller=caller)

    # -- disks ---------------------------------------------------------------------------

    def _cfg_disk(self, inst, disk):
        """(device name, the device as the guest has it, whether it is local) of the disk
        `disk` names: a device name, or rootfs/root for the root disk. None for no disk."""
        local, devs = _local(inst)[1], _expanded(inst)[1]
        if disk in ('rootfs', 'root') and not (disk in devs and not pol.is_root(devs[disk])):
            name = next((n for n, d in sorted(devs.items()) if pol.is_root(d)), None)
        else:
            name = disk if isinstance(disk, str) and disk in devs else None
        if name is None or devs[name].get('type') != 'disk':
            return None
        return name, dict(local.get(name) or devs[name]), name in local

    def _cfg_root_size(self, ref, inst, dev):
        """Bytes of the root disk: its size, else its volume's; None when neither says."""
        size = pol.size_bytes(dev.get('size'))
        if size is not None:
            return size
        try:
            vol = self._cfg_client().get(volume_path(dev.get('pool'), ref['itype'], ref['name']),
                                         project=ref['project'], target=self._cfg_target(inst))
        except IncusError:
            return None
        return pol.size_bytes(((vol or {}).get('config') or {}).get('size')) if isinstance(vol, dict) else None

    @staticmethod
    def _cfg_grown(want, cur, name):
        """The new size in bytes, or a failure: + needs the size now, smaller is refused."""
        plus, n = want
        if plus and cur is None:
            return _failure(f'The size of {name} is not known: give the new size, not + what it grows by', 400)
        new = -(-((cur or 0) + n if plus else n) // MIB) * MIB
        if cur is not None and new < cur:
            return _failure(f'{name} only grows: it has {-(-cur // MIB)} MiB', 400)
        return new

    def resize_vm_disk(self, node, vmid, vm_type, disk, size, *, caller=None):
        """Grow the root disk or a custom volume of a guest, as
        PegaProxManager.resize_vm_disk: {'success': True, 'message'} or a failure, a
        smaller size is a 400."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        want = resize_size(size)
        if want is None:
            return _failure('size is a number with K, M, G or T, a + in front grows the disk by it', 400)
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        found = self._cfg_disk(inst, disk)
        if found is None:
            return _failure(f'{_text(disk, 64)} is no disk of VM {ref["vmid"]}', 404)
        name, dev, _local_dev = found
        if not pol.is_root(dev):
            if dev.get('pool') and dev.get('source'):
                return self._cfg_resize_volume(vmid, vm_type, caller, name, want, size)
            return _failure(f'{name} is no disk that grows: the root disk and custom volumes do', 400)

        def build(inst, ref):
            found = self._cfg_disk(inst, name)
            if found is None or not pol.is_root(found[1]):
                return _failure(f'{name} is no root disk of VM {ref["vmid"]} any more', 409)
            dev = found[1]
            cur = self._cfg_root_size(ref, inst, dev)
            new = self._cfg_grown(want, cur, name)
            if isinstance(new, dict):
                return new
            if new == cur:
                return None, f'Disk {name} has that size already'
            local = _local(inst)[1]
            local[name] = dict(dev, size=_mib(new))
            refused = self._cfg_devices_refusal(caller, ref, inst, local)
            if refused:
                return refused.result()
            self.logger.info(f"Root disk {name} of {vm_type}/{ref['vmid']} grows to {local[name]['size']}")
            if ref['itype'] == 'virtual-machine' and inst.get('status') in _RUNNING:
                # MK Dec 2026 - Incus keeps volatile.<disk>.apply_quota and grows it at the next
                # start (lab, Incus 7.0.2): the guest sees the old size until then
                return instance_put(inst, devices=local), (
                    f'Disk {name} grows to {_text(size, 32)} when VM {ref["vmid"]} starts next: Incus does not '
                    f'grow the root disk of a running VM')
            return instance_put(inst, devices=local), f'Disk {name} resized to {_text(size, 32)}'
        return self._cfg_write(vmid, vm_type, caller, build, action='resize')

    def _cfg_resize_volume(self, vmid, vm_type, caller, name, want, size):
        """A custom volume of the guest grows: a PATCH of its size with If-Match, the one
        field that changes (nothing goes, so it needs no PUT)."""
        for attempt in (1, 2):
            inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
            if err:
                return err
            found = self._cfg_disk(inst, name)
            if found is None or not (found[1].get('pool') and found[1].get('source')) or pol.is_root(found[1]):
                return _failure(f'{name} is no volume of VM {ref["vmid"]} any more', 409)
            pool, source = found[1]['pool'], found[1]['source']
            vol, vetag = None, None
            try:
                client, target = self._cfg_client(), self._cfg_target(inst)
                vol, vetag = client.get_etag(volume_path(pool, 'custom', source), project=ref['project'],
                                             target=target)
            except IncusNameError:
                pass
            except IncusError as e:
                if e.status != 404:
                    return _failure(e.message, 403 if e.status == 403 else 502)
            vol = vol if isinstance(vol, dict) else None
            if not caller.is_admin:
                refused = pol.volume_refusal(caller, pool, source, vol, _guest_of(ref))
                if refused:
                    return refused.result()
            if vol is None:
                return _failure(f'Storage volume {pool}/{source} not found', 404)
            if vol.get('content_type') == 'iso':
                return _failure(f'{name} is an ISO, it does not grow', 400)
            if vol.get('content_type') == 'block' and inst.get('status') in _RUNNING:
                return _stop_first(name, ref)
            cur = pol.size_bytes((vol.get('config') or {}).get('size'))
            new = self._cfg_grown(want, cur, name)
            if isinstance(new, dict):
                return new
            if new == cur:
                return {'success': True, 'message': f'Disk {name} has that size already'}
            try:
                client.patch(volume_path(pool, 'custom', source), {'config': {'size': _mib(new)}},
                             project=ref['project'], target=target, etag=vetag or None)
            except IncusError as e:
                if e.message.strip() == 'In use':
                    # another running VM shares the block volume
                    return _stop_first(name, ref)
                if e.status != 412:
                    return _failure(e.message, e.status if e.status in (400, 403, 404, 409) else 502)
                if attempt == 1:
                    continue
                return {'success': False, 'code': CHANGED, 'http_status': 409,
                        'error': f'The volume {pool}/{source} changed twice while it was written: retry'}
            self.logger.info(f"Volume {pool}/{source} of {vm_type}/{ref['vmid']} grows to {_mib(new)}")
            return {'success': True, 'message': f'Disk {name} resized to {_text(size, 32)}'}
        return _failure('The write did not go through', 502)

    def add_disk(self, node, vmid, vm_type, disk_config, *, caller=None):
        """Attach a custom volume to a guest, a new one or one that exists (see the module
        docstring), as PegaProxManager.add_disk."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        try:
            spec = _disk_spec(disk_config)
        except ValueError as e:
            return _failure(str(e), 400)
        made = {}

        def build(inst, ref):
            local, devs = _local(inst)[1], _expanded(inst)[1]
            name = spec['name'] or _free_name(devs, 'disk')
            if name in devs:
                return _failure(f'{name} is in use, pick a free name', 409)
            pool, planned = spec['pool'], None
            if spec['volume'] is not None:
                volname = spec['volume']
                vol = self._cfg_lookups(ref, inst)[0](pool, volname)
                content = vol.get('content_type') if isinstance(vol, dict) else None
            elif made:
                volname, content = made['name'], made['content']
            else:
                volname = spec['volume_name'] or f"{ref['name']}-{name}"[:63].rstrip('-.')
                content = 'filesystem' if ref['itype'] == 'container' else 'block'
                planned = {(pool, volname): {'name': volname, 'type': 'custom', 'content_type': content,
                                             'used_by': [], 'config': {pol.OWNER_KEY: ref['uuid']}}}
            dev = {'type': 'disk', 'pool': pool, 'source': volname}
            if ref['itype'] == 'container' or content == 'filesystem':
                dev['path'] = spec['path'] or f'/mnt/{name}'
            elif spec['path']:
                return _failure('A block volume of a VM has no mount path', 400)
            if spec['readonly']:
                dev['readonly'] = 'true'
            if spec['boot']:
                dev['boot.priority'] = spec['boot']
            local[name] = dev
            refused = self._cfg_devices_refusal(caller, ref, inst, local, planned)
            if refused:
                return refused.result()
            if planned:
                failed = self._cfg_make_volume(ref, inst, pool, volname, content, spec['size_gb'], made)
                if failed:
                    return failed
            self.logger.info(f"Disk {name} ({pool}/{volname}) goes to {vm_type}/{ref['vmid']}")
            return instance_put(inst, devices=local), f'Disk {name} added'
        # an attach that goes on as a task takes the volume back once it failed
        self.on_op_done('config', self._cfg_attach_done)
        got = self._cfg_attaching(spec['pool'], spec['volume'], self._cfg_write, vmid, vm_type, caller, build,
                                  extra={'made': made})
        if made and not got.get('success'):
            got = dict(got)
            if not self._cfg_take_back(made):
                got['error'] = f"{got.get('error')}; the new volume {made['pool']}/{made['name']} stays, " \
                               f"delete it on its storage pool"
        return got

    def _cfg_make_volume(self, ref, inst, pool, name, content, size_gb, made):
        """Create the custom volume of a new disk, for this guest, with a token of this
        attach (ATTEMPT_KEY). It counts as made before the call goes out: an answer that does
        not come leaves one to take back."""
        client, target = self._cfg_client(), self._cfg_target(inst)
        mark = uuid.uuid4().hex
        body = {'name': name, 'type': 'custom', 'content_type': content,
                'config': {'size': _mib(size_gb * GIB), pol.OWNER_KEY: ref['uuid'], ATTEMPT_KEY: mark}}
        made.update(pool=pool, name=name, content=content, project=ref['project'], target=target,
                    owner=ref['uuid'], mark=mark)
        try:
            resp = client.post(pool_path(pool, 'volumes', 'custom'), body, project=ref['project'], target=target)
            if resp.kind == 'async':
                client.wait(resp, timeout=CONFIG_WAIT)
        except IncusError as e:
            if e.status in (400, 403, 404, 409):
                # refused: nothing was made, and one of that name that is there is not ours
                made.clear()
            return _failure(f'The volume {pool}/{name} was not made: {e.message}',
                            e.status if e.status in (400, 403, 404, 409) else 502)
        return None

    def _cfg_take_back(self, made):
        """Delete the volume add_disk made when the attach did not go through, while it is
        still ours (the guest's uuid as its owner, the token of this attach) and unused. True
        when it is gone."""
        client = self._client
        if client is None:
            return False
        path = volume_path(made['pool'], 'custom', made['name'])
        try:
            vol = client.get(path, project=made['project'], target=made['target'])
        except IncusError as e:
            return e.status == 404
        cfg = vol.get('config') if isinstance(vol, dict) else None
        if not isinstance(cfg, dict) or cfg.get(pol.OWNER_KEY) != made['owner'] \
                or cfg.get(ATTEMPT_KEY) != made.get('mark') or vol.get('used_by'):
            return False
        try:
            resp = client.delete(path, project=made['project'], target=made['target'])
            if resp.kind == 'async':
                client.wait(resp, timeout=CONFIG_WAIT)
        except IncusError as e:
            self.logger.warning(f"The volume {made['pool']}/{made['name']} of a failed attach stays: {e.message}")
            return e.status == 404
        return True

    def _cfg_attach_done(self, task, op):
        """Done-hook of a config write that went on as a task (incus_tasks.on_op_done): the
        volume add_disk made is taken back once the attach failed or was not seen to end,
        while it is that attach's and unused (_cfg_take_back)."""
        extra = task.get('_extra')
        made = extra.get('made') if isinstance(extra, dict) else None
        if not made or task.get('status') == 'OK':
            return
        if not self._cfg_take_back(made):
            self.logger.warning(f"The volume {made['pool']}/{made['name']} of an attach that did not go through "
                                f"stays, delete it on its storage pool")

    def remove_disk(self, node, vmid, vm_type, disk_id, delete_data=False, *, caller=None):
        """Detach a disk of a guest, with delete_data its custom volume deleted after it, as
        PegaProxManager.remove_disk. The root disk stays. With delete_data the answer says
        volume_deleted: False where the detach was still being applied (a task) or the
        volume was gone, and the volume stays."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        doomed = {}

        def build(inst, ref):
            doomed.clear()
            found = self._cfg_disk(inst, disk_id)
            if found is None:
                return _failure(f'{_text(disk_id, 64)} is no disk of VM {ref["vmid"]}', 404)
            name, dev, is_local = found
            if pol.is_root(dev):
                return _failure('The root disk of a guest stays', 400)
            local = _local(inst)[1]
            if is_local:
                del local[name]
            else:
                local[name] = {'type': 'none'}
            refused = self._cfg_devices_refusal(caller, ref, inst, local)
            if refused:
                return refused.result()
            if delete_data:
                if not (is_local and dev.get('pool') and dev.get('source')):
                    return _failure(f'{name} is no volume of a pool to delete with the disk', 400)
                vol = self._cfg_lookups(ref, inst)[0](dev['pool'], dev['source'])
                if vol is not None or not caller.is_admin:
                    refused = pol.volume_refusal(caller, dev['pool'], dev['source'], vol, _guest_of(ref),
                                                 delete=True)
                    if refused:
                        return refused.result()
                    doomed.update(pool=dev['pool'], name=dev['source'], project=ref['project'],
                                  target=self._cfg_target(inst))
            self.logger.info(f"Disk {name} leaves {vm_type}/{ref['vmid']}" + (' with its volume' if doomed else ''))
            return instance_put(inst, devices=local), f'Disk {name} removed'
        got = self._cfg_write(vmid, vm_type, caller, build)
        if not got.get('success') or not delete_data:
            return got
        if not doomed:
            # an admin's disk whose volume is gone already: nothing was deleted
            return dict(got, volume_deleted=False)
        if got.get('task'):
            # Incus is still applying the detach: the volume is in use until it is done, and
            # nothing follows the task to delete it then
            return dict(got, volume_deleted=False,
                        message=f"{got['message']}; the volume {doomed['pool']}/{doomed['name']} was not deleted, "
                                f"delete it once the detach is done")
        client = self._client
        try:
            if client is None:
                raise IncusError('The Incus cluster is not connected', code='INCUS_UNREACHABLE')
            resp = client.delete(volume_path(doomed['pool'], 'custom', doomed['name']), project=doomed['project'],
                                 target=doomed['target'])
            if resp.kind == 'async':
                client.wait(resp, timeout=CONFIG_WAIT)
        except IncusError as e:
            return {'success': False, 'http_status': 502, 'detached': True,
                    'error': f"The disk was detached, but its volume {doomed['pool']}/{doomed['name']} was not "
                             f"deleted: {e.message}"}
        return dict(got, volume_deleted=True,
                    message=f"{got['message']}, volume {doomed['pool']}/{doomed['name']} deleted")

    def set_cdrom(self, node, vmid, iso_path=None, drive='ide2', *, caller=None):
        """Put the ISO volume iso_path ('pool/volume') into the CD-ROM of a VM, or eject it
        (None), as PegaProxManager.set_cdrom. A drive of Proxmox VE (ide2) is the device
        CDROM_DEVICE, another device name is taken as it is."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if drive is None or (isinstance(drive, str) and _PVE_CDROM_RE.fullmatch(drive)):
            name = CDROM_DEVICE
        elif pol.valid_device_name(drive):
            name = drive
        else:
            return _failure('drive names the CD-ROM device', 400)
        iso = None
        if iso_path:
            parts = iso_path.split('/') if isinstance(iso_path, str) else []
            if len(parts) != 2 or not all(valid_name(p) for p in parts):
                return _failure('iso is <pool>/<volume> of an ISO volume', 400)
            iso = tuple(parts)

        def build(inst, ref):
            local, devs = _local(inst)[1], _expanded(inst)[1]
            had = devs.get(name)
            if had is not None and (had.get('type') != 'disk' or pol.is_root(had)):
                return _failure(f'{name} is no CD-ROM', 400)
            if iso is None:
                if name not in local:
                    if had is not None:
                        return _failure(f'{name} comes from a profile', 400)
                    return None, 'CD-ROM ejected'
                del local[name]
                refused = self._cfg_devices_refusal(caller, ref, inst, local)
                if refused:
                    return refused.result()
                return instance_put(inst, devices=local), 'CD-ROM ejected'
            pool, volname = iso
            vol = self._cfg_lookups(ref, inst)[0](pool, volname)
            if not caller.is_admin:
                # first: one that is missing and one that is not theirs answer alike
                refused = pol.volume_refusal(caller, pool, volname, vol, _guest_of(ref))
                if refused:
                    return refused.result()
            if vol is None:
                return _failure(f'Storage volume {pool}/{volname} not found', 404)
            if vol.get('content_type') != 'iso':
                return _failure(f'{pool}/{volname} is no ISO volume', 400)
            dev = {'type': 'disk', 'pool': pool, 'source': volname}
            if had is not None and had.get('boot.priority'):
                dev['boot.priority'] = had['boot.priority']
            if local.get(name) == dev:
                return None, 'CD-ROM mounted'
            local[name] = dev
            refused = self._cfg_devices_refusal(caller, ref, inst, local)
            if refused:
                return refused.result()
            return instance_put(inst, devices=local), 'CD-ROM mounted'
        return self._cfg_attaching(*(iso or (None, None)), self._cfg_write, vmid, 'qemu', caller, build)

    def _cfg_attaching(self, pool, volume, write, *args, **kw):
        """write(*args, **kw) of an attach of the custom volume `volume` of `pool` (None for
        none that exists yet): refused while a volume move of it runs, and no volume move of
        it starts meanwhile (incus_storage._vol_attach)."""
        hold = getattr(self, '_vol_attach', None)
        if volume is None or not callable(hold):
            return write(*args, **kw)
        busy = hold(pool, volume, 1)
        if busy:
            return busy
        try:
            return write(*args, **kw)
        finally:
            hold(pool, volume, -1)

    # -- NICs ----------------------------------------------------------------------------

    def add_network(self, node, vmid, vm_type, net_config, *, caller=None):
        """A NIC on a managed network, as PegaProxManager.add_network. net_id names the
        device, else it is the next free ethN."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        try:
            want, fields = _nic_fields(net_config)
        except ValueError as e:
            return _failure(str(e), 400)
        if not fields.get('network'):
            return _failure('A NIC joins a managed network: give network (or bridge)', 400)

        def build(inst, ref):
            local, devs = _local(inst)[1], _expanded(inst)[1]
            name = want or _free_name(devs, 'eth')
            if name in devs:
                return _failure(f'{name} is in use, pick a free name', 409)
            local[name] = dict(fields, type='nic')
            refused = self._cfg_devices_refusal(caller, ref, inst, local)
            if refused:
                return refused.result()
            self.logger.info(f"NIC {name} on {fields['network']} goes to {vm_type}/{ref['vmid']}")
            return instance_put(inst, devices=local), f'Network {name} added'
        return self._cfg_write(vmid, vm_type, caller, build)

    def update_network(self, node, vmid, vm_type, net_id, net_config, *, caller=None):
        """Change fields of a NIC, as PegaProxManager.update_network: what is not given
        stays, '' takes a field away. A NIC of a profile gets a local one in its place."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        try:
            _want, fields = _nic_fields(net_config, update=True)
        except ValueError as e:
            return _failure(str(e), 400)

        def build(inst, ref):
            local, devs = _local(inst)[1], _expanded(inst)[1]
            dev = (local.get(net_id) or devs.get(net_id)) if isinstance(net_id, str) else None
            if not isinstance(dev, dict) or dev.get('type') != 'nic':
                return _failure(f'{_text(net_id, 64)} is no NIC of VM {ref["vmid"]}', 404)
            new = dict(dev)
            for k, v in fields.items():
                if v is None:
                    new.pop(k, None)
                else:
                    new[k] = v
            if not new.get('network') and not new.get('nictype'):
                return _failure('A NIC joins a managed network: network stays', 400)
            if new == dev:
                return None, f'Network {net_id} has that already'
            local[net_id] = new
            refused = self._cfg_devices_refusal(caller, ref, inst, local)
            if refused:
                return refused.result()
            return instance_put(inst, devices=local), f'Network {net_id} updated'
        return self._cfg_write(vmid, vm_type, caller, build)

    def remove_network(self, node, vmid, vm_type, net_id, *, caller=None):
        """Take a NIC away, as PegaProxManager.remove_network. One of a profile is hidden by
        a device of type none, which only an admin writes."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()

        def build(inst, ref):
            local, devs = _local(inst)[1], _expanded(inst)[1]
            dev = devs.get(net_id) if isinstance(net_id, str) else None
            if not isinstance(dev, dict) or dev.get('type') != 'nic':
                return _failure(f'{_text(net_id, 64)} is no NIC of VM {ref["vmid"]}', 404)
            if net_id in local:
                del local[net_id]
            else:
                local[net_id] = {'type': 'none'}
            refused = self._cfg_devices_refusal(caller, ref, inst, local)
            if refused:
                return refused.result()
            return instance_put(inst, devices=local), f'Network {net_id} removed'
        return self._cfg_write(vmid, vm_type, caller, build)

    # -- what the tenant quota counts ----------------------------------------------------

    def _cfg_host(self, inst):
        """{'cpus', 'mem_total'} of the guest's member, as the resources step read it."""
        res = (self._cache.get('resources') or {}).get(self.node_of(inst.get('location'))) or {}
        return {'cpus': res.get('cpus') or 0, 'mem_total': res.get('mem_total') or 0}

    @staticmethod
    def _cfg_counts(cfg, itype, host, cores_unknown, mem_unknown):
        """(cores, memory bytes) of an expanded config. Without a limit a VM has what Incus
        gives it, a container its member's, the *_unknown ones when that is not known."""
        is_vm = itype == 'virtual-machine'
        cores = cpu_count(cfg.get('limits.cpu')) or (VM_DEFAULT_CPUS if is_vm else (host['cpus'] or cores_unknown))
        mem = parse_bytes(cfg.get('limits.memory'))
        if mem is None:
            pct = parse_percent(cfg.get('limits.memory'))
            if pct is not None:
                mem = int(host['mem_total'] * pct / 100) if host['mem_total'] else mem_unknown
        if mem is None:
            mem = VM_DEFAULT_MEM if is_vm else (host['mem_total'] or mem_unknown)
        return cores, mem

    def guest_footprint(self, node, vmid, vm_type='qemu'):
        """{cores, memory_gb, disk_gb} of a guest as the tenant quota counts it: its limits
        (a container without one has its member's), the root disk (at least what the list
        shows as maxdisk) and the custom volumes it holds; an ISO is no disk. {} when the
        guest cannot be read."""
        from pegaprox.utils.rbac import GIB as Q_GIB
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return {}
        cfg, devs = _expanded(inst)
        cores, mem = self._cfg_counts(cfg, ref['itype'], self._cfg_host(inst), FOOTPRINT_CORES, FOOTPRINT_MEM)
        disk, volume = 0, None
        for _name, dev in sorted(devs.items()):
            if dev.get('type') != 'disk':
                continue
            if pol.is_root(dev):
                row = next((r for r in self.get_vm_resources(max_age=30) or [] if r.get('vmid') == ref['vmid']),
                           None)
                disk += max(self._cfg_root_size(ref, inst, dev) or 0, int((row or {}).get('maxdisk') or 0))
            elif dev.get('pool') and dev.get('source'):
                volume = volume or self._cfg_lookups(ref, inst)[0]
                try:
                    vol = volume(dev['pool'], dev['source'])
                except IncusError:
                    vol = None
                if isinstance(vol, dict) and vol.get('content_type') != 'iso':
                    disk += pol.size_bytes((vol.get('config') or {}).get('size')) or 0
        return {'cores': int(cores), 'memory_gb': mem / Q_GIB, 'disk_gb': disk / Q_GIB}

    def config_growth(self, node, vmid, vm_type, updates):
        """What update_vm_config(updates) adds to a guest: {'cores', 'memory_gb'} of the
        limits it touches, None when it touches neither or the guest cannot be read. A
        limit that is removed falls back to the guest's profiles; a container without one
        runs on its member, more than any quota when that is not known."""
        from pegaprox.utils.rbac import GIB as Q_GIB, QUOTA_UNKNOWN
        try:
            ch = config_change(updates)
        except ValueError:
            return None
        touched = {k for k in set(ch.set) | ch.remove if k in ('limits.cpu', 'limits.memory')}
        if not touched:
            return None
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return None
        old = _expanded(inst)[0]
        new = dict(old)
        new.update(ch.set)
        unknown = set()
        for key in ch.remove & set(_local(inst)[0]):
            value, known = self._cfg_profile_value(ref, inst, key)
            if not known:
                unknown.add(key)
            if value is None:
                new.pop(key, None)
            else:
                new[key] = value
        host = self._cfg_host(inst)
        # what it has now and cannot be told is as much as can be: a limit set on it lowers it
        old_c, old_m = self._cfg_counts(old, ref['itype'], host, QUOTA_UNKNOWN, QUOTA_UNKNOWN * Q_GIB)
        new_c, new_m = self._cfg_counts(new, ref['itype'], host, None, None)
        same = {k for k in touched if k not in unknown and old.get(k) == new.get(k)}
        adds = {}
        if 'limits.cpu' in touched:
            adds['cores'] = 0 if 'limits.cpu' in same else (
                QUOTA_UNKNOWN if new_c is None or 'limits.cpu' in unknown else new_c - old_c)
        if 'limits.memory' in touched:
            adds['memory_gb'] = 0.0 if 'limits.memory' in same else (
                float(QUOTA_UNKNOWN) if new_m is None or 'limits.memory' in unknown else (new_m - old_m) / Q_GIB)
        return adds

    def _cfg_profile_value(self, ref, inst, key):
        """(value, known) of `key` in the guest's profiles, the last one that sets it; value
        None when none does. known is False when a profile did not answer."""
        value, known = None, True
        for name in _profiles(inst):
            try:
                prof = self._cfg_client().get(profile_path(name), project=ref['project'])
            except IncusError:
                known = False
                continue
            cfg = prof.get('config') if isinstance(prof, dict) else None
            if isinstance(cfg, dict) and isinstance(cfg.get(key), str):
                value = cfg[key]
        return value, known

    def resize_growth(self, node, vmid, vm_type, disk, size):
        """{'disk_gb'} resize_vm_disk(disk, size) adds: what lies above the disk's size now,
        all of the new size when that is not known. None for a size or a disk the resize
        refuses, or a guest that cannot be read."""
        from pegaprox.utils.rbac import GIB as Q_GIB
        want = resize_size(size)
        if want is None:
            return None
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return None
        found = self._cfg_disk(inst, disk)
        if found is None:
            return None
        name, dev, _l = found
        if pol.is_root(dev):
            cur = self._cfg_root_size(ref, inst, dev)
        elif dev.get('pool') and dev.get('source'):
            try:
                vol = self._cfg_lookups(ref, inst)[0](dev['pool'], dev['source'])
            except IncusError:
                vol = None
            cur = pol.size_bytes((vol.get('config') or {}).get('size')) if isinstance(vol, dict) else None
        else:
            return None
        new = self._cfg_grown(want, cur, name)
        if isinstance(new, dict):
            # a + of a size not known: all of it at most; a shrink the resize refuses
            return {'disk_gb': want[1] / Q_GIB} if cur is None else None
        return {'disk_gb': (new - (cur or 0)) / Q_GIB}

    def add_disk_growth(self, node, vmid, vm_type, disk_config):
        """{'disk_gb'} add_disk(disk_config) adds: the size of a new volume, the size of one
        that exists (more than any quota when it has none), nothing for an ISO. None for a
        body add_disk refuses, or a volume that cannot be read."""
        from pegaprox.utils.rbac import GIB as Q_GIB, QUOTA_UNKNOWN
        try:
            spec = _disk_spec(disk_config)
        except ValueError:
            return None
        if spec['volume'] is None:
            return {'disk_gb': float(spec['size_gb'])}
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return None
        try:
            vol = self._cfg_lookups(ref, inst)[0](spec['pool'], spec['volume'])
        except IncusError:
            vol = None
        if not isinstance(vol, dict):
            return None
        if vol.get('content_type') == 'iso':
            return {'disk_gb': 0.0}
        size = pol.size_bytes((vol.get('config') or {}).get('size'))
        return {'disk_gb': size / Q_GIB if size is not None else float(QUOTA_UNKNOWN)}

    def rollback_growth(self, node, vmid, vm_type, snapname):
        """{'cores', 'memory_gb', 'disk_gb'} a rollback to `snapname` adds: the snapshot's
        limits and root disk against the guest's now. None when either cannot be read."""
        from pegaprox.utils.rbac import GIB as Q_GIB
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return None
        try:
            snap = self._cfg_client().get(snapshot_path(ref['name'], snapname), project=ref['project'])
        except IncusError:
            return None
        if not isinstance(snap, dict):
            return None
        host = self._cfg_host(inst)
        now_cfg, now_devs = _expanded(inst)
        then_cfg, then_devs = _expanded(snap)
        if not then_cfg:
            then_cfg, then_devs = _local(snap)
        then_c, then_m = self._cfg_counts(then_cfg, ref['itype'], host, FOOTPRINT_CORES, FOOTPRINT_MEM)
        now_c, now_m = self._cfg_counts(now_cfg, ref['itype'], host, FOOTPRINT_CORES, FOOTPRINT_MEM)

        def root(devs):
            dev = next((d for d in devs.values() if pol.is_root(d)), None)
            return pol.size_bytes((dev or {}).get('size')) or 0
        return {'cores': then_c - now_c, 'memory_gb': (then_m - now_m) / Q_GIB,
                'disk_gb': (root(then_devs) - root(now_devs)) / Q_GIB}
