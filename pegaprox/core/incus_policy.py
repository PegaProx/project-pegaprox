# -*- coding: utf-8 -*-
"""
Incus write policy - Layer 5
Who may write what on an Incus cluster.

MK Dec 2026 - Incus support, phase 2 (#542). Every manager method that writes takes a
keyword `caller`, which the route makes with caller_of() from the identity it authorized.
A write goes on only with one: caller_refusal() answers a missing or odd caller with a
403, fail closed, so a caller written for Proxmox VE that passes no caller is refused and
never let through.

Four kinds of caller:

  admin     acts_as_admin: an admin whom no tenant override lowers where they live
  user      holds the permission of the route on the guest and is not confined here
  confined  caller_is_scoped in this cluster: reached it through a tenant that does not
            own it, or holds a pool grant or a VM ACL row in it
  portal    portal_only_holds: never reaches a cluster route (PORTAL_ONLY_ENDPOINTS), and
            is refused here once more

The checks below go by the diff of a write: removing a key or a device needs the right
setting it needs, and what a write leaves as it was is not asked about. Each answers a
Refusal or None, as caller_refusal does.

Config keys (check_config):
  never      volatile.* and raw.*, whoever asks: the state Incus keeps, and what goes to
             LXC, QEMU, AppArmor or seccomp as it is
  everyone   boot.autostart*, boot.autorestart, boot.stop.priority, boot.host_shutdown_*,
             snapshots.*, migration.stateful, user.*, security.secureboot, security.csm and
             security.protection.delete; limits.cpu*, limits.memory, limits.memory.swap and
             limits.processes too, which the tenant quota counts (the route asks the
             manager's config_growth)
  cloud-init runs code in the guest: a user sets cloud-init.user-data and
             cloud-init.network-config of a guest it creates, any other one and a later
             edit are an admin's. So are user.user-data, user.vendor-data,
             user.network-config and user.meta-data: Incus still reads them as cloud-init
             when cloud-init.* is not set (internal/server/device/disk.go)
  admin      everything else: the rest of security.*, linux.*, limits.kernel.*,
             environment.*, cluster.evacuate, nvidia.*, a key Incus does not know

Devices (check_devices), what a non-admin may hold:
  the root disk     its size (grows only), limits.*, io.bus and boot.priority; it stays
  a custom volume   pool and name of one in the guest's project that no other instance
                    uses; a confined caller only one whose user.pegaprox.owner is the
                    guest's uuid. An ISO volume is read-only and may be shared. A volume
                    that is missing and one that is not the caller's read the same
  a NIC             on a managed network (bridge, ovn, macvlan or sriov; a confined caller
                    a bridge only) with name, hwaddr, mtu, ipv4/ipv6.address and limits.*
  a TPM             of a VM
Never a host path, a ceph source, shift, raw.mount.options or propagation, a NIC with
nictype, parent or security.*, proxy, unix-*, gpu, usb, pci, infiniband nor none. Two NICs
of a guest on one managed network are refused for everyone: Incus starts no such guest.

Profiles (check_profiles): changing the list is an admin's. A create (check_create) names
no image server (server, protocol, secret, certificate), a non-admin's gets the profile
default and nothing else.

MK Dec 2026 - phase 3b: a project is a pool of PegaProx (core/incus_projects.py). Where a
guest is made: an admin and a user in any project the certificate allows, a confined
caller only in one it holds a grant on that carries pool.admin or vm.create
(Caller.projects, read once by caller_of). Which project that is the manager decides
before anything is asked of Incus (IncusProjectsMixin.project_for).

MK Dec 2026 - phase 4b: a profile of the cluster (check_profile) is an admin's to write,
whatever it holds. Every guest that uses it takes a change at once, in every project that
takes the profiles of its project, so no other kind writes one. Its keys and devices go by
the diff through check_config and check_devices as a guest's do: volatile.* and raw.* for
no one, a key that is there already and stays as it is is not asked about.
"""

import re
from dataclasses import dataclass
from typing import NamedTuple
from urllib.parse import parse_qs, unquote, urlsplit

ADMIN, USER, CONFINED, PORTAL = 'admin', 'user', 'confined', 'portal'
KINDS = (ADMIN, USER, CONFINED, PORTAL)

NO_CALLER = 'INCUS_NO_CALLER'
KEY_REFUSED = 'INCUS_KEY_REFUSED'
DEVICE_REFUSED = 'INCUS_DEVICE_REFUSED'
ADMIN_ONLY = 'INCUS_ADMIN_ONLY'
FOREIGN_VOLUME = 'INCUS_FOREIGN_VOLUME'
BAD_REQUEST = 'INCUS_BAD_REQUEST'
NIC_TWICE = 'INCUS_NIC_SAME_NETWORK'
NOT_GRANTED = 'INCUS_PROJECT_NOT_GRANTED'
# what a grant on a project needs to carry for a confined caller to make a guest there
CREATE_GRANTS = ('pool.admin', 'vm.create')

# what each config key is, see the module docstring
NEVER, EVERYONE, QUOTA, CLOUD_INIT, ADMIN_KEY = 'never', 'everyone', 'quota', 'cloud-init', 'admin'

_NEVER_PREFIXES = ('volatile.', 'raw.')
_EVERYONE_KEYS = frozenset((
    'boot.autostart', 'boot.autostart.delay', 'boot.autostart.priority', 'boot.autorestart',
    'boot.stop.priority', 'boot.host_shutdown_action', 'boot.host_shutdown_timeout',
    'migration.stateful', 'security.secureboot', 'security.csm', 'security.protection.delete'))
_EVERYONE_PREFIXES = ('snapshots.', 'user.')
QUOTA_KEYS = frozenset(('limits.cpu', 'limits.memory', 'limits.memory.swap', 'limits.processes'))
_QUOTA_PREFIXES = ('limits.cpu.',)
# cloud-init in the older spelling, read by Incus when the cloud-init.* key is not set
CLOUD_INIT_LEGACY = frozenset(('user.user-data', 'user.vendor-data', 'user.network-config', 'user.meta-data'))
CLOUD_INIT_AT_CREATE = frozenset(('cloud-init.user-data', 'cloud-init.network-config'))

KEY_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,254}[A-Za-z0-9_-])?\Z')
DEVICE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
# pools, volumes and profiles as incus_client.valid_name takes them, kept here so the policy
# imports nothing that talks to Incus
_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z')
_HOSTNAME_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')
_ALIAS_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z')
_FINGERPRINT_RE = re.compile(r'^[0-9a-f]{64}\Z')
VALUE_MAX = 64 * 1024
CLOUD_INIT_MAX = 1024 * 1024
FIELD_MAX = 4096

# device fields a non-admin may set, besides limits.*
_ROOT_FIELDS = frozenset(('type', 'path', 'pool', 'size', 'io.bus', 'boot.priority'))
_ROOT_TUNABLE = frozenset(('size', 'io.bus', 'boot.priority'))
_VOLUME_FIELDS = frozenset(('type', 'pool', 'source', 'path', 'readonly', 'boot.priority', 'io.bus'))
_NIC_FIELDS = frozenset(('type', 'network', 'name', 'hwaddr', 'mtu', 'ipv4.address', 'ipv6.address'))
# managed network types a NIC of a non-admin may join; a physical one hands the host's
# interface to the guest
USER_NETWORK_TYPES = ('bridge', 'ovn', 'macvlan', 'sriov')
CONFINED_NETWORK_TYPES = ('bridge',)
OWNER_KEY = 'user.pegaprox.owner'

INSTANCE_TYPES = ('container', 'virtual-machine')
# MK Dec 2026 - architecture too: a copy that Incus places itself needs the source's, else
# 400 "Architecture isn't supported: " (lab, Incus 7.0.2; the CLI sends it with the source)
_CREATE_FIELDS = frozenset(('name', 'type', 'source', 'config', 'devices', 'profiles', 'description', 'start',
                            'ephemeral', 'architecture'))
_FROM_ELSEWHERE = frozenset(('server', 'protocol', 'secret', 'certificate', 'mode', 'base-image', 'operation',
                             'websockets', 'live', 'refresh'))
_SOURCE_FIELDS = {'image': frozenset(('type', 'alias', 'fingerprint')), 'none': frozenset(('type',)),
                  'copy': frozenset(('type', 'source', 'instance_only'))}

_SIZE_RE = re.compile(r'^\s*(\d+(?:\.\d+)?)\s*([kKMGTPE]i?B|[kKMGTPE]|B)?\s*$')
_UNITS = {'': 1, 'B': 1, 'K': 1000, 'KB': 1000, 'M': 1000 ** 2, 'MB': 1000 ** 2, 'G': 1000 ** 3,
          'GB': 1000 ** 3, 'T': 1000 ** 4, 'TB': 1000 ** 4, 'P': 1000 ** 5, 'PB': 1000 ** 5,
          'E': 1000 ** 6, 'EB': 1000 ** 6, 'KIB': 1 << 10, 'MIB': 1 << 20, 'GIB': 1 << 30,
          'TIB': 1 << 40, 'PIB': 1 << 50, 'EIB': 1 << 60}


class Refusal(NamedTuple):
    """Why a write may not go on: the text for the caller, a code, the HTTP status."""
    message: str
    code: str
    http: int = 403

    def result(self):
        """The answer of a manager method that writes, as the routes read it."""
        return {'success': False, 'error': self.message, 'code': self.code, 'http_status': self.http}


@dataclass(frozen=True)
class Caller:
    """Who a write is made for. Made by caller_of(), not by hand: the kind is what the
    policy goes by."""
    kind: str
    username: str
    cluster_id: str
    tenant_id: str = 'default'
    # MK Dec 2026 - phase 3b: the projects a confined caller may make guests in (its grants
    # with pool.admin or vm.create); None for the other kinds, and read as none for a
    # confined one
    projects: frozenset = None

    @property
    def is_admin(self):
        return self.kind == ADMIN

    @property
    def confined(self):
        return self.kind == CONFINED


def caller_of(user, cluster_id):
    """The Caller `user` writes as in the Incus cluster `cluster_id`; None without an
    account or a cluster id, which every write then refuses.

    `user` is the identity the route authorized (build_authz_user, acting_user), never
    g.current_user: that is the stored row, and an API token would write with the reach of
    its owner. Portal is asked first, so such an account is never more than that."""
    from pegaprox.api.helpers import caller_is_scoped
    from pegaprox.utils.rbac import acts_as_admin, portal_only_holds

    if not isinstance(user, dict) or not isinstance(cluster_id, str) or not cluster_id:
        return None
    name = user.get('username')
    if not isinstance(name, str) or not name:
        return None
    if portal_only_holds(user):
        kind = PORTAL
    elif acts_as_admin(user):
        kind = ADMIN
    elif caller_is_scoped(user, cluster_id):
        kind = CONFINED
    else:
        kind = USER
    projects = create_grants(user, cluster_id) if kind == CONFINED else None
    return Caller(kind, name, cluster_id, str(user.get('tenant_id') or 'default'), projects)


def create_grants(user, cluster_id):
    """The projects (pool keys of pool_permissions, its own and its directory groups')
    where `user` holds a grant with pool.admin or vm.create. Empty when the grants cannot
    be read: fail closed."""
    from pegaprox.utils.rbac import _pool_perms_for
    try:
        held = _pool_perms_for(cluster_id, user.get('username', ''), user.get('groups', [])) or {}
    except Exception:
        return frozenset()
    return frozenset(p for p, perms in held.items() if isinstance(p, str) and _NAME_RE.match(p)
                     and isinstance(perms, (list, tuple, set, frozenset)) and any(g in perms for g in CREATE_GRANTS))


def caller_refusal(caller, cluster_id=None):
    """None when a write may go on for `caller`, else the Refusal (403). A missing caller,
    anything that is not a Caller, a portal caller and, given `cluster_id`, a caller made
    for another cluster are all refused."""
    if not isinstance(caller, Caller) or caller.kind not in KINDS or caller.kind == PORTAL:
        return Refusal('Permission denied', NO_CALLER)
    if cluster_id is not None and caller.cluster_id != cluster_id:
        return Refusal('Permission denied', NO_CALLER)
    return None


def _bad(message):
    return Refusal(message, BAD_REQUEST, 400)


# -- config keys ---------------------------------------------------------------------------

def valid_key(key):
    return isinstance(key, str) and bool(KEY_RE.match(key)) and '..' not in key


def key_kind(key):
    """NEVER, EVERYONE, QUOTA, CLOUD_INIT or ADMIN_KEY: who may set or remove `key`."""
    if key.startswith(_NEVER_PREFIXES):
        return NEVER
    if key.startswith('cloud-init.') or key in CLOUD_INIT_LEGACY:
        return CLOUD_INIT
    if key in _EVERYONE_KEYS or key.startswith(_EVERYONE_PREFIXES):
        return EVERYONE
    if key in QUOTA_KEYS or key.startswith(_QUOTA_PREFIXES):
        return QUOTA
    return ADMIN_KEY


def check_config(caller, old, new, *, itype=None, create=False):
    """Refusal or None for a write that turns the local config `old` into `new` (dicts of
    key -> str, volatile keys included as Incus keeps them). create: the config of a guest
    being made, where a user may give its cloud-init user-data and network-config."""
    why = caller_refusal(caller)
    if why:
        return why
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    for key in sorted(set(old) | set(new), key=str):
        if old.get(key) == new.get(key):
            continue
        if not valid_key(key):
            return _bad(f'Invalid config key: {str(key)[:80]}')
        if key in new:
            value = new[key]
            cap = CLOUD_INIT_MAX if key_kind(key) == CLOUD_INIT else VALUE_MAX
            if not isinstance(value, str):
                return _bad(f'{key}: a config value is text')
            if len(value) > cap:
                return _bad(f'{key}: the value is longer than {cap} characters')
        kind = key_kind(key)
        if kind == NEVER:
            return Refusal(f'{key} is not written through PegaProx', KEY_REFUSED)
        if caller.is_admin or kind in (EVERYONE, QUOTA):
            continue
        if kind == CLOUD_INIT:
            if create and key in CLOUD_INIT_AT_CREATE and caller.kind == USER:
                continue
            when = '' if create else ', and only when the guest is made'
            return Refusal(f'{key} runs code in the guest: only an admin sets it{when}', KEY_REFUSED)
        return Refusal(f'Only an admin sets {key}', KEY_REFUSED)
    return None


# -- devices -------------------------------------------------------------------------------

def valid_device_name(name):
    return isinstance(name, str) and bool(DEVICE_NAME_RE.match(name))


def is_root(dev):
    return isinstance(dev, dict) and dev.get('type') == 'disk' and dev.get('path') == '/'


# MK Dec 2026 - phase 4a: drop_backups of a Move Disk or of a move between two Incus clusters
# names the backups that may go, as the dialog showed them. A bare true let a backup made
# between that read and the request go unnamed
DROP_MAX = 1000
# Incus 7.0.2 takes any backup name without a '/' and keeps the backup as a file of that name
# (backups/instances/<instance>/<name>): one path segment, 255 bytes at most
DROP_NAME_BYTES = 255
DROP_RULE = 'drop_backups lists the names of the backups that may go, as you were shown them (a bare true is not accepted)'


def drop_names(value):
    """The names of drop_backups as a list, [] for none (not given, false or []), None for
    anything else, true among it. They are only compared, whole, with the names read from
    Incus, never sent anywhere."""
    if value is None or value is False:
        return []
    if not isinstance(value, (list, tuple)) or len(value) > DROP_MAX:
        return None
    if not all(isinstance(n, str) and n and len(n.encode('utf-8', 'surrogatepass')) <= DROP_NAME_BYTES
               for n in value):
        return None
    return list(dict.fromkeys(value))


def nic_targets(network_map, nics):
    """What network_map gives each NIC of an Incus source, nics as (device name, network) in
    their order: a non-empty text or None. A map that names one of them by its device name
    (the dialog's) is read by device name only, any other by the network, then the place
    among the NICs ('0', '1').
    MK Dec 2026 - device names and network names share the keys: by the network after the
    device name, a NIC added after the plan on a network called eth0 took the target of the
    device eth0, and a map by network with a network named like a device put two NICs on one."""
    nmap = network_map if isinstance(network_map, dict) else {}
    by_device = any(isinstance(dev, str) and dev and dev in nmap for dev, _net in nics)
    out = []
    for i, (dev, net) in enumerate(nics):
        keys = (dev,) if by_device else (net, str(i))
        out.append(next((nmap[k] for k in keys if isinstance(k, str) and k and isinstance(nmap.get(k), str)
                         and nmap[k]), None))
    return out


def size_bytes(text):
    """Bytes of an Incus size ('20GiB', '512MB', '1073741824'), None for none or nonsense."""
    m = _SIZE_RE.match(text) if isinstance(text, str) else None
    if not m:
        return None
    mult = _UNITS.get((m.group(2) or '').upper())
    return int(float(m.group(1)) * mult) if mult else None


def _device_shape(name, dev):
    if not isinstance(dev, dict) or not dev:
        return f'{name}: a device is an object of text fields'
    for k, v in dev.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k or len(v) > FIELD_MAX:
            return f'{name}: a device is an object of text fields'
    if not dev.get('type'):
        return f'{name}: a device has a type'
    return None


def _odd_fields(dev, allowed):
    return sorted(k for k in dev if k not in allowed and not k.startswith('limits.'))


def _of_guest(url, guest):
    """True when an entry of a volume's used_by is the guest (or a snapshot of it)."""
    if not guest or not isinstance(url, str) or len(url) > 600:
        return False
    parts = urlsplit(url)
    segs = parts.path.split('/')
    if len(segs) < 4 or segs[1] != '1.0' or segs[2] != 'instances':
        return False
    project = (parse_qs(parts.query).get('project') or ['default'])[0]
    return unquote(segs[3]) == guest.get('name') and project == (guest.get('project') or 'default')


def volume_refusal(caller, pool, name, vol, guest, *, delete=False):
    """Refusal or None for `caller` using (attaching, resizing, detaching; delete: deleting)
    the custom volume pool/name of a guest. vol is the volume as Incus has it, None when it
    is missing; guest {name, project, uuid}, None for a guest not made yet. Missing and
    foreign get the same answer."""
    foreign = Refusal(f'Storage volume {pool}/{name} is not one this guest may use', FOREIGN_VOLUME)
    if not isinstance(vol, dict) or vol.get('type', 'custom') != 'custom':
        return foreign
    if caller.is_admin:
        return None
    if vol.get('content_type') == 'iso':
        if delete:
            return Refusal(f'Only an admin deletes the ISO volume {pool}/{name}', ADMIN_ONLY)
        # read-only: Incus attaches an ISO as a CD-ROM, several guests may share one
        return None
    used = vol.get('used_by') if isinstance(vol.get('used_by'), list) else []
    if any(not _of_guest(u, guest) for u in used):
        return foreign
    if caller.confined:
        owner = (vol.get('config') or {}).get(OWNER_KEY) if isinstance(vol.get('config'), dict) else None
        uid = (guest or {}).get('uuid')
        if not uid or not isinstance(owner, str) or owner.lower() != str(uid).lower():
            return foreign
    return None


def _network_refusal(caller, name, net):
    refused = Refusal(f'{name} is no managed network a guest of yours may join', DEVICE_REFUSED)
    if not isinstance(net, dict) or net.get('managed') is not True:
        return refused
    allowed = CONFINED_NETWORK_TYPES if caller.confined else USER_NETWORK_TYPES
    return None if net.get('type') in allowed else refused


def _device_refusal(caller, name, dev, itype, guest, volume, network):
    """Refusal or None for a non-admin holding the device `dev` as it is."""
    kind = dev.get('type')
    if kind == 'disk':
        if is_root(dev):
            odd = _odd_fields(dev, _ROOT_FIELDS)
            if odd or not dev.get('pool'):
                return Refusal(f'{name}: {", ".join(odd) or "a root disk without a pool"} needs an admin',
                               DEVICE_REFUSED)
            return None
        pool, source = dev.get('pool'), dev.get('source')
        if not pool or not source:
            return Refusal(f'{name}: a disk of the host needs an admin', DEVICE_REFUSED)
        odd = _odd_fields(dev, _VOLUME_FIELDS)
        if odd:
            return Refusal(f'{name}: {", ".join(odd)} needs an admin', DEVICE_REFUSED)
        if not _NAME_RE.match(pool) or not _NAME_RE.match(source):
            # a volume snapshot, a ceph or cephfs source, a name that is no volume of the pool
            return Refusal(f'{name}: only a custom volume of a pool, by its name', DEVICE_REFUSED)
        return volume_refusal(caller, pool, source, volume(pool, source) if volume else None, guest)
    if kind == 'nic':
        odd = _odd_fields(dev, _NIC_FIELDS)
        if odd or not dev.get('network'):
            return Refusal(f'{name}: {", ".join(odd) or "a NIC without a managed network"} needs an admin',
                           DEVICE_REFUSED)
        net = dev['network']
        return _network_refusal(caller, net, network(net) if network and _NAME_RE.match(net) else None)
    if kind == 'tpm' and itype == 'virtual-machine' and set(dev) == {'type'}:
        return None
    return Refusal(f'{name}: a {str(kind)[:32]} device needs an admin', DEVICE_REFUSED)


def _root_change(name, before, after):
    """Refusal or None for a non-admin changing the root disk: the pool and path stay, the
    size only grows, the rest is limits.*, io.bus and boot.priority."""
    changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
    odd = sorted(k for k in changed if k not in _ROOT_TUNABLE and not k.startswith('limits.'))
    if odd:
        return Refusal(f'{name}: {", ".join(odd)} of the root disk needs an admin', DEVICE_REFUSED)
    if 'size' in changed:
        new, old = size_bytes(after.get('size')), size_bytes(before.get('size'))
        if new is None or (old is not None and new < old):
            return Refusal(f'{name}: the root disk only grows', DEVICE_REFUSED)
    return None


def _memo(fn):
    if fn is None:
        return None
    seen = {}

    def get(*key):
        if key not in seen:
            seen[key] = fn(*key)
        return seen[key]
    return get


def check_devices(caller, old, new, *, itype=None, base=None, guest=None, volume=None, network=None,
                  profile=None):
    """Refusal or None for a write that turns the local devices `old` into `new` (name ->
    {field: str}). base: the devices the guest has now, its profiles' included (the
    expanded ones), so a local device that overrides one of a profile is a change of it.
    profile: the devices of the guest's profiles alone, read where a local device goes:
    the one of a profile under its name comes back, and is checked as one the write adds.
    guest: {name, project, uuid} of the guest, None at a create. volume(pool, name) and
    network(name) look up a custom volume and a network as Incus has them (None when
    missing); they may raise, which the caller answers as a failed read."""
    why = caller_refusal(caller)
    if why:
        return why
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    base = old if base is None else base
    # MK Dec 2026 - what a removed local device uncovered was not checked: a volume that
    # shadowed a host disk of a profile handed out that host disk once it went
    shown = {n: d for n, d in (profile if isinstance(profile, dict) else {}).items()
             if n in old and n not in new and isinstance(d, dict) and d.get('type') != 'none'}
    volume, network = _memo(volume), _memo(network)
    changed = []
    for name in sorted(set(old) | set(new), key=str):
        if old.get(name) == new.get(name):
            continue
        if not valid_device_name(name):
            return _bad(f'Invalid device name: {str(name)[:80]}')
        after = new.get(name)
        if after is not None:
            bad = _device_shape(name, after)
            if bad:
                return _bad(bad)
        before = old.get(name) if name in old else base.get(name)
        changed.append(name)
        if caller.is_admin:
            continue
        if after is None or after.get('type') == 'none':
            if is_root(before):
                return Refusal(f'{name}: the root disk of a guest stays', DEVICE_REFUSED)
            if after is not None:
                return Refusal(f'{name}: hiding a device of a profile needs an admin', ADMIN_ONLY)
            why = _device_refusal(caller, name, before, itype, guest, volume, network) if before else None
            if not why and after is None and name in shown and shown[name] != before:
                why = _device_refusal(caller, name, shown[name], itype, guest, volume, network)
        elif before is None:
            why = _device_refusal(caller, name, after, itype, guest, volume, network)
        elif before.get('type') != after.get('type'):
            # another kind of device under the name: the one it replaces goes
            if is_root(before):
                return Refusal(f'{name}: the root disk of a guest stays', DEVICE_REFUSED)
            why = _device_refusal(caller, name, before, itype, guest, volume, network) \
                or _device_refusal(caller, name, after, itype, guest, volume, network)
        else:
            why = (_root_change(name, before, after) if is_root(before) or is_root(after) else None) \
                or _device_refusal(caller, name, before, itype, guest, volume, network) \
                or _device_refusal(caller, name, after, itype, guest, volume, network)
        if why:
            return why
    return _nic_twice(old, new, base, changed, shown)


def _nic_twice(old, new, base, changed, shown=None):
    """Two NICs of one guest on one managed network: Incus registers the guest's name for
    each of them and refuses to start it (lab, Incus 7.0.2). shown: the devices of a
    profile that removed local ones uncover."""
    shown = shown or {}
    after = {n: d for n, d in base.items() if n not in old}
    after.update(shown)
    after.update(new)
    on = {}
    for n, d in sorted(after.items()):
        if isinstance(d, dict) and d.get('type') == 'nic' and d.get('network'):
            on.setdefault(d['network'], []).append(n)
    for name in changed:
        d = new.get(name) if name in new else shown.get(name)
        if not isinstance(d, dict) or d.get('type') != 'nic' or not d.get('network'):
            continue
        other = [n for n in on.get(d['network'], ()) if n != name]
        if other:
            return Refusal(f'{name} and {other[0]} would both be on {d["network"]}: Incus starts no guest with '
                           f'two NICs on one managed network', NIC_TWICE, 400)
    return None


# -- profiles and create -------------------------------------------------------------------

def check_profiles(caller, old, new):
    """Refusal or None for changing the profile list `old` to `new` (None: unchanged)."""
    why = caller_refusal(caller)
    if why:
        return why
    if new is None or list(new) == list(old or ()):
        return None
    if not isinstance(new, list) or not all(isinstance(p, str) and _NAME_RE.match(p) for p in new) \
            or len(set(new)) != len(new):
        return _bad('Profiles are a list of profile names, each once')
    if not caller.is_admin:
        return Refusal('Only an admin changes the profiles of a guest', ADMIN_ONLY)
    return None


def check_create(caller, post, *, project='default', granted=None, volume=None, network=None):
    """Refusal or None for POST /1.0/instances?project=<project> with the body `post`, as it
    goes out: name, type, source, config, devices, profiles, description, start, ephemeral.
    The source is a local image (alias or fingerprint), none, or a copy of an instance of
    the same project; no image server for anyone. A non-admin's create has the profiles
    ['default'], given, and is checked as a write of the empty config and devices to these.
    granted: the projects a confined caller may make guests in (Caller.projects), a
    confined caller with none or outside of them makes nothing; the other kinds go by what
    the certificate allows, which the manager checks (IncusProjectsMixin.project_for)."""
    why = caller_refusal(caller)
    if why:
        return why
    if not isinstance(post, dict):
        return _bad('A create is an object')
    odd = sorted(str(k) for k in post if k not in _CREATE_FIELDS)
    if odd:
        return _bad(f'A create takes no {", ".join(odd)[:200]}')
    itype = post.get('type')
    if itype not in INSTANCE_TYPES:
        return _bad('type is container or virtual-machine')
    name = post.get('name')
    if not (isinstance(name, str) and _HOSTNAME_RE.match(name) and not name.isdigit()):
        return _bad('The name of a guest is a host name')
    if not (isinstance(project, str) and _NAME_RE.match(project)):
        return _bad('Invalid project')
    src = post.get('source')
    if not isinstance(src, dict):
        return _bad('A create has a source')
    elsewhere = sorted(k for k in src if k in _FROM_ELSEWHERE)
    if elsewhere:
        return Refusal(f'A create through PegaProx takes no {", ".join(elsewhere)}: guests are made from the '
                       f'images of the cluster', KEY_REFUSED)
    allowed = _SOURCE_FIELDS.get(src.get('type'))
    if allowed is None or any(k not in allowed for k in src):
        return _bad('The source is a local image, none or a copy of a guest')
    if src['type'] == 'image':
        alias, fp = src.get('alias'), src.get('fingerprint')
        if (alias is None) == (fp is None) or not (
                (isinstance(alias, str) and _ALIAS_RE.match(alias) and '..' not in alias)
                or (isinstance(fp, str) and _FINGERPRINT_RE.match(fp))):
            return _bad('An image is named by its alias or its fingerprint')
    if src['type'] == 'copy' and not (isinstance(src.get('source'), str) and _HOSTNAME_RE.match(src['source'])
                                      and isinstance(src.get('instance_only', False), bool)):
        return _bad('A copy names the guest it copies')
    for key, kind in (('description', str), ('start', bool), ('ephemeral', bool), ('architecture', str)):
        if key in post and not isinstance(post[key], kind):
            return _bad(f'Invalid {key}')
    if 'architecture' in post and not _NAME_RE.match(post['architecture']):
        return _bad('Invalid architecture')
    profiles = post.get('profiles')
    if profiles is not None and not (isinstance(profiles, list)
                                     and all(isinstance(p, str) and _NAME_RE.match(p) for p in profiles)):
        return _bad('Profiles are a list of profile names')
    if not caller.is_admin:
        # MK Dec 2026 - phase 3b: a confined caller in a project of its grants only
        if caller.confined and (not isinstance(granted, (set, frozenset)) or project not in granted):
            return Refusal(f'You make guests only in a project you hold a grant on with vm.create or pool.admin, '
                           f'not in {project}', NOT_GRANTED)
        if profiles != ['default']:
            return Refusal('Only an admin picks the profiles of a new guest', ADMIN_ONLY)
        if post.get('ephemeral'):
            return Refusal('Only an admin makes an ephemeral guest', ADMIN_ONLY)
    for key in ('config', 'devices'):
        if key in post and not isinstance(post[key], dict):
            return _bad(f'Invalid {key}')
    return check_config(caller, {}, post.get('config') or {}, itype=itype, create=True) \
        or check_devices(caller, {}, post.get('devices') or {}, itype=itype, base={}, guest=None,
                         volume=volume, network=network)


# -- the profiles of the cluster (phase 4b) --------------------------------------------------

PROFILE_KEYS_MAX = 1024
PROFILE_DEVICES_MAX = 256


def valid_profile_name(name):
    """A profile name PegaProx sends: what incus_client.valid_name takes."""
    return isinstance(name, str) and bool(_NAME_RE.match(name))


def check_profile(caller, old, new):
    """Refusal or None for writing the profile `old` as `new`, each {'config', 'devices',
    'description'} as Incus has them (old {} for a create). Only an admin writes a profile
    of the cluster; its config and devices are checked by the diff as a guest's are, with
    a profile's devices as their own base (a profile has nothing under it)."""
    why = caller_refusal(caller)
    if why:
        return why
    if not caller.is_admin:
        return Refusal('Only an admin changes the profiles of an Incus cluster', ADMIN_ONLY)
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    desc = new.get('description', '')
    if not isinstance(desc, str) or len(desc) > FIELD_MAX:
        return _bad(f'A description is text of at most {FIELD_MAX} characters')
    for key, cap in (('config', PROFILE_KEYS_MAX), ('devices', PROFILE_DEVICES_MAX)):
        if not isinstance(new.get(key, {}), dict):
            return _bad(f'Invalid {key}')
        if len(new.get(key) or {}) > cap:
            return _bad(f'A profile takes at most {cap} {"keys" if key == "config" else "devices"}')
    old_devs = old.get('devices') if isinstance(old.get('devices'), dict) else {}
    return check_config(caller, old.get('config') if isinstance(old.get('config'), dict) else {},
                        new.get('config') or {}) \
        or check_devices(caller, old_devs, new.get('devices') or {}, base=old_devs)
