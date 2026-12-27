# -*- coding: utf-8 -*-
"""
Incus container moves across hypervisors - Layer 5
A cold move of a container from Proxmox VE (LXC) to Incus and back, the directions
pve_to_incus and incus_to_pve with vm_type lxc of the Cross-Hypervisor Migration (core/xhm.py
runs them as its tasks).

MK Dec 2026 - Incus support, phase 4a (#542). Functions, no state of their own:

  plan_pve_ct_to_incus, plan_incus_ct_to_pve
                 what the dialog shows before anything is written. Unprivileged containers
                 only, both ways, and only the root file system: a privileged one, or one
                 with mount points or attached volumes (listed), is refused in the plan
  run_pve_ct_to_incus(task)
                 vzdump --mode stop --compress 0 --stdout on the PVE node, read entry by
                 entry, checked, spooled gzip in the task's scratch directory (0700, its room
                 read first: the length is known only then) and imported with
                 IncusManager.xhm_import as a CtTree. An Incus tarball holds the guest's own
                 ids, 0-based (lab, 7.0.2). vzdump runs tar inside the CT's user namespace and
                 writes those as well; a dump with the ids of the host (100000 up) has them
                 taken back to the guest's, and either way no owner past 65535 is passed on
  run_incus_ct_to_pve(task)
                 IncusManager.xhm_export of the container, its rootfs written as a gzip
                 template tarball (./etc, ...) to the template storage of the PVE node with
                 dd, a pct create with unprivileged=1 of a new vmid from it (the REST call),
                 and the template deleted once the create ended, on every exit; the temporary
                 backup goes when the template is written. The ids go as Incus wrote them, and
                 PVE maps them to 100000 up: one past 65535 has no place in that map and is
                 refused. security.nesting maps to features nesting=1

Tar safety both ways: a name that is absolute, holds '..' or lies behind a symlink, a link
that leaves the tree and a block device are refused (core/incus_tarball). The source goes
last: only once the target container was read back and checked by its identity (Incus: the
uuid the import read back; Proxmox VE: the vmid and the migration id in its description),
running when start_after asked for it; a PVE source only while its config is still the one
that was copied, an Incus one only while its uuid is and it has no backups. A cancel takes
away what the move made so far. Commands on a node are constants with validated ids and
paths, quoted; the guests are made, started and deleted over REST.
"""

import logging
import re
import secrets
import shlex
import time
import zlib

from pegaprox.globals import cluster_managers
from pegaprox.core import xhm
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_tarball as tb
from pegaprox.core.incus_backups import xhm_max_bytes
from pegaprox.core.incus_client import IncusError, scrub, valid_instance_name, valid_network_name
from pegaprox.core.incus_transfer import CtTree
from pegaprox.utils.sanitization import validate_hostname, validate_storage_name

logger = logging.getLogger(__name__)

GIB = 1 << 30
MIB = 1 << 20
# the id map of an unprivileged PVE container: guest ids 0-65535 are host ids 100000 up
PVE_ID_BASE = 100000
PVE_ID_RANGE = 65536
ID_LIMIT = PVE_ID_RANGE - 1
OVERFLOW_ID = 65534             # what the kernel shows inside for an id outside the map
# what vzdump writes in front of the rootfs (from its own temporary directory)
VZDUMP_META = ('etc/vzdump/pct.conf', 'etc/vzdump/pct.fw')
READ_TIMEOUT = 600              # seconds without a byte on a node's channel
RC_WAIT = 120.0                 # for a node command to exit once its stream ended
START_WAIT = 60.0
DELETE_WAIT = 300.0
CREATE_WAIT = 900               # at the least, a large template takes longer
POLL = 1.0
DRAIN_MAX = 16 << 20            # what is read on after the end of a dump at most
ERR_MAX = 64 << 10
SCRATCH_BASE = '/tmp'           # where XHMigrationTask puts task.scratch (may be a tmpfs)

_NET_RE = re.compile(r'^net(\d{1,2})\Z')
_EXTRA_RE = re.compile(r'^(mp|dev)(\d{1,3})\Z')
_MAC_RE = re.compile(r'^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\Z')
_IFACE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z')
_FILE_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,63}\Z')
_TEMPLATE_DIR_RE = re.compile(r'^/[A-Za-z0-9._/-]{1,4000}\Z')
_OP_PATH_RE = re.compile(r'/1\.0/operations/[^\s"\'<>]+')
_TRUE = ('1', 'true', 'yes', 'on')

# PVE arch -> Incus architecture, and back
_INCUS_ARCH = {'amd64': 'x86_64', 'arm64': 'aarch64', 'i386': 'i686', 'armhf': 'armv7l', 'riscv64': 'riscv64'}
_PVE_ARCH = {v: k for k, v in _INCUS_ARCH.items()}
# image.os of Incus (as the images name it, lower case) -> ostype of PVE; anything else is
# 'unmanaged', where PVE writes nothing into the guest
_PVE_OSTYPE = {'debian': 'debian', 'ubuntu': 'ubuntu', 'devuan': 'devuan', 'alpine': 'alpine',
               'alpinelinux': 'alpine', 'archlinux': 'archlinux', 'arch': 'archlinux', 'centos': 'centos',
               'almalinux': 'centos', 'rockylinux': 'centos', 'oracle': 'centos', 'fedora': 'fedora',
               'opensuse': 'opensuse', 'gentoo': 'gentoo', 'nixos': 'nixos'}

DISKS_REFUSED = 'XHM_DISKS_REFUSED'
PRIVILEGED_REFUSED = 'XHM_PRIVILEGED_REFUSED'
SOURCE_RUNNING = 'XHM_SOURCE_RUNNING'


class _Stop(Exception):
    """The run ends failed with this text (said once, by the run)."""

    def __init__(self, text):
        super().__init__(text)
        self.text = text


def _clean(text, limit=500):
    """A text for the task, the log and the browser: no secret, no operation path."""
    return _OP_PATH_RE.sub('/1.0/operations/[hidden]', scrub(str(text)))[:limit]


def _refusal(text, code, status=400, **more):
    return dict({'error': text, 'code': code, 'http_status': status}, **more)


def _is_pve(mgr):
    return mgr is not None and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox'


def _is_incus(mgr):
    return mgr is not None and getattr(mgr, 'cluster_type', '') == 'incus'


def _unread(got):
    return got is None or getattr(got, 'unavailable', False)


def _int(value, default=None):
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return n if n >= 0 else default


def _natural(keys):
    return sorted(keys, key=lambda k: (re.sub(r'\d+', '', k), _int(re.sub(r'\D+', '', k), 0)))


def _pve_url(mgr, path):
    return f"https://{mgr.host}:{mgr.api_port}/api2/json/{path}"


def _pve_opts(text):
    """{key: value} of a PVE property string ('name=eth0,bridge=vmbr0'); the first item
    without '=' (the volume of a rootfs) under ''."""
    out = {}
    for i, part in enumerate(str(text or '').split(',')):
        k, sep, v = part.strip().partition('=')
        if not sep:
            if i == 0 and k:
                out[''] = k
            continue
        out[k.strip()] = v.strip()
    return out


def _pve_wait(mgr, node, resp, timeout):
    """Whether the task a PVE write answered with ended OK (an answer without one did)."""
    try:
        upid = resp.json().get('data')
    except (ValueError, AttributeError):
        upid = None
    if not (isinstance(upid, str) and upid.startswith('UPID:')):
        return True
    return bool(mgr._wait_for_task(node, upid, timeout=timeout))


# -- what a Proxmox VE container is ---------------------------------------------------------

def _pve_ct_config(mgr, node, vmid):
    """The config of CT vmid on node as PVE has it, or None when it was not read."""
    try:
        r = mgr.get_vm_config(node, int(vmid), 'lxc')
    except Exception as e:
        logger.warning(f'The config of CT {vmid} on {node} was not read: {type(e).__name__}')
        return None
    if not isinstance(r, dict) or not r.get('success'):
        return None
    cfg = r.get('config')
    raw = cfg.get('raw', cfg) if isinstance(cfg, dict) else None
    return raw if isinstance(raw, dict) else None


def _pve_ct_status(mgr, node, vmid):
    """'running', 'stopped', ... of CT vmid on node, None when it was not read."""
    try:
        resp = mgr._api_get(_pve_url(mgr, f'nodes/{node}/lxc/{int(vmid)}/status/current'))
        if resp.status_code == 200:
            status = (resp.json().get('data') or {}).get('status')
            return status if isinstance(status, str) else None
    except Exception:
        pass
    return None


def _pve_ct_gone(mgr, node, vmid):
    """True once PVE says CT vmid has no config on node, False while it has one, None when
    the answer says neither."""
    try:
        resp = mgr._api_get(_pve_url(mgr, f'nodes/{node}/lxc/{int(vmid)}/config'))
    except Exception:
        return None
    if resp.status_code == 200:
        return False
    return True if 'does not exist' in xhm._pve_said(resp) else None


def _ct_identity(raw):
    """The config a PVE CT was copied with, without what changes by itself: a CT made anew
    under the same vmid differs (its MAC, its volume, its hostname), and so does one that
    was changed after the copy. Either stays."""
    return {k: v for k, v in (raw or {}).items() if k not in ('digest', 'lock')}


def _lxc_keys(raw):
    """The raw LXC keys of a PVE CT config (lxc: [[key, value], ...] over the API)."""
    keys = [str(k) for k in raw if str(k).startswith('lxc.')]
    for pair in raw.get('lxc') or ():
        if isinstance(pair, (list, tuple)) and pair:
            keys.append(str(pair[0]))
        elif isinstance(pair, str):
            keys.append(pair.split(':', 1)[0].split('=', 1)[0].strip())
    return sorted(set(k for k in keys if k))


def _pve_ct_read(raw, vmid):
    """(ct, None) of a PVE CT config: what a move takes of it and what it warns about; or
    (None, refusal) for one that is not moved (privileged, more than its rootfs, a custom id
    map, a template, locked, an architecture Incus does not run)."""
    if not isinstance(raw, dict):
        return None, _refusal(f'The config of CT {vmid} was not read', 'XHM_SOURCE_UNREAD', 503)
    why, codes, warn = [], [], []

    def refuse(code, text):
        codes.append(code)
        why.append(text)
    if str(raw.get('unprivileged', '0')).lower() not in _TRUE:
        refuse(PRIVILEGED_REFUSED, f'CT {vmid} is privileged: only unprivileged containers move')
    if str(raw.get('template', '0')).lower() in _TRUE:
        refuse('XHM_TEMPLATE_REFUSED', f'CT {vmid} is a template: make a CT of it and move that')
    if raw.get('lock'):
        refuse('XHM_SOURCE_LOCKED', f"CT {vmid} is locked ({str(raw['lock'])[:32]}): wait until what holds it ends")
    more = _natural(k for k in raw if _EXTRA_RE.match(str(k)))
    if more:
        refuse(DISKS_REFUSED, f'Only the root file system moves in this release; CT {vmid} has more: '
                              f'{", ".join(more)}')
    rootfs = _pve_opts(raw.get('rootfs')) if isinstance(raw.get('rootfs'), str) else {}
    if not rootfs.get(''):
        refuse(tb.REFUSED, f'CT {vmid} has no root file system')
    lxc = _lxc_keys(raw)
    if any(k.startswith('lxc.idmap') for k in lxc):
        refuse('XHM_IDMAP_REFUSED', f'CT {vmid} has an id map of its own (lxc.idmap): its owners are not '
                                    f'moved as they are')
    elif lxc:
        warn.append(f'The raw LXC keys of CT {vmid} are not carried: {", ".join(lxc[:20])}')
    arch = _INCUS_ARCH.get(str(raw.get('arch') or 'amd64'))
    if arch is None:
        refuse('XHM_ARCH_REFUSED', f"CT {vmid} is of the architecture {str(raw.get('arch'))[:16]}, which a move "
                                   f"does not take")
    if why:
        return None, _refusal('; '.join(why), codes[0], refusals=why)
    features = _pve_opts(raw.get('features'))
    features.pop('', None)
    nesting = str(features.pop('nesting', '0')).lower() in _TRUE
    if features:
        warn.append(f'The features {", ".join(sorted(features))} of CT {vmid} are not carried, only nesting')
    for key, text in (('hookscript', 'its hookscript'), ('protection', 'its protection')):
        if raw.get(key) and str(raw.get(key)) != '0':
            warn.append(f'CT {vmid} has {text}, which stays on Proxmox VE')
    unused = _natural(k for k in raw if re.match(r'^unused\d+\Z', str(k)))
    if unused:
        warn.append(f'The unused volumes of CT {vmid} ({", ".join(unused)}) stay on Proxmox VE')
    nics = []
    for key in _natural(k for k in raw if _NET_RE.match(str(k))):
        o = _pve_opts(raw[key])
        idx = int(_NET_RE.match(key).group(1))
        nics.append({'key': key, 'index': idx, 'name': o.get('name') or f'eth{idx}', 'bridge': o.get('bridge', ''),
                     'hwaddr': o.get('hwaddr', ''), 'ip': o.get('ip', '')})
    size = xhm._parse_pve_size(rootfs.get('size', '')) if rootfs.get('size') else 0
    cores = _int(raw.get('cores'))
    return {'vmid': int(vmid), 'hostname': str(raw.get('hostname') or f'ct{vmid}')[:253],
            'memory_mib': max(16, _int(raw.get('memory'), 512) or 512), 'cores': cores if cores else None,
            'arch': arch, 'pve_arch': str(raw.get('arch') or 'amd64'), 'ostype': str(raw.get('ostype') or '')[:32],
            'nesting': nesting, 'rootfs': {'volume': rootfs.get(''), 'size_bytes': size or None,
                                           'storage': rootfs.get('', '').split(':', 1)[0]},
            'nics': nics, 'description': str(raw.get('description') or ''), 'warnings': warn}, None


def _incus_name(name, vmid):
    """The name of the new Incus guest: a host name, as Incus takes it."""
    raw = str(name or '')
    if valid_instance_name(raw):
        return raw
    out = re.sub(r'-{2,}', '-', re.sub(r'[^A-Za-z0-9-]', '-', raw)).strip('-')[:63].rstrip('-')
    if not out or not out[0].isalpha():
        out = f'ct-{out}'.rstrip('-')[:63].rstrip('-') if out else f'ct-{vmid}'
    return out if valid_instance_name(out) else f'ct-{vmid}'


def _incus_nics(nics, network_map, keep_mac, managed):
    """(rows for incus_tarball.index_for, None) of the NICs of a PVE CT, each on the Incus
    network the map gives for its bridge (or its index), or (None, why not). The MAC goes
    along only when the source is removed (D8): two live copies on one network otherwise."""
    rows, missing = [], []
    for n in nics:
        net = network_map.get(n['bridge']) if n['bridge'] else None
        net = net or network_map.get(str(n['index']))
        if not net:
            missing.append(f"{n['key']} ({n['bridge'] or 'no bridge'})")
            continue
        if not valid_network_name(net) or (managed is not None and net not in managed):
            return None, f"{n['key']} is mapped to {str(net)[:32]}, which is no managed network of the target"
        name = n['name'] if _IFACE_RE.match(n['name']) else f"eth{n['index']}"
        row = {'id': name, 'network': net, 'name': name}
        if keep_mac and _MAC_RE.match(n['hwaddr'] or ''):
            row['hwaddr'] = n['hwaddr'].lower()
        rows.append(row)
    if missing:
        return None, f'Every NIC needs a network of the target in the network map: {", ".join(missing)} has none'
    if len({r['id'] for r in rows}) != len(rows):
        return None, 'Two NICs of the CT have the same name'
    return rows, None


def _pve_nets(nics, network_map, keep_mac, bridges):
    """({'net0': ...}, None) of the NICs of an Incus CT, each on the bridge the map gives
    for its device name (MK Dec 2026, as the dialog keys them), else for its network (or
    parent) or its index (pol.nic_targets), or (None, why not)."""
    out, missing = {}, []
    if len(nics) > 32:
        return None, 'Proxmox VE takes 32 NICs in a CT at most'
    keys = [(n.get('id'), n.get('network') or n.get('parent') or '') for n in nics]
    for i, (n, (_dev, key), bridge) in enumerate(zip(nics, keys, pol.nic_targets(network_map, keys))):
        if not bridge:
            missing.append(f"{n.get('id') or i} ({key or 'no network'})")
            continue
        # it goes into a property string: a ',' or '=' in it would be an option of its own
        if not valid_network_name(bridge) or (bridges is not None and bridge not in bridges):
            return None, f"NIC {n.get('id') or i} is mapped to {str(bridge)[:32]}, which is no bridge of the node"
        name = n.get('name') or n.get('id') or f'eth{i}'
        if not _IFACE_RE.match(name):
            name = f'eth{i}'
        prop = f'name={name},bridge={bridge},type=veth'
        mac = str(n.get('hwaddr') or '')
        if keep_mac and _MAC_RE.match(mac):
            prop += f',hwaddr={mac.upper()}'
        out[f'net{i}'] = prop
    if missing:
        return None, f'Every NIC needs a bridge of the target in the network map: {", ".join(missing)} has none'
    return out, None


def _root_gib(size_bytes, raw):
    """The rootfs size of the new PVE CT in GiB: what its tree holds and a quarter more, at
    the least what its root disk on Incus said."""
    need = raw + raw // 4 + (256 << 20)
    return max(1, -(-max(need, int(size_bytes or 0)) // GIB))


# -- the targets a dialog offers ------------------------------------------------------------

def _incus_targets(mgr):
    """The projects, pools, members and managed networks of an Incus target; None for a list
    that was not read yet (never an empty one that reads as 'none')."""
    read = 'storage' in (getattr(mgr, '_step_ok', None) or ())
    rows = mgr.get_storages() if read else None
    pools = {}
    for r in rows or ():
        p = pools.setdefault(r['storage'], {'name': r['storage'], 'type': r.get('type'), 'shared': bool(r.get('shared')),
                                            'members': []})
        if r.get('node'):
            p['members'].append({'name': r['node'], 'avail': r.get('avail'), 'active': bool(r.get('active'))})
    nodes = mgr.get_nodes()
    nets = mgr.get_networks()
    return [{
        'cluster_id': mgr.id, 'cluster_name': getattr(mgr.config, 'name', '') or mgr.id, 'type': 'incus',
        'projects': list(mgr.get_projects()) if read else None,
        'pools': sorted(pools.values(), key=lambda p: p['name']) if read else None,
        'members': None if _unread(nodes) else [{'name': n.get('node'), 'status': n.get('status')} for n in nodes],
        'networks': [{'name': n['name'], 'type': n.get('type')} for n in nets if n.get('managed')]
        if isinstance(nets, list) else None,
    }]


def _managed_networks(mgr):
    nets = mgr.get_networks()
    return {n['name'] for n in nets if n.get('managed')} if isinstance(nets, list) else None


def _pick_member(mgr, member, pool):
    """The member an import goes to: the one asked for, else the online member with the
    most room on the pool (the first by name of those that tie, any online one for a pool
    they share). '' on a standalone server, None when none fits."""
    if member or not mgr._clustered():
        return member or ''
    nodes = mgr.get_nodes()
    if _unread(nodes):
        return None
    online = sorted(n.get('node') for n in nodes if n.get('status') == 'online' and n.get('node'))
    rows = [r for r in mgr.get_storages() or () if r.get('storage') == pool and r.get('active')]
    room = {r['node']: int(r.get('avail') or 0) for r in rows if r.get('node') in online}
    if not room and any(r.get('shared') for r in rows):
        room = {n: 0 for n in online}
    if not room:
        return None
    best = max(room.values())
    return next(n for n in online if room.get(n) == best)


def _pve_node_storages(mgr, node):
    """The storage rows of a PVE node, None when they were not read."""
    try:
        resp = mgr._api_get(_pve_url(mgr, f'nodes/{node}/storage'))
        if resp.status_code == 200:
            rows = resp.json().get('data')
            return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None
    except Exception:
        pass
    return None


def _pve_node_bridges(mgr, node):
    """The active bridges of a PVE node, None when they were not read."""
    try:
        resp = mgr._api_get(_pve_url(mgr, f'nodes/{node}/network'))
        if resp.status_code == 200:
            return [i['iface'] for i in resp.json().get('data') or [] if isinstance(i, dict)
                    and i.get('type') in ('bridge', 'OVSBridge') and i.get('active') and isinstance(i.get('iface'), str)]
    except Exception:
        pass
    return None


def _with(content, row):
    return row.get('active') and content in str(row.get('content') or '').split(',')


def _pve_ct_targets(mgr):
    """The online nodes of a PVE target, per node the storages a CT root goes to (rootdir),
    the template storages (vztmpl) and the bridges; a list None where it was not read."""
    nodes = [n for n, m in (mgr.nodes or {}).items() if (m or {}).get('status', 'online') == 'online']
    storages, templates, bridges = {}, {}, {}
    for n in nodes:
        rows = _pve_node_storages(mgr, n)
        storages[n] = None if rows is None else [r['storage'] for r in rows if _with('rootdir', r)]
        templates[n] = None if rows is None else [r['storage'] for r in rows if _with('vztmpl', r)]
        bridges[n] = _pve_node_bridges(mgr, n)
    return [{'cluster_id': mgr.id, 'cluster_name': getattr(mgr.config, 'name', '') or mgr.id, 'type': 'proxmox',
             'nodes': nodes, 'storages': storages, 'template_storages': templates, 'bridges': bridges}]


# -- plans --------------------------------------------------------------------------------

def _plan_sides(source_cluster_id, target_cluster_id, vm_type, src_ok, tgt_ok, labels):
    if vm_type != 'lxc':
        return None, None, _refusal('This leg moves containers (vm_type lxc)', 'INVALID_FIELD', field='vm_type')
    src, tgt = cluster_managers.get(source_cluster_id), cluster_managers.get(target_cluster_id)
    if not src_ok(src):
        return None, None, _refusal(f'The source is no {labels[0]} cluster', 'XHM_WRONG_SIDE', 404)
    if not tgt_ok(tgt):
        return None, None, _refusal(f'The target is no {labels[1]} cluster', 'XHM_WRONG_SIDE', 404)
    for mgr, side in ((src, 'source'), (tgt, 'target')):
        if not mgr.is_connected:
            return None, None, _refusal(f'The {side} cluster is not connected', 'XHM_NOT_CONNECTED', 503)
    return src, tgt, None


def plan_pve_ct_to_incus(source_cluster_id, source_node, source_vmid, target_cluster_id, *, vm_type, caller,
                         target_caller):
    """What a move of PVE CT source_vmid to the Incus cluster target_cluster_id would be
    (module docstring): the source, the targets, the warnings; a refusal dict otherwise."""
    src, tgt, bad = _plan_sides(source_cluster_id, target_cluster_id, vm_type, _is_pve, _is_incus,
                                ('Proxmox VE', 'Incus'))
    if bad:
        return bad
    if not getattr(target_caller, 'is_admin', False):
        return _refusal('Permission denied', 'INCUS_NO_CALLER', 403)
    vmid = _int(source_vmid)
    if not source_node or not validate_hostname(source_node) or vmid is None:
        return _refusal('A Proxmox VE source names its node and CT', 'INVALID_FIELD', field='source_node')
    raw = _pve_ct_config(src, source_node, vmid)
    if raw is None:
        return _refusal(f'CT {vmid} was not found on {source_node}', 'XHM_SOURCE_UNREAD', 404)
    ct, refused = _pve_ct_read(raw, vmid)
    if refused:
        return refused
    status = _pve_ct_status(src, source_node, vmid)
    if status != 'stopped':
        return _refusal(f'CT {vmid} is {status or "in a state that was not read"}: a move is cold, stop it first',
                        SOURCE_RUNNING, 409)
    warnings = list(ct['warnings'])
    if any(n['ip'] not in ('', 'dhcp', 'manual') for n in ct['nics']):
        warnings.append('The static addresses PVE gave the NICs stay as the rootfs has them; Incus does not set them')
    room = tb.free_bytes(SCRATCH_BASE)
    size = ct['rootfs']['size_bytes'] or 0
    if room is not None and size and room < size + tb.ROOM_RESERVE:
        warnings.append(f'The PegaProx host has {room >> 20} MiB free where the move spools, and the rootfs may '
                        f'take up to {size >> 20} MiB there (compressed it takes less)')
    names = {r.get('name') for r in tgt.get_vm_resources() or () if r.get('project', 'default') == 'default'}
    name = _incus_name(ct['hostname'], vmid)
    if name in names:
        warnings.append(f'A guest named {name} is in the default project of the target already: give the new one '
                        f'another name')
    return {
        'direction': 'pve_to_incus', 'vm_type': 'lxc',
        'source': {'vmid': vmid, 'node': source_node, 'name': name, 'hostname': ct['hostname'],
                   'memory_mb': ct['memory_mib'], 'cores': ct['cores'], 'arch': ct['arch'], 'ostype': ct['ostype'],
                   'unprivileged': True, 'nesting': ct['nesting'],
                   'rootfs': dict(ct['rootfs'], size_gb=round(size / GIB, 1) if size else 0),
                   'networks': [{'id': n['key'], 'name': n['name'], 'bridge': n['bridge'], 'mac': n['hwaddr']}
                                for n in ct['nics']],
                   'status': status},
        'targets': _incus_targets(tgt),
        'warnings': warnings,
        'scratch_free': room,
        'estimated_seconds': max(30, int(size / (50 * MIB))),
    }


def _incus_ct_read(spec, vmid):
    """None when the Incus CT of spec is moved as it is, else the refusal."""
    if spec.get('type') != 'lxc':
        return _refusal(f'{vmid} is no container', 'INVALID_FIELD', field='vm_type')
    why, codes = [], []
    if spec.get('privileged'):
        codes.append(PRIVILEGED_REFUSED)
        why.append(f'CT {vmid} is privileged (security.privileged): only unprivileged containers move')
    more = [d['id'] for d in spec.get('disks') or () if not d.get('root')]
    if more:
        codes.append(DISKS_REFUSED)
        why.append(f'Only the root file system moves in this release; CT {vmid} has more: {", ".join(more)}')
    if _PVE_ARCH.get(spec.get('arch')) is None:
        codes.append('XHM_ARCH_REFUSED')
        why.append(f"CT {vmid} is of the architecture {str(spec.get('arch'))[:16] or 'not read'}, which a move "
                   f"does not take")
    return _refusal('; '.join(why), codes[0], refusals=why) if why else None


def _spec_refusal(spec, vmid):
    status = getattr(spec, 'status', 0)
    if getattr(spec, 'offline', False) or not status:
        return _refusal('The source Incus cluster did not answer', 'XHM_SOURCE_UNREAD', 503)
    return _refusal(f'CT {vmid}: {getattr(spec, "text", "") or "not found"}', 'XHM_SOURCE_UNREAD',
                    status if 400 <= status <= 599 else 404)


def plan_incus_ct_to_pve(source_cluster_id, source_node, source_vmid, target_cluster_id, *, vm_type, caller,
                         target_caller):
    """What a move of the Incus CT source_vmid to the PVE cluster target_cluster_id would be."""
    src, tgt, bad = _plan_sides(source_cluster_id, target_cluster_id, vm_type, _is_incus, _is_pve,
                                ('Incus', 'Proxmox VE'))
    if bad:
        return bad
    if not getattr(caller, 'is_admin', False):
        return _refusal('Permission denied', 'INCUS_NO_CALLER', 403)
    vmid = _int(source_vmid)
    if vmid is None:
        return _refusal('Invalid source_vmid', 'INVALID_FIELD', field='source_vmid')
    spec = src.xhm_guest_spec(vmid, 'lxc')
    if _unread(spec):
        return _spec_refusal(spec, vmid)
    refused = _incus_ct_read(spec, vmid)
    if refused:
        return refused
    if spec['status'] != 'stopped':
        return _refusal(f'CT {vmid} is {spec["status"]}: a move is cold, stop it first', SOURCE_RUNNING, 409)
    warnings = ['Snapshots stay behind on Incus: only the container itself moves']
    got = src.get_backups(None, vmid, 'lxc')
    backups = None if _unread(got) or not isinstance(got, list) else [b['name'] for b in got]
    if backups:
        warnings.append(f'CT {vmid} has backups ({", ".join(backups[:20])}): it is not removed with the move '
                        f'until they are deleted')
    elif backups is None:
        warnings.append(f'The backups of CT {vmid} were not read: the move removes no source until they are')
    root = next((d for d in spec['disks'] if d.get('root')), {})
    os_ = (spec.get('os') or '').lower()
    return {
        'direction': 'incus_to_pve', 'vm_type': 'lxc',
        'source': {'vmid': vmid, 'name': spec['name'], 'project': spec['project'], 'member': spec['member'],
                   'cpus': spec['cpus'], 'memory_mib': spec['memory_mib'], 'arch': spec['arch'],
                   'pve_arch': _PVE_ARCH[spec['arch']], 'os': spec.get('os'), 'release': spec.get('release'),
                   'ostype': _PVE_OSTYPE.get(os_, 'unmanaged'), 'nesting': spec['nesting'],
                   'root': {'pool': root.get('pool'), 'size_bytes': root.get('size_bytes')},
                   'networks': [{'id': n['id'], 'network': n['network'] or n['parent'], 'name': n['name'],
                                 'mac': n['hwaddr']} for n in spec['nics']],
                   'backups': backups, 'status': spec['status']},
        'targets': _pve_ct_targets(tgt),
        'warnings': warnings,
        'estimated_seconds': max(30, int((root.get('size_bytes') or 0) / (50 * MIB))),
    }


# -- the scratch directory of a move --------------------------------------------------------

def _make_scratch(task):
    """The task's scratch directory, made now and empty: 0700, ours, no link, marked as this
    process's (incus_tarball.make_scratch). A name that is taken already (the random part
    guessed) is refused."""
    try:
        room = tb.make_scratch(task.scratch)
    except tb.TarballError as e:
        raise _Stop(e.text) from None
    if room is None or room < tb.ROOM_RESERVE + tb.ROOM_EVERY:
        raise _Stop(f'The PegaProx host has {0 if room is None else room >> 20} MiB free where the move spools, '
                    f'{(tb.ROOM_RESERVE + tb.ROOM_EVERY) >> 20} MiB at the least are needed')
    return room


def _drop_scratch(task):
    """The scratch directory goes with what is in it, on every exit; never through a link."""
    why = tb.drop_scratch(getattr(task, 'scratch', None))
    if why:
        logger.warning(f'[XHM:{task.id}] {why}')


# -- a node ---------------------------------------------------------------------------------

def _node_ssh(mgr, node):
    """A guarded SSH client to PVE node `node` (xhm._connect_ssh), or _Stop."""
    host = xhm._resolve_pve_node_ip(mgr, node)
    if not host:
        raise _Stop(f'The address of node {node} could not be resolved')
    user, password, key, port = xhm._pve_login(mgr, host, node)
    try:
        return xhm._connect_ssh(host, user, password, key_path=key, port=port, cluster_id=getattr(mgr, 'id', None))
    except Exception as e:
        _reraise_lease(e)
        raise _Stop(f'SSH to node {node} failed: {_clean(e, 200)}') from None


def _reraise_lease(e):
    from pegaprox.core.federation import LeaseRefused
    from pegaprox.core.ha import NoLease
    if isinstance(e, (NoLease, LeaseRefused)):
        raise e


def _node_stream(ssh, cmd, timeout):
    """(stdin, stdout, stderr) of one command on the node behind ssh, its stream read as it
    comes. cmd is a constant with validated, quoted values."""
    return ssh.exec_command(cmd, timeout=timeout)


def _node_run(mgr, node, cmd, timeout=60):
    """(rc, out, err) of a short command on a node (xhm._pve_node_exec)."""
    try:
        rc, out, err = xhm._pve_node_exec(mgr, node, cmd, timeout=timeout)
    except Exception as e:
        _reraise_lease(e)
        return -1, '', f'{type(e).__name__}: {_clean(e, 200)}'
    return rc, out or '', err or ''


def _wait_rc(chan, wait):
    """The exit code of a node command, None when it did not end within wait seconds."""
    end = time.monotonic() + wait
    try:
        while not chan.exit_status_ready():
            if time.monotonic() >= end:
                return None
            time.sleep(min(POLL, 0.2))
        return chan.recv_exit_status()
    except Exception:
        return None


def _read_err(err):
    try:
        return err.read(ERR_MAX).decode('utf-8', 'replace').strip()
    except Exception:
        return ''


class _NodeOut:
    """The stdout of a node command as read(n): a channel that breaks or stays quiet past
    its timeout ends the tree read from it (TarballError, nothing passed on as whole)."""

    def __init__(self, out, what):
        self._out, self.what, self.got, self.ended = out, what, 0, False

    def read(self, n=-1):
        try:
            piece = self._out.read(n if n is not None and n > 0 else tb.PIECE)
        except tb.TarballError:
            raise
        except Exception as e:
            raise tb.TarballError(f'{self.what} stopped coming after {self.got} bytes ({type(e).__name__})',
                                  code=tb.SHORT, status=502) from None
        if not piece:
            self.ended = True
        self.got += len(piece)
        return piece


class _Vzdump:
    """The rootfs of a stopped PVE CT from `vzdump <vmid> --mode stop --compress 0 --stdout`
    on its node, as (info, data) entries for a CtTree. The command starts at the first entry
    asked for. What vzdump puts in front of the root (pct.conf, pct.fw) goes. The owners come
    in one of two shapes, told by the owner of the root: the guest's own ids (0-based, tar in
    the CT's user namespace, the shape of an Incus tarball) are passed on as they are; the
    ids of the host (100000 up) are taken back to the guest's, and an id outside the CT's map
    becomes the 65534 the guest sees for it. Anything else is refused. The exit code of
    vzdump is read before the last entry is passed on: a dump that stopped early never looks
    whole."""

    def __init__(self, ssh, vmid, cap, log):
        self.ssh, self.vmid, self.cap, self.log = ssh, int(vmid), cap, log
        self.shape = None
        self.outside = 0
        self.started = False
        self._chan = self._err = None

    def _failed(self, text, code='XHM_VZDUMP_FAILED'):
        return tb.TarballError(f'The vzdump of CT {self.vmid}: {text}', code=code, status=502)

    def _rc_text(self):
        rc = _wait_rc(self._chan, RC_WAIT) if self._chan is not None else None
        return rc, _clean(_read_err(self._err), 300) if self._err is not None else ''

    def entries(self):
        self.started = True
        what = f'The vzdump of CT {self.vmid}'
        stdin, out, self._err = _node_stream(self.ssh, f'vzdump {self.vmid} --mode stop --compress 0 --stdout '
                                                       f'--quiet 1', READ_TIMEOUT)
        self._chan = out.channel
        try:
            stdin.close()
        except Exception:
            pass
        reader = _NodeOut(out, what)
        base = None
        try:
            for info, data in tb.tree(reader, what=what, cap=self.cap):
                if base is None:
                    if info.name in VZDUMP_META:
                        continue        # vzdump's own, not the guest's
                    if info.name != '':
                        raise tb.TarballError(f'{what}: {info.name[:200]!r} comes before the root of the CT')
                    base = self._shape(info)
                if base:
                    info.uid, info.gid = self._guest(info.uid), self._guest(info.gid)
                yield info, data
        except tb.TarballError as e:
            if e.code == tb.CANCELLED:
                raise
            # a dump that ended early says why on stderr; one still running is cut by the caller
            done = reader.ended or self._chan.exit_status_ready()
            rc, said = self._rc_text() if done else (None, '')
            if rc not in (None, 0):
                raise self._failed(f'it ended with exit code {rc}{": " + said if said else ""}') from None
            raise
        if base is None:
            raise self._failed('it holds no root of a CT', code=tb.REFUSED)
        left = 0
        try:
            while left < DRAIN_MAX:
                piece = out.read(tb.PIECE)
                if not piece:
                    break
                left += len(piece)
        except Exception:
            pass
        rc, said = self._rc_text()
        if rc != 0:
            raise self._failed('it did not end' if rc is None else
                               f'it ended with exit code {rc}{": " + said if said else ""}')
        if self.outside:
            self.log(f'  {self.outside} owner id(s) outside the id map of CT {self.vmid} came as {OVERFLOW_ID}, as '
                     f'the CT sees them')

    def _shape(self, root):
        ids = (root.uid, root.gid)
        if ids == (0, 0):
            self.shape = 'guest'
            return 0
        if ids == (PVE_ID_BASE, PVE_ID_BASE):
            self.shape = 'host'
            self.log(f'  The vzdump of CT {self.vmid} holds the ids of the host ({PVE_ID_BASE} up): taken back to '
                     f"the CT's own")
            return PVE_ID_BASE
        raise tb.TarballError(f'The vzdump of CT {self.vmid}: its root is owned by {root.uid}:{root.gid}, neither '
                              f'the root of the CT (0) nor its host id ({PVE_ID_BASE})')

    def _guest(self, n):
        if PVE_ID_BASE <= n < PVE_ID_BASE + PVE_ID_RANGE:
            return n - PVE_ID_BASE
        self.outside += 1
        return OVERFLOW_ID


class _GzipIn:
    """A template tarball gzip compressed into the stdin of a node command, a piece at a
    time (zlib off the gevent hub). raw counts the tar, sent what went out."""

    def __init__(self, stdin, progress=None):
        self._in = stdin
        self._z = zlib.compressobj(tb.GZIP_LEVEL, zlib.DEFLATED, 31)
        self._buf = bytearray()
        self.raw = self.sent = 0
        self._progress = progress

    def write(self, data):
        self._buf += data
        self.raw += len(data)
        if len(self._buf) >= tb.PIECE:
            self._flush()

    def _flush(self):
        piece, self._buf = bytes(self._buf), bytearray()
        if piece:
            self._send(tb._off_hub(self._z.compress, piece))
        if self._progress is not None:
            self._progress(self.raw)

    def _send(self, out):
        if not out:
            return
        try:
            self._in.write(out)
        except Exception as e:
            raise tb.TarballError(f'The node stopped taking the template after {self.sent} bytes '
                                  f'({type(e).__name__})', code='XHM_TEMPLATE_FAILED', status=502) from None
        self.sent += len(out)

    def close(self):
        self._flush()
        self._send(self._z.flush())


# -- Proxmox VE: templates and containers ---------------------------------------------------

def _template_path(mgr, node, volid, fname):
    """The path on node of the template volume volid (pvesm path), checked: absolute, plain,
    ending in the file name of this move, and no file there yet."""
    rc, out, err = _node_run(mgr, node, f'pvesm path {shlex.quote(volid)}', timeout=30)
    path = out.strip().splitlines()[-1].strip() if rc == 0 and out.strip() else ''
    if not path or not _TEMPLATE_DIR_RE.match(path) or '..' in path.split('/') \
            or not path.endswith('/' + fname):
        raise _Stop(f'The template storage of {node} named no path for {volid}: {_clean(err or path, 200)}')
    rc, _, _ = _node_run(mgr, node, f'test -e {shlex.quote(path)}', timeout=30)
    if rc != 1:
        raise _Stop(f'{path} on {node} is there already, or was not checked (exit {rc})')
    return path


def _drop_template(mgr, task, node, volid, path):
    """The template goes (pvesm free, else rm), read back with test -e: '' once it is gone,
    else what stays."""
    _node_run(mgr, node, f'pvesm free {shlex.quote(volid)}', timeout=60)
    rc, _, _ = _node_run(mgr, node, f'test -e {shlex.quote(path)}', timeout=30)
    if rc == 0:
        _node_run(mgr, node, f'rm -f -- {shlex.quote(path)}', timeout=30)
        rc, _, _ = _node_run(mgr, node, f'test -e {shlex.quote(path)}', timeout=30)
    if rc == 1:
        task.log(f'  Template {volid} deleted')
        return ''
    text = f' - the template {volid} stays on {node} ({path}): remove it with \'pvesm free {volid}\''
    logger.warning(f'[XHM:{task.id}] template {volid} on {node} not removed (test -e exit {rc})')
    return text


def _send_template(ssh, path, entries, cap, task, bound):
    """The rootfs entries as a gzip template tarball into path on the node behind ssh (dd).
    The Spooled length of the tar; TarballError when it was refused or not written whole.
    The command is waited for on every exit, so nothing writes the file once this returns."""
    stdin, out, err = _node_stream(ssh, f'dd of={shlex.quote(path)} bs=4M conv=fdatasync status=none', READ_TIMEOUT)
    gz = _GzipIn(stdin, lambda n: task.update_progress('rootfs', n, max(n, bound)))
    done = False
    try:
        tree = tb.write_tree(entries, gz.write, cap=cap, cancel=task.cancel_event, id_limit=ID_LIMIT)
        gz.close()
        done = True
    finally:
        for step in (stdin.flush, stdin.channel.shutdown_write):
            try:
                step()
            except Exception:
                pass
        rc = _wait_rc(out.channel, RC_WAIT)
        said = _clean(_read_err(err), 300)
        if rc is None:
            try:
                out.channel.close()
            except Exception:
                pass
    if done and rc != 0:
        raise tb.TarballError(f'The node did not write the template: {said or f"exit {rc}"}',
                              code='XHM_TEMPLATE_FAILED', status=502)
    task.log(f'  Template written: {tree.raw >> 20} MiB of tar in {gz.sent >> 20} MiB gzip, {tree.entries} entries')
    return tree


def _ct_marker(task):
    return f'(migration {task.id})'


def _pve_ct_mine(mgr, node, vmid, marker):
    """The config of CT vmid when it is the one this move made (its description names the
    move), else None."""
    raw = _pve_ct_config(mgr, node, vmid)
    return raw if raw is not None and marker in str(raw.get('description') or '') else None


def _pve_ct_drop(mgr, task, node, vmid, marker):
    """Delete the CT this move made on PVE: '' once it is gone (or vmid holds none of this
    move), else what stays."""
    raw = _pve_ct_config(mgr, node, vmid)
    if raw is None and _pve_ct_gone(mgr, node, vmid) is not True:
        # MK Dec 2026 - not read is no "not there": the CT and its volume may stay
        return f' - CT {vmid} on {node} could not be read: if this move made it, delete it there'
    if raw is None or marker not in str(raw.get('description') or ''):
        return ''
    try:
        if _pve_ct_status(mgr, node, vmid) == 'running':
            stop = mgr._api_post(_pve_url(mgr, f'nodes/{node}/lxc/{int(vmid)}/status/stop'), data={})
            if stop.status_code == 200:
                _pve_wait(mgr, node, stop, 120)
        resp = mgr._api_delete(_pve_url(mgr, f'nodes/{node}/lxc/{int(vmid)}?purge=1&destroy-unreferenced-disks=1'))
        ok = resp.status_code == 200 and _pve_wait(mgr, node, resp, 300)
    except Exception as e:
        _reraise_lease(e)
        ok = False
    if ok and _pve_ct_gone(mgr, node, vmid):
        task.log(f'  CT {vmid} on {node} deleted again')
        return ''
    return f' - CT {vmid} on {node} that the move made stays: delete it there'


def _pve_ct_create(mgr, task, node, data, marker, timeout):
    """Create the CT of data on node and wait for its task: None once it is there (read back
    by its marker), else why not, the partial CT taken away. A lost answer is read back, the
    create never sent again."""
    vmid = data['vmid']
    try:
        resp = mgr._api_post(_pve_url(mgr, f'nodes/{node}/lxc'), data=data)
    except Exception as e:
        _reraise_lease(e)
        resp = None
        task.log(f'  The answer to the create of CT {vmid} was lost ({type(e).__name__}): reading it back')
    if resp is not None and resp.status_code not in (200, 201):
        said = xhm._pve_said(resp)
        return f'Proxmox VE refused the CT: HTTP {resp.status_code}{" - " + said if said else ""}, the source ' \
               f'stays' + _pve_ct_drop(mgr, task, node, vmid, marker)
    ok = _pve_wait(mgr, node, resp, timeout) if resp is not None else _pve_ct_settled(mgr, node, vmid, marker,
                                                                                       timeout)
    raw = _pve_ct_mine(mgr, node, vmid, marker)
    if ok and raw is not None and not raw.get('lock') and str(raw.get('unprivileged')) in ('1', 'true') \
            and raw.get('rootfs'):
        return None
    return f'The create of CT {vmid} on {node} did not end well, the source stays' \
           + _pve_ct_drop(mgr, task, node, vmid, marker)


def _pve_ct_ostype(mgr, task, node, vmid, ostype):
    """Give the CT made as unmanaged the OS type of its image.

    MK Dec 2026 - a create with a managed OS type runs the setup of PVE in the guest (the
    post-create hook of PVE::LXC::Setup): without a password it sets the one of root to '*',
    and it writes the host name and resolv.conf. Set afterwards, the OS type changes nothing
    in the guest until it starts, and then what PVE does at each start of such a CT."""
    if ostype == 'unmanaged':
        return
    try:
        resp = mgr._api_put(_pve_url(mgr, f'nodes/{node}/lxc/{int(vmid)}/config'), data={'ostype': ostype})
        ok = resp.status_code == 200
    except Exception as e:
        _reraise_lease(e)
        ok = False
    task.log(f'  OS type {ostype}' if ok else f'  The OS type {ostype} was not set: CT {vmid} stays unmanaged, set '
                                              f'it on Proxmox VE')


def _pve_ct_settled(mgr, node, vmid, marker, timeout):
    """After a lost create answer: True once the CT of this move is there without its create
    lock, False when it is not there or not done within timeout."""
    end = time.monotonic() + timeout
    while True:
        raw = _pve_ct_mine(mgr, node, vmid, marker)
        if raw is not None and not raw.get('lock'):
            return True
        if raw is None and _pve_ct_gone(mgr, node, vmid):
            return False
        if time.monotonic() >= end:
            return False
        time.sleep(POLL)


def _pve_ct_runs(mgr, node, vmid, wait):
    end = time.monotonic() + wait
    while True:
        if _pve_ct_status(mgr, node, vmid) == 'running':
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(POLL)


def _pve_ct_start(mgr, task, node, vmid):
    """Start CT vmid on node: True once it runs."""
    try:
        resp = mgr._api_post(_pve_url(mgr, f'nodes/{node}/lxc/{int(vmid)}/status/start'), data={})
    except Exception as e:
        _reraise_lease(e)
        task.log(f'Start of CT {vmid} failed: {type(e).__name__}')
        return False
    if resp.status_code != 200:
        said = xhm._pve_said(resp)
        task.log(f'Start of CT {vmid} failed: HTTP {resp.status_code}{" - " + said if said else ""}')
        return False
    if not _pve_wait(mgr, node, resp, 300):
        task.log(f'Start of CT {vmid} failed: its task did not end OK')
        return False
    if not _pve_ct_runs(mgr, node, vmid, START_WAIT):
        task.log(f'CT {vmid} was started but does not run')
        return False
    task.log(f'Started CT {vmid} on {node}')
    return True


def _pve_ct_destroy_source(mgr, task, node, vmid, identity):
    """Destroy the PVE source CT, only while it is the one that was copied and stopped."""
    raw = _pve_ct_config(mgr, node, vmid)
    if raw is None or _ct_identity(raw) != identity:
        task.log(f'Source CT {vmid} is no longer the CT that was copied (its config changed) - left in place, '
                 f'remove it by hand if needed')
        return False
    if _pve_ct_status(mgr, node, vmid) != 'stopped':
        task.log(f'Source CT {vmid} runs again - left in place, remove it by hand if needed')
        return False
    try:
        resp = mgr._api_delete(_pve_url(mgr, f'nodes/{node}/lxc/{int(vmid)}?purge=1&destroy-unreferenced-disks=1'))
        ok = resp.status_code == 200 and _pve_wait(mgr, node, resp, 600)
    except Exception as e:
        _reraise_lease(e)
        # MK Dec 2026 - no answer: the destroy may be under way, it is read back and never sent again
        task.log(f'  The answer to the destroy of CT {vmid} was lost ({type(e).__name__}): reading it back')
        end = time.monotonic() + DELETE_WAIT
        while _pve_ct_gone(mgr, node, vmid) is not True and time.monotonic() < end:
            time.sleep(POLL)
        ok = True
    gone = _pve_ct_gone(mgr, node, vmid)
    if ok and gone:
        task.log(f'Source CT {vmid} destroyed on Proxmox VE')
        return True
    # MK Dec 2026 - not read is no "it stays": nobody is told to remove what may be gone
    task.log(f'Whether source CT {vmid} was destroyed could not be read - look at Proxmox VE before you remove '
             f'anything' if gone is None else f'Source CT {vmid} could not be destroyed on Proxmox VE - remove it '
                                              f'there')
    return False


# -- Incus: the guest -----------------------------------------------------------------------

def _incus_state(mgr, vmid, uuid):
    """The status of the Incus guest vmid while it is the one of uuid; 'gone' once Incus
    says it is not there, None when that was not read or it is another guest."""
    spec = mgr.xhm_guest_spec(vmid, 'lxc')
    if _unread(spec):
        return 'gone' if getattr(spec, 'status', 0) == 404 else None
    return spec.get('status') if spec.get('uuid') == uuid else None


def _incus_until(mgr, vmid, uuid, want, wait):
    end = time.monotonic() + wait
    while True:
        if _incus_state(mgr, vmid, uuid) == want:
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(POLL)


def _incus_start(mgr, task, vmid, uuid):
    r = mgr.vm_action(None, vmid, 'lxc', 'start')
    if not r.get('success'):
        task.log(f'Start of CT {vmid} on Incus failed: {_clean(r.get("error"), 200)}')
        return False
    if not _incus_until(mgr, vmid, uuid, 'running', START_WAIT):
        task.log(f'CT {vmid} was started on Incus but does not run')
        return False
    task.log(f'Started CT {vmid} on Incus')
    return True


def _incus_take_back(mgr, task, vmid, uuid, caller):
    """Delete the guest this move made on Incus: '' once it is gone, else what stays."""
    if _incus_state(mgr, vmid, uuid) == 'running':
        mgr.vm_action(None, vmid, 'lxc', 'stop')
        _incus_until(mgr, vmid, uuid, 'stopped', START_WAIT)
    if _incus_state(mgr, vmid, uuid) == 'gone':
        return ''
    r = mgr.delete_vm(None, vmid, 'lxc', caller=caller)
    if (r.get('success') or r.get('http_status') == 404) and _incus_until(mgr, vmid, uuid, 'gone', DELETE_WAIT):
        task.log(f'  CT {vmid} on Incus deleted again')
        return ''
    return f' - CT {vmid} on Incus that the move made stays: delete it there'


def _incus_backups_besides(mgr, vmid, own):
    """The backups of the Incus guest besides the move's own, None when not read."""
    got = mgr.get_backups(None, vmid, 'lxc')
    if _unread(got) or not isinstance(got, list):
        return None
    return [b['name'] for b in got if b.get('name') != own]


def _incus_delete_source(mgr, task, vmid, uuid, own):
    """Delete the Incus source CT, only while its uuid is the one that was copied, it is
    stopped and it has no backups (they would go with it)."""
    if _incus_state(mgr, vmid, uuid) != 'stopped':
        task.log(f'Source CT {vmid} on Incus is no longer the stopped CT that was copied - left in place, remove '
                 f'it by hand if needed')
        return False
    left = _incus_backups_besides(mgr, vmid, own)
    if left is None or left:
        task.log(f'Source CT {vmid} on Incus ' + ('has backups now (' + ', '.join(left[:20]) + ')' if left else
                                                  'has backups that were not read') +
                 ' - left in place, delete them and the CT by hand')
        return False
    r = mgr.delete_vm(None, vmid, 'lxc', caller=task.caller)
    said = '' if r.get('success') else _clean(r.get('error'), 200)
    # MK Dec 2026 - one without an answer may have gone through (and a 404 may be one that went):
    # read back as well, never sent again
    refused = bool(said) and r.get('http_status') not in (404, 502, 503, 504)
    if refused or not _incus_until(mgr, vmid, uuid, 'gone', DELETE_WAIT):
        if refused:
            task.log(f'Source CT {vmid} could not be deleted on Incus: {said}')
        elif _incus_state(mgr, vmid, uuid) is None:
            task.log(f'Whether source CT {vmid} was deleted on Incus could not be read' + (f' ({said})' if said else '')
                     + ' - look at Incus before you remove anything')
        else:
            task.log(f'Source CT {vmid} on Incus was asked to go and is still there' + (f' ({said})' if said else '')
                     + ' - remove it there')
        return False
    task.log(f'Source CT {vmid} deleted on Incus')
    return True


# -- runs -----------------------------------------------------------------------------------

def _fail(task, text):
    if task.status == 'running':
        task.set_phase('failed', _clean(text, 1000))


def _cancel_check(task, more=''):
    if task.cancel_event.is_set():
        raise _Stop('Cancelled' + more)


def _guarded(task, body):
    """Run body(task) so the task ends completed or failed on every exit, and the scratch
    directory goes."""
    try:
        body(task)
        if task.status == 'running':
            _fail(task, 'The move ended without a result')
    except _Stop as s:
        _fail(task, s.text)
    except Exception as e:
        logger.error(f'[XHM:{task.id}] {type(e).__name__}: {_clean(e, 300)}')
        _fail(task, f'The move stopped on an error: {type(e).__name__}: {_clean(e, 300)}')
    finally:
        _drop_scratch(task)


def run_pve_ct_to_incus(task):
    """PVE CT to Incus (module docstring), run in the job thread of the task."""
    _guarded(task, _pve_to_incus)


def run_incus_ct_to_pve(task):
    """Incus CT to PVE (module docstring), run in the job thread of the task."""
    _guarded(task, _incus_to_pve)


def _pve_to_incus(task):
    src, tgt = cluster_managers.get(task.source_cluster), cluster_managers.get(task.target_cluster)
    if not _is_pve(src) or not src.is_connected:
        raise _Stop('The source Proxmox VE cluster is not connected')
    if not _is_incus(tgt) or not tgt.is_connected:
        raise _Stop('The target Incus cluster is not connected')
    if task.vm_type != 'lxc' or not getattr(task.target_caller, 'is_admin', False):
        raise _Stop('Permission denied: a move into Incus is an admin\'s')
    if xhm.ssh_blocked_for(src) == 'SSH_DISABLED':
        raise _Stop(xhm._SSH_OFF.format(which='source'))
    node, vmid = task.source_node, _int(task.source_vmid)
    if not node or not validate_hostname(node) or node not in (src.nodes or {}) or vmid is None:
        raise _Stop('The source names no node of the Proxmox VE cluster and no CT')

    task.set_phase('planning')
    task.progress = 2
    raw = _pve_ct_config(src, node, vmid)
    ct, refused = _pve_ct_read(raw, vmid)
    if refused:
        raise _Stop(refused['error'])
    for line in ct['warnings']:
        task.log(f'Note: {line}')
    if _pve_ct_status(src, node, vmid) != 'stopped':
        raise _Stop(f'CT {vmid} is not stopped: a move is cold, stop it first')
    identity = _ct_identity(raw)
    task.vm_name = task.vm_name or ct['hostname']
    name = _incus_name(task.vm_name, vmid)
    pool, project = task.target_storage, task.target_project or 'default'
    nics, why = _incus_nics(ct['nics'], task.network_map or {}, bool(task.remove_source), _managed_networks(tgt))
    if why:
        raise _Stop(why)
    member = _pick_member(tgt, task.target_member, pool)
    if member is None:
        raise _Stop(f'No online member of the target has the pool {pool}')
    if member != task.target_member:
        task.target_member = task.target_node = member
        task.log(f'Target member: {member} (the most room on {pool})')
    spec = {'cpus': ct['cores'], 'memory_mib': ct['memory_mib'], 'privileged': False, 'nesting': ct['nesting'],
            'os': ct['ostype'], 'description': ct['description'], 'profiles': [], 'arch': ct['arch'],
            'disks': [{'id': 'root', 'root': True, 'size_bytes': ct['rootfs']['size_bytes']}], 'nics': nics}
    try:
        tb.index_for(name, 'lxc', pool, spec, ct['arch'], project=project)
    except tb.TarballError as e:
        raise _Stop(e.text) from None
    task.log(f"Source CT: {ct['hostname']} ({vmid}) on {node} -> {project}/{name} on {member or 'the server'} ({pool})")
    room = _make_scratch(task)
    task.log(f'  {room >> 20} MiB free where the move spools')
    task.progress = 5
    _cancel_check(task)

    task.set_phase('transfer')
    bound = ct['rootfs']['size_bytes'] or 0

    def seen(stage, done, total):
        if stage == 'spool':
            task.update_progress('rootfs', done, max(done, bound, 1))
        else:
            task.update_progress('upload', done, max(done, total or 0, 1))
    ssh = _node_ssh(src, node)
    dump = _Vzdump(ssh, vmid, xhm_max_bytes(), task.log)
    try:
        r = tgt.xhm_import(CtTree(dump.entries(), task.scratch, id_limit=ID_LIMIT), name=name, project=project,
                           member=member, pool=pool, vm_type='lxc', spec=spec, caller=task.target_caller,
                           xhm_id=task.id, cancel=task.cancel_event, progress=seen)
    except IncusError as e:
        raise _Stop(f'The vzdump of CT {vmid} broke off: {_clean(e.message, 300)}') from None
    finally:
        try:
            ssh.close()
        except Exception:
            pass
    if not r.get('success'):
        raise _Stop(('Cancelled: ' if r.get('code') == tb.CANCELLED else 'The import into Incus failed: ')
                    + _clean(r.get('error') or 'no reason said'))
    new_vmid, uuid = r['vmid'], r['uuid']
    task.target_vmid = new_vmid
    task.progress = 80

    task.set_phase('creating')
    if _incus_state(tgt, new_vmid, uuid) != 'stopped':
        raise _Stop(f'{project}/{name} was imported as CT {new_vmid} but was not read back as that CT, the source '
                    f'stays' + _incus_take_back(tgt, task, new_vmid, uuid, task.target_caller))
    task.log(f'Imported as CT {new_vmid} ({project}/{name}, uuid {uuid}) on {r.get("node")}')
    if task.cancel_event.is_set():
        raise _Stop('Cancelled' + _incus_take_back(tgt, task, new_vmid, uuid, task.target_caller))
    task.progress = 90

    task.set_phase('attaching')
    runs = _incus_start(tgt, task, new_vmid, uuid) if task.start_after else False
    if task.cancel_event.is_set():
        raise _Stop('Cancelled' + _incus_take_back(tgt, task, new_vmid, uuid, task.target_caller))
    # from here the source may go: a cancel asked later is too late for this move
    if task.remove_source:
        if task.start_after and not runs:
            task.log(f'remove_source is set, but CT {new_vmid} does not run - the source CT {vmid} stays on Proxmox '
                     f'VE, remove it there once the target runs')
        elif _incus_state(tgt, new_vmid, uuid) not in ('running', 'stopped'):
            task.log(f'remove_source is set, but CT {new_vmid} was not read back - the source CT {vmid} stays')
        else:
            _pve_ct_destroy_source(src, task, node, vmid, identity)
    task.set_phase('completed')
    task.log(f'Migration complete! CT {ct["hostname"]} -> Incus {project}/{name} (CT {new_vmid})')


def _incus_to_pve(task):
    src, tgt = cluster_managers.get(task.source_cluster), cluster_managers.get(task.target_cluster)
    if not _is_incus(src) or not src.is_connected:
        raise _Stop('The source Incus cluster is not connected')
    if not _is_pve(tgt) or not tgt.is_connected:
        raise _Stop('The target Proxmox VE cluster is not connected')
    if task.vm_type != 'lxc' or not getattr(task.caller, 'is_admin', False):
        raise _Stop('Permission denied: a move out of Incus is an admin\'s')
    if xhm.ssh_blocked_for(tgt) == 'SSH_DISABLED':
        raise _Stop(xhm._SSH_OFF.format(which='target'))
    node, storage, vmid = task.target_node, task.target_storage, _int(task.source_vmid)
    if not node or not validate_hostname(node) or node not in (tgt.nodes or {}) or vmid is None:
        raise _Stop('The target names no node of the Proxmox VE cluster')
    if not validate_storage_name(storage):
        raise _Stop('Invalid target_storage name')
    if not _FILE_ID_RE.match(str(task.id)):
        raise _Stop('The move has no id a file can be named after')

    task.set_phase('planning')
    task.progress = 2
    spec = src.xhm_guest_spec(vmid, 'lxc')
    if _unread(spec):
        raise _Stop(_spec_refusal(spec, vmid)['error'])
    refused = _incus_ct_read(spec, vmid)
    if refused:
        raise _Stop(refused['error'])
    if spec['status'] != 'stopped':
        raise _Stop(f'CT {vmid} is {spec["status"]}: a move is cold, stop it first')
    own = f'xhm-{task.id}'
    if task.remove_source:
        left = _incus_backups_besides(src, vmid, own)
        if left is None:
            raise _Stop(f'The backups of CT {vmid} were not read: a move that removes its source needs to know '
                        f'there are none')
        if left:
            raise _Stop(f'CT {vmid} has backups ({", ".join(left[:20])}), which go when the source is removed: '
                        f'delete them first, or move it without removing the source')
    uuid = spec['uuid']
    rows = _pve_node_storages(tgt, node)
    if rows is None:
        raise _Stop(f'The storages of {node} were not read')
    if not any(r.get('storage') == storage and _with('rootdir', r) for r in rows):
        raise _Stop(f'{storage} on {node} takes no container root (content rootdir)')
    asked = (task.config or {}).get('template_storage')
    templates = [r for r in rows if _with('vztmpl', r)]
    tpl = next((r for r in templates if r.get('storage') == asked), None) if asked else \
        (templates[0] if templates else None)
    if tpl is None or not validate_storage_name(tpl.get('storage')):
        raise _Stop(f'{node} has no template storage (content vztmpl)' if not asked else
                    f'{str(asked)[:64]} on {node} takes no templates (content vztmpl)')
    tstore = tpl['storage']
    bridges = _pve_node_bridges(tgt, node)
    if bridges is None:
        raise _Stop(f'The bridges of {node} were not read')
    nets, why = _pve_nets(spec['nics'], task.network_map or {}, bool(task.remove_source), bridges)
    if why:
        raise _Stop(why)
    task.vm_name = task.vm_name or spec['name']
    hostname = xhm._pve_vm_name(task, task.vm_name, vmid)
    root = next((d for d in spec['disks'] if d.get('root')), {})
    cap = xhm_max_bytes()
    avail = _int(tpl.get('avail'))
    if avail is None or avail < tb.ROOM_RESERVE:
        raise _Stop(f'The template storage {tstore} of {node} has '
                    f'{"no room that was read" if avail is None else f"{avail >> 20} MiB free"}: '
                    f'{tb.ROOM_RESERVE >> 20} MiB at the least are needed')
    new_vmid = xhm._next_pve_vmid(tgt)
    if not new_vmid:
        raise _Stop('Cannot allocate a vmid on the target cluster')
    task.target_vmid = new_vmid
    task.log(f"Source CT: {spec['project']}/{spec['name']} ({vmid}) -> CT {new_vmid} {hostname} on {node} "
             f"({storage}), template on {tstore}")
    task.progress = 5
    _cancel_check(task)

    task.set_phase('transfer')
    fname = f'xhm-{task.id}-{secrets.token_hex(4)}.tar.gz'
    volid = f'{tstore}:vztmpl/{fname}'
    path = _template_path(tgt, node, volid, fname)
    marker = _ct_marker(task)
    sent = False
    try:
        exp = src.xhm_export(vmid, 'lxc', caller=task.caller, name=own, cancel=task.cancel_event)
        if isinstance(exp, dict):
            raise _Stop(('Cancelled: ' if exp.get('code') == tb.CANCELLED else 'The export from Incus failed: ')
                        + _clean(exp.get('error') or 'no reason said'))
        try:
            ssh = _node_ssh(tgt, node)
        except BaseException:
            exp.close()
            raise
        try:
            with exp:
                sent = True
                tree = _send_template(ssh, path, exp.rootfs(), cap, task, int(root.get('size_bytes') or 0))
        except tb.TarballError as e:
            raise _Stop(('Cancelled' if e.code == tb.CANCELLED else f'The template was not written: {e.text}')
                        + (f' ({exp.left})' if exp.left else '')) from None
        except IncusError as e:
            raise _Stop(f'The export of CT {vmid} broke off: {_clean(e.message, 300)}') from None
        finally:
            try:
                ssh.close()
            except Exception:
                pass
        if exp.left:
            task.log(f'  {_clean(exp.left, 300)}')
        else:
            task.log(f'  Temporary backup {own} deleted')
        task.progress = 70
        _cancel_check(task)

        task.set_phase('creating')
        os_ = (spec.get('os') or '').lower()
        desc = (spec.get('description') or '').strip()
        data = {'vmid': new_vmid, 'ostemplate': volid, 'hostname': hostname,
                'rootfs': f'{storage}:{_root_gib(root.get("size_bytes"), tree.raw)}', 'unprivileged': 1,
                'arch': _PVE_ARCH[spec['arch']], 'ostype': 'unmanaged',
                'memory': spec['memory_mib'] or 512, 'start': 0,
                'description': (desc + '\n\n' if desc else '') +
                               f"Moved from Incus {spec['project']}/{spec['name']} by PegaProx {marker}"}
        if spec['cpus']:
            data['cores'] = spec['cpus']
        if spec['nesting']:
            data['features'] = 'nesting=1'
        data.update(nets)
        why = _pve_ct_create(tgt, task, node, data, marker, max(CREATE_WAIT, tree.raw // (20 * MIB)))
        if why:
            raise _Stop(why)
        _pve_ct_ostype(tgt, task, node, new_vmid, _PVE_OSTYPE.get(os_, 'unmanaged'))
    finally:
        # the create read it (or never will): it goes on every exit, also a failed one
        tail = _drop_template(tgt, task, node, volid, path) if sent else ''
        if tail:
            task.log(tail.strip(' -'))
    task.log(f'Created CT {new_vmid} on {node}')
    if task.cancel_event.is_set():
        raise _Stop('Cancelled' + _pve_ct_drop(tgt, task, node, new_vmid, marker))
    task.progress = 90

    task.set_phase('attaching')
    runs = _pve_ct_start(tgt, task, node, new_vmid) if task.start_after else False
    if task.cancel_event.is_set():
        raise _Stop('Cancelled' + _pve_ct_drop(tgt, task, node, new_vmid, marker))
    # from here the source may go: a cancel asked later is too late for this move
    if task.remove_source:
        if task.start_after and not runs:
            task.log(f'remove_source is set, but CT {new_vmid} does not run - the source CT {vmid} stays on Incus, '
                     f'remove it there once the target runs')
        elif _pve_ct_mine(tgt, node, new_vmid, marker) is None:
            task.log(f'remove_source is set, but CT {new_vmid} was not read back - the source CT {vmid} stays')
        else:
            _incus_delete_source(src, task, vmid, uuid, own)
    task.set_phase('completed')
    task.log(f"Migration complete! CT {spec['name']} -> Proxmox VE CT {new_vmid} on {node}")
