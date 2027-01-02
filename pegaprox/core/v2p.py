# -*- coding: utf-8 -*-
"""
PegaProx VMware-to-Proxmox Migration - Layer 5
V2P migration infrastructure.
"""

import os
import json
import time
import logging
import threading
import uuid
import re
import hashlib
import shlex
import unicodedata
from datetime import datetime
from functools import partial

from pegaprox.globals import cluster_managers, vmware_managers, _v2p_migrations
from pegaprox.utils import ssh as _ssh
from pegaprox.utils.ssh import _pve_node_exec, forget_key_refusal
from pegaprox.utils.realtime import broadcast_sse
from pegaprox.utils.audit import log_audit

# every _ssh_exec of this module logs in to the ESXi host with the password from the
# migration dialog, and ESXi locks the account after a few failed logins: one login per
# call, and none after the host refused that password (utils/ssh.py)
_ssh_exec = partial(_ssh._ssh_exec, one_login=True)


def esxi_password_refused(user, host):
    """What a run says when ESXi refused the password of the dialog"""
    return (f"ESXi refused the password for {user}@{host}: authentication failed; check the password "
            f"before starting again, the account may lock after repeated failures")


class V2PCutoverCancelled(Exception):
    """#562 — raised when an operator cancels a migration at the (optional)
    pre-cutover confirmation gate, or the gate times out waiting. Signals a
    controlled abort: the source VM is still running and was never touched, so
    the outer handler just cleans up the half-built target."""
    pass


# Per NIC network, per disk storage, skipped disks and the verify mode of one migration.
#
# nic_map, disk_map and verify arrive as JSON from the migrate route. They are parsed here
# and nowhere else; the copy code only reads the parsed form through the task's disk_target()
# and nic_target(). A bridge or a storage reaches a node command or the VM config only after
# it passed the name check below AND showed up in what the target node offers
# (resolve_migration_plan), which is the real allowlist. Absent keys parse to None / 'sample'
# and the migration runs exactly as it did before they existed.

VERIFY_MODES = ('sample', 'full', 'off')
# transfer modes whose copy can be held against a source that does not change before the
# target takes over. sshfs_boot runs the guest on the target while it copies and has no such
# point. Snapshot-Iterative compares its first copy with the frozen clone, as Live Clone does,
# and every block of the folded-back source at the switchover.
FULL_VERIFY_MODES = ('offline', 'vmkfstools_clone', 'auto', 'snapshot_zero')
NIC_MAP_MAX = 32
DISK_MAP_MAX = 64
# a Linux interface name (15 chars) or an SDN VNet id; no comma, '=' or blank, which would
# open another option on the net line
_BRIDGE_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_.-]{0,14}\Z')
# these may hold less than the disk size while the copy writes every block (compression)
_SPACE_SOFT_TYPES = ('zfspool',)
# EFI vars and TPM state, allocated on target_storage
_SMALL_DISK_BYTES = 4 * 1024 ** 2


def valid_bridge_name(name):
    return isinstance(name, str) and bool(_BRIDGE_RE.match(name))


def _whole_number(value, lo, hi, what):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f'{what} must be a whole number')
    try:
        n = int(str(value).strip())
    except ValueError:
        raise ValueError(f'{what} must be a whole number')
    if not lo <= n <= hi:
        raise ValueError(f'{what} must be between {lo} and {hi}')
    return n


def _map_rows(raw, name, limit, fields):
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ValueError(f'{name} must be a list')
    if not raw:
        return None
    if len(raw) > limit:
        raise ValueError(f'{name} has more than {limit} entries')
    for row in raw:
        if not isinstance(row, dict):
            raise ValueError(f'every {name} entry must be an object')
        extra = sorted(k for k in row if k not in fields)
        if extra:
            raise ValueError(f'{name}: unknown field {str(extra[0])[:40]!r}')
    return raw


def parse_nic_map(raw):
    """nic_map -> {index: {'bridge', 'vlan', 'vlan_set', 'skip'}}, None when not given.

    A row without 'bridge' keeps the job's network_bridge, a row without 'vlan' keeps
    net_vlan_tag; "vlan": null on a row means no tag on that NIC. Raises ValueError."""
    rows = _map_rows(raw, 'nic_map', NIC_MAP_MAX, ('index', 'bridge', 'vlan', 'skip'))
    if rows is None:
        return None
    out = {}
    for row in rows:
        idx = _whole_number(row.get('index'), 0, NIC_MAP_MAX - 1, 'nic_map index')
        if idx in out:
            raise ValueError(f'nic_map names NIC {idx} twice')
        skip = row.get('skip', False)
        if not isinstance(skip, bool):
            raise ValueError(f'nic_map NIC {idx}: skip must be true or false')
        bridge = row.get('bridge')
        if bridge in (None, ''):
            bridge = None
        elif not valid_bridge_name(bridge):
            raise ValueError(f'nic_map NIC {idx}: invalid bridge name')
        vlan = row.get('vlan')
        vlan = None if vlan in (None, '') else _whole_number(vlan, 1, 4094, f'nic_map NIC {idx} vlan')
        out[idx] = {'bridge': bridge, 'vlan': vlan, 'vlan_set': 'vlan' in row, 'skip': skip}
    return out


def parse_disk_map(raw):
    """disk_map -> {index: {'storage', 'skip'}}, None when not given. Raises ValueError.

    Index is the disk's place in the migration plan's source disk list. The boot disk
    (index 0) cannot be skipped."""
    from pegaprox.utils.sanitization import validate_storage_name
    rows = _map_rows(raw, 'disk_map', DISK_MAP_MAX, ('index', 'storage', 'skip'))
    if rows is None:
        return None
    out = {}
    for row in rows:
        idx = _whole_number(row.get('index'), 0, DISK_MAP_MAX - 1, 'disk_map index')
        if idx in out:
            raise ValueError(f'disk_map names disk {idx} twice')
        skip = row.get('skip', False)
        if not isinstance(skip, bool):
            raise ValueError(f'disk_map disk {idx}: skip must be true or false')
        if skip and idx == 0:
            raise ValueError('the boot disk (disk 0) cannot be skipped')
        storage = row.get('storage')
        if storage in (None, ''):
            storage = None
        elif not isinstance(storage, str) or not validate_storage_name(storage):
            raise ValueError(f'disk_map disk {idx}: invalid storage name')
        out[idx] = {'storage': storage, 'skip': skip}
    return out


def parse_verify(raw):
    if raw is None or raw == '':
        return 'sample'
    mode = raw.strip().lower() if isinstance(raw, str) else None
    if mode not in VERIFY_MODES:
        raise ValueError("verify must be 'sample', 'full' or 'off'")
    return mode


def parse_migration_options(data):
    """{'nic_map', 'disk_map', 'verify'} of a migrate request. Raises ValueError."""
    data = data or {}
    return {'nic_map': parse_nic_map(data.get('nic_map')),
            'disk_map': parse_disk_map(data.get('disk_map')),
            'verify': parse_verify(data.get('verify'))}


def full_verify_refusal(transfer_mode):
    """Why verify=full cannot be honoured for this transfer mode, None when it can."""
    mode = str(transfer_mode or 'auto')
    if mode in FULL_VERIFY_MODES:
        return None
    why = {'sshfs_boot': 'the guest already runs on the target while its disks are copied'}
    return (f"verify=full is not possible with the {mode} transfer mode: "
            f"{why.get(mode, 'it has no point where the copy can be compared with an unchanged source')}. "
            f"Use Live Clone, Snapshot-Iterative, Auto or Offline Copy, or choose verify sample or off.")


def vlan_tag(value):
    """net_vlan_tag the way the task reads it: 1-4094, anything else is no tag."""
    try:
        tag = int(str(value if value is not None else '').strip())
        return tag if 1 <= tag <= 4094 else None
    except (ValueError, TypeError):
        return None


# MK Oct 2026 - the NIC models a Proxmox net line takes (qemu-server's model list). The model
# is the first word of the line and the MAC its value, so either one with a comma or a '='
# in it is another option on the guest's NIC
PVE_NIC_MODELS = ('e1000', 'e1000-82540em', 'e1000-82544gc', 'e1000-82545em', 'e1000e', 'i82551',
                  'i82557b', 'i82559er', 'ne2k_isa', 'ne2k_pci', 'pcnet', 'rtl8139', 'virtio', 'vmxnet3')
# Proxmox's own rule for macaddr: six hex pairs with colons, the first one even (unicast)
_UNICAST_MAC_RE = re.compile(r'[0-9a-fA-F][02468aceACE](?::[0-9a-fA-F]{2}){5}')


def valid_nic_model(model):
    return isinstance(model, str) and model in PVE_NIC_MODELS


def valid_unicast_mac(mac):
    return isinstance(mac, str) and bool(_UNICAST_MAC_RE.fullmatch(mac))


def selected_nics_refusal(raw):
    """Why a caller's selected_nics cannot go onto net lines, None when it can. Only the
    model and the MAC of an entry reach the line; an empty one leaves it to the job."""
    if raw in (None, '', []):
        return None
    for n, nic in enumerate(raw if isinstance(raw, list) else [raw]):
        if not isinstance(nic, dict):
            return f'selected_nics entry {n} is not an object'
        model, mac = nic.get('pve_model'), nic.get('mac_address')
        if model not in (None, '') and not valid_nic_model(model):
            return f"selected_nics entry {n}: pve_model is one of {', '.join(PVE_NIC_MODELS)}"
        if mac not in (None, '') and not valid_unicast_mac(mac):
            return f'selected_nics entry {n}: mac_address is a unicast MAC like 02:00:00:00:00:01'
    return None


# The transfer modes that copy what the boot disk's folder holds. A disk elsewhere is not
# there, and a disk running on a snapshot of the VM has its current state in delta files the
# copy does not read. Live Clone and Snapshot-Iterative read each disk from its own file.
FOLDER_COPY_MODES = ('offline', 'sshfs_boot')
_MODE_NAMES = {'offline': 'Offline Copy', 'sshfs_boot': 'Live Mirror', 'snapshot_zero': 'Snapshot-Iterative',
               'auto': 'Auto', 'vmkfstools_clone': 'Live Clone'}
_DISK_FILE_RE = re.compile(r'^\[([^\]]+)\]\s+(.+\.vmdk)$')
# the file ESXi runs a disk on once the VM has a snapshot: <disk>-000001.vmdk
_SNAPSHOT_FILE_RE = re.compile(r'-\d{6}\.vmdk\Z')


def folder_copy_gap(disks, datastore=None, vm_dir=None, descriptor_files=None):
    """(the descriptor of every disk in the VM's disk order, None), or (None, why) when a
    copy from the boot disk's folder would leave a disk out or read an old state of it.

    The folder is datastore / vm_dir, by default the one of disk 0. descriptor_files, when
    given, is what that folder holds; without it only the disk paths ESXi reports are looked
    at (the migration plan does that before anything runs)."""
    disks = [d if isinstance(d, dict) else {} for d in (disks or [])]
    first = _DISK_FILE_RE.match(str(disks[0].get('vmdk_file') or '').strip()) if disks else None
    if datastore is None and first:
        datastore = first.group(1).strip()
    if vm_dir is None and first:
        vm_dir = os.path.dirname(first.group(2).strip())
    out = []
    for i, d in enumerate(disks):
        # names ESXi reports go into the task log and the answer: one line, and not too long
        label = re.sub(r'[\x00-\x1f\x7f]', ' ', str(d.get('label') or f'Hard disk {i + 1}'))[:80]
        what = f"disk {i + 1} ({label})"
        m = _DISK_FILE_RE.match(str(d.get('vmdk_file') or '').strip()[:1024])
        if not m:
            return None, f"ESXi does not say which file holds {what}"
        ds, rest = m.group(1).strip(), m.group(2).strip()
        folder, name = os.path.dirname(rest), os.path.basename(rest)
        if ds != datastore or folder != vm_dir:
            return None, (f"{what} is in [{ds}] {folder or '.'}, not in the boot disk's "
                          f"folder [{datastore}] {vm_dir}")
        # ESXi says whether the disk runs on a snapshot (its backing has a parent). The
        # -000001 name only stands in where that is not known: a disk may be db-202401.vmdk
        on_snapshot = d.get('snapshot_delta')
        if on_snapshot is True or (on_snapshot is None and _SNAPSHOT_FILE_RE.search(name)):
            return None, (f"{what} runs on a snapshot of the VM ({name}): the disk files of the "
                          f"folder hold its state from before that snapshot")
        if descriptor_files is not None and name not in descriptor_files:
            return None, f"{what} ({name}) is not among the disk files found in [{datastore}] {vm_dir}"
        out.append(name)
    if len(set(out)) != len(out):
        return None, 'two disks of the VM name the same file'
    return out, None


def folder_copy_refusal(transfer_mode, why):
    mode = _MODE_NAMES.get(str(transfer_mode or ''), str(transfer_mode or ''))
    # Auto only gets here after its clone attempt, with the Proxmox VM made already
    after = ("Nothing was copied and the source VM runs as it did; the Proxmox VM of this run "
             "stays, as after any failed run." if str(transfer_mode) == 'auto'
             else "Nothing was copied, the source VM was not touched.")
    return (f"The {mode} transfer mode copies the disk files of the boot disk's folder, and here that "
            f"would leave a disk out or copy an old state of it: {why}. The Live Clone transfer mode "
            f"reads every disk from its own file as it is now. {after}")


def read_target_inventory(pve_mgr, node):
    """What the target node offers a migrated guest, read from the Proxmox API.

    {'bridges': {name: kind}, 'storages': {name: {type, content, active, avail}},
     'notes': [...]}. Bridges are the node's Linux and OVS bridges plus the SDN VNets of the
    zones that node is part of. Raises RuntimeError when the network or the storage list of
    the node cannot be read (no list, no allowlist)."""
    from urllib.parse import quote
    base = f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json"
    nq = quote(str(node), safe='')
    inv = {'bridges': {}, 'storages': {}, 'notes': []}

    def _rows(path, what):
        try:
            r = pve_mgr._api_get(f"{base}{path}")
        except Exception as e:
            raise RuntimeError(f"{what} could not be read ({str(e)[:120]})")
        if getattr(r, 'status_code', 0) != 200:
            raise RuntimeError(f"{what} could not be read (HTTP {getattr(r, 'status_code', '?')})")
        try:
            data = (r.json() or {}).get('data') or []
        except Exception:
            raise RuntimeError(f"{what} came back unreadable")
        return [row for row in data[:4096] if isinstance(row, dict)] if isinstance(data, list) else []

    for row in _rows(f"/nodes/{nq}/network", f"the network list of node {node}"):
        name = row.get('iface')
        if row.get('type') in ('bridge', 'OVSBridge') and valid_bridge_name(name):
            inv['bridges'][name] = 'ovs' if row.get('type') == 'OVSBridge' else 'bridge'

    # SDN: a VNet is only a bridge on nodes its zone covers
    try:
        vr = pve_mgr._api_get(f"{base}/cluster/sdn/vnets")
        vstatus = getattr(vr, 'status_code', 0)
    except Exception:
        vr, vstatus = None, 0
    if vstatus == 200:
        try:
            vnets = [v for v in ((vr.json() or {}).get('data') or [])[:4096] if isinstance(v, dict)]
            zones = {z.get('zone') for z in _rows(f"/nodes/{nq}/sdn/zones", 'zones')
                     if z.get('status') in (None, '', 'available')}
            for v in vnets:
                if v.get('zone') in zones and valid_bridge_name(v.get('vnet')):
                    inv['bridges'].setdefault(v['vnet'], 'vnet')
        except Exception:
            inv['notes'].append(f"the SDN zones of node {node} could not be read, its VNets are not offered")
    elif vstatus not in (404, 501):
        inv['notes'].append('the SDN VNets could not be read, a VNet cannot be confirmed')

    def _flag(v, default=1):
        return str(default if v is None else v).strip().lower() in ('1', 'true')

    for row in _rows(f"/nodes/{nq}/storage", f"the storage list of node {node}"):
        name = row.get('storage')
        if not isinstance(name, str) or not name:
            continue
        try:
            avail = int(row['avail']) if row.get('avail') is not None else None
        except (TypeError, ValueError):
            avail = None
        inv['storages'][name] = {
            'type': str(row.get('type') or ''),
            'content': {c.strip() for c in str(row.get('content') or '').split(',') if c.strip()},
            'active': _flag(row.get('active')) and _flag(row.get('enabled')),
            'avail': avail,
        }
    return inv


def resolve_migration_plan(inv, source_disks, source_nics, opts, target_storage, network_bridge,
                           net_vlan_tag=None, transfer_mode='auto', needs_efi=False, needs_tpm=False):
    """The plan of one migration checked against what the target node offers.

    Starts nothing and reads nothing: `inv` comes from read_target_inventory, the source
    lists are the ESXi VM's disks and NICs in the order the migration plan shows them, `opts`
    is parse_migration_options(). Returns {'ok', 'errors', 'warnings', 'nics', 'disks',
    'storages', 'verify', 'transfer_mode'}."""
    errors, warnings = [], []
    nic_map = opts.get('nic_map') or {}
    disk_map = opts.get('disk_map') or {}
    verify = opts.get('verify') or 'sample'
    default_vlan = vlan_tag(net_vlan_tag)
    source_disks = list(source_disks or [])
    source_nics = [n if isinstance(n, dict) else {} for n in (source_nics or [])]
    for note in inv.get('notes') or []:
        warnings.append(note)

    # -- NICs. A VM without NICs still gets net0 on the job's bridge, as it always did
    nic_rows = []
    for idx in sorted(nic_map):
        if idx >= max(1, len(source_nics)):
            errors.append(f'nic_map names NIC {idx}, the VM has {len(source_nics)}')
    for i, nic in enumerate(source_nics or [{}]):
        ent = nic_map.get(i)
        bridge, vlan = network_bridge, default_vlan
        if ent:
            if ent['bridge']:
                bridge = ent['bridge']
            if ent['vlan_set']:
                vlan = ent['vlan']
        row = {'index': i, 'net': f'net{i}', 'label': nic.get('label') or f'NIC {i + 1}',
               'source_network': nic.get('network') or '', 'mac': nic.get('mac_address') or '',
               'model': nic.get('pve_model') or '', 'skip': bool(ent and ent['skip']),
               'bridge': None, 'vlan': None}
        nic_rows.append(row)
        if row['skip']:
            continue
        row['bridge'], row['vlan'] = bridge, vlan
        kind = inv['bridges'].get(bridge) if valid_bridge_name(bridge) else None
        if kind is None:
            errors.append(f"NIC {i + 1}: bridge {str(bridge)[:40]!r} does not exist on the target node")
        elif kind == 'vnet' and vlan:
            warnings.append(f"NIC {i + 1}: {bridge} is an SDN VNet, Proxmox takes the tag "
                            f"{vlan} only on a VLAN-aware VNet")
    if nic_rows and all(r['skip'] for r in nic_rows):
        warnings.append('every NIC is skipped, the migrated guest has no network')

    # -- disks
    for idx in sorted(disk_map):
        if idx >= len(source_disks):
            errors.append(f'disk_map names disk {idx}, the VM has {len(source_disks)}')
    disk_rows, needed = [], {}
    for i, d in enumerate(source_disks):
        d = d if isinstance(d, dict) else {}
        ent = disk_map.get(i) or {}
        skip = bool(ent.get('skip'))
        storage = None if skip else (ent.get('storage') or target_storage)
        try:
            size = max(0, int(d.get('capacity_bytes') or 0))
        except (TypeError, ValueError):
            size = 0
        disk_rows.append({'index': i, 'label': d.get('label') or f'Disk {i + 1}',
                          'vmdk_file': d.get('vmdk_file') or '', 'size_bytes': size,
                          'boot': i == 0, 'skip': skip, 'storage': storage})
        if skip:
            warnings.append(f"disk {i + 1} ({disk_rows[-1]['label']}, {size / 1024 ** 3:.1f} GiB) "
                            f"stays behind, the migrated guest will not have it")
            continue
        needed[storage] = needed.get(storage, 0) + size
    small = _SMALL_DISK_BYTES * (int(bool(needs_efi)) + int(bool(needs_tpm)))
    needed[target_storage] = needed.get(target_storage, 0) + small

    storage_rows = []
    for name in sorted(needed):
        st = inv['storages'].get(name)
        row = {'storage': name, 'needed_bytes': needed[name], 'avail_bytes': None, 'type': '',
               'ok': False}
        storage_rows.append(row)
        if st is None:
            errors.append(f"storage {name!r} does not exist on the target node")
            continue
        row['type'], row['avail_bytes'] = st['type'], st['avail']
        if not st['active']:
            errors.append(f"storage {name!r} is not active on the target node")
            continue
        if 'images' not in st['content']:
            errors.append(f"storage {name!r} does not take disk images")
            continue
        row['ok'] = True
        if st['avail'] is None:
            warnings.append(f"the free space of storage {name!r} is unknown")
        elif needed[name] > st['avail']:
            msg = (f"storage {name!r} has {st['avail'] / 1024 ** 3:.1f} GiB free, the disks placed "
                   f"on it need {needed[name] / 1024 ** 3:.1f} GiB")
            if st['type'] in _SPACE_SOFT_TYPES:
                warnings.append(msg + ' (it may still fit if the pool compresses)')
            else:
                row['ok'] = False
                errors.append(msg + ' - the copy writes every block of a disk')

    if verify == 'full':
        why = full_verify_refusal(transfer_mode)
        if why:
            errors.append(why)
    elif verify == 'off':
        warnings.append('verify is off: the copied disks are not compared with their source')

    # what the run refuses before it touches anything, said here already
    _order, gap = folder_copy_gap(source_disks)
    mode = str(transfer_mode or 'auto')
    if gap and mode in FOLDER_COPY_MODES:
        errors.append(f"{gap}. The {_MODE_NAMES[mode]} transfer mode copies the disk files of that folder "
                      f"and would leave the disk out or copy an old state of it; Live Clone reads every "
                      f"disk from its own file")
    elif gap and mode == 'auto':
        warnings.append(f"{gap}. Should the live clone not be possible, Auto stops instead of falling "
                        f"back to a copy of the boot disk's folder")
    if mode == 'snapshot_zero' and any((d or {}).get('snapshot_delta') for d in (source_disks or [])
                                       if isinstance(d, dict)):
        errors.append("the VM runs on snapshots of its own. The switchover of Snapshot-Iterative reads "
                      "each disk from its own file, which only holds the disk once they are gone: delete "
                      "or consolidate them on ESXi first, or use Live Clone")

    return {'ok': not errors, 'errors': errors, 'warnings': warnings, 'nics': nic_rows,
            'disks': disk_rows, 'storages': storage_rows, 'verify': verify,
            'transfer_mode': str(transfer_mode or 'auto')}


_BASIC_AUTH_HEADER = re.compile(r'(authorization:[ \t]*basic[ \t]+)[^\s]+', re.I)
# the query of an ESXi guest file transfer URL is a one-time ticket
_GUEST_FILE_URL = re.compile(r'(guestFile\?)[^\s"\']+')

# the cache modes of a PVE drive; native AIO opens the disk with O_DIRECT, which only these two keep
DISK_CACHE_MODES = ('none', 'writethrough', 'writeback', 'directsync', 'unsafe')
DIRECT_CACHE_MODES = ('none', 'directsync')


class V2PMigrationTask:
    """Tracks VMware -> Proxmox migration through all phases.
    
    Phases: planning -> pre_sync -> delta_sync -> cutover -> verify -> cleanup -> completed
    
    The key insight: during pre_sync the VM is STILL RUNNING on VMware.
    Actual downtime only occurs during delta_sync + cutover (typically seconds to minutes).
    """
    
    def __init__(self, mid, vmware_id, vm_id, target_cluster, target_node, 
                 target_storage, vm_name='', config=None):
        self.id = mid
        self.vmware_id = vmware_id
        self.vm_id = vm_id
        # MK Jan 2027 - display text the ESXi host hands over at any length; a task stays
        # until the process exits, and its log lines and audit rows repeat the name
        self.vm_name = str(vm_name or '')[:200]
        self.target_cluster = target_cluster
        self.target_node = target_node
        self.target_storage = target_storage
        self.config = config or {}
        self.phase = 'planning'
        self.status = 'running'
        self.progress = 0
        self.started_at = datetime.now()
        self.completed_at = None
        self.error = None
        self.proxmox_vmid = None
        self.disk_progress = {}
        self.phase_times = {}
        self.downtime_start = None
        self.downtime_end = None
        self.total_downtime_seconds = None
        self.log_lines = []
        # Config
        self.network_bridge = self.config.get('network_bridge', 'vmbr0')
        self.start_after = self.config.get('start_after', True)
        self.remove_source = self.config.get('remove_source', False)
        # #562 (ajoergensen) — optional manual hold before the final switchover. When on,
        # the migration parks in 'awaiting_confirmation' right before it would suspend the
        # source and pivot to Proxmox, and blocks until the operator commits (or cancels)
        # via the API — so the seconds of cutover downtime land when THEY schedule it (drain
        # monitoring, flip DNS, etc.), not whenever the copy happens to finish. Only holds
        # while the source VM is still running (a hold on an already-stopped source would
        # just extend downtime). Off by default → byte-identical to every existing run.
        self.wait_for_confirmation = bool(self.config.get('wait_for_confirmation', False))
        self._cutover_confirmed = False
        self._cutover_cancelled = False
        # Generous safety cap so an abandoned migration doesn't pin a running source (and a
        # greenlet) forever; hitting it aborts cleanly with the source untouched. Operators
        # who genuinely need a longer window can raise it per-job. 0/negative => wait forever.
        try:
            self._confirmation_timeout = int(self.config.get('confirmation_timeout', 86400))
        except (ValueError, TypeError):
            self._confirmation_timeout = 86400
        # ESXi SSH credentials (required for SSHFS).
        # MK May 2026 (audit fix M-10) — password gets popped out of self.config
        # immediately so it doesn't sit in the serializable config dict for the
        # whole migration lifetime. It lives only on self.esxi_password until
        # _scrub_credentials() wipes it during the cleanup/failed phase.
        self.esxi_host = self.config.get('esxi_host', '')
        self.esxi_user = self.config.get('esxi_user', 'root')
        self.esxi_password = self.config.pop('esxi_password', '')
        # the run stopped because ESXi refused that password: a bulk run starts no further
        # guest with it
        self.login_refused = False
        self.esxi_datastore = self.config.get('esxi_datastore', '')
        self.esxi_vm_dir = self.config.get('esxi_vm_dir', '')
        # Advanced options
        self.net_driver = self.config.get('net_driver', '')
        self.disk_bus = self.config.get('disk_bus', '')
        self.transfer_mode = self.config.get('transfer_mode', 'auto')
        # #598 — optional VLAN tag on the target NIC. It gets appended into the net
        # config that creates the VM, so validate STRICTLY (command-injection surface,
        # cf. #489): must be an int 1-4094, anything else is ignored (unset) so an empty
        # value appends nothing and behaviour is byte-identical to before.
        try:
            _tag = int(str(self.config.get('net_vlan_tag', '')).strip())
            self.net_vlan_tag = _tag if 1 <= _tag <= 4094 else None
        except (ValueError, TypeError):
            self.net_vlan_tag = None
        self.bios_override = self.config.get('bios', 'auto')
        self.selected_nics = self.config.get('selected_nics', None)
        self.preserve_mac = self.config.get('preserve_mac', False)
        # MK: Apr 2026 — extended migration config (#222)
        self.ostype = self.config.get('ostype', 'auto')
        self.cpu_type = self.config.get('cpu_type', 'host')
        # NS Apr 2026 — default to 'std' (universal). VMware-svga driver from ESXi
        # guest doesn't survive cross-hypervisor jump and renders garbled.
        self.vga = self.config.get('vga', 'std')
        self.sockets = self.config.get('sockets', 0)
        self.cores_per_socket = self.config.get('cores_per_socket', 0)
        self.memory = self.config.get('memory', 0)
        self.scsihw_override = self.config.get('scsihw', '')
        self.disk_format = self.config.get('disk_format', 'raw')
        # JB Nov 2026 (#1270) - both end up in the root `qm set` / conf line of the disk:
        # literal PVE tokens only, anything else counts as unset
        _cache = str(self.config.get('disk_cache', '') or '').strip().lower()
        self.disk_cache = _cache if _cache in DISK_CACHE_MODES else ''
        _iot = self.config.get('disk_iothread', True)
        self.disk_iothread = _iot if isinstance(_iot, bool) else str(_iot).strip().lower() in ('1', 'true', 'on')
        # the same for discard and SSD emulation (#1246)
        _discard = self.config.get('disk_discard', 'on')
        # MK Nov 2026 - a bool is what the create dialog sends for its Discard box
        if isinstance(_discard, bool):
            _discard = 'on' if _discard else 'ignore'
        _discard = _discard.strip().lower() if isinstance(_discard, str) else ''
        self.disk_discard = _discard if _discard in ('on', 'ignore') else ''
        _ssd = self.config.get('disk_ssd', False)
        self.disk_ssd = _ssd if isinstance(_ssd, bool) else str(_ssd).strip().lower() in ('1', 'true', 'on')
        # #598 — optional per-VM QEMU aio backend for the FINAL target disk(s).
        # Whitelist STRICTLY to the three literal qemu tokens; the value is
        # interpolated into a root `qm set` / conf line, so never emit raw input
        # (same command-injection surface as net_vlan_tag above, cf. #489).
        # Empty/invalid => append nothing => PVE default (io_uring), i.e.
        # byte-identical to before for every existing migration.
        _aio = str(self.config.get('aio_mode', '') or '').strip().lower()
        self.aio_mode = _aio if _aio in ('threads', 'native', 'io_uring') else ''
        self.secure_boot = self.config.get('secure_boot', None)  # None = auto-detect
        self.tpm_enabled = self.config.get('tpm_enabled', None)
        self.tpm_version = self.config.get('tpm_version', 'v2.0')
        self.numa = self.config.get('numa', False)
        self.agent = self.config.get('agent', True)
        self.balloon = self.config.get('balloon', 0)
        self.hotplug = self.config.get('hotplug', 'disk,network')
        self.onboot = self.config.get('onboot', False)
        self.protection = self.config.get('protection', False)
        self.tags = self.config.get('tags', '')
        self.description = self.config.get('description', '')
        # NS Apr 2026 — recovery state for outer except handler. If we suspend
        # the source VM and then crash before resuming, the source stays in
        # suspended-forever limbo on ESXi. Track so cleanup can revive it.
        self._source_suspended = False
        self._extra_snapshots = []  # named snapshots beyond the migration snap
        # NS Apr 2026 — opt-in offline VirtIO driver injection (virt-v2v style).
        # Default off — VMware Workloads boot fine on Proxmox via vmxnet3+pvscsi
        # compatibility. Enable to pre-stage Windows for native virtio-scsi/virtio-net.
        self.install_virtio_drivers = bool(self.config.get('install_virtio_drivers', False))
        # MK Nov 2026 - absent, a Windows guest gets it (core/v2p_winprep.plan); false keeps it off
        self._virtio_explicit = isinstance(self.config.get('install_virtio_drivers'), bool)
        self.virtio_iso_path = self.config.get('virtio_iso_path', '') or ''
        # MK Nov 2026 - the optional Windows preparation in the running source guest
        # (core/v2p_guestprep.py, with a Windows login) and the two-stage boot (core/v2p_twostage.py).
        # The guest password leaves the config like the ESXi one; go() of the preparation wipes
        # it, the end of the run at the latest.
        self.guest_prep = self.config.get('guest_prep') is True
        self.guest_user = str(self.config.pop('guest_user', '') or '')[:256]
        self._guest_password = str(self.config.pop('guest_password', '') or '')
        self._guest_prep = {'on': self.guest_prep, 'state': 'planned' if self.guest_prep else 'off',
                            'os': '', 'drivers': '', 'why': ''}
        self._two_stage = {'on': False, 'state': 'off', 'boot_disk': None, 'why': ''}
        # MK Oct 2026 - per NIC / per disk choices and the verify mode. The route checked them
        # against the target node already; parsed again here so a task built any other way
        # cannot carry an unchecked name into a node command. A value that does not parse
        # fails the run before it touches anything.
        self._options_error = None
        try:
            _opts = parse_migration_options(self.config)
        except ValueError as e:
            _opts = {'nic_map': None, 'disk_map': None, 'verify': 'sample'}
            self._options_error = str(e)
        self.nic_map = _opts['nic_map']
        self.disk_map = _opts['disk_map']
        self.verify_mode = _opts['verify']
        self._disk_vols = {}       # disk index -> volume id it was copied to
        self._copy_sources = {}    # disk index -> (path on ESXi, bytes) the last copy read
        self.warnings = []         # what went wrong without failing the run (_result_warning)

    def disk_target(self, i):
        """The storage disk i is copied to, or None when it stays behind.

        Every transfer mode asks here, for the allocation, the attach and every loop that
        walks the disks, so a disk's storage and its skip are decided in one place. Without
        a disk_map every disk goes to target_storage, as before."""
        disk_map = getattr(self, 'disk_map', None)
        if disk_map is None:
            return self.target_storage
        ent = disk_map.get(i)
        if not ent:
            return self.target_storage
        if ent['skip'] and i != 0:
            return None
        return ent['storage'] or self.target_storage

    def kept_disks(self, count):
        """Indexes of the disks out of `count` that are copied."""
        return [i for i in range(count) if self.disk_target(i) is not None]

    def nic_target(self, i):
        """(bridge, vlan tag or None) for source NIC i, None when it is skipped."""
        bridge, tag = self.network_bridge, self.net_vlan_tag
        ent = (getattr(self, 'nic_map', None) or {}).get(i)
        if ent:
            if ent['skip']:
                return None
            if ent['bridge']:
                bridge = ent['bridge']
            if ent['vlan_set']:
                tag = ent['vlan']
        return bridge, tag

    def record_disk_volume(self, i, vol_id):
        if vol_id:
            if not isinstance(getattr(self, '_disk_vols', None), dict):
                self._disk_vols = {}
            self._disk_vols[i] = vol_id

    def boot_volume(self):
        """Volume id of the boot disk for the post-copy fixes (EFI loader, sector size,
        VirtIO drivers): the volume disk 0 was copied to, None before that.

        MK Oct 2026 - never a name made up from the VMID. vm-<vmid>-disk-0 on target_storage
        is the TPM state Proxmox creates with the VM, and the fixes write to what they get."""
        return (getattr(self, '_disk_vols', None) or {}).get(0) or None

    def _disk_attach_opts(self, bus=None, hw=None, vol=None):
        # #598 — extra drive options appended to a FINAL target-disk attach only.
        # aio_mode, disk_cache and disk_discard are whitelisted in __init__ to literal
        # tokens and disk_iothread and disk_ssd are bools, so the returned suffix can
        # never carry shell/config metacharacters. Returns '' when none of them applies
        # (PVE default: no IO thread, cache=none, discard=ignore, no SSD, aio=io_uring).
        opts = ''
        # JB Nov 2026 (#1270) - PVE runs a disk in its own IO thread only on VirtIO Block or on
        # SCSI behind virtio-scsi-single; elsewhere the flag is ignored or refused
        # MK Nov 2026 - bus/hw for an attach on another bus than the copies used (two-stage boot)
        bus = getattr(self, '_attach_bus', '') if bus is None else bus
        hw = getattr(self, '_attach_scsihw', '') if hw is None else hw
        if getattr(self, 'disk_iothread', False) and (bus == 'virtio' or (bus == 'scsi' and hw == 'virtio-scsi-single')):
            opts += ',iothread=1'
        # none is what PVE does without the option
        if getattr(self, 'disk_cache', '') in DISK_CACHE_MODES and self.disk_cache != 'none':
            opts += f',cache={self.disk_cache}'
        # ignore is PVE's default, and VirtIO Block has no ssd option (#1246)
        if getattr(self, 'disk_discard', '') == 'on':
            opts += ',discard=on'
        if getattr(self, 'disk_ssd', False) is True and bus in ('scsi', 'sata', 'ide'):
            opts += ',ssd=1'
        aio = getattr(self, 'aio_mode', '')
        if vol:
            # MK Nov 2026 - io_uring, picked or PVE's default, fails on an OCFS2 datastore once the
            # qcow2 grows: native there, threads next to a cache that is not a direct one. A native
            # or threads picked stays, and the datastore's discard and error policy come along
            # for every key opts does not name already
            from pegaprox.background import ocfs2_aio
            fixed = ocfs2_aio.attach_suffix(getattr(self, 'target_cluster', None), vol,
                                            cache=getattr(self, 'disk_cache', '') or None, options=opts, aio=aio)
            if fixed:
                return opts + fixed
        if aio:
            opts += f',aio={aio}'
        return opts

    def _redact(self, text):
        # NS Oct 2026 (#1098) - tool output (qemu-img, ssh) can echo the ESXi password,
        # plain or URL-encoded; the log is served to the UI and broadcast over SSE
        text = str(text)
        pw = getattr(self, 'esxi_password', '') or ''
        if pw:
            import urllib.parse
            for form in {pw, urllib.parse.quote(pw, safe=''), shlex.quote(pw)}:
                text = text.replace(form, '********')
        # MK Nov 2026 - the Windows account of the preparation, and the one-time tickets of the
        # guest file transfers
        gpw = getattr(self, '_guest_password', '') or ''
        if gpw:
            import urllib.parse
            forms = {gpw, urllib.parse.quote(gpw, safe=''), shlex.quote(gpw), json.dumps(gpw)[1:-1]}
            for form in sorted(forms, key=len, reverse=True):
                if form:
                    text = text.replace(form, '********')
        text = _GUEST_FILE_URL.sub(r'\1********', text)
        # curl -v prints the request headers it sent, the login as base64 among them
        return _BASIC_AUTH_HEADER.sub(r'\1********', text)

    def log(self, msg):
        msg = self._redact(msg)
        ts = datetime.now().strftime('%H:%M:%S')
        # MK Nov 2026 (#1278) - the line cap, and the batched write of the run's history; the
        # line goes in there, cut under the same lock as its append
        from pegaprox.core import v2p_history
        v2p_history.note_line(self, f"[{ts}] {msg}")
        logging.info(f"[V2P:{self.id}] {msg}")
        # Stream log line via SSE (throttled -- batch every 1s)
        try:
            now = time.time()
            if not hasattr(self, '_last_sse_log') or now - self._last_sse_log > 1:
                self._last_sse_log = now
                broadcast_sse('vmware_migration_log', {
                    'id': self.id, 'line': f"[{ts}] {msg}",
                    'progress': self.progress, 'phase': self.phase
                })
        except: pass
    
    def _scrub_credentials(self):
        """Wipe sensitive fields from the task object once they're no longer
        needed. Called from set_phase() on completed/failed."""
        try:
            self.esxi_password = ''
            self._guest_password = ''
            # ensure no leftover copy in config either
            if isinstance(self.config, dict):
                self.config.pop('esxi_password', None)
                self.config.pop('guest_password', None)
                self.config.pop('guest_user', None)
            self.guest_user = ''
        except Exception:
            pass
        # and the secret files the run left on the node (_node_secret_file): the one the
        # HTTPS boot hands to QEMU (#1098), and any a step did not get to remove itself
        held = getattr(self, '_node_secrets', None)
        self._node_secrets = []
        by_node = {}
        for pve_mgr, node, path in (held if isinstance(held, list) else []):
            by_node.setdefault((id(pve_mgr), node), (pve_mgr, node, []))[2].append(path)
        for pve_mgr, node, paths in by_node.values():
            try:
                rc, _, _ = _pve_node_exec(pve_mgr, node, 'rm -f ' + ' '.join(shlex.quote(p) for p in paths),
                                          timeout=10)
            except Exception:
                rc = None
            if rc != 0:
                # MK Dec 2026 - the names only, never what is in them
                left = ' '.join(shlex.quote(p) for p in paths)
                logging.warning(f"[V2P:{self.id}] secret file(s) left on {node}: {left}")
                try:
                    self.log(f"The secret file(s) of this run could not be removed from node {node}: "
                             f"run rm -f {left} there")
                except Exception:
                    pass

    def _note_late_refusal(self):
        """A run that fails after ESXi refused its password in a later step says so like the
        first probe does (MK Dec 2026): the bulk run reads login_refused. Before the password
        is wiped, it is part of what the refusal is kept by."""
        login = getattr(self, '_esxi_login', None)
        pw = getattr(self, 'esxi_password', '') or ''
        if not (isinstance(login, tuple) and len(login) == 2 and pw) or self.login_refused:
            return
        try:
            if _ssh.login_refused(login[0], login[1], pw):
                self.login_refused = True
        except Exception:
            pass

    def set_phase(self, phase, error=None):
        if self.phase in self.phase_times:
            start = datetime.fromisoformat(self.phase_times[self.phase]['start'])
            self.phase_times[self.phase]['end'] = datetime.now().isoformat()
            self.phase_times[self.phase]['duration'] = round((datetime.now() - start).total_seconds(), 1)
        self.phase = phase
        self.phase_times[phase] = {'start': datetime.now().isoformat(), 'end': None, 'duration': None}
        if phase == 'delta_sync':
            self.downtime_start = datetime.now()
        elif phase in ('cutover', 'verify') and self.downtime_start and not self.downtime_end:
            self.downtime_end = datetime.now()
            self.total_downtime_seconds = round((self.downtime_end - self.downtime_start).total_seconds(), 1)
        if error:
            # host and tool output, kept by the task, its log and the failed audit row: cut
            # after the redaction, so a password across the cut is masked all the same
            error = self._redact(error)[:4000]
            self.error = error; self.status = 'failed'
            self.log(f"FAILED: {error}")
        if phase == 'completed':
            self.status = 'completed'; self.completed_at = datetime.now(); self.progress = 100
            # MK Dec 2026 - on an OCFS2 datastore the VM gets the hookscript of the VM start guard
            try:
                from pegaprox.core import ocfs2_vmguard
                if self.target_cluster and getattr(self, 'proxmox_vmid', None):
                    ocfs2_vmguard.guard_soon(self.target_cluster, self.proxmox_vmid, 'import')
            except Exception as e:
                self.log(f"VM start guard not started: {e}")
        elif phase == 'failed':
            self.status = 'failed'; self.completed_at = datetime.now()
        # MK May 2026 (audit fix M-10) — wipe ESXi password from memory once we
        # hit a terminal phase. No more SSH calls happen after these phases.
        if phase in ('completed', 'failed'):
            if self.status == 'failed':
                self._note_late_refusal()
            self._scrub_credentials()
        # MK May 2026 (audit completeness) — emit terminal-phase audit event so the
        # support-bundle audit_log captures the outcome of every v2p run, not just
        # the start. Closes the diagnostic-loop gap that #438 surfaced (audit only
        # showed `vmware.migration.started` with no follow-up, forcing log archaeology).
        if phase in ('completed', 'failed'):
            try:
                detail = f"VM '{self.vm_name or self.vm_id}' → VMID {getattr(self, 'proxmox_vmid', '?')}"
                if phase == 'failed':
                    detail += f" — {error or self.error or 'no detail'}"
                log_audit('system', f'vmware.migration.{phase}', detail,
                          cluster=str(self.target_cluster) if self.target_cluster else None,
                          cluster_id=str(self.target_cluster) if self.target_cluster else None)
            except Exception:
                pass
        self.log(f"Phase: {phase}")
        # Broadcast migration status change via SSE
        try:
            broadcast_sse('vmware_migration', {
                'id': self.id, 'phase': self.phase, 'status': self.status,
                'progress': self.progress, 'vm_name': self.vm_name,
                'error': self.error, 'disk_progress': self.disk_progress,
                'warnings': list(getattr(self, 'warnings', None) or []),
            })
        except: pass
    
    def update_progress(self, disk_key, copied, total):
        self.disk_progress[disk_key] = {
            'copied': copied, 'total': total,
            'pct': round(copied / total * 100, 1) if total else 0
        }
        tc = sum(d['copied'] for d in self.disk_progress.values())
        tt = sum(d['total'] for d in self.disk_progress.values())
        if tt > 0:
            if self.phase == 'pre_sync':
                self.progress = min(79, round((tc / tt) * 80))
            elif self.phase == 'delta_sync':
                self.progress = 80 + min(14, round((tc / tt) * 15))
            elif self.phase in ('cutover', 'verify'):
                self.progress = 95
            elif self.phase in ('cleanup', 'completed'):
                self.progress = 100
        # Broadcast progress via SSE (throttled: every 2s max)
        try:
            now = time.time()
            if not hasattr(self, '_last_sse_progress') or now - self._last_sse_progress > 2:
                self._last_sse_progress = now
                broadcast_sse('vmware_migration', {
                    'id': self.id, 'phase': self.phase, 'status': self.status,
                    'progress': self.progress, 'vm_name': self.vm_name,
                    'disk_progress': self.disk_progress
                })
        except: pass
    
    def await_cutover_confirmation(self, source_running=True):
        """#562 — optional hold immediately before the final cutover. When the job was
        created with wait_for_confirmation, park in 'awaiting_confirmation' and block
        until the operator commits (or cancels) the switchover via the API. No-op when
        the flag is off, so existing migrations are byte-identical.

        The hold only makes sense while the source VM is still serving — on transfer
        modes that already stopped the source (offline / sshfs-boot / VM-was-off), a
        hold here would just extend downtime, so callers pass source_running=False and
        we commit immediately (with a log line explaining why).

        Raises V2PCutoverCancelled on operator-cancel, external abort, or timeout — the
        source is still running in every one of those cases, so the outer handler tears
        down only the half-built target."""
        if not getattr(self, 'wait_for_confirmation', False):
            return
        if not source_running:
            self.log("Cutover-confirmation was requested, but the source VM is already "
                     "stopped on this transfer mode — committing the switchover now "
                     "(holding here would only add downtime).")
            return
        self._cutover_confirmed = False
        self._cutover_cancelled = False
        self.set_phase('awaiting_confirmation')
        self.log("=== HOLD FOR CONFIRMATION: disks are staged and the source VM is STILL "
                 "RUNNING on ESXi. The switchover (stop the source, carry over what changed, "
                 "start the target) happens only when you confirm. Drain traffic / flip DNS "
                 "now, then commit. ===")
        try:
            broadcast_sse('vmware_migration', {
                'id': self.id, 'phase': self.phase, 'status': self.status,
                'progress': self.progress, 'vm_name': self.vm_name,
                'awaiting_confirmation': True, 'error': self.error,
                'disk_progress': self.disk_progress
            })
        except Exception:
            pass
        POLL = 2
        cap = getattr(self, '_confirmation_timeout', 86400)
        waited = 0
        while not self._cutover_confirmed:
            if self._cutover_cancelled:
                raise V2PCutoverCancelled(
                    "Cancelled by operator at the cutover gate — source VM left running.")
            if self.status in ('failed', 'cancelled'):
                raise V2PCutoverCancelled(
                    "Migration aborted while awaiting cutover confirmation.")
            time.sleep(POLL)
            waited += POLL
            if cap and cap > 0 and waited >= cap:
                raise V2PCutoverCancelled(
                    f"No cutover confirmation within {cap}s — aborting to avoid an "
                    f"unattended switchover. Source VM is untouched (still running).")
        # The source ran throughout the hold, so real downtime only begins now — reset the
        # clock so the (possibly long) confirmation wait isn't billed as downtime.
        self.downtime_start = datetime.now()
        self.log("=== Operator confirmed — proceeding with the switchover now. ===")

    def to_dict(self):
        # MK Nov 2026 - the preparation and the two-stage boot as the UI shows them, never the account
        gp = getattr(self, '_guest_prep', None) or {}
        ts = getattr(self, '_two_stage', None) or {}
        return {
            'id': self.id, 'vmware_id': self.vmware_id, 'vm_id': self.vm_id,
            'vm_name': self.vm_name, 'target_cluster': self.target_cluster,
            'target_node': self.target_node, 'target_storage': self.target_storage,
            'proxmox_vmid': self.proxmox_vmid, 'phase': self.phase, 'status': self.status,
            'progress': self.progress, 'error': self.error,
            # #562 — surface the confirmation gate so the UI can show a "commit switchover"
            # button exactly when the migration is parked waiting on the operator.
            'wait_for_confirmation': getattr(self, 'wait_for_confirmation', False),
            'awaiting_confirmation': self.phase == 'awaiting_confirmation',
            'started_at': self.started_at.isoformat(),
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'disk_progress': self.disk_progress, 'phase_times': self.phase_times,
            'total_downtime_seconds': self.total_downtime_seconds,
            'warnings': list(getattr(self, 'warnings', None) or []),
            'log': self.log_lines[-20:],  # Last 20 log lines
            'guest_prep': {'on': bool(gp.get('on')), 'state': str(gp.get('state') or 'off'),
                           'os': str(gp.get('os') or ''), 'drivers': str(gp.get('drivers') or ''),
                           'why': str(gp.get('why') or ''),
                           'source_disks_used': bool(getattr(self, '_source_disks_used', False))},
            'two_stage': {'on': bool(ts.get('on')), 'state': str(ts.get('state') or 'off'),
                          'boot_disk': ts.get('boot_disk'), 'why': str(ts.get('why') or '')},
            'windows_prep': _winprep_view(self),
            'config': {
                'network_bridge': self.network_bridge,
                'start_after': self.start_after,
                'remove_source': self.remove_source,
                'esxi_host': self.esxi_host,
                'esxi_datastore': self.esxi_datastore,
                # the phases a run goes through depend on it (Live Mirror has no pre-sync)
                'transfer_mode': self.transfer_mode,
                'verify': getattr(self, 'verify_mode', 'sample'),
                'guest_prep': bool(getattr(self, 'guest_prep', False)),
                'two_stage_boot': bool(ts.get('on')) or ts.get('state') in ('switched', 'kept_sata',
                                                                            'first_boot_staged'),
            },
        }


def _node_hkc():
    """StrictHostKeyChecking for the ssh/sshfs the PVE node runs against the ESXi host.

    NS Oct 2026 (#1112) - same rule as the XHM path: strict host keys travel with these
    commands. They check against the node's own known_hosts, which a strict setup seeds
    the way it seeds ours."""
    from pegaprox.utils.ssh_security import strict_host_keys_enabled
    return 'yes' if strict_host_keys_enabled() else 'accept-new'


# what the tool probe of the planning step prints for a tool the node does not have
_TOOL_MISSING = 'V2P_TOOL_MISSING'


def _first_lines(text, limit=300):
    """The text of a node's answer on one line, for a log line."""
    return ' '.join(str(text or '').split())[:limit]


def _node_cannot_reach(pve_mgr, node, host, port, wait=5):
    """Why `node` cannot open a TCP connection to host:port, '' when it can, None when
    the probe gave no answer (it did not run, or a node exec without output).

    bash's /dev/tcp under coreutils' timeout, both on every PVE node. A filtered port
    waits for the timeout (124), a refused or unknown one fails at once with bash's
    reason. Host and port are arguments of the inner bash, never part of its script:
    that one parses its string again (an IPv6 zone id may hold any character)."""
    from pegaprox.utils.ssh import bare_host
    from pegaprox.utils.sanitization import validate_host_address
    addr = bare_host(host)
    if not validate_host_address(addr):
        return None
    rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"timeout {int(wait)} bash -c '</dev/tcp/\"$1\"/\"$2\"' _ {shlex.quote(addr)} {int(port)} 2>&1; "
        f"echo V2P_TCP_RC=$?", timeout=int(wait) + 10)
    lines = str(out or '').strip().splitlines()
    m = re.fullmatch(r'V2P_TCP_RC=(\d+)', lines[-1].strip()) if lines else None
    if not m:
        return None
    code = int(m.group(1))
    if code == 0:
        return ''
    if code == 124:
        return f'no answer within {int(wait)}s'
    return _first_lines(' '.join(lines[:-1])) or f'exit code {code}'


# ssh options for an ESXi that still needs the old algorithms, for the ssh_command of sshfs:
# the commas escaped for FUSE's option parser, which would split them off as options of its own
SSHFS_LEGACY_SSH = (
    " -o HostKeyAlgorithms=+ssh-rsa\\,ssh-ed25519\\,ecdsa-sha2-nistp256"
    " -o KexAlgorithms=+diffie-hellman-group14-sha1\\,diffie-hellman-group14-sha256"
    " -o PreferredAuthentications=keyboard-interactive\\,password"
    " -o Compression=no"
    " -o Ciphers=aes128-gcm@openssh.com\\,aes128-ctr\\,aes256-ctr"
    " -o TCPKeepAlive=yes -o IPQoS=throughput"
)


def _sshfs_mount_cmd(mnt_path, opts, source, ssh_opts=''):
    """The node's command for one SSHFS mount attempt (#1224). Run it with the ESXi
    password as stdin_data: sshfs reads it from there, it is on no command line.

    sshfs 3 sends the stderr of the ssh it starts to /dev/null and says no more than
    'read: Connection reset by peer'. ssh -E puts ssh's own messages in a file, printed
    to stderr when the mount fails and removed either way. Not sshfs_debug: that hands
    ssh the command's stderr, and an ssh that stays for the mount keeps the call open.

    ssh_opts: options for that ssh (SSHFS_LEGACY_SSH), inside the one quoted ssh_command.
    MK Nov 2026 - they sat unquoted in opts with a second ssh_command after them: the node's
    shell split them into options of sshfs, FUSE refused the algorithm names, and the one
    attempt meant for an older ESXi never ran with them.

    MK Jan 2027 - what lies on the datastore is up to the ESXi host and root opens it here:
    the mount counts only once no symbolic link below it is followed (mount_without_links_cmd)."""
    return (
        f"mkdir -p {mnt_path} && _log=$(mktemp /tmp/v2p-sshfs-XXXXXXXXXX) && {{ "
        f"sshfs -o password_stdin,{opts} "
        f"-o \"ssh_command=ssh -E $_log{ssh_opts}\" {source} {mnt_path} && "
        f"{_ssh.mount_without_links_cmd(mnt_path)}; "
        f"_rc=$?; [ $_rc -eq 0 ] || cat \"$_log\" >&2; rm -f \"$_log\"; exit $_rc; }}"
    )


# what a disk file name from the ESXi listing may not hold. Every shell command on the node
# or on ESXi quotes it; these characters are refused on top of that, and a comma where the
# name becomes part of a QEMU -drive spec (a comma starts the next option there)
_DISK_NAME_REFUSED = re.compile(r'[\x00-\x1f\x7f-\x9f"\'`$\\/]')
# and what breaks or reorders the line the name is shown on (task log, refusal): line and
# paragraph separators, format characters such as a bidi override or a zero width space.
# Other spaces are fine.
_DISK_NAME_REFUSED_KINDS = frozenset(('Cc', 'Cf', 'Cs', 'Zl', 'Zp'))


def disk_name_problem(name, drive_spec=False):
    """What in the disk file `name` keeps the migration from using it, or None. Spaces,
    umlauts, parentheses, '#', '&' and '+' are fine."""
    if not isinstance(name, str) or not name.strip():
        return 'nothing'
    m = _DISK_NAME_REFUSED.search(name)
    ch = m.group(0) if m else next(
        (c for c in name if unicodedata.category(c) in _DISK_NAME_REFUSED_KINDS), None)
    if ch:
        return ('a control character or line break' if ch.isspace() or not ch.isprintable()
                else f'the character {ch!r}')
    if drive_spec and ',' in name:
        return 'a comma, which the Live Mirror cannot hand to QEMU'
    return None


def _node_secret_file(pve_mgr, task, name, secret):
    """Write `secret` to a new root-only file in /run on the target node and return its
    path, None when that failed.

    The secret goes over the command's stdin: a command line is readable by every local
    account on the node while it runs, and on this host when the call falls back to the
    ssh binary. The file is registered on the task, so the end of the run removes it
    wherever it stopped; the caller removes it as soon as it is done (_drop_node_secret)."""
    path = f"/run/pegaprox-v2p-{task.id}-{name}"
    q = shlex.quote(path)
    held = getattr(task, '_node_secrets', None)
    if not isinstance(held, list):
        held = task._node_secrets = []
    # registered before the write: a write cut off halfway leaves part of the secret
    held.append((pve_mgr, task.target_node, path))
    # cat exits 0 on whatever part of stdin arrived, none at all included: only a file of
    # the secret's full size counts, sshpass or curl would log in with less
    size = len(str(secret).encode('utf-8', 'surrogatepass'))
    rc, _, _ = _pve_node_exec(pve_mgr, task.target_node,
        f"umask 077; rm -f {q} && cat > {q} && [ \"$(wc -c < {q})\" -eq {size} ]",
        timeout=15, stdin_data=secret)
    return path if rc == 0 else None


def _drop_node_secret(pve_mgr, task, path):
    """Removes a file of _node_secret_file. MK Dec 2026 - it leaves the task's list only once
    the rm went through: a node that did not answer here kept the file, and the end of the
    run no longer knew of it. Never raises, the callers run it in their finally."""
    if not path:
        return
    try:
        rc, _, _ = _pve_node_exec(pve_mgr, task.target_node, f"rm -f {shlex.quote(path)}", timeout=10)
    except Exception:
        rc = None
    if rc != 0:
        task.log(f"  The secret file {path} on {task.target_node} could not be removed yet, the end of the run "
                 f"tries again")
        return
    held = getattr(task, '_node_secrets', None)
    if isinstance(held, list):
        held[:] = [h for h in held if h[2] != path]


def _curl_login_config(user, password):
    """A curl config file (-K) holding the ESXi login, so the password is on neither the
    shell's nor curl's command line. In curl's quoted form a space is just a space."""
    v = f"{user}:{password}"
    for ch, esc in (('\\', '\\\\'), ('"', '\\"'), ('\n', '\\n'), ('\r', '\\r'), ('\t', '\\t')):
        v = v.replace(ch, esc)
    return f'user = "{v}"\n'


# what sshfs and ssh print around a failed mount that never names its cause
_SSHFS_NOISE = ('read: Connection reset by peer', 'Warning: Permanently added')


def _mount_said(err, out):
    """What a failed mount attempt said, on one line, without the _SSHFS_NOISE lines
    (unless that is all it said)."""
    lines = [ln.strip() for ln in str(err or out or '').splitlines() if ln.strip()]
    return _first_lines(' '.join([ln for ln in lines if not ln.startswith(_SSHFS_NOISE)] or lines))


# what mktemp in _write_node_script prints, and nothing else
_NODE_SCRIPT_RE = re.compile(r'/tmp/v2p-[a-z0-9-]+-[A-Za-z0-9]{10}')


def _drop_node_files(pve_mgr, node, quoted):
    """rm -f of node files (already shell-quoted, space separated); a node that does not
    answer is logged, never raised: the callers are on their way out"""
    if not str(quoted or '').strip():
        return
    try:
        rc, _, err = _pve_node_exec(pve_mgr, node, f"rm -f {quoted}", timeout=10)
        if rc != 0:
            logging.warning(f"[V2P] could not remove {quoted} on {node}: {str(err or '')[:160]}")
    except Exception as e:
        logging.warning(f"[V2P] could not remove {quoted} on {node}: {e}")


def _write_node_script(pve_mgr, node, body, tag, timeout=15):
    """Write `body` to a new root-only file on the node and return its path, or None.

    NS Oct 2026 (#1123) - the helper scripts went to fixed names in /tmp (the VMID, or the
    task id the mount next to them gives away) and ran in a later call. A local account
    that created the name first got its own file run as root; with protected_regular the
    root write fails and the run still went ahead. mktemp makes a new 0600 file nobody else
    can swap in sticky /tmp, and nothing runs when the write did not happen. The body
    travels inline on the write call's command line, so it never holds a secret: the
    scripts read the ESXi password from a file of _node_secret_file.
    """
    tag = re.sub(r'[^a-z0-9-]', '', str(tag).lower()) or 'script'
    if not body.endswith('\n'):
        body += '\n'
    rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"umask 077; f=$(mktemp /tmp/v2p-{tag}-XXXXXXXXXX) && "
        f"cat > \"$f\" << 'V2P_NODE_SCRIPT' && echo \"$f\"\n{body}V2P_NODE_SCRIPT\n",
        timeout=timeout)
    path = (str(out or '').strip().splitlines() or [''])[-1].strip()
    return path if rc == 0 and _NODE_SCRIPT_RE.fullmatch(path) else None


def _package_installs_allowed(task):
    """allow_package_install of the run, true unless it was turned off (#1252)."""
    cfg = getattr(task, 'config', None)
    v = cfg.get('allow_package_install', True) if isinstance(cfg, dict) else True
    if isinstance(v, str):
        return v.strip().lower() not in ('false', '0', 'off', 'no')
    return v is None or bool(v)


def _ensure_node_packages(pve_mgr, task, feature, install=True, trust_apt=False, timeout=240, prefix=''):
    """(ok, missing) for the packages of one v2p_packages feature on the target node.

    MK Nov 2026 (#1252) - every apt-get of a migration goes through here: one call checks,
    installs what is missing when the run may (and the caller wants it installed) and
    checks again. ok is False for a package that is still missing; trust_apt counts an
    apt-get that went through as enough, where the old caller did."""
    from pegaprox.core import v2p_packages as pk
    names = pk.packages_of(feature)
    allowed = install and _package_installs_allowed(task)
    node = task.target_node
    rc, out, _err = _pve_node_exec(pve_mgr, node, pk.ensure_script(feature, install=allowed),
                                   timeout=timeout if allowed else 20)
    verdict, named, said = pk.parse_ensure(rc, out, names)
    if verdict == 'INSTALLED':
        task.log(f"{prefix}Installed {' '.join(named)} on {node} (one-time), for "
                 f"{pk.NODE_PACKAGES[feature]['purpose']}")
    elif verdict in ('FAILED', 'UNVERIFIED'):
        task.log(f"{prefix}apt-get could not install {' '.join(named)} on {node}: {said[-600:] or 'no output'}")
    elif verdict == 'MISSING' and install and not allowed:
        # MK Nov 2026 - only what the node said is missing: a check that got no answer said
        # "is not installed" here, the node had not said so
        noted = getattr(task, '_packages_not_installed', None)
        if not isinstance(noted, set):
            noted = task._packages_not_installed = set()
        if feature not in noted:
            noted.add(feature)
            task.log(f"{prefix}{' '.join(named)} is not installed on {node} and installing packages "
                     f"is turned off for this migration ({pk.NODE_PACKAGES[feature]['purpose']})")
    elif verdict == 'UNKNOWN':
        # MK Nov 2026 - the node's own words go with it: "no output within 240s" says that
        # apt-get may still be at work there, which "exit code 124" alone does not
        why = ' '.join(x for x in (said, ' '.join(str(_err or '').split())[-300:]) if x)
        task.log(f"{prefix}Could not check {' '.join(names)} on {node}: {why or f'exit code {rc}'}")
    ok = verdict in ('PRESENT', 'INSTALLED') or (trust_apt and verdict == 'UNVERIFIED')
    return ok, ([] if ok else named)


def _ocfs2_fill_refusal(pve_mgr, task, disks):
    """Why the run's disks may not land on their target storages, None when they may: an
    OCFS2 datastore they would take past its fill limit (ocfs2_fill.refusal, which never
    raises and refuses a level it cannot read). The sizes are those the plan counts."""
    from pegaprox.core import ocfs2_fill
    adds = {}
    for i, d in enumerate(disks or []):
        storage = task.disk_target(i)
        if storage is None:
            continue
        try:
            size = max(0, int((d or {}).get('capacity_bytes') or 0))
        except (TypeError, ValueError, AttributeError):
            size = 0
        adds[storage] = adds.get(storage, 0) + size
    if not adds:
        return None
    return ocfs2_fill.refusal(pve_mgr, task.target_cluster, sorted(adds), 'import', adds)


def _node_packages_refusal(pve_mgr, task):
    """Why a run that may not install packages cannot go on, None when it can. Asked once
    in the planning step, before the first apt-get would run and before ESXi or Proxmox
    is touched. A probe that gives no answer stops the run too: unknown is not "present"."""
    if _package_installs_allowed(task):
        return None
    from pegaprox.core import v2p_packages as pk
    node = task.target_node
    virtio = bool(getattr(task, 'install_virtio_drivers', False))
    boot_type = ''
    if virtio and task.transfer_mode != 'sshfs_boot':
        boot_type = _pve_storage_type(pve_mgr, node, task.disk_target(0))
    plan = pk.package_plan(task.transfer_mode, virtio, boot_type,
                           guest_prep=bool(getattr(task, 'guest_prep', False)))
    rep = pk.package_report(_pve_node_exec, pve_mgr, node, plan, allow_install=False)
    if not rep['checked']:
        return (f"Cannot check the packages on target node {node} ({rep['error']}), and this migration "
                f"may not install any. Nothing was changed on ESXi or Proxmox; start it again once "
                f"the node answers, or allow package installs.")
    if rep['missing_needed']:
        return pk.missing_message(node, [(it['package'], it['feature']) for it in rep['items']
                                         if it['needed'] and not it['installed']])
    if rep['missing']:
        task.log(f"Not installed on {node}, and this migration installs nothing: {' '.join(rep['missing'])}. "
                 f"The copies take another way where they would use them.")
    else:
        task.log(f"Packages on {node}: everything this migration uses is installed")
    return None


def virtio_iso_candidates(iso_path, target_storage):
    """Where a virtio-win.iso is looked for on the target node, the caller's path first.
    Raises ValueError for a path that is no absolute path to an .iso file."""
    out = []
    if iso_path:
        from pegaprox.utils.sanitization import validate_node_iso_path
        if not validate_node_iso_path(iso_path):
            raise ValueError('the virtio-win ISO path is not an absolute path to an .iso file')
        out.append(iso_path)
    return out + ["/var/lib/vz/template/iso/virtio-win.iso",
                  f"/mnt/pve/{target_storage}/template/iso/virtio-win.iso",
                  "/var/lib/pegaprox/virtio-win.iso"]


def _find_virtio_iso(pve_mgr, task):
    """(path, searched) of the virtio-win.iso on the target node, path None when there is
    none. The driver injection, the Windows preparation and the two-stage boot ask here."""
    searched = virtio_iso_candidates(getattr(task, 'virtio_iso_path', '') or '', task.target_storage)
    for p in searched:
        rc, _, _ = _pve_node_exec(pve_mgr, task.target_node, f"test -f {shlex.quote(p)}", timeout=5)
        if rc == 0:
            return p, searched
    return None, searched


def _winprep_view(task):
    try:
        from pegaprox.core import v2p_winprep
        return v2p_winprep.view(task)
    except Exception:
        return {'windows': False, 'on': False, 'state': 'off', 'first_boot': None, 'why': ''}


def _source_off_for_cutover(vmware_mgr, pve_mgr, task):
    """MK Nov 2026 - True when the in-guest Windows preparation shut the source down: it
    replaces the power-off of the cutover. False when it is off or fell back to the offline
    preparation (the caller stops the VM as before). RuntimeError only when the guest is still
    not off after its go and a hard power-off."""
    gp = getattr(task, '_guest_prep', None)
    if not (isinstance(gp, dict) and gp.get('on')):
        return False
    from pegaprox.core import v2p_guestprep
    try:
        got = v2p_guestprep.go(vmware_mgr, pve_mgr, task)
    except Exception as e:
        # the caller stops the source as before; a guest that got its go is on its way down
        task.log(f"Windows preparation at the switchover: {type(e).__name__}: {str(e)[:200]}")
        return False
    if got == 'stuck':
        raise RuntimeError("The source VM did not power off after the Windows preparation")
    return got in ('off', 'forced')


def _guest_prep_stage1(vmware_mgr, pve_mgr, task):
    """Stage 1 of the in-guest Windows preparation while the source still serves (the snapshot
    modes before their hold, the pre-sync flow before its delta sync). Never raises: a guest
    it cannot prepare is prepared offline after the copy."""
    gp = getattr(task, '_guest_prep', None)
    if isinstance(gp, dict) and gp.get('on'):
        from pegaprox.core import v2p_guestprep
        try:
            v2p_guestprep.prepare(vmware_mgr, pve_mgr, task)
        except Exception as e:
            v2p_guestprep.fallback(task, f'{type(e).__name__}: {str(e)[:200]}', 'stage 1')


def _guest_prep_abort(task):
    try:
        from pegaprox.core import v2p_guestprep
        v2p_guestprep.abort_if_pending(vmware_managers.get(task.vmware_id), task)
    except Exception as e:
        logging.warning(f"[V2P:{task.id}] calling the Windows preparation off failed: {e}")


def _guest_prep_rollback(task):
    """A run that failed after the in-guest preparation released the guest: the source comes
    back on ESXi with the installer of its guest tools, its first boot task does the rest"""
    try:
        from pegaprox.core import v2p_guestprep
        v2p_guestprep.roll_back(vmware_managers.get(task.vmware_id), cluster_managers.get(task.target_cluster), task)
    except Exception as e:
        task.log(f"Bringing the source back after the Windows preparation failed: {e}")


def _two_stage_stage(pve_mgr, task):
    """v2p_twostage.stage() for the post-copy chains: True when its boot() takes the start"""
    from pegaprox.core import v2p_twostage
    try:
        return v2p_twostage.stage(pve_mgr, task)
    except Exception as e:
        _result_warning(task, f"Two-stage boot left out: {e}")
        return False


def _two_stage_boot(pve_mgr, task):
    """(outcome, why) of v2p_twostage.boot(): 'running' / 'stopped' once the first start ran,
    whatever came after it; the first start's own failure otherwise"""
    from pegaprox.core import v2p_twostage
    try:
        return v2p_twostage.boot(pve_mgr, task)
    except Exception as e:
        _result_warning(task, f"Two-stage boot stopped half way ({e}); check the boot disk of the VM")
        return ('running' if _pve_vm_status(pve_mgr, task.target_node, task.proxmox_vmid) == 'running'
                else 'stopped'), ''


def _after_injection(pve_mgr, task):
    try:
        from pegaprox.core import v2p_winprep
        v2p_winprep.after_injection(pve_mgr, task)
    except Exception as e:
        task.log(f"[Windows] checking the injection failed: {e}")


def _guest_log_after_start(pve_mgr, task):
    """After a start without the two-stage boot: what the first boot task of the offline
    preparation did, and the rest of the in-guest preparation's log"""
    try:
        from pegaprox.core import v2p_winprep
        v2p_winprep.first_boot_report(pve_mgr, task)
    except Exception as e:
        task.log(f"The guest's first boot could not be read through the agent: {e}")


def _run_v2p_migration(task):
    """Execute VMware -> Proxmox migration via SSHFS + qm importdisk.
    
    Validated approach based on Proxmox forum evidence:
    - SSHFS mount ESXi datastore -> both .vmdk descriptor + -flat.vmdk visible
    - qm importdisk needs the DESCRIPTOR .vmdk (NOT the -flat.vmdk!)
    - qm importdisk auto-detects source format via qemu-img and converts to target
    - Snapshot makes base .vmdk read-only, VM writes to delta -> safe pre-copy
    - No temp files needed: qm importdisk reads from SSHFS, writes to PVE storage
    
    Phase 1 (pre_sync): VM running on VMware
      1. SSHFS mount ESXi datastore
      2. Create VMware snapshot (base vmdk read-only, delta for new writes)
      3. qm importdisk <vmid> <sshfs>/<vm>.vmdk <storage>  (reads base only!)
      -> This copies 95-99% of the data while VM stays running
    
    Phase 2 (delta_sync): Brief downtime
      1. Stop VMware VM
      2. Delete snapshot (consolidates delta back into base)
      3. qm importdisk again (now reads complete consolidated disk)
      -> The disk is now fully consistent
    
    Phase 3 (cutover): Start on Proxmox, verify, cleanup
    """
    import time
    
    mnt_path = f"/tmp/v2p-{task.id}"
    
    try:
        vmware_mgr = vmware_managers.get(task.vmware_id)
        pve_mgr = cluster_managers.get(task.target_cluster)
        if not vmware_mgr:
            task.set_phase('failed', 'VMware server not found'); return
        if not pve_mgr:
            task.set_phase('failed', 'Proxmox cluster not found'); return
        if task._options_error:
            task.set_phase('failed', f'Invalid migration options: {task._options_error}'); return
        if task.verify_mode == 'full' and full_verify_refusal(task.transfer_mode):
            task.set_phase('failed', full_verify_refusal(task.transfer_mode)); return

        esxi_host = task.esxi_host or vmware_mgr.host
        esxi_addr = esxi_host   # unquoted, for the node's own probe of it
        esxi_user = task.esxi_user or 'root'
        esxi_pass = task.esxi_password
        # NS Feb 2026 - quote user/host for shell injection prevention
        esxi_user = shlex.quote(esxi_user)
        esxi_host = shlex.quote(esxi_host)
        
        if not esxi_pass:
            task.set_phase('failed', 'ESXi SSH password is required for SSHFS-based migration'); return
        
        # ================================================================
        # PHASE: PLANNING
        # ================================================================
        task.set_phase('planning')
        task.log(f"Planning migration of '{task.vm_name}' from {esxi_host}")

        # Verify SSH access to ESXi
        # MK Dec 2026 (#1414) - first, and once: a password ESXi refuses stops the run here,
        # before anything else is read or changed, and the run says what it was. A start tries
        # the password again (whoever started it may have fixed what refused it), nothing
        # after the refusal in this run does
        _ssh.forget_login_refusal(esxi_host, esxi_user, esxi_pass)
        # MK Dec 2026 - the login of the run, for a refusal after this probe (set_phase)
        task._esxi_login = (esxi_host, esxi_user)
        task.log(f"Testing SSH to {esxi_host}...")
        rc, out, err = _ssh_exec(esxi_host, esxi_user, esxi_pass, 'hostname', timeout=10)
        if rc != 0 and _ssh.login_refused(esxi_host, esxi_user, esxi_pass):
            task.login_refused = True
            task.set_phase('failed', esxi_password_refused(task.esxi_user or 'root', esxi_addr)); return
        if rc != 0:
            task.set_phase('failed', f'Cannot SSH to ESXi {esxi_host}: {err}'); return
        task.log(f"SSH OK: {out.strip()}")

        # Get VM disk layout from VMware REST API
        disk_info = vmware_mgr.get_vm_disks_for_export(task.vm_id)
        if 'error' in disk_info:
            task.set_phase('failed', f"Cannot get VM info: {disk_info.get('error')}"); return
        vm_data = disk_info['data']
        disks = vm_data.get('disks', [])
        
        # Get full VM hardware info (SCSI controller, NIC type, firmware, etc.)
        full_vm = vmware_mgr.get_vm(task.vm_id)
        if 'data' in full_vm:
            fv = full_vm['data']
            vm_data['hardware'] = fv.get('hardware', {})
            vm_data['controllers'] = fv.get('controllers', {})
            vm_data['nics'] = fv.get('nics', [])
            vm_data['guest_os'] = fv.get('guest_OS', vm_data.get('guest_os', ''))
        if not disks:
            task.set_phase('failed', 'No disks found on source VM'); return
        # MK Jan 2027 - this is a later read of the guest than the one the tenant quota counted
        # (_v2p_pin_size of the migrate routes): a disk that grew or came since ends the run here,
        # before anything is done on the node
        counted = task.config.get('counted_disk_bytes')
        if counted is not None:
            landing = 0
            for i, d in enumerate(disks):
                if task.disk_target(i) is None:
                    continue
                try:
                    landing += max(0, int((d or {}).get('capacity_bytes') or 0))
                except (TypeError, ValueError, OverflowError, AttributeError):
                    pass
            if landing > counted:
                task.set_phase('failed', f"The guest's disks changed on ESXi since the migration was checked: "
                                         f"{landing} bytes to copy, {counted} were counted"); return
        
        task.log(f"VM has {len(disks)} disk(s), {vm_data.get('total_disk_gb', 0):.1f} GB total")

        # MK: pre-flight check — which disk transfer tools are installed on the PVE node
        import shutil
        # MK 2026-06-04 (#520 ijaggi1974): old preflight ran `which qemu-img`
        # via non-interactive SSH and got false-negatives on PVE 9.x where
        # /usr/bin/qemu-img IS present (shipped by pve-qemu-kvm 11.x) but
        # the SSH shell's PATH didn't surface `which` correctly. Switched
        # to `command -v` (POSIX shell builtin, no PATH-resolution
        # dependency) plus an absolute-path fallback against the four
        # standard binary dirs. Either path success counts.
        _preflight = {}
        _probe_dirs = '/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin'
        # MK Nov 2026 (#1224) - a run started by hand offers the stored key again even where
        # a console tile saw it refused a minute ago: the operator may just have fixed that
        forget_key_refusal(pve_mgr, task.target_node)
        for _tool in ['qemu-img', 'qemu-nbd', 'sshfs', 'sshpass']:
            # Belt-and-suspenders probe: `command -v` (POSIX builtin, honours
            # PATH) wins fast, else walk the canonical bin/sbin dirs and
            # check for executable absolute paths. The `&& exit 0` pattern
            # avoids the bash-precedence trap where `A || B; exit 1` runs
            # `exit 1` unconditionally because `;` isn't a `||`-continuation.
            # MK Nov 2026 (#1224) - a missing tool says so on stdout; a non-zero
            # answer without that line never ran on the node (SSH, login).
            probe = (
                f"command -v {_tool} >/dev/null 2>&1 && exit 0; "
                f"for d in {_probe_dirs}; do "
                f"  [ -x \"$d/{_tool}\" ] && exit 0; "
                f"done; echo {_TOOL_MISSING}; exit 1"
            )
            rc_pf, out_pf, err_pf = _pve_node_exec(pve_mgr, task.target_node, probe, timeout=5)
            if rc_pf != 0 and _TOOL_MISSING not in str(out_pf or ''):
                _exec_err = _first_lines(err_pf or out_pf).rstrip('.') or f'exit code {rc_pf}'
                task.set_phase('failed',
                    f'Cannot run commands on target node {task.target_node} over SSH, so the '
                    f'tool check could not run: {_exec_err}. Check the SSH key or password '
                    f'stored for the cluster and that the node accepts it.')
                return
            _preflight[_tool] = rc_pf == 0
        avail = [t for t, ok in _preflight.items() if ok]
        missing = [t for t, ok in _preflight.items() if not ok]
        if avail:
            task.log(f"Tools available: {', '.join(avail)}")
        if missing:
            task.log(f"Tools missing: {', '.join(missing)} (install for more transfer methods)")
        if not _preflight.get('qemu-img'):
            # MK 2026-06-04 (#520): rewrote the error message. The old text
            # advised `apt install qemu-utils`, which on PVE 9.x conflicts
            # with `pve-qemu-kvm` and can break the Proxmox install. PVE
            # itself ships qemu-img via pve-qemu-kvm; absence here usually
            # means a broken/incomplete PVE install, not a missing apt pkg.
            task.set_phase('failed',
                'qemu-img not detected on target node. On PVE this binary is '
                'shipped by `pve-qemu-kvm`; if `/usr/bin/qemu-img` is missing '
                'the PVE install is incomplete — `apt install pve-qemu-kvm` '
                'reinstalls it. Do NOT run `apt install qemu-utils` on PVE 9.x: '
                'that package conflicts with pve-qemu-kvm and can break '
                'Proxmox.')
            return

        # MK Nov 2026 (#1224) - the SSHFS mount and the copies run on the node, so it is
        # the node's way to the ESXi host that has to work. The test above only proved ours.
        _reach_err = _node_cannot_reach(pve_mgr, task.target_node, esxi_addr, 22)
        if _reach_err:
            task.set_phase('failed',
                f'Target node {task.target_node} cannot reach {esxi_host} on port 22 '
                f'({_reach_err}). The SSHFS mount and the disk copies run on the node: allow '
                f'it in the ESXi firewall and on the network in between.')
            return
        if _reach_err is not None:
            task.log(f"Port 22 of {esxi_host} reachable from {task.target_node}")

        # Find VM directory on ESXi datastore
        datastore = task.esxi_datastore
        vm_dir = task.esxi_vm_dir or vm_data.get('name', '')

        # Extract datastore + vm dir from VMDK path if available
        # pyvmomi returns paths like "[datastore1] VM-Name/disk.vmdk"
        if not datastore and disks:
            vmdk_path = disks[0].get('vmdk_file', '')
            m = re.match(r'\[(.+?)\]\s+(.+)', vmdk_path)
            if m:
                datastore = m.group(1)
                rel = m.group(2)
                # VSAN uses UUID dirs, not VM name - grab actual dir from path
                if '/' in rel:
                    vm_dir = rel.split('/')[0]
                task.log(f"Datastore from VM config: {datastore}")

        # SSH find as fallback (won't work on VSAN or restricted shells)
        if not datastore:
            task.log("Auto-detecting datastore via SSH...")
            rc, out, err = _ssh_exec(esxi_host, esxi_user, esxi_pass,
                f"find /vmfs/volumes/ -maxdepth 3 -name {shlex.quote(vm_dir)} -type d 2>/dev/null | head -5",
                timeout=30)
            if rc == 0 and out.strip():
                found_path = out.strip().split('\n')[0]
                parts = found_path.split('/')
                if len(parts) >= 4:
                    datastore = parts[3]
                    task.log(f"Found VM on datastore: {datastore}")

        if not datastore:
            task.set_phase('failed', 'Could not determine ESXi datastore. Please specify it manually.'); return

        # NS 2026-06-05 (security audit C-2/M-2): datastore + vm_dir are now FINAL
        # (whether user-supplied or auto-detected from VM config / ESXi output).
        # From here on they get interpolated into root shell commands on the PVE
        # node, so they must be safe single names — no '/', no shell metachars.
        # Validate the chokepoint once; everything downstream is then safe.
        from pegaprox.utils.sanitization import validate_esxi_path_component
        if not validate_esxi_path_component(datastore):
            task.set_phase('failed', f'Unsafe ESXi datastore name: {datastore!r}'); return
        if vm_dir and not validate_esxi_path_component(vm_dir):
            task.set_phase('failed', f'Unsafe ESXi VM directory name: {vm_dir!r}'); return

        # Verify VM files exist and find descriptor .vmdk files
        vm_path = f"/vmfs/volumes/{datastore}/{vm_dir}"
        rc, out, err = _ssh_exec(esxi_host, esxi_user, esxi_pass,
            f"ls -la {shlex.quote(vm_path + '/')} | grep '.vmdk'", timeout=15)
        if rc != 0 or not out.strip():
            task.set_phase('failed', f'VM directory not found or empty: {vm_path}'); return
        
        task.log(f"VM files found at {vm_path}")
        
        # Find descriptor .vmdk files (NOT -flat, NOT -delta, NOT -ctk, NOT -000NNN)
        # Descriptor = small text file referencing the flat file.
        # NS Jun 2026 — list FULL paths one-per-line and split only on '/', never on
        # whitespace. VMware disk names routinely contain spaces ("VM Name - Win11.vmdk");
        # the old `ls -la | awk`-style split chopped that down to the last word ("Win11.vmdk")
        # so vmkfstools/qm got a path that doesn't exist ("DiskLib cannot find disk source").
        # The grep exclusions already isolate the descriptor from its -flat/-delta/-ctk/-snap
        # extents, so no separate size filter is needed.
        rc, out, err = _ssh_exec(esxi_host, esxi_user, esxi_pass,
            f"ls -1 {shlex.quote(vm_path + '/')}*.vmdk 2>/dev/null | grep -v flat | grep -v delta | grep -v ctk | grep -v '\\-0000'",
            timeout=15)
        descriptor_files = []
        for line in out.strip().split('\n'):
            p = line.strip()
            if p.endswith('.vmdk'):
                descriptor_files.append(p.rsplit('/', 1)[-1])  # basename, space-safe

        task.log(f"Found {len(descriptor_files)} descriptor file(s): {descriptor_files}")
        if not descriptor_files:
            task.set_phase('failed', f'No VMDK descriptor files found in {vm_path}'); return

        # MK Oct 2026 - disk i is the i-th disk of the VM (what the migration plan listed), not
        # the i-th file of the folder listing: ls puts app01_10.vmdk before app01_2.vmdk, and a
        # leftover vmdk in the folder is no disk of the VM. The folder paths below copy what is
        # lined up here; the clone path reads every disk from its own backing and needs none of it.
        # A disk on another datastore or in another folder is not in the listing, and one that
        # runs on a snapshot of the VM has its current state in delta files the folder copies
        # leave out: the guest came up without that disk or with an old state of it, and the run
        # said completed. Those modes refuse it here, before anything is touched; Auto only when
        # its clone fails and it would fall back to them.
        aligned, folder_gap = folder_copy_gap(disks, datastore, vm_dir, descriptor_files)
        if folder_gap is None:
            descriptor_files = aligned
        elif task.transfer_mode not in ('vmkfstools_clone', 'auto', 'snapshot_zero'):
            task.set_phase('failed', folder_copy_refusal(task.transfer_mode, folder_gap))
            return
        # the names ESXi listed go into root commands on the node and on ESXi from here on,
        # and the Live Mirror puts them into QEMU -drive specs. Only these three modes never
        # end there: Auto can fall back to it, and so can the pre-sync flow that a mode name
        # this code does not know runs.
        drive_spec = task.transfer_mode not in ('offline', 'snapshot_zero', 'vmkfstools_clone')
        for df in descriptor_files:
            why = disk_name_problem(df, drive_spec=drive_spec)
            if why:
                task.set_phase('failed',
                    f"The name of the disk file {df[:120]!r} in [{datastore}] {vm_dir} holds {why}, "
                    f"which the migration does not take. Rename the disk on ESXi and start the "
                    f"migration again. Nothing was copied, the source VM was not touched.")
                return

        # MK Nov 2026 - the Windows preset: the driver injection on, virtio-win.iso found on the
        # node or downloaded there, the two-stage boot decided. Before the package check below,
        # whose list it may change
        from pegaprox.core import v2p_winprep, v2p_guestprep
        _fv_plan = full_vm.get('data') if isinstance(full_vm, dict) and isinstance(full_vm.get('data'), dict) \
            else vm_data
        v2p_winprep.plan(pve_mgr, task, _fv_plan)

        # MK Nov 2026 (#1252) - a run that may not install packages stops here when the node
        # lacks one it needs: before the first apt-get below, and before ESXi or Proxmox changed
        _pkg_refusal = _node_packages_refusal(pve_mgr, task)
        if _pkg_refusal:
            task.set_phase('failed', _pkg_refusal); return

        # MK Nov 2026 - the optional in-guest preparation checks the guest before anything
        # changes (no package installed, no VMID taken, no VM created yet). A guest it cannot
        # prepare is prepared offline after the copy: never a failed run
        v2p_guestprep.probe(vmware_mgr, pve_mgr, task)

        # Verify sshfs on Proxmox node (auto-install + re-verify).
        # NS Apr 2026 — old check looked for the substring "sshfs" in apt-get output,
        # which matched even when install silently failed (lock held, mirror down).
        # New: check PRESENT/INSTALLED/FAILED sentinel from the post-install probe.
        task.log(f"Verifying sshfs on Proxmox node {task.target_node}...")
        # MK Nov 2026 - Live Clone and Snapshot-Iterative copy over HTTPS or ssh, the SSHFS mount
        # is only their last way out. A node without sshfs and without a repository to fetch it
        # from stopped them here, after minutes of apt. They look for it and go on without.
        from pegaprox.core.v2p_packages import SSHFS_OPTIONAL_MODES
        sshfs_optional = task.transfer_mode in SSHFS_OPTIONAL_MODES
        use_sshfs = True
        sshfs_ok, _ = _ensure_node_packages(pve_mgr, task, 'sshfs', install=not sshfs_optional)
        if sshfs_ok:
            task.log("sshfs OK")
        elif sshfs_optional:
            use_sshfs = False
            task.log(f"sshfs is not installed on {task.target_node}: the copies go over HTTPS or ssh, "
                     f"without the SSHFS fallback")
        elif not _package_installs_allowed(task):
            task.set_phase('failed',
                f'sshfs is not installed on {task.target_node} and this migration may not install it. '
                f'Run apt-get install sshfs on the node, or allow package installs.')
            return
        else:
            # MK Nov 2026 - "the log above has the apt-get output" was wrong where apt-get gave
            # no answer in time (a node without network): the log line above says which it was
            task.set_phase('failed',
                f'sshfs is not installed on {task.target_node} and could not be installed there (the line '
                f'above says why). Run apt-get install sshfs on the node, then start the migration again; '
                f'no VM was created on Proxmox VE.')
            return

        # Also ensure sshpass is available (needed for SCP fallback). Best-effort.
        _ensure_node_packages(pve_mgr, task, 'sshpass', timeout=120)
        
        # MK Dec 2026 - the disks onto an OCFS2 datastore against its fill limit, here before the
        # first allocation: a request without nic_map / disk_map never had a plan checked, and a
        # dry run a while ago says nothing of the level now
        _fill = _ocfs2_fill_refusal(pve_mgr, task, disks)
        if _fill:
            task.set_phase('failed', f'{_fill} Nothing was changed on ESXi or Proxmox.'); return

        # MK Nov 2026 (#1339) - the VMID the caller chose, asked of Proxmox VE once more (minutes
        # went by since the request), or the next free one inside their tenant range; a chosen
        # id that got taken fails here, no other one is picked in its place
        from pegaprox.core import target_vmid as _tvmid
        task.proxmox_vmid, _vmid_err = _tvmid.allocate(pve_mgr, task)
        if not task.proxmox_vmid:
            task.set_phase('failed', _vmid_err or 'Cannot allocate Proxmox VMID'); return
        task.log(f"Allocated Proxmox VMID: {task.proxmox_vmid}")
        
        # Create Proxmox VM shell FIRST (qm importdisk requires existing VM)
        guest_os = vm_data.get('guest_os', '').lower()
        hw = vm_data.get('hardware', {})
        
        # Firmware: user override or auto-detect from VMware
        # MK May 2026 (#411): hoist `firmware` out of the auto-detect branch so
        # the subsequent task.log line referencing it doesn't blow up with
        # UnboundLocalError when the user explicitly picked OVMF/SeaBIOS in
        # the wizard (bios_override != 'auto' path). Reported by @crcro.
        firmware = hw.get('firmware', 'bios')
        bios_override = getattr(task, 'bios_override', 'auto') or 'auto'
        if bios_override != 'auto':
            bios = bios_override
            machine = 'q35' if bios == 'ovmf' else 'pc'
        elif firmware == 'efi':
            bios = 'ovmf'; machine = 'q35'
        else:
            bios = 'seabios'; machine = 'pc'
        # MK Nov 2026 - the dry run warns about a firmware the source does not boot with. An API
        # call can start without one, so the run says it as well
        _fv = full_vm.get('data') if isinstance(full_vm, dict) else None
        _fw_warn = firmware_mismatch(_fv if isinstance(_fv, dict) else {'hardware': hw}, bios_override)
        if _fw_warn:
            _result_warning(task, _fw_warn)
        # persist for later stages (offline copy path post-processing)
        task._detected_bios = bios
        task._detected_machine = machine

        # OS type: prefer guestId mapping, fallback to string matching
        from pegaprox.core.xhm import _ESXI_TO_PVE_OSTYPE
        ostype_override = getattr(task, 'ostype', '') or getattr(task, 'ostype_override', '') or ''
        if ostype_override and ostype_override != 'auto':
            ostype = ostype_override
        else:
            guest_id = vm_data.get('guest_id', '')
            ostype = _ESXI_TO_PVE_OSTYPE.get(guest_id, '')
            if not ostype:
                # fallback to string matching on guest_os name
                if 'windows' in guest_os:
                    ostype = 'win11' if any(x in guest_os for x in ['11', '2022', '2025']) else 'win10'
                else:
                    ostype = 'l26'
        
        # SCSI controller: user override or match VMware
        if task.scsihw_override and task.scsihw_override not in ('', 'auto'):
            scsihw = task.scsihw_override
        else:
            scsihw = hw.get('scsi_controller_pve', 'virtio-scsi-single')
        if task.disk_bus == 'scsi' and scsihw not in ('pvscsi', 'lsi', 'lsi53c810', 'megasas', 'virtio-scsi-pci', 'virtio-scsi-single'):
            scsihw = 'virtio-scsi-single'
        # MK Nov 2026 - the Windows preset: where the VirtIO drivers will be there before the
        # first boot (two-stage boot, in-guest preparation), a controller on auto is
        # virtio-scsi-single. keep_source_controller() puts the source's back when they are not.
        _ts_on = bool((getattr(task, '_two_stage', None) or {}).get('on'))
        _virtio_hw = v2p_winprep.wants_virtio_hardware(task)
        if _virtio_hw and task.scsihw_override in ('', 'auto', None) and scsihw != 'virtio-scsi-single':
            scsihw = 'virtio-scsi-single'
            task._scsihw_switched = True

        # Disk bus: honor the user's wizard pick, else match VMware.
        # MK #597 — 'virtio' was missing from this allowlist, so an explicit virtio
        # choice silently fell back to the detected bus (scsi). virtio0 attaches +
        # boots fine via the generic --{disk_bus} path below.
        detected_bus = hw.get('disk_bus', 'scsi')
        disk_bus = task.disk_bus if task.disk_bus in ('scsi', 'sata', 'ide', 'virtio') else detected_bus
        if _ts_on and task.disk_bus not in ('scsi', 'sata', 'ide', 'virtio'):
            disk_bus = task._two_stage['final_bus']
            task._bus_switched = disk_bus != detected_bus
        # every attach of a final disk reads these for its drive options (#1270)
        task._attach_bus, task._attach_scsihw = disk_bus, scsihw
        if getattr(task, 'disk_ssd', False) is True and disk_bus == 'virtio':
            task.log("SSD emulation left out: VirtIO Block has no SSD option")
        
        # Network: match VMware (vmxnet3, E1000, E1000e)
        detected_nic = hw.get('nic_type_pve', 'e1000')
        if not valid_nic_model(detected_nic):
            detected_nic = 'e1000'
        _valid_nic = ('e1000', 'e1000e', 'virtio', 'vmxnet3')
        nic_explicit = task.net_driver in _valid_nic   # user picked a specific model, not 'auto'
        net_driver = task.net_driver if nic_explicit else detected_nic
        if _virtio_hw and not nic_explicit:
            # NetKVM comes with the drivers, the vmxnet3 driver leaves with the ESXi guest tools;
            # after_injection() puts the source's model back when the drivers did not come
            net_driver, nic_explicit = 'virtio', True
            task._nics_switched = True
        task._net_model = net_driver
        
        # PVE requires DNS-valid names - ESXi allows spaces/special chars (#129)
        raw_name = vm_data.get('name', f'v2p-{task.proxmox_vmid}')
        pve_name = re.sub(r'[^a-zA-Z0-9\-]', '-', raw_name)
        pve_name = re.sub(r'-{2,}', '-', pve_name).strip('-')[:63]
        if not pve_name or not pve_name[0].isalpha():
            pve_name = f'vm-{pve_name}'[:63]

        # MK: Apr 2026 — fully configurable VM creation (#222)
        cpu_type = getattr(task, 'cpu_type', 'host') or 'host'
        # NS Apr 2026 — default to 'std' VGA after V2P. ESXi VMs report vmware-svga,
        # but the Windows VMware Tools display driver doesn't survive the cross-hypervisor
        # jump and renders the post-boot framebuffer garbled. Standard VGA is universally
        # supported by every guest (Windows builds in vgaSave.sys / *VESA*).
        vga_type = getattr(task, 'vga', '') or 'std'
        task_sockets = getattr(task, 'sockets', 0) or 0
        task_cores = getattr(task, 'cores_per_socket', 0) or 0
        # prefer user values, fallback to ESXi detection
        cpu_data = vm_data.get('cpu', {})
        actual_sockets = task_sockets if task_sockets else cpu_data.get('sockets', 1)
        actual_cores = task_cores if task_cores else cpu_data.get('cores_per_socket', vm_data.get('cpu_count', 1))

        pve_config = {
            'vmid': task.proxmox_vmid,
            'name': pve_name,
            'memory': getattr(task, 'memory', 0) or vm_data.get('memory_mb', 2048),
            'cores': actual_cores,
            'sockets': actual_sockets,
            'ostype': ostype, 'bios': bios, 'machine': machine,
            'scsihw': scsihw,
            'cpu': cpu_type,
            'boot': f'order={disk_bus}0;net0',
            'vga': vga_type,
        }
        # optional fields — only set if user configured them
        if getattr(task, 'numa', False):
            pve_config['numa'] = 1
        if getattr(task, 'agent', True):
            pve_config['agent'] = 'enabled=1'
        balloon = getattr(task, 'balloon', 0) or 0
        if balloon:
            pve_config['balloon'] = balloon
        hotplug = getattr(task, 'hotplug', '')
        if hotplug:
            pve_config['hotplug'] = hotplug
        if getattr(task, 'onboot', False):
            pve_config['onboot'] = 1
        if getattr(task, 'protection', False):
            pve_config['protection'] = 1
        tags = getattr(task, 'tags', '') or ''
        if tags:
            pve_config['tags'] = tags
        description = getattr(task, 'description', '') or vm_data.get('notes', '')
        if description:
            pve_config['description'] = description

        # NS: create all selected NICs (not just primary), optionally preserve MACs
        selected_nics = getattr(task, 'selected_nics', None) or vm_data.get('nics', [])
        preserve_mac = getattr(task, 'preserve_mac', False)
        # the first boot of a Windows guest carries each NIC's static IPv4 over by these MACs
        task._source_nics = [n for n in (selected_nics if isinstance(selected_nics, list) else [selected_nics])]
        if selected_nics:
            for idx, nic in enumerate(selected_nics if isinstance(selected_nics, list) else [selected_nics]):
                # bridge and tag per NIC from the nic_map, the job's
                # network_bridge / net_vlan_tag otherwise. A skipped NIC gets no netN.
                nic_to = task.nic_target(idx)
                if nic_to is None:
                    task.log(f"NIC {idx + 1} skipped, net{idx} is not created")
                    continue
                bridge, tag = nic_to
                # MK 2026-06-09 (#536 narukeh): an explicit Network Model pick (e.g. VirtIO)
                # must win on every NIC. pve_model is the source-detected per-NIC type
                # (vmxnet3/e1000) — only let it stand in for the 'auto/match-source' case,
                # otherwise the selected model was silently overridden by the ESXi type.
                if nic_explicit:
                    model = net_driver
                else:
                    model = nic.get('pve_model', net_driver) if isinstance(nic, dict) else net_driver
                    # the route checks a caller's list; what ESXi reported is held to the same
                    # rule, a model is the first word of the net line
                    if not valid_nic_model(model):
                        model = net_driver
                nic_str = f'{model},bridge={bridge}'
                if preserve_mac and isinstance(nic, dict) and nic.get('mac_address'):
                    if valid_unicast_mac(nic['mac_address']):
                        nic_str += f',macaddr={nic["mac_address"]}'
                    else:
                        task.log(f"NIC {idx + 1}: {str(nic['mac_address'])[:40]!r} is no unicast MAC, "
                                 f"Proxmox picks one for net{idx}")
                if tag:  # #598 - validated int 1-4094
                    nic_str += f',tag={tag}'
                pve_config[f'net{idx}'] = nic_str
        else:
            nic_to = task.nic_target(0)
            if nic_to is not None:
                net0 = f'{net_driver},bridge={nic_to[0]}'
                if nic_to[1]:  # #598
                    net0 += f',tag={nic_to[1]}'
                pve_config['net0'] = net0
        if task.nic_map is not None and 'net0' not in pve_config:
            # the boot order may only name devices the VM has
            nets = sorted((k for k in pve_config if re.fullmatch(r'net\d+', k)), key=lambda k: int(k[3:]))
            pve_config['boot'] = f'order={disk_bus}0;{nets[0]}' if nets else f'order={disk_bus}0'
        if bios == 'ovmf':
            # NS Apr 2026 (offline-transfer bug): DON'T allocate efidisk0 here.
            # On file-based storage (NFS/dir), `efidisk0: storage:1` allocates vm-XXX-disk-0.qcow2.
            # Then `qm importdisk --format raw` allocates vm-XXX-disk-0.raw — same basename.
            # Proxmox's volume resolver then attaches the 50G raw as efidisk0 and
            # the 1G qcow2 becomes 'Unused Disk 0' → VM has no bootable system disk.
            # Fix: create the system disk first (importdisk takes disk-0), add EFI disk
            # afterwards via qm set (gets disk-1 with unique base name).
            sb = getattr(task, 'secure_boot', None)
            if sb is None:
                sb = hw.get('secure_boot', False)
            # NS Apr 2026 — Windows guests need Microsoft KEK enrolled in NVRAM, otherwise
            # OVMF can't validate bootmgfw.efi (signed by MS) and the VM PXE-loops post-V2P.
            # Force pre-enrolled-keys=1 for any Windows ostype (covers win10/win11/win-server).
            # The pre-enrolled template also ships sane default Boot####/BootOrder entries.
            is_windows = str(ostype or '').lower().startswith('win')
            pre_keys = '1' if (sb or is_windows) else '0'
            task._pending_efidisk = {
                'efitype': '4m',
                'pre_enrolled_keys': pre_keys,
            }
        # TPM: auto-detect or user override
        tpm = getattr(task, 'tpm_enabled', None)
        if tpm is None:
            tpm = hw.get('has_tpm', False)
        if tpm:
            tpm_ver = getattr(task, 'tpm_version', 'v2.0') or 'v2.0'
            pve_config['tpmstate0'] = f'{task.target_storage}:1,version={tpm_ver}'
        
        if pve_name != raw_name:
            task.log(f"VM name sanitized: '{str(raw_name)[:200]}' -> '{pve_name}' (PVE requires DNS-valid names)")
        # Log detected VMware hardware
        task.log(f"VMware hardware: firmware={firmware}, scsi={hw.get('scsi_controller', '?')}, "
                 f"nic={hw.get('nic_type', '?')}, bus={detected_bus}")
        task.log(f"Proxmox config: bios={bios}, machine={machine}, scsihw={scsihw}, "
                 f"disk={disk_bus}, net={net_driver}")
        
        task.log(f"Creating VM {task.proxmox_vmid}: {pve_config['name']}, "
                 f"{pve_config['memory']}MB RAM, {pve_config['cores']} cores, "
                 f"{ostype}, disk={disk_bus}, net={net_driver}")
        
        try:
            # NS May 2026 (#222): manager default api_timeout is 10s, but VM
            # creation on shared LVM / cluster-aware storage routinely needs
            # 30-60s for the lock + config-replicate roundtrip. Bump explicitly.
            cr = pve_mgr._api_post(
                f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}/qemu",
                data=pve_config, timeout=120)
            if cr.status_code not in (200, 201):
                task.set_phase('failed', f'VM creation failed: {cr.text[:300]}'); return
            pve_task_id = cr.json().get('data', '')
        except Exception as e:
            task.set_phase('failed', f'VM creation error: {e}'); return
        
        for _ in range(60):
            time.sleep(2)
            try:
                sr = pve_mgr._api_get(
                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}/tasks/{pve_task_id}/status")
                if sr.status_code == 200 and sr.json().get('data', {}).get('status') == 'stopped':
                    es = sr.json()['data'].get('exitstatus', '')
                    if es == 'OK':
                        task.log("VM shell created")
                        # MK Nov 2026 - this run made it: _drop_empty_target may take it away again
                        task._made_target = True
                        break
                    else: task.set_phase('failed', f'VM creation failed: {es}'); return
            except: pass
        
        for i, df in enumerate(descriptor_files):
            if task.disk_target(i) is None:
                task.log(f"Disk {i}: {df} stays behind (skipped)")
                continue
            ds = disks[i]['capacity_bytes'] if i < len(disks) else 1
            task.disk_progress[f'disk{i}'] = {'copied': 0, 'total': ds or 1, 'pct': 0, 'file': df}
        
        # ================================================================
        # PHASE: PRE-SYNC (VM running on VMware - minimal downtime)
        # Downloads VMDKs via ESXi HTTPS API while VM is running.
        # No snapshot needed - HTTPS /folder/ endpoint can serve files
        # through the storage stack even with active VMDK locks.
        # This is a "dirty" copy - some blocks may be inconsistent.
        # ================================================================
        task.set_phase('pre_sync')
        task.log("=== PRE-SYNC: VM continues running on VMware ===")
        
        # Mount ESXi datastore via SSHFS (for file listing/discovery only)
        if use_sshfs:
            task.log("Mounting ESXi datastore via SSHFS...")

        # Pre-flight: check root partition space and resolve TMPDIR for subprocesses
        rc_df, df_out, _ = _pve_node_exec(pve_mgr, task.target_node,
            "df --output=avail / 2>/dev/null | tail -1", timeout=10)
        avail_kb = int(df_out.strip()) if str(df_out or '').strip().isdigit() else 0
        if avail_kb > 0 and avail_kb < 2 * 1024 * 1024:
            task.log(f"⚠ Low disk space on target node root: {avail_kb // 1024}MB free")

        # Resolve tmpdir on target storage so qemu-img/importdisk don't fill root
        rc_tp, tmpdir_out, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"dir=$(pvesm path {shlex.quote(task.target_storage)}:1 2>/dev/null | xargs dirname 2>/dev/null) && "
            f"[ -d \"$dir\" ] && echo $dir || echo /var/tmp",
            timeout=10)
        v2p_tmpdir = str(tmpdir_out or '').strip() or '/var/tmp'
        task.log(f"TMPDIR for subprocesses: {v2p_tmpdir}")

        # NS Oct 2026 (#1117) - the datastore mount below is root's alone now: no allow_other,
        # and no user_allow_other switched on in /etc/fuse.conf for every account on the
        # node. allow_other let any local account read the whole datastore with the ESXi
        # login's rights for the length of the run. Whatever reads the mount is root
        # (qemu-img, dd, qemu-nbd, kvm), and root owns the mount.

        # NS: resolve datastore symlink — /vmfs/volumes/<name> -> /vmfs/volumes/<uuid>
        # SSHFS can't mount symlinks, need the real path
        # ESXi BusyBox may not have readlink -f, so try multiple methods
        rc_rl, out_rl, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass,
            f"readlink /vmfs/volumes/{shlex.quote(datastore)} 2>/dev/null || "
            f"realpath /vmfs/volumes/{shlex.quote(datastore)} 2>/dev/null || "
            f"ls -ld /vmfs/volumes/{shlex.quote(datastore)} 2>/dev/null | awk '{{print $NF}}'",
            timeout=10)
        resolved = str(out_rl or '').strip().split('\n')[0]
        if resolved and not resolved.startswith('/'):
            # readlink without -f returns relative target (just the UUID), prepend parent
            resolved = f"/vmfs/volumes/{resolved}"
        if resolved and resolved.startswith('/vmfs/'):
            ds_mount_path = resolved
            if ds_mount_path != f"/vmfs/volumes/{datastore}":
                task.log(f"Resolved datastore symlink: {datastore} → {ds_mount_path}")
        else:
            ds_mount_path = f"/vmfs/volumes/{datastore}"

        # SSHFS SSH options -- include legacy algorithms for ESXi compatibility
        # Performance options (each one matters for drive-mirror speed):
        #   kernel_cache: use kernel page cache (huge for sequential reads)
        #   max_read=1048576: 1MB read chunks (default 64KB, was 256KB)
        #   max_write=1048576: 1MB write chunks (for cache=writeback flushes)
        #   (big_writes and large_read are gone: FUSE 3, so PVE 8 and 9, refuses them, and
        #   has both on anyway)
        #   entry_timeout/attr_timeout=3600: cache file metadata for 1h
        #     (avoids thousands of stat() calls -- HUGE reduction in FUSE overhead)
        #   negative_timeout=3600: cache "file not found" for 1h
        #   no_check_root: skip root dir check (faster mount)
        _hk = _node_hkc()
        # MK Nov 2026 (#1224) - ConnectTimeout: ssh gives up inside the 30s an attempt gets,
        # where a filtered port outlasted the call. Its reason comes back through the -E
        # log of _sshfs_mount_cmd.
        sshfs_ssh_opts = (
            f"StrictHostKeyChecking={_hk},ConnectTimeout=10,"
            "reconnect,ServerAliveInterval=15,ServerAliveCountMax=3,"
            "cache=yes,kernel_cache,"
            "max_read=1048576,max_write=1048576,"
            "entry_timeout=3600,negative_timeout=3600,attr_timeout=3600,"
            "no_check_root"
        )

        _src = f"{esxi_user}@{esxi_host}:{shlex.quote(ds_mount_path)}"
        mount_cmd = _sshfs_mount_cmd(mnt_path, sshfs_ssh_opts, _src, ssh_opts=SSHFS_LEGACY_SSH)
        rc, out, err = (_pve_node_exec(pve_mgr, task.target_node, mount_cmd, timeout=30,
                                       stdin_data=esxi_pass)
                        if use_sshfs else (0, '', ''))
        # what the node's sshfs/ssh said goes into the log for each attempt, the last
        # thing it said into the failure
        _mount_err = ''
        if rc != 0:
            _mount_err = _mount_said(err, out)
            task.log(f"SSHFS mount attempt 1/3 failed, trying fewer options: "
                     f"{_mount_err or f'exit code {rc}, no output'}")
            # Fallback 1: perf options but simpler SSH (no algo workaround)
            mount_cmd2 = _sshfs_mount_cmd(mnt_path,
                f"StrictHostKeyChecking={_hk},ConnectTimeout=10,"
                f"reconnect,ServerAliveInterval=15,"
                f"cache=yes,kernel_cache,"
                f"max_read=1048576,"
                f"entry_timeout=3600,attr_timeout=3600", _src)
            rc, out, err = _pve_node_exec(pve_mgr, task.target_node, mount_cmd2, timeout=30,
                                          stdin_data=esxi_pass)
        if rc != 0:
            _said = _mount_said(err, out)
            _mount_err = _said or _mount_err
            task.log(f"SSHFS mount attempt 2/3 failed, trying fewer options: "
                     f"{_said or f'exit code {rc}, no output'}")
            # Fallback 2: minimal options (maximum compatibility)
            mount_cmd3 = _sshfs_mount_cmd(mnt_path,
                f"StrictHostKeyChecking={_hk},ConnectTimeout=10,"
                f"reconnect,ServerAliveInterval=15,"
                f"cache=yes", _src)
            rc, out, err = _pve_node_exec(pve_mgr, task.target_node, mount_cmd3, timeout=30,
                                          stdin_data=esxi_pass)
            if rc != 0:
                _mount_err = _mount_said(err, out) or _mount_err or f'exit code {rc}, no output'
                if not sshfs_optional:
                    task.set_phase('failed', f'SSHFS mount failed: {_mount_err}'); return
                use_sshfs = False
                task.log(f"SSHFS mount failed ({_mount_err}): the copies go over HTTPS or ssh without it")
        if use_sshfs:
            task.log(f"SSHFS mounted: {mnt_path}")
            # Verify files visible
            rc, out, err = _pve_node_exec(pve_mgr, task.target_node,
                f"ls {shlex.quote(mnt_path + '/' + vm_dir)}/*.vmdk 2>/dev/null | head -20", timeout=15)
            task.log(f"VMDK files via SSHFS: {len([l for l in out.strip().split(chr(10)) if l.strip()])}")
        
        # ================================================================
        # TRANSFER MODE ROUTING
        # ================================================================
        # sshfs_boot:    Stop VM → Boot Proxmox from SSHFS → Live-move disks (near-zero downtime)
        # offline:       Stop VM → Full copy via SSH dd → Start Proxmox (more downtime, simpler)
        # snapshot_zero: Live Clone, then catch-up rounds from ESXi's change tracking while the VM
        #                runs; the switchover copies what was written since the last round
        # auto:          Try pre-sync while running → fallback to sshfs_boot if locked

        if task.transfer_mode == 'sshfs_boot':
            task.log(f"=== TRANSFER MODE: QEMU SSH Boot + Live Copy ===")
            task.log("Near-zero downtime: boot from SSH, copy in background")

            # Stop VMware VM if running
            vm_state = vmware_mgr.get_vm(task.vm_id)
            is_running = 'data' in vm_state and vm_state['data'].get('power_state') == 'POWERED_ON'

            # MK Nov 2026 - the downtime starts here, a prepared guest releases its address first
            task._live_down_t0 = time.time() if is_running else None
            if is_running and _source_off_for_cutover(vmware_mgr, pve_mgr, task):
                # the prepared guest shut itself down
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
            elif is_running:
                task.log("Stopping VMware VM...")
                if not _stop_source(vmware_mgr, task, wait=30):
                    task.log("Force stopping...")
                    vmware_mgr.vm_power_action(task.vm_id, 'reset')
                    time.sleep(2)
                    vmware_mgr.vm_power_action(task.vm_id, 'stop')
                    time.sleep(5)
                # Delete any snapshot
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
                time.sleep(2)
            else:
                task.log("VMware VM is already off - VMDKs are unlocked")
            
            # Go directly to SSHFS-boot flow (reuse the same code block)
            # Create temp storage, symlink disks, boot, move
            _do_sshfs_boot_migration(pve_mgr, task, vmware_mgr, esxi_host, esxi_user, esxi_pass,
                                     datastore, vm_dir, descriptor_files, disk_bus, mnt_path,
                                     v2p_tmpdir=v2p_tmpdir)
            return
        
        if task.transfer_mode in ('vmkfstools_clone', 'auto', 'snapshot_zero'):
            # NS Jun 2026 - VDDK-free live clone. We snapshot the running VM (freezes the
            # base, writes go to the delta), then vmkfstools-clone the *frozen base* ON the ESXi
            # host. vmkfstools is vmkernel-aware, so it reads the active-chain base extent that a
            # raw dd/HTTP/SSHFS open cannot ("Device or resource busy"). The static clone then
            # rides PegaProx's existing transfer + per-storage import path (CEPH/RBD krbd, LVM,
            # LVM-thin, dir/qcow2) verbatim — so this branch is just the clone front-end + cutover.
            # MK Oct 2026 (#1124) - v1 dropped every write made after the snapshot, the hold
            # included. The switchover now stops the source, folds the snapshot back and copies
            # the blocks that differ, like the pre-sync flow below. Downtime grows with disk size.
            # NS Jun 2026 — this is now ALSO the implicit path for transfer_mode='auto' (Nico:
            # auto should prefer the clone). For 'auto' we fall back to the legacy pre-sync flow
            # below if the source can't be snapshotted/cloned — raised as _VmkFallback BEFORE any
            # irreversible PVE-side work. An explicit 'vmkfstools_clone' request hard-fails instead.
            # MK Nov 2026 - Snapshot-Iterative runs here too. Its own flow read the delta files of
            # the running chain, which ESXi does not open while the VM runs, looked for -delta.vmdk
            # only (VMFS6 writes -sesparse.vmdk) and wrote the sparse file's bytes at guest offsets;
            # it said completed with missing or wrong data. Now the first copy is the live clone's,
            # catch-up rounds follow from change tracking and the switchover copies only what was
            # written since the last round (see _snapshot_iterative_rounds).
            _vmk_auto = (task.transfer_mode == 'auto')
            _iterative = (task.transfer_mode == 'snapshot_zero')
            # MK Nov 2026 - Auto with the in-guest Windows preparation takes Snapshot-Iterative:
            # what stage 1 writes after the clone (drivers, guest tools, several GB) is carried by
            # the catch-up rounds while the source still runs. Live Clone copied it at the
            # switchover: 34 min of downtime for a lab guest that SI moved with 9
            _gp_on = isinstance(getattr(task, '_guest_prep', None), dict) and task._guest_prep.get('on')
            if _vmk_auto and _gp_on:
                _si_why = _snapshot_iterative_refusal(
                    vmware_mgr, task.vm_id, disks,
                    {str(d.get('key')) for _i, d in enumerate(disks) if task.disk_target(_i) is not None})
                if _si_why:
                    task.log(f"Auto stays on Live Clone for the in-guest preparation: {_si_why.split('. ')[0]}. "
                             f"What the preparation writes is copied at the switchover, in the downtime")
                else:
                    _iterative = True
            class _VmkFallback(Exception):
                pass
            class _VmkSwitchoverFailed(Exception):
                pass
            _picked = 'Snapshot-Iterative' if _iterative else 'vmkfstools_clone'
            task.log(f"=== TRANSFER MODE: {('Auto -> ' + _picked) if _vmk_auto else task.transfer_mode} "
                     f"({'live clone + change tracking rounds' if _iterative else 'VDDK-free live clone'}) ===")
            clone_bases = []  # (datastore, vm_dir, basename) to rm on every exit path (#561: per-disk)
            src_stopped = False        # we powered off a running source at the switchover
            target_start_sent = False  # from here on a rollback would leave two VMs running
            restart_cap = 3600         # how long a rollback keeps asking ESXi to start the source
            tracking_on = False        # Snapshot-Iterative switched change tracking on for this run
            si_base = None             # Snapshot-Iterative: the state the target disks are at
            si_keys = {}               # disk index -> ESXi device key, for change tracking
            si_clone_s, si_bytes, si_xfer_s = 0.0, 0, 0.0
            si_clone_used = {}         # disk index -> bytes its first clone took on the datastore

            def _si_restore_tracking():
                # the source keeps the setting it had, change tracking was only for this run
                if not tracking_on:
                    return
                for _wait in (0, 30, 60, 120, 240):
                    time.sleep(_wait)
                    res = vmware_mgr.set_change_tracking(task.vm_id, False)
                    # ESXi takes one task per VM: a snapshot still being removed refuses it
                    if 'error' not in res or not _ESXI_BUSY_RE.search(str(res['error'])):
                        break
                if 'error' in res:
                    task.log(f"  Change tracking stays on for the source VM ({res['error']}), "
                             f"switch it off on ESXi if it is not wanted")
                else:
                    task.log("  Change tracking of the source VM is off again, as it was before")

            def _vc_cleanup_clones():
                for _cb_ds, _cb_dir, b in clone_bases:
                    try: _esxi_rm_clone(esxi_host, esxi_user, esxi_pass, _cb_ds, _cb_dir, b)
                    except Exception: pass

            def _vc_drop_clone_snap(merge_bytes=0):
                # MK Nov 2026 - a catch-up round of Snapshot-Iterative can leave a second snapshot
                # of ours. It goes first and ESXi has to finish with it; the remove of the last
                # one is answered as before
                try:
                    snaps = vmware_mgr.get_snapshots(task.vm_id)
                    if 'error' in snaps:
                        return {'error': f"snapshot listing failed: {snaps['error']}"}
                    ours = [s for n in (_CATCHUP_SNAP, '_pegaprox_clone_snap')
                            for s in (snaps.get('data') or []) if s.get('name') == n]
                    for s in ours[:-1]:
                        if not _drop_snapshot_waiting(vmware_mgr, task, s.get('name'), merge_bytes):
                            return {'error': f"snapshot {s.get('name')} was not removed"}
                    if ours:
                        return vmware_mgr.delete_snapshot(
                            task.vm_id, str(ours[-1].get('snapshot') or ours[-1].get('id') or ''))
                except Exception as _de:
                    return {'error': str(_de)}
                return None

            def _vc_replay_source(i, ds_i, vmdir_i, desc_file):
                """(flat on ESXi, descriptor name for a full copy) holding disk i as it is now."""
                base = f"/vmfs/volumes/{ds_i}/{vmdir_i}"
                rc_d, out_d, _ = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
                    f"cat {shlex.quote(base + '/' + desc_file)} 2>/dev/null", timeout=15)
                text = str(out_d or '') if rc_d == 0 else ''
                extents = re.findall(r'^\s*(?:RW|RDONLY)\s+\d+\s+\S+\s+"([^"]*)"', text, re.M | re.I)
                if text.strip() and 'parentFileNameHint' not in text and len(extents) <= 1:
                    flat = extents[0] if extents and validate_esxi_path_component(extents[0]) \
                        else desc_file.replace('.vmdk', '-flat.vmdk')
                    rc_s, out_s, _ = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
                        f"stat -c '%s' {shlex.quote(base + '/' + flat)} 2>/dev/null", timeout=15)
                    if rc_s == 0 and str(out_s or '').strip().isdigit():
                        # the full copy derives "<name>-flat.vmdk" from the name it gets
                        full = flat[:-len('-flat.vmdk')] + '.vmdk' if flat.endswith('-flat.vmdk') else desc_file
                        return f"{base}/{flat}", full
                # a delta of the VM's own snapshots (its flat is not the whole disk), a split disk
                # or a descriptor we could not read: vmkfstools reads all of them, the source is off
                cb_r = f"_pegaprox_replay_{task.proxmox_vmid}_{i}"
                clone_bases.append((ds_i, vmdir_i, cb_r))
                task.log(f"  Disk {i}: {desc_file} is not a single flat file - cloning it to read the whole disk")
                cdesc_r, cflat_r = _esxi_vmkfstools_clone(
                    esxi_host, esxi_user, esxi_pass, ds_i, vmdir_i, desc_file, cb_r, task=task)
                if not cdesc_r:
                    raise _VmkSwitchoverFailed(f'Disk {i}: could not clone {desc_file} to read what changed')
                return cflat_r, f"{cb_r}.vmdk"

            try:
                # `disks` was read at planning, so it names the file every disk used before
                # the snapshot; the consolidation check waits for exactly those again
                backing_before = _disk_backing_files(disks)

                if _iterative:
                    why = _snapshot_iterative_refusal(
                        vmware_mgr, task.vm_id, disks,
                        {str(d.get('key')) for _i, d in enumerate(disks) if task.disk_target(_i) is not None})
                    if why and _vmk_auto:
                        # Auto picked it for the in-guest preparation: Live Clone still works
                        task.log(f"Auto goes on with Live Clone: {why.split('. ')[0]}")
                        _iterative = False
                    elif why:
                        task.set_phase('failed', why)
                        _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                        return
                if _iterative:
                    if (vmware_mgr.change_tracking_state(task.vm_id).get('data') or {}).get('enabled'):
                        task.log("Change tracking is on for the source VM already")
                    else:
                        res = vmware_mgr.set_change_tracking(task.vm_id, True)
                        if 'error' in res and _vmk_auto:
                            task.log(f"Auto goes on with Live Clone: change tracking could not be switched on "
                                     f"for the source VM ({res['error']})")
                            _iterative = False
                        elif 'error' in res:
                            task.set_phase('failed', f"Change tracking could not be switched on for the source VM: "
                                           f"{res['error']}. Nothing was copied, the source VM was not touched.")
                            _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                            return
                        else:
                            tracking_on = True
                            task.log("Change tracking switched on for the source VM (off again after the run), "
                                     "it starts with the clone snapshot")

                # --- freeze the base (VM keeps running) ---
                task.log("Creating clone snapshot (freezes base VMDKs; VM stays up)...")
                # quiesce=False on purpose: quiescing needs responsive guest tools, and with stuck
                # tools the call reported success while no snapshot landed on disk.
                # MK Jun 2026 (edge test) — a busy or just-booted guest can make the
                # CreateSnapshot_Task API call's internal wait time out ("did not appear
                # within 60s") even though the snapshot actually lands a few seconds later.
                # Don't hard-fail on the first timeout: poll for the snapshot to really
                # appear, and retry the create once, before giving up.
                def _clone_snap_present():
                    try:
                        return any(s.get('name') == '_pegaprox_clone_snap'
                                   for s in (vmware_mgr.get_snapshots(task.vm_id).get('data', []) or []))
                    except Exception:
                        return False
                snap_ok = False
                for _attempt in range(2):
                    snap = vmware_mgr.create_snapshot(
                        task.vm_id, '_pegaprox_clone_snap',
                        'PegaProx vmkfstools clone - do not delete', memory=False, quiesce=False)
                    for _ in range(12):  # poll ~60s — task may finish after the call returns
                        if _clone_snap_present():
                            snap_ok = True; break
                        time.sleep(5)
                    if snap_ok:
                        break
                    _serr = snap.get('error') if isinstance(snap, dict) else snap
                    task.log(f"  Snapshot not confirmed after attempt {_attempt + 1} ({_serr}) — "
                             f"{'retrying' if _attempt == 0 else 'giving up'}")
                    # drop any half-created clone snap before retrying (avoid duplicate names)
                    try:
                        for s in (vmware_mgr.get_snapshots(task.vm_id).get('data', []) or []):
                            if s.get('name') == '_pegaprox_clone_snap':
                                vmware_mgr.delete_snapshot(task.vm_id, str(s.get('snapshot') or s.get('id') or ''))
                    except Exception:
                        pass
                if not snap_ok:
                    if _vmk_auto:
                        # auto: clone path isn't viable (can't snapshot) — hand back to the
                        # legacy pre-sync/live-mirror flow. Leave the SSHFS mount in place (the
                        # fallback reuses it); nothing irreversible has happened yet.
                        task.log("  Clone snapshot unavailable — falling back to auto pre-sync")
                        raise _VmkFallback()
                    task.set_phase('failed',
                        'Clone snapshot could not be created/confirmed on ESXi after 2 attempts. '
                        'The guest may be too busy (retry when it is idle) or VMware Tools is '
                        'unresponsive (reboot the source VM cleanly first).')
                    _si_restore_tracking()
                    _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                    return
                # register for the outer-except recovery (resumes source + drops the snapshot)
                task._extra_snapshots.append('_pegaprox_clone_snap')
                si_snap_at = time.monotonic()
                task.log("  Snapshot confirmed — base frozen, writes now hit the delta")
                task.log("  Waiting 10s for ESXi to settle...")
                time.sleep(10)

                task.set_phase('pre_sync')
                task.log("=== CLONE + COPY base VMDKs while the VM keeps running ===")

                # MK Jun 2026 (#561 @ajoergensen) — a VM with disks across >1 datastore: the
                # descriptor discovery above only globs the BOOT disk's datastore folder, so any
                # disk living on another datastore was silently dropped (task still reported OK).
                # Resolve each disk from the source VM's real backing path ("[ds] dir/disk.vmdk")
                # so it's cloned + transferred from ITS OWN datastore/folder.
                disk_specs = []  # [(datastore, vm_dir, desc_file, capacity_bytes), ...]
                for _i, _dsk in enumerate(disks):
                    _m = re.match(r'^\[([^\]]+)\]\s+(.+\.vmdk)$', (_dsk.get('vmdk_file') or '').strip())
                    if _m:
                        _ds_i = _m.group(1).strip()
                        _rest = _m.group(2).strip()
                        _vmdir_i = os.path.dirname(_rest) or vm_dir
                        _desc_i = os.path.basename(_rest)
                    else:
                        # unparseable backing — fall back to boot datastore + the globbed list
                        # (single-datastore VMs keep behaving exactly as before)
                        _ds_i, _vmdir_i = datastore, vm_dir
                        _desc_i = descriptor_files[_i] if _i < len(descriptor_files) else None
                    if not _desc_i:
                        continue
                    # security (C-2/M-2): each component is shell-interpolated as root on ESXi
                    if not validate_esxi_path_component(_ds_i) or not validate_esxi_path_component(_desc_i) \
                       or not all(validate_esxi_path_component(p) for p in _vmdir_i.split('/') if p):
                        raise _VmkSwitchoverFailed(f'Unsafe ESXi path for disk {_i}: [{_ds_i}] {_vmdir_i}/{_desc_i}')
                    disk_specs.append((_ds_i, _vmdir_i, _desc_i, _dsk.get('capacity_bytes', 0) or 0))

                # never migrate a partial disk set silently — that was the #561 symptom
                if len(disk_specs) != len(disks):
                    raise _VmkSwitchoverFailed(
                        f'Disk enumeration mismatch: VM has {len(disks)} disk(s) but only {len(disk_specs)} '
                        f'could be resolved — refusing to migrate a partial set (#561).')
                _ds_set = sorted({s[0] for s in disk_specs})
                if len(_ds_set) > 1:
                    task.log(f"Multi-datastore VM: disks span {_ds_set} — each cloned from its own datastore")
                # rebuild per-disk progress from the authoritative set (the earlier init keyed off
                # the boot-folder glob, which is short for a multi-datastore VM)
                task.disk_progress = {f'disk{_i}': {'copied': 0, 'total': _c or 1, 'pct': 0, 'file': _d}
                                      for _i, (_a, _b, _d, _c) in enumerate(disk_specs)
                                      if task.disk_target(_i) is not None}

                if _iterative:
                    si_keys = {_i: str(disks[_i].get('key')) for _i in range(len(disk_specs))
                               if task.disk_target(_i) is not None}
                    si_base, why = _tracking_baseline(vmware_mgr, task, '_pegaprox_clone_snap', si_keys, si_snap_at)
                    if why:
                        raise _VmkSwitchoverFailed(f'{why}. Nothing was copied, the source VM was not touched')
                    task.log(f"  Change tracking ids taken for {len(si_keys)} disk(s)")

                clone_vols = {}  # disk index -> (vol_id, vol_path, size), what the replay writes to
                for i, (ds_i, vmdir_i, desc_file, disk_size) in enumerate(disk_specs):
                    if task.disk_target(i) is None:
                        task.log(f"Disk {i}: [{ds_i}] {vmdir_i}/{desc_file} stays behind (skipped)")
                        continue
                    dk = f'disk{i}'
                    cb = f"_pegaprox_clone_{task.proxmox_vmid}_{i}"

                    # source-datastore free-space check (clone consumes source space; -d thin caps
                    # it at used blocks, but still warn loudly if the datastore is near-full)
                    rc_df, out_df, _ = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
                        f"df -k /vmfs/volumes/{shlex.quote(ds_i)} 2>/dev/null | tail -1", timeout=15)
                    try:
                        free_kb = int(str(out_df or '').split()[3])
                        if free_kb * 1024 < disk_size * 0.25:
                            task.log(f"  ! source datastore low on space ({free_kb//(1024*1024)} GB free) — thin clone may still fit")
                    except Exception:
                        pass

                    task.log(f"Cloning frozen base of disk {i}: [{ds_i}] {vmdir_i}/{desc_file} ({disk_size/(1024**3):.1f} GB)")
                    _t_clone = time.monotonic()
                    cdesc, cflat = _esxi_vmkfstools_clone(
                        esxi_host, esxi_user, esxi_pass, ds_i, vmdir_i, desc_file, cb, task=task)
                    si_clone_s += time.monotonic() - _t_clone
                    if not cdesc:
                        _vc_cleanup_clones()
                        _esxi_rm_clone(esxi_host, esxi_user, esxi_pass, ds_i, vmdir_i, cb)
                        if _vmk_auto and i == 0:
                            # disk 0 clone failed and nothing has been transferred/attached yet —
                            # safe to fall back. Drop the snapshot we took, hand to legacy flow.
                            task.log("  Clone failed on disk 0 — falling back to auto pre-sync")
                            try:
                                for s in (vmware_mgr.get_snapshots(task.vm_id).get('data', []) or []):
                                    if s.get('name') == '_pegaprox_clone_snap':
                                        vmware_mgr.delete_snapshot(task.vm_id, str(s.get('snapshot') or s.get('id') or ''))
                            except Exception: pass
                            raise _VmkFallback()
                        raise _VmkSwitchoverFailed(f'vmkfstools clone failed for disk {i} ({desc_file})')
                    clone_bases.append((ds_i, vmdir_i, cb))

                    # RDM / raw-LUN guard: a RawDiskMapping descriptor clones only the tiny stub,
                    # NOT the LUN data. If the clone extent is way under the disk capacity, bail
                    # rather than silently importing an empty disk.
                    rc_sz, out_sz, _ = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
                        f"stat -c '%s' {shlex.quote(cflat)} 2>/dev/null", timeout=15)
                    csz = int(out_sz.strip()) if str(out_sz or '').strip().isdigit() else 0
                    if _iterative:
                        # what a clone of this disk takes on its datastore: a round clones it again
                        _rc_du, _out_du, _ = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
                            f"du -k {shlex.quote(cflat)} 2>/dev/null | cut -f1", timeout=30)
                        if str(_out_du or '').strip().isdigit():
                            si_clone_used[i] = int(_out_du.strip()) * 1024
                    if disk_size and csz < disk_size * 0.5:
                        raise _VmkSwitchoverFailed(
                            f'Disk {i} clone is implausibly small ({csz} vs {disk_size} bytes) — '
                            f'likely a raw-device-mapped (RDM) disk, which vmkfstools cannot clone. '
                            f'Use offline transfer mode for this VM.')

                    # --- transfer the static clone via the existing pipe ---
                    # _ssh_pipe_transfer derives "<cb>-flat.vmdk", allocates the target volume for
                    # WHATEVER storage type (RBD/LVM/LVM-thin/dir via _pvesm_alloc_disk incl. krbd
                    # map) and streams it in. We feed it the clone descriptor name, same datastore/dir.
                    _t_xfer = time.monotonic()
                    vol_id, vol_path = _ssh_pipe_transfer(
                        pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                        ds_i, vmdir_i, f"{cb}.vmdk", i)
                    si_xfer_s += time.monotonic() - _t_xfer
                    si_bytes += disk_size or csz
                    if not vol_id:
                        raise _VmkSwitchoverFailed(f'Transfer/import of clone for disk {i} failed')

                    # --- attach (offline pattern; keep the #438 tail) ---
                    rc_a, out_a, _ = _pve_node_exec(pve_mgr, task.target_node,
                        f"qm set {task.proxmox_vmid} --{disk_bus}{i} {shlex.quote(vol_id)}{task._disk_attach_opts(vol=vol_id)} 2>&1", timeout=30)
                    if rc_a != 0:
                        out_full = str(out_a or '').strip()
                        task.log(f"  ✗ qm set --{disk_bus}{i} failed (rc={rc_a}): {out_full}")
                        raise _VmkSwitchoverFailed(f'qm set --{disk_bus}{i} → {out_full[-300:]}')
                    task.log(f"  Disk {i}: cloned → transferred → attached as {disk_bus}{i}")
                    task.update_progress(dk, disk_size, disk_size)
                    clone_vols[i] = (vol_id, vol_path, disk_size or csz)

                # verify=full: every copy against its clone, the frozen base it was
                # read from, while the source still runs untouched. The switchover's replay then
                # compares every block of the folded-back source with these copies, so the disks
                # that start on Proxmox were compared in full on both sides of the snapshot.
                fc_sums = {}
                if task.verify_mode == 'full':
                    ok_fc, why_fc, fc_sums = _full_check(
                        pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                        {i: (v[0], v[1]) for i, v in clone_vols.items()}, 'the frozen base copies')
                    if not ok_fc:
                        raise _VmkSwitchoverFailed(f'{why_fc} - the source VM was not touched')

                # checksums of the untouched copies ahead of the switchover, so it only has to
                # read the ESXi side. Nothing writes to the target disks before the replay, the
                # post-copy steps come after it.
                # Snapshot-Iterative takes none: its rounds write to the copies, and its
                # switchover only compares blocks when change tracking fails, from both sides then.
                # Its first clones only take space from here on, each round clones afresh.
                pristine = {}
                if _iterative:
                    _vc_cleanup_clones()
                    clone_bases.clear()
                else:
                    task.log("Checksumming the copied disks for the switchover...")
                for i, (_vid, vol_path, size) in ({} if _iterative else clone_vols).items():
                    if len(fc_sums.get(i) or []) == (size + DELTA_BLOCK_SIZE - 1) // DELTA_BLOCK_SIZE:
                        # the full check just read this copy block by block
                        pristine[i] = fc_sums[i]
                        continue
                    sums = _pve_block_checksums(pve_mgr, task.target_node, vol_path, size)
                    if sums:
                        pristine[i] = sums
                        task.log(f"  Disk {i}: {len(sums)} block checksums")
                    else:
                        task.log(f"  Disk {i}: checksums failed, the switchover computes them instead")

                # MK Nov 2026 - stage 1 of the in-guest Windows preparation while the source still
                # serves: the catch-up rounds (Snapshot-Iterative) or the block replay carry what it wrote
                _guest_prep_stage1(vmware_mgr, pve_mgr, task)

                # #562 - optional operator-scheduled cutover. The copy finished and the source
                # VM is still running on ESXi, so this is the clean seam to hold. A source that
                # is off serves nothing, holding it would only add time.
                task.await_cutover_confirmation(
                    source_running=_vm_power_state(vmware_mgr, task.vm_id) != 'POWERED_OFF')

                if _iterative:
                    # after the hold: what the guest wrote during it is part of the rounds too
                    task.log("=== CATCH-UP ROUNDS: copying what was written since, the source keeps running ===")
                    try:
                        si_base = _snapshot_iterative_rounds(
                            pve_mgr, vmware_mgr, task, (esxi_host, esxi_user, esxi_pass), si_keys, clone_vols,
                            si_base, {'bps': si_bytes / si_xfer_s if si_xfer_s > 0 else 0, 'clone_s': si_clone_s,
                                      'clone_used': si_clone_used})
                    except RuntimeError as _re:
                        raise _VmkSwitchoverFailed(str(_re))

                # --- switchover: stop the source, fold the snapshot back, copy what changed ---
                task.set_phase('delta_sync')
                cut_t0 = time.time()
                src_state = _vm_power_state(vmware_mgr, task.vm_id)
                # MK Nov 2026 - a source that is off here serves nothing: no downtime is counted for
                # it (a lab bulk run of a guest that was off said 31s)
                _src_was_off = src_state == 'POWERED_OFF'
                if src_state != 'POWERED_OFF':
                    task.log(f"=== SWITCHOVER: stopping the source VM on ESXi ({src_state or 'state unknown'}), downtime starts ===")
                    # MK Nov 2026 - a guest prepared in ESXi shuts itself down after its stage 2
                    if src_state == 'POWERED_ON' and _source_off_for_cutover(vmware_mgr, pve_mgr, task):
                        src_stopped = True
                    # the guest shuts down first, so what it holds in memory reaches the disk that
                    # the switchover copies (MK Nov 2026: Live Clone and Auto too, not only
                    # Snapshot-Iterative)
                    elif src_state == 'POWERED_ON' and _shut_down_guest(vmware_mgr, task):
                        src_stopped = True
                    else:
                        vmware_mgr.vm_power_action(task.vm_id, 'stop')
                        src_stopped = src_state != 'SUSPENDED'
                        if not _wait_power_state(vmware_mgr, task.vm_id, 'POWERED_OFF', 120):
                            raise _VmkSwitchoverFailed('The source VM did not power off within 120s')
                    task.log("  Source VM is powered off")
                else:
                    task.log("=== SWITCHOVER: the source VM is already powered off ===")

                # MK Oct 2026 (#1124) - an off source is folded back and compared as well. It may
                # have been powered on and off during the copy or the hold, and what it wrote then
                # sits in the clone snapshot's delta. Two power readings cannot tell.
                delta_bytes = _clone_snap_delta_bytes(vmware_mgr, task.vm_id, backing_before,
                                                      esxi_host, esxi_user, esxi_pass)
                if delta_bytes is None:
                    fold_limit = _consolidation_timeout(sum(s[3] for s in disk_specs))
                    task.log(f"  The clone snapshot's delta files could not be measured, "
                             f"allowing {fold_limit}s for the merge (from the disk size)")
                else:
                    fold_limit = _consolidation_timeout(delta_bytes)
                    task.log(f"  The clone snapshot holds {delta_bytes / 1024 ** 3:.1f} GiB of changes, "
                             f"allowing {fold_limit}s for the merge")
                # a merge that runs out of time is still running on ESXi, a rollback has to outlast it
                restart_cap = max(restart_cap, fold_limit)
                task.log("Removing the clone snapshot, ESXi folds what changed since then back into the source disks...")
                for _try in range(2):
                    _res = _vc_drop_clone_snap(delta_bytes if delta_bytes is not None
                                               else sum(s[3] for s in disk_specs))
                    _err = str(_res.get('error') or '') if isinstance(_res, dict) else ''
                    if _err:
                        task.log(f"  Snapshot removal reported: {_err}")
                    if not _err or _remove_still_running(_err):
                        break
                    if _try == 0:
                        time.sleep(10)
                # a timed-out remove keeps consolidating on ESXi, any other error gets a short look
                _limit = 120 if _err and not _remove_still_running(_err) else fold_limit
                if not _wait_clone_snap_consolidated(vmware_mgr, task.vm_id, backing_before, _limit):
                    raise _VmkSwitchoverFailed(
                        f'The clone snapshot was not consolidated within {_limit}s (still listed, or a '
                        f'disk is not back on its own file), nothing was read from the source')
                task.log("  Snapshot consolidated, every disk is back on its own file")

                task.log("=== Carrying over what changed on the source since the snapshot ===")
                for i, (ds_i, vmdir_i, desc_file, _cap) in enumerate(disk_specs):
                    if i not in clone_vols:
                        continue
                    dk = f'disk{i}'
                    vol_id, vol_path, size = clone_vols[i]
                    src_flat, full_desc = _vc_replay_source(i, ds_i, vmdir_i, desc_file)
                    if si_base and _carry_over_changes(
                            pve_mgr, vmware_mgr, task, (esxi_host, esxi_user, esxi_pass), i, si_keys[i],
                            si_base['ids'][i], src_flat, vol_path, size):
                        ok_fc = task.verify_mode != 'full'
                        if not ok_fc:
                            # verify=full holds every block against the source as it is now, the
                            # areas change tracking named included; that read is downtime
                            task._copy_sources[i] = (src_flat, size)
                            ok_fc, why_fc, _ = _full_check(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                                                           {i: (vol_id, vol_path)}, f'disk {i} at the switchover')
                            if not ok_fc:
                                _result_warning(task, f"Disk {i}: the full check after copying the written areas "
                                                      f"failed ({why_fc}), every block was compared and copied "
                                                      f"where it differed")
                        if ok_fc:
                            task.update_progress(dk, task.disk_progress[dk]['total'], task.disk_progress[dk]['total'])
                            continue
                    task.log(f"Disk {i}: comparing [{ds_i}] {vmdir_i}/{os.path.basename(src_flat)} with {vol_id}")
                    if not _delta_sync_blocks(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                                              src_flat, vol_path, size, i, pve_checksums=pristine.get(i)):
                        task.log(f"  Disk {i}: block replay failed, copying the whole disk again")
                        _pve_node_exec(pve_mgr, task.target_node,
                            f"qm set {task.proxmox_vmid} --delete {disk_bus}{i} 2>/dev/null", timeout=15)
                        _pve_node_exec(pve_mgr, task.target_node,
                            f"pvesm free {shlex.quote(vol_id)} 2>/dev/null", timeout=30)
                        vol_id, vol_path = _ssh_pipe_transfer(
                            pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                            ds_i, vmdir_i, full_desc, i)
                        if not vol_id:
                            raise _VmkSwitchoverFailed(f'Disk {i}: the block replay and the full copy both failed')
                        rc_a, out_a, _ = _pve_node_exec(pve_mgr, task.target_node,
                            f"qm set {task.proxmox_vmid} --{disk_bus}{i} {shlex.quote(vol_id)}{task._disk_attach_opts(vol=vol_id)} 2>&1", timeout=30)
                        if rc_a != 0:
                            raise _VmkSwitchoverFailed(
                                f'qm set --{disk_bus}{i} {vol_id} -> {str(out_a or "").strip()[-300:]}')
                        clone_vols[i] = (vol_id, vol_path, size)
                        task.log(f"  Disk {i}: copied again as {vol_id}")
                        if task.verify_mode == 'full':
                            ok_fc, why_fc, _ = _full_check(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                                                           {i: (vol_id, vol_path)}, f'disk {i} copied again')
                            if not ok_fc:
                                raise _VmkSwitchoverFailed(why_fc)
                    task.update_progress(dk, task.disk_progress[dk]['total'], task.disk_progress[dk]['total'])

                # --- post-copy fix chain (as in the offline flow) ---
                # MK Oct 2026 (#1124) - after the replay: the UEFI loader, the VirtIO drivers and
                # the qcow2 move write to the target disks, a replay after them would undo that
                _pve_node_exec(pve_mgr, task.target_node,
                    f"qm set {task.proxmox_vmid} --boot order={disk_bus}0 2>&1", timeout=15)
                if bios == 'ovmf':
                    pending = getattr(task, '_pending_efidisk', None) or {'pre_enrolled_keys': '1'}
                    pre_keys = pending.get('pre_enrolled_keys', '1')
                    # NS: efidisk added AFTER the system disk so it doesn't grab vm-X-disk-0
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"qm set {task.proxmox_vmid} --efidisk0 {shlex.quote(task.target_storage)}:1,efitype=4m,pre-enrolled-keys={pre_keys} 2>&1",
                        timeout=15)
                _ensure_guest_sector_size_512(pve_mgr, task, disk_bus, len(disk_specs))
                _register_uefi_fallback_loader(pve_mgr, task)
                # must run while the VM is STILL stopped (live-NTFS guard inside)
                try: _inject_virtio_drivers(pve_mgr, task)
                except Exception as _ve: _virtio_not_injected(task, _ve)
                _after_injection(pve_mgr, task)
                try: _maybe_convert_disks_to_qcow2(pve_mgr, task)
                except Exception as _qe: task.log(f"  qcow2 convert skipped: {_qe}")
                # MK Nov 2026 - the two-stage boot of a Windows guest, after the qcow2 move (it
                # changes the volume ids). It runs with start_after off too and stops the VM then
                _two_stage_on = _two_stage_stage(pve_mgr, task)

                task.set_phase('cutover')
                target_running = False
                if task.start_after or _two_stage_on:
                    target_start_sent = True
                    task.log("Starting the target VM on Proxmox...")
                    # MK Oct 2026 (#1124) - _api_post hands back an error answer instead of raising,
                    # and the start task can still fail after it. Only a VM that runs counts.
                    outcome, why = _two_stage_boot(pve_mgr, task) if _two_stage_on else _start_target_vm(pve_mgr, task)
                    if outcome == 'failed':
                        target_start_sent = False  # Proxmox said no and nothing runs: the source may come back
                        raise _VmkSwitchoverFailed(f'The target VM did not start: {why}')
                    if outcome not in ('running', 'stopped'):
                        raise _VmkSwitchoverFailed(f'The target VM start did not settle: {why}')
                    target_running = outcome == 'running'
                    if target_running:
                        task.log("  Target VM is running on Proxmox")
                        if not _two_stage_on:
                            _guest_log_after_start(pve_mgr, task)
                    else:
                        task.log("  Target VM is stopped on Proxmox (start_after is off)")
                # MK Nov 2026 - the downtime runs until the guest is up on its final controller.
                # It used to end with the first start on SATA, but that boot has no static
                # address for its first minutes, installs drivers and goes down again for the
                # switch: a lab run said 162s for a Windows guest that was away for 643s.
                _up_at = (getattr(task, '_two_stage', None) or {}).get('up_at') if _two_stage_on else None
                actual_downtime = time.time() - cut_t0
                if _src_was_off or not target_running:
                    # MK Nov 2026 - and with start_after off nothing runs at the end: the downtime
                    # lasts until somebody starts the VM, no figure of this run is it
                    task.total_downtime_seconds = None
                    task.downtime_start = task.downtime_end = None
                    task.log("=== SWITCHOVER DONE (" + ("the source VM was off already" if _src_was_off else
                                                         "the target VM is not started (start_after is off), the "
                                                         "downtime lasts until it is") + ": no downtime counted) ===")
                else:
                    # the UI shows the figure as it comes
                    task.total_downtime_seconds = round(actual_downtime, 1)
                    task.log(f"=== SWITCHOVER DONE (downtime {actual_downtime:.1f}s"
                             + (f": the target VM started after {_up_at - cut_t0:.0f}s, the first boot of the "
                                f"guest and its switch to VirtIO took the rest" if _up_at else '') + ") ===")

                # --- cleanup (clone artifacts + snapshot + source) ---
                # the source is off by now: stopped above, or it was never running
                task.set_phase('verify')
                time.sleep(3)
                task.set_phase('cleanup')
                _vc_cleanup_clones()
                _res = _vc_drop_clone_snap()
                if isinstance(_res, dict) and _res.get('error'):
                    task.log(f"  snapshot cleanup failed: {_res['error']}")
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
                _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                if not (task.remove_source and target_running):
                    _si_restore_tracking()
                if task.remove_source and target_running:
                    task.log("Deleting source VM on ESXi (remove_source=true)")
                    # MK Nov 2026 - the manager answers a refusal with {'error': ...}, it does not
                    # raise. A source that stays gets its change tracking setting back
                    try:
                        _del = vmware_mgr.delete_vm(task.vm_id)
                        _del_err = _del.get('error') if isinstance(_del, dict) else None
                    except Exception as _e:
                        _del_err = str(_e) or type(_e).__name__
                    if _del_err:
                        _result_warning(task, f"Remove source VM: ESXi did not delete the source VM "
                                              f"({str(_del_err)[:200]}). It stays there, delete it by hand.")
                        _si_restore_tracking()
                elif task.remove_source:
                    task.log("remove_source is set, but the target VM was not started here - the source VM "
                             "stays on ESXi, delete it there once the target runs")

                task.set_phase('completed')
                _dt = '' if (_src_was_off or not target_running) else f", downtime ~{actual_downtime:.1f}s"
                task.log(f"COMPLETED ({'snapshot_zero' if _iterative else 'vmkfstools_clone'}{_dt}): "
                         f"{task.vm_name} -> VMID {task.proxmox_vmid}")
                return
            except V2PCutoverCancelled:
                # the hold comes before the source is touched. The outer handler marks the run
                # cancelled, the clones go here
                _guest_prep_abort(task)
                # MK Nov 2026 - and our snapshots, before change tracking is switched back, as on
                # the failure path: ESXi puts the reconfigure off or refuses it while one is there.
                # They leave the outer handler's list, so nothing is removed twice
                _vc_cleanup_clones()
                _res = _vc_drop_clone_snap()
                if isinstance(_res, dict) and _res.get('error'):
                    task.log(f"  Clone snapshot not removed ({_res['error']}), check _pegaprox_clone_snap on ESXi")
                task._extra_snapshots[:] = [s for s in task._extra_snapshots if s not in _OUR_SNAPS]
                _si_restore_tracking()
                raise
            except _VmkFallback:
                # auto-mode: clone path bailed before any irreversible work — drop through to
                # the legacy auto pre-sync/live-mirror flow below (do NOT return).
                # MK Nov 2026 - Auto runs Snapshot-Iterative for the in-guest preparation: the
                # change tracking it switched on goes back as on every other way out
                _si_restore_tracking()
                if folder_gap:
                    # that flow copies from the boot disk's folder listing, which does not
                    # hold every disk of the VM as it is now
                    task.set_phase('failed', 'The live clone was not possible. '
                                   + folder_copy_refusal('auto', folder_gap))
                    _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                    return
            except Exception as _vce:
                msg = str(_vce) if isinstance(_vce, _VmkSwitchoverFailed) else f'vmkfstools_clone exception: {_vce}'
                _guest_prep_abort(task)
                # MK Oct 2026 (#1124) - we stopped the source and the target does not run: bring
                # the source back, the target stays off. A start that may have gone through leaves
                # both alone, two running copies would be worse than two stopped ones.
                if target_start_sent:
                    msg += (f' - the target VM {task.proxmox_vmid} may be running on Proxmox, the source VM '
                            f'stays off; check which one runs before starting the other')
                elif src_stopped:
                    if _restart_source(vmware_mgr, task.vm_id, task, restart_cap, backing_before):
                        msg += ' - the source VM was powered back on, the target VM stays stopped'
                    else:
                        msg += ' - the source VM did not come back up, start it on ESXi; the target VM stays stopped'
                task.set_phase('failed', msg)
                _vc_cleanup_clones()
                _res = _vc_drop_clone_snap()
                if isinstance(_res, dict) and _res.get('error'):
                    task.log(f"  Clone snapshot not removed ({_res['error']}), check _pegaprox_clone_snap on ESXi")
                _si_restore_tracking()
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
                _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                return

        if task.transfer_mode == 'offline':
            task.log(f"=== TRANSFER MODE: Offline Copy ===")
            task.log("Stopping VM first, then full disk copy via SSH")
            
            # Stop VMware VM if running
            vm_state = vmware_mgr.get_vm(task.vm_id)
            is_running = 'data' in vm_state and vm_state['data'].get('power_state') == 'POWERED_ON'
            # MK Nov 2026 - the downtime of a running source starts here (a prepared guest releases
            # its address first); the mode with the most of it kept none at all
            _off_t0 = time.time() if is_running else None
            
            if is_running and _source_off_for_cutover(vmware_mgr, pve_mgr, task):
                # MK Nov 2026 - the guest prepared in ESXi shut itself down
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
            elif is_running:
                task.log("Stopping VMware VM...")
                if not _stop_source(vmware_mgr, task, wait=30):
                    task.log("Force stopping...")
                    vmware_mgr.vm_power_action(task.vm_id, 'reset')
                    time.sleep(2)
                    vmware_mgr.vm_power_action(task.vm_id, 'stop')
                    time.sleep(5)
                # Delete any snapshot
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
                time.sleep(2)
            else:
                task.log("VMware VM already off")
            
            # Copy each disk (VM off = no locks)
            offline_vols = {}
            for i, desc_file in enumerate(descriptor_files):
                if task.disk_target(i) is None:
                    continue
                dk = f'disk{i}'
                disk_size = task.disk_progress[dk]['total']
                task.log(f"Copying disk {i}: {desc_file} ({disk_size / (1024**3):.1f} GB)")
                
                vol_id, vol_path = _ssh_pipe_transfer(
                    pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                    datastore, vm_dir, desc_file, i
                )
                if not vol_id:
                    task.set_phase('failed', f'Disk copy failed for {desc_file}')
                    _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                    return
                
                # Attach disk — NS May 2026 (#222): rc-check; silent failure used
                # to leave the volume orphaned on storage and force users to run
                # `qm rescan` to discover it.
                attach_cmd = f"qm set {task.proxmox_vmid} --{disk_bus}{i} {shlex.quote(vol_id)}{task._disk_attach_opts(vol=vol_id)} 2>&1"
                rc_a, out_a, _ = _pve_node_exec(pve_mgr, task.target_node, attach_cmd, timeout=30)
                if rc_a != 0:
                    out_full = str(out_a or '').strip()
                    # #438: log the full output, surface the tail — qm's "successfully
                    # created" notice prints before the real error so a head-cut hid the cause.
                    task.log(f"  ✗ qm set --{disk_bus}{i} failed (rc={rc_a}): {out_full}")
                    task.set_phase('failed', f'qm set --{disk_bus}{i} → {out_full[-300:]}')
                    _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                    return
                task.log(f"  Disk {i} attached as {disk_bus}{i}")
                task.update_progress(dk, disk_size, disk_size)
                offline_vols[i] = (vol_id, vol_path)

            # verify=full: the source is off and stays as it is, so every copy
            # is held against it now, before the post-copy fixes write to the copies and
            # before anything starts them
            if task.verify_mode == 'full':
                ok_fc, why_fc, _ = _full_check(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                                               offline_vols, 'offline copy')
                if not ok_fc:
                    if is_running:
                        task.log("The source VM ran before the migration, powering it back on")
                        try:
                            res = vmware_mgr.vm_power_action(task.vm_id, 'start')
                            if isinstance(res, dict) and res.get('error'):
                                why_fc += f" - powering the source VM back on failed: {res['error']}"
                            else:
                                why_fc += ' - the source VM was powered back on'
                        except Exception as _pe:
                            why_fc += f' - powering the source VM back on failed: {_pe}'
                    task.set_phase('failed', f'{why_fc}; the target VM {task.proxmox_vmid} was not started')
                    _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                    return

            # Set boot order and start
            _pve_node_exec(pve_mgr, task.target_node,
                f"qm set {task.proxmox_vmid} --boot order={disk_bus}0 2>&1", timeout=10)

            # NS Apr 2026 — allocate persistent efidisk0 for OVMF guests. Without this,
            # Proxmox uses /tmp/<vmid>-ovmf.fd as throwaway NVRAM and Boot entries don't
            # survive reboots. (Bug previously caused OVMF→PXE-loop on V2P'd Windows VMs.)
            if bios == 'ovmf':
                pending = getattr(task, '_pending_efidisk', None) or {'efitype': '4m', 'pre_enrolled_keys': '1'}
                pre_keys = pending.get('pre_enrolled_keys', '1')
                _pve_node_exec(pve_mgr, task.target_node,
                    f"qm set {task.proxmox_vmid} --efidisk0 {shlex.quote(task.target_storage)}:1,efitype=4m,pre-enrolled-keys={pre_keys} 2>&1",
                    timeout=15)
                task.log(f"  EFI disk allocated (OVMF, pre-enrolled-keys={pre_keys})")

            # NS Apr 2026 — 4K iSCSI LUN sector-size emulation (see helper)
            _ensure_guest_sector_size_512(pve_mgr, task, disk_bus, len(descriptor_files))

            # NS Apr 2026 — UEFI fallback loader so OVMF auto-boots Windows post-V2P
            _register_uefi_fallback_loader(pve_mgr, task)
            try: _inject_virtio_drivers(pve_mgr, task)
            except Exception as _ve: _virtio_not_injected(task, _ve)
            _after_injection(pve_mgr, task)

            _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)

            # honour qcow2 selection while the VM is still stopped (disks at rest)
            _maybe_convert_disks_to_qcow2(pve_mgr, task)

            # MK Nov 2026 - the two-stage boot of a Windows guest (with start_after off as well)
            _up = False
            if _two_stage_stage(pve_mgr, task):
                _ts_outcome, _ts_why = _two_stage_boot(pve_mgr, task)
                if _ts_outcome not in ('running', 'stopped'):
                    _result_warning(task, f"The target VM {task.proxmox_vmid} did not start: {_ts_why}. Look at "
                                          f"it on Proxmox VE and start it there.")
                # the two-stage boot returns once the guest is up on its final controller
                _up = _ts_outcome == 'running'
            elif task.start_after:
                task.log("Starting Proxmox VM...")
                _up = _start_or_warn(pve_mgr, task, f"VM {task.proxmox_vmid} started")
                if _up:
                    _guest_log_after_start(pve_mgr, task)

            _dt = ''
            if _off_t0 is not None and _up:
                task.downtime_start = datetime.fromtimestamp(_off_t0)
                task.downtime_end = datetime.now()
                task.total_downtime_seconds = round(time.time() - _off_t0, 1)
                _dt = f", downtime {task.total_downtime_seconds:.0f}s"
            task.set_phase('completed')
            task.log(f"COMPLETED: {task.vm_name} -> VMID {task.proxmox_vmid} (offline copy{_dt})")
            return
        
        # ================================================================
        # AUTO MODE: Try pre-sync while VM runs, fallback to sshfs_boot
        # ================================================================
        task.log(f"=== TRANSFER MODE: Auto (pre-sync + delta) ===")
        # NS May 2026 — if the VM is already offline at start of migration,
        # skip the entire delta_sync step. Source disks aren't changing →
        # the pre-sync copy is already final. Without this, we waste 20+
        # min on dual-side md5sum loops + a hung snapshot deletion (the
        # snapshot was never actually created on a stopped VM).
        vm_pre_state = vmware_mgr.get_vm(task.vm_id)
        vm_offline_from_start = (
            'data' in vm_pre_state and
            vm_pre_state['data'].get('power_state') == 'POWERED_OFF'
        )
        if vm_offline_from_start:
            task.log("VM is already offline — pre-sync = final copy, delta_sync will be skipped")

        # IMPORTANT: Create snapshot first so base VMDK becomes read-only
        # VM continues running, writing to a delta VMDK
        task.log("Creating VMware snapshot for safe pre-sync copy...")
        snap_result = vmware_mgr.create_migration_snapshot(task.vm_id)
        if 'error' in snap_result:
            task.log(f"Snapshot creation failed: {snap_result.get('error', 'unknown')}")
            if task.verify_mode == 'full' and not vm_offline_from_start:
                # without the snapshot the running VM writes into the very files being copied,
                # there is nothing unchanged to compare the copy with
                task.set_phase('failed',
                    'verify=full needs the source frozen by a snapshot or powered off, and the '
                    'snapshot could not be created. Nothing was copied, the source VM was not touched.')
                _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                return
            task.log("Continuing anyway - HTTPS may still work, SSHFS will be limited")
        else:
            task.log("Migration snapshot created - base VMDKs are now read-only")
        
        presync_volumes = []  # Track (vol_id, vol_path, flat_path, flat_size) for delta sync
        presync_index = []    # the disk index of each presync_volumes entry (skipped disks have none)
        # If VM was offline before we started, treat same as if we'd stopped it: skip delta-sync.
        stopped_for_presync = vm_offline_from_start
        
        for i, desc_file in enumerate(descriptor_files):
            if task.disk_target(i) is None:
                continue
            dk = f'disk{i}'
            disk_size = task.disk_progress[dk]['total']
            
            task.log(f"Pre-sync disk {i}: {desc_file} ({disk_size / (1024**3):.1f} GB)")
            
            vol_id, vol_path = _ssh_pipe_transfer(
                pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                datastore, vm_dir, desc_file, i
            )
            
            # If transfer failed with VM running → use SSHFS-boot strategy
            # Stop VM briefly, boot Proxmox VM from SSHFS, live-move disk in background
            if not vol_id and not stopped_for_presync and task.verify_mode == 'full':
                # the live mirror below runs the guest on Proxmox while it copies, there is no
                # point where its copy could be checked before the handover
                task.set_phase('failed',
                    f'Pre-sync of disk {i} failed while the VM runs, and the fallback (live mirror) '
                    f'cannot be verified in full. The source VM was not touched; use Offline Copy '
                    f'or verify sample.')
                _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
                return

            if not vol_id and not stopped_for_presync:
                task.log("Pre-sync failed (VMDK locked) - switching to QEMU SSH boot")
                
                # stop the source on ESXi (MK Nov 2026 - a guest prepared in ESXi shuts itself down)
                task._live_down_t0 = time.time()
                if not _source_off_for_cutover(vmware_mgr, pve_mgr, task):
                    task.log("Stopping the source VM on ESXi...")
                    if not _stop_source(vmware_mgr, task, wait=30):
                        task.log("Force stopping...")
                        vmware_mgr.vm_power_action(task.vm_id, 'reset')
                        time.sleep(2)
                        vmware_mgr.vm_power_action(task.vm_id, 'stop')
                        time.sleep(5)
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
                time.sleep(2)
                
                _do_sshfs_boot_migration(pve_mgr, task, vmware_mgr, esxi_host, esxi_user, esxi_pass,
                                         datastore, vm_dir, descriptor_files, disk_bus, mnt_path,
                                         v2p_tmpdir=v2p_tmpdir)
                return
            
            if not vol_id:
                task.set_phase('failed', f'Transfer failed for {desc_file}')
                _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
                return
            
            # Resolve flat file path for later delta sync
            flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
            esxi_flat = f"/vmfs/volumes/{datastore}/{vm_dir}/{flat_file}"
            presync_volumes.append((vol_id, vol_path, esxi_flat, disk_size))
            presync_index.append(i)
            
            # Attach the volume to the VM
            attach_cmd = f"qm set {task.proxmox_vmid} --{disk_bus}{i} {shlex.quote(vol_id)}{task._disk_attach_opts(vol=vol_id)} 2>&1"
            rc_at, out_at, _ = _pve_node_exec(pve_mgr, task.target_node, attach_cmd, timeout=30)
            if rc_at == 0:
                task.log(f"  Disk {i} attached as {disk_bus}{i} ({vol_id})")
            else:
                # NS May 2026 (#222): used to just warn — silent failure left the
                # disk orphaned in storage so users had to `qm rescan` after.
                out_full = str(out_at or '').strip()
                # #438: full output to the log + tail to the phase (qm's success notice
                # prints before the real error, so a head-cut buried it).
                task.log(f"  ✗ qm set --{disk_bus}{i} failed (rc={rc_at}): {out_full}")
                task.set_phase('failed', f'qm set --{disk_bus}{i} → {out_full[-300:]}')
                _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                return

            task.log(f"Pre-sync disk {i}: complete")
            task.update_progress(dk, disk_size, disk_size)
        
        task.log("=== PRE-SYNC COMPLETE ===")

        # verify=full: the base the pre-sync read is frozen by the migration
        # snapshot (or the VM is off), so each copy is compared with it now, before the VM is
        # stopped. The delta sync after it compares every block of the final source again.
        if task.verify_mode == 'full':
            ok_fc, why_fc, _ = _full_check(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                                           {i: (v[0], v[1]) for i, v in zip(presync_index, presync_volumes)},
                                           'the pre-sync copies')
            if not ok_fc:
                task.set_phase('failed', f'{why_fc} - the source VM was not touched')
                _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except: pass
                return

        if stopped_for_presync:
            # VM was stopped during pre-sync -- we have a clean copy, skip delta-sync
            task.log("=== SKIPPING DELTA SYNC (VM was stopped, copy is clean) ===")
            task.set_phase('delta_sync')
            task.log("No delta sync needed - disks are already consistent")
            # Track downtime from when we stopped
            task.set_phase('cutover')
        else:
            # Normal path: VM still running, do checksums + delta sync
            task.log("Pre-computing Proxmox checksums (VM still running)...")
            presync_checksums = {}
            for i, (vol_id, vol_path, esxi_flat, flat_size) in zip(presync_index, presync_volumes):
                num_blocks = (flat_size + DELTA_BLOCK_SIZE - 1) // DELTA_BLOCK_SIZE
                task.log(f"  Checksumming disk {i}: {num_blocks} blocks...")
                sums = _pve_block_checksums(pve_mgr, task.target_node, vol_path, flat_size)
                if sums:
                    presync_checksums[i] = sums
                    task.log(f"  Disk {i}: {len(presync_checksums[i])} checksums computed")
                else:
                    task.log(f"  Disk {i}: checksum failed, will do full comparison during downtime")
        
            # ================================================================
            # PHASE: DELTA SYNC (brief downtime - block-level sync)
            # VM stopped → compare checksums → transfer only changed blocks
            # ================================================================
            # MK Nov 2026 - stage 1 of the in-guest Windows preparation while the source still serves
            _guest_prep_stage1(vmware_mgr, pve_mgr, task)
            task.set_phase('delta_sync')
            task.log("=== DELTA SYNC: DOWNTIME STARTS ===")
        
            # stop the source on ESXi (unlocks VMDKs for SSH dd access); a guest prepared in ESXi shuts itself down
            if _source_off_for_cutover(vmware_mgr, pve_mgr, task):
                task.log("VM powered off by the Windows preparation")
            else:
                task.log("Stopping the source VM on ESXi...")
                if not _stop_source(vmware_mgr, task, wait=60):
                    task.log("WARNING: VM may not be fully stopped yet")
        
            # Delete migration snapshot (consolidates delta back into base VMDK)
            task.log("Deleting migration snapshot (consolidating delta)...")
            del_snap = vmware_mgr.delete_migration_snapshot(task.vm_id)
            if 'error' in del_snap:
                task.log(f"Snapshot deletion warning: {del_snap.get('error', '')}")
            else:
                task.log("Snapshot deleted, VMDKs consolidated")
            # Small delay for ESXi to finish consolidation
            time.sleep(3)
        
            # Delta sync each disk (only changed blocks)
            for i, (vol_id, vol_path, esxi_flat, flat_size) in zip(presync_index, presync_volumes):
                dk = f'disk{i}'
                task.log(f"Delta sync disk {i}: comparing blocks...")
            
                ok = _delta_sync_blocks(
                    pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                    esxi_flat, vol_path, flat_size, i,
                    pve_checksums=presync_checksums.get(i)
                )
                if not ok:
                    task.log(f"  WARNING: Block delta failed, falling back to full re-download...")
                    # Detach old disk, free volume, re-download
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"qm set {task.proxmox_vmid} --delete {disk_bus}{i} 2>/dev/null", timeout=15)
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"pvesm free '{vol_id}' 2>/dev/null", timeout=30)
                
                    new_vol_id, new_vol_path = _ssh_pipe_transfer(
                        pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                        datastore, vm_dir, descriptor_files[i], i
                    )
                    if not new_vol_id:
                        task.set_phase('failed', f'Delta sync failed for disk {i}')
                        _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                        return
                
                    attach_cmd = f"qm set {task.proxmox_vmid} --{disk_bus}{i} {shlex.quote(new_vol_id)}{task._disk_attach_opts(vol=new_vol_id)} 2>&1"
                    _pve_node_exec(pve_mgr, task.target_node, attach_cmd, timeout=30)
                    task.log(f"  Full re-download complete ({new_vol_id})")
                    if task.verify_mode == 'full':
                        ok_fc, why_fc, _ = _full_check(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                                                       {i: (new_vol_id, new_vol_path)}, f'disk {i} copied again')
                        if not ok_fc:
                            # this run stopped the source for the delta sync: bring it back
                            try:
                                vmware_mgr.vm_power_action(task.vm_id, 'start')
                                why_fc += ' - the source VM was powered back on'
                            except Exception as _pe:
                                why_fc += f' - powering the source VM back on failed: {_pe}'
                            task.set_phase('failed', f'{why_fc}; the target VM {task.proxmox_vmid} was not started')
                            _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
                            return
            
                task.update_progress(dk, task.disk_progress[dk]['total'], task.disk_progress[dk]['total'])
        
            task.log("=== DELTA SYNC COMPLETE ===")
        
            # ================================================================
        # PHASE: CUTOVER
        # ================================================================
        # #562 — optional operator-scheduled cutover. Only hold if the source VM was
        # still running (i.e. we actually did a live delta sync); if it was stopped for
        # the pre-sync copy, holding here would only extend downtime, so skip.
        task.await_cutover_confirmation(source_running=not stopped_for_presync)
        task.set_phase('cutover')
        _pve_node_exec(pve_mgr, task.target_node,
            f"qm set {task.proxmox_vmid} --boot order={disk_bus}0 2>&1", timeout=15)

        # NS Apr 2026 — allocate persistent efidisk0 for OVMF guests so NVRAM (Boot
        # entries, MS keys) survives reboots. Without this Proxmox falls back to
        # /tmp/<vmid>-ovmf.fd throwaway NVRAM and the VM PXE-loops post-V2P.
        if bios == 'ovmf':
            pending = getattr(task, '_pending_efidisk', None) or {'efitype': '4m', 'pre_enrolled_keys': '1'}
            pre_keys = pending.get('pre_enrolled_keys', '1')
            _pve_node_exec(pve_mgr, task.target_node,
                f"qm set {task.proxmox_vmid} --efidisk0 {shlex.quote(task.target_storage)}:1,efitype=4m,pre-enrolled-keys={pre_keys} 2>&1",
                timeout=15)
            task.log(f"  EFI disk allocated (OVMF, pre-enrolled-keys={pre_keys})")

        # NS Apr 2026 — check target LUN sector size, inject 512b emulation if 4Kn
        _ensure_guest_sector_size_512(pve_mgr, task, disk_bus, len(descriptor_files))

        # NS Apr 2026 — register UEFI fallback loader so OVMF boots Windows without NVRAM entry
        if str(getattr(task, 'config', {}).get('bios', '')).lower() == 'ovmf' or True:
            # always try; helper bails harmlessly if disk has no Microsoft loader
            _register_uefi_fallback_loader(pve_mgr, task)
        try: _inject_virtio_drivers(pve_mgr, task)
        except Exception as _ve: _virtio_not_injected(task, _ve)
        _after_injection(pve_mgr, task)

        # MK Nov 2026 - the two-stage boot of a Windows guest (with start_after off as well)
        _two_stage_on = _two_stage_stage(pve_mgr, task)
        if _two_stage_on:
            _ts_outcome, _ts_why = _two_stage_boot(pve_mgr, task)
            _started = _ts_outcome == 'running'
            if _started:
                task.log(f"VM {task.proxmox_vmid} running (two-stage boot {task._two_stage.get('state')}) - DOWNTIME ENDS")
            elif _ts_outcome != 'stopped':
                _result_warning(task, f"The target VM {task.proxmox_vmid} did not start: {_ts_why}. Look at it on "
                                      f"Proxmox VE and start it there.")
        elif task.start_after:
            task.log("Starting VM on Proxmox...")
            _started = _start_or_warn(pve_mgr, task, f"VM {task.proxmox_vmid} started - DOWNTIME ENDS")
        else:
            _started = False
        # MK Nov 2026 - the downtime of this path ended when the cutover began, before the
        # driver injection, the start and a two-stage boot: it ends with the start now, and only
        # with one that ran
        if task.downtime_start and _started:
            task.downtime_end = datetime.now()
            task.total_downtime_seconds = round((task.downtime_end - task.downtime_start).total_seconds(), 1)
        elif task.downtime_start:
            # nothing runs, so the downtime is not over: the figure the phase hook took when the
            # cutover began is none, and no later phase may take one either
            task.downtime_start = task.downtime_end = task.total_downtime_seconds = None
        
        # ================================================================
        # VERIFY + CLEANUP
        # ================================================================
        task.set_phase('verify')
        time.sleep(8)
        try:
            vs = pve_mgr._api_get(
                f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                f"/qemu/{task.proxmox_vmid}/status/current")
            if vs.status_code == 200:
                task.log(f"VM status: {vs.json().get('data', {}).get('status', '?')}")
        except: pass
        
        task.set_phase('cleanup')
        _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
        task.log("SSHFS unmounted")
        if task.start_after and not _two_stage_on:
            _guest_log_after_start(pve_mgr, task)
        if task.remove_source:
            _remove_source_once_target_runs(pve_mgr, vmware_mgr, task)
        
        task.set_phase('completed')
        dt_msg = f" (downtime: {task.total_downtime_seconds:.1f}s)" if task.total_downtime_seconds else ""
        task.log(f"COMPLETED{dt_msg}: {task.vm_name} -> VMID {task.proxmox_vmid}")
        
    except V2PCutoverCancelled as _cc:
        _guest_prep_abort(task)
        # #562 — operator cancelled (or the confirmation gate timed out) BEFORE the
        # switchover. The source VM was never suspended, so it's still running and
        # serving — mark the run 'cancelled' (not the red 'failed'), tear down only the
        # staging mount + migration snapshot, and scrub credentials. The half-built
        # target VM is left in place exactly as a mid-run failure would (same behaviour).
        task.error = str(_cc)
        task.phase = 'cancelled'
        task.status = 'cancelled'
        task.completed_at = datetime.now()
        task.log(f"CANCELLED: {_cc}")
        try: task._scrub_credentials()
        except Exception: pass
        try: _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
        except Exception: pass
        try:
            vmware_mgr = vmware_managers.get(task.vmware_id)
            if vmware_mgr:
                try: vmware_mgr.delete_migration_snapshot(task.vm_id)
                except Exception: pass
                for sn in list(getattr(task, '_extra_snapshots', []) or []):
                    try:
                        snap_list = vmware_mgr.get_snapshots(task.vm_id).get('data', []) or []
                        tgt = next((s for s in snap_list if s.get('name') == sn), None)
                        if tgt:
                            vmware_mgr.delete_snapshot(task.vm_id, str(tgt.get('snapshot') or tgt.get('id') or ''))
                    except Exception: pass
        except Exception: pass
        try:
            broadcast_sse('vmware_migration', {
                'id': task.id, 'phase': task.phase, 'status': task.status,
                'progress': task.progress, 'vm_name': task.vm_name,
                'error': task.error, 'disk_progress': task.disk_progress
            })
        except Exception: pass
        return
    except Exception as e:
        _guest_prep_abort(task)
        task.set_phase('failed', str(e))
        try: _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
        except: pass
        # NS Apr 2026 — recovery: don't leave the source ESXi VM stuck in a
        # bad state. If we suspended it for cutover, resume it. Then clean up
        # any named v2p_* snapshots and the migration snapshot.
        try:
            vmware_mgr = vmware_managers.get(task.vmware_id)
            if vmware_mgr:
                if getattr(task, '_source_suspended', False):
                    try:
                        vmware_mgr.vm_power_action(task.vm_id, 'start')
                        task.log("Source VM resumed after failure")
                        task._source_suspended = False
                    except Exception as _re:
                        task.log(f"Source resume failed: {_re}")
                # Best-effort named-snapshot cleanup
                for sn in list(getattr(task, '_extra_snapshots', []) or []):
                    try:
                        snap_list = vmware_mgr.get_snapshots(task.vm_id).get('data', []) or []
                        target = next((s for s in snap_list if s.get('name') == sn), None)
                        if target:
                            vmware_mgr.delete_snapshot(task.vm_id, str(target.get('snapshot') or target.get('id') or ''))
                    except Exception:
                        pass
                try:
                    vmware_mgr.delete_migration_snapshot(task.vm_id)
                    task.log("Cleaned up migration snapshot after failure")
                except Exception:
                    pass
        except Exception:
            pass
    finally:
        # #722 follow-up (mluenzer) — release any kernel rbd maps we created for a non-krbd RBD
        # target. The migrated guest runs through librbd, so these maps are pure leftovers; a krbd
        # storage is untouched (we only unmap the devices _pvesm_alloc_disk mapped itself). Runs on
        # both success and failure, after the guest has started.
        try:
            _unmap_v2p_rbd_devices(pve_mgr, task.target_node, task)
        except Exception:
            pass
        # the key Snapshot-Iterative put on ESXi for a node without sshpass
        try:
            _drop_area_copy_key(pve_mgr, task, esxi_host, esxi_user)
        except Exception:
            pass
        # MK Nov 2026 - a run that failed after the in-guest preparation released the guest
        # brings the source back on ESXi, wherever it stopped
        if task.status in ('failed', 'cancelled'):
            _guest_prep_rollback(task)
            try:
                _drop_empty_target(task)
            except Exception as _de:
                logging.warning(f"[V2P:{task.id}] empty target check failed: {_de}")


# the phases a run only reaches with data on the target, or with the source switched over
_PHASES_WITH_DATA = ('delta_sync', 'awaiting_confirmation', 'cutover', 'verify', 'cleanup', 'completed')


def _drop_empty_target(task):
    """Delete the VM a failed run created on Proxmox VE while nothing was copied into it.

    MK Nov 2026 - a run that stopped between the VM's creation and the first copy (an SSHFS
    mount that failed, change tracking the source refused) left an empty VM behind on the
    target node, which the next try did not reuse. Kept is every VM that holds data or may:
    one with a copied byte, one of a run that reached the switchover or the delta sync (the
    target starts only after those), and one that runs. Returns True when it was deleted."""
    vmid = getattr(task, 'proxmox_vmid', None)
    if not getattr(task, '_made_target', False) or not vmid:
        return False
    if any((d or {}).get('copied') for d in (task.disk_progress or {}).values()):
        return False
    if set(task.phase_times or {}) & set(_PHASES_WITH_DATA):
        return False
    pve_mgr = cluster_managers.get(task.target_cluster)
    if not pve_mgr:
        return False
    base = f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}/qemu/{int(vmid)}"
    st = pve_mgr._api_get(f"{base}/status/current", timeout=20)
    if st.status_code != 200:
        task.log(f"VM {vmid} on {task.target_node} kept: its state could not be read ({st.status_code})")
        return False
    if (st.json().get('data') or {}).get('status') != 'stopped':
        return False
    r = pve_mgr._api_delete(base, params={'purge': 1, 'destroy-unreferenced-disks': 1}, timeout=60)
    upid = (r.json().get('data') if r.status_code == 200 else '') or ''
    ok = r.status_code == 200
    if ok and upid:
        ok = False
        for _ in range(30):
            time.sleep(2)
            sr = pve_mgr._api_get(f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/"
                                  f"{task.target_node}/tasks/{upid}/status", timeout=20)
            d = (sr.json().get('data') or {}) if sr.status_code == 200 else {}
            if d.get('status') == 'stopped':
                ok = d.get('exitstatus') == 'OK'
                break
    if ok:
        task._made_target = False
        task.log(f"Removed the empty VM {vmid} this run had created on {task.target_node}: "
                 f"nothing was copied into it")
    else:
        task.log(f"VM {vmid} on {task.target_node} is empty but could not be removed "
                 f"({r.status_code}): delete it on the node")
    return ok


# NS Apr 2026 — 4K-sector iSCSI LUN fix. Lots of SAN targets (TrueNAS LIO, some
# netapp, enterprise arrays) advertise LUNs with 4K logical sector size by default.
# Source VMDKs on VMFS6 are 512b though, and Windows/Linux guests parse GPT assuming
# the sector size the block device reports. If the guest suddenly sees 4K where the
# on-disk GPT was written for 512b, partition offsets shift by 8x → GPT not found →
# boot loop / INACCESSIBLE_BOOT_DEVICE. Fix: probe the target volume on the Proxmox
# node right after disks are attached, and if we detect a >512b logical sector size,
# inject `qm set --args "-set device.<scsiN>.logical_block_size=512 ..."` so QEMU
# emulates 512b to the guest regardless of what the backing LUN reports.
# NS Apr 2026 — V2P from VMware loses the .nvram blob (EFI boot variables) because
# we only copy the .vmdk(s). Without NVRAM entries, OVMF only has the default boot
# discovery — it scans for \EFI\BOOT\BOOTX64.EFI but Microsoft installs to
# \EFI\Microsoft\Boot\bootmgfw.efi. Result: PXE/HTTP-boot loop and no usable disk
# entry in the Boot Manager. Workaround: copy bootmgfw.efi to the removable-media
# default path so OVMF auto-discovers it.
def _register_uefi_fallback_loader(pve_mgr, task, guest_running=False):
    # JB Nov 2026 (#1268) - guest_running: the guest has this disk open, so only look. A vfat mounted on both
    # sides ends up damaged, for the same reason the live pivot leaves the VirtIO injection out
    try:
        vol_id = task.boot_volume()
        if not vol_id:
            task.log("EFI fallback: no volume of the boot disk is known, skipping")
            return
        _rc, vol_path, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"pvesm path {shlex.quote(vol_id)} 2>/dev/null", timeout=10)
        vol_path = str(vol_path or '').strip()
        if not vol_path:
            task.log("EFI fallback: could not resolve volume path, skipping")
            return
        # #722 follow-up — a non-krbd RBD storage resolves to a librbd URI, not a block device, so the
        # loopback below would bail with 'volume not a block device'. Map it to /dev/rbdN (tracked so
        # the migration teardown unmaps it) and use that.
        if vol_path.startswith('rbd:') and guest_running:
            task.log("EFI fallback: not checked while the VM runs on this RBD volume. "
                     "A Windows guest without EFI/BOOT/BOOTX64.EFI may need a boot entry after a restart")
            return
        if vol_path.startswith('rbd:'):
            _mapped_efi = _map_rbd_uri_to_device(pve_mgr, task.target_node, vol_id, vol_path)
            if not _mapped_efi:
                task.log("EFI fallback: non-krbd RBD volume could not be mapped, skipping (non-fatal)")
                return
            _rbd_map_sink(task).append(_mapped_efi)
            vol_path = _mapped_efi
        task.log(f"EFI fallback: {'checking' if guest_running else 'registering'} BOOTX64.EFI on {vol_path}")
        # Combined script — losetup with 512b sector override, partprobe, identify ESP,
        # mount RW, copy loader, cleanup. Idempotent: if BOOTX64.EFI already exists with
        # same content, no-op. Read-only check first; write only if needed.
        # NS Apr 2026 — script: activate LV, loopback w/ 512b sector emulation, scan for ESP,
        # mount RW, copy bootmgfw.efi to UEFI default fallback path. losetup -fP creates
        # partitions automatically — no need for partprobe (which isn't on minimal Proxmox).
        script = (
            "#!/bin/bash\n"
            f"VOL={shlex.quote(vol_path)}\n"
            "lvchange -ay \"$VOL\" 2>/dev/null || true\n"
            "[ -b \"$VOL\" ] || { echo 'volume not a block device'; exit 1; }\n"
            "TMPDIR=$(mktemp -d /tmp/v2p-efi-XXXXXX)\n"
            "MNT=\"$TMPDIR/esp\"; mkdir -p \"$MNT\"\n"
            "LOOP=\"\"\n"
            "cleanup() { umount \"$MNT\" 2>/dev/null||true; "
            "[ -n \"$LOOP\" ] && losetup -d \"$LOOP\" 2>/dev/null||true; "
            "rm -rf \"$TMPDIR\"; }\n"
            "trap cleanup EXIT\n"
            f"LOOP=$(losetup {'-r ' if guest_running else ''}-b 512 -fP --show \"$VOL\" 2>&1)\n"
            "[ -b \"$LOOP\" ] || { echo \"losetup failed: $LOOP\"; exit 1; }\n"
            "# Wait briefly for partition nodes to materialize\n"
            "for i in 1 2 3 4 5; do ls -1 ${LOOP}p* 2>/dev/null | head -1 >/dev/null && break; sleep 1; done\n"
            "ESP=\"\"\n"
            "for p in ${LOOP}p*; do [ -e \"$p\" ] || continue; "
            "T=$(blkid -s TYPE -o value \"$p\" 2>/dev/null); "
            "[ \"$T\" = vfat ] || continue; "
            "PT=$(blkid -s PART_ENTRY_TYPE -o value \"$p\" 2>/dev/null); "
            "if [ \"$PT\" = c12a7328-f81f-11d2-ba4b-00a0c93ec93b ]; then ESP=$p; break; fi; "
            "[ -z \"$ESP\" ] && ESP=$p; done\n"
            "[ -n \"$ESP\" ] || { echo 'no ESP partition found'; exit 1; }\n"
            f"mount -t vfat -o {'ro' if guest_running else 'rw'} \"$ESP\" \"$MNT\" || {{ echo 'mount failed'; exit 1; }}\n"
            "MGR=\"$MNT/EFI/Microsoft/Boot/bootmgfw.efi\"\n"
            "[ -f \"$MGR\" ] || { echo 'bootmgfw.efi not present (not a Windows ESP?)'; exit 0; }\n"
            "DST=\"$MNT/EFI/BOOT/BOOTX64.EFI\"\n"
            "if [ -f \"$DST\" ] && cmp -s \"$MGR\" \"$DST\"; then "
            "echo 'fallback loader already in place'; exit 0; fi\n"
        )
        if guest_running:
            # NS Nov 2026 (#1268) - a loader that differs from bootmgfw.efi is normal after Windows updates
            # and boots, only a missing one is worth a warning
            script += ("if [ -f \"$DST\" ]; then echo 'a different fallback loader is there, left as it is "
                       "while the VM runs'; else echo 'no BOOTX64.EFI, nothing written while the VM runs'; fi\n")
        else:
            script += ("mkdir -p \"$MNT/EFI/BOOT\"\n"
                       "cp -f \"$MGR\" \"$DST\" && sync && echo 'fallback loader installed'\n")
        sf = _write_node_script(pve_mgr, task.target_node, script,
                                f"efi-fallback-{task.proxmox_vmid}")
        if not sf:
            task.log("EFI fallback loader skipped (non-fatal): the script could not be written")
            return
        rc, out, err = _pve_node_exec(pve_mgr, task.target_node,
            f"bash {sf} 2>&1; rm -f {sf}", timeout=120)
        out_str = str(out or '').strip()
        if rc == 0 and ('installed' in out_str or 'already in place' in out_str):
            task.log(f"EFI fallback loader: {out_str.splitlines()[-1] if out_str else 'OK'}")
        elif rc == 0 and guest_running and 'no BOOTX64.EFI' in out_str:
            _result_warning(task, "EFI fallback loader: the VM runs on this disk, so BOOTX64.EFI was not written to "
                                  "its EFI partition. If this Windows guest does not boot after a full stop and "
                                  "start, copy EFI\\Microsoft\\Boot\\bootmgfw.efi to EFI\\Boot\\bootx64.efi there "
                                  "(mountvol S: /S inside the guest, create the folder if it is missing).")
        else:
            task.log(f"EFI fallback loader skipped (non-fatal): rc={rc} {out_str[-300:]}")
    except Exception as e:
        task.log(f"EFI fallback registration failed (non-fatal): {e}")


# NS Apr 2026 — Offline VirtIO driver injection. Opt-in. Lifted from virt-v2v's
# approach but slimmed down for our pipeline: we already have the disks materialized
# as Proxmox LVs by this point, so we losetup+kpartx them, ntfs-3g mount the largest
# NTFS partition, copy the right SYS/INF/CAT files out of virtio-win.iso, and merge
# a registry stub into the SYSTEM hive that flags the storage drivers as boot-critical.
# After this, net0 can switch to virtio. A boot disk on VirtIO SCSI is another matter on
# Windows 11 / Server 2025: they bind vioscsi only after one boot that saw such a device
# (#1248), the two-stage boot (core/v2p_twostage.py) gives them that boot.
#
# Tools needed on the Proxmox node: kpartx, ntfs-3g, libhivex-bin (hivexregedit),
# losetup. We auto-apt-install if missing (one-time cost ~5s).
#
# Source ISO: looked up in standard PVE template paths first, then user-configured path.
# User can drop virtio-win.iso into /var/lib/vz/template/iso/ or any pvesm-managed iso storage.
_VIRTIO_DRIVERS = ['viostor', 'vioscsi', 'NetKVM', 'Balloon', 'pvpanic', 'qemupciserial', 'vioserial', 'viorng']


def _detect_windows_driver_subdir(version_str, build_str):
    """Map detected Windows version/build to a virtio-win.iso subdirectory."""
    v = (version_str or '').lower()
    b = (build_str or '').strip()
    # Build-number table is more reliable than ProductName which lies on Server SKUs
    try:
        b_int = int(b)
    except Exception:
        b_int = 0
    # Server first (more specific), then client
    if 'server 2025' in v or b_int >= 26100:
        return '2k25/amd64'
    if 'server 2022' in v or b_int == 20348:
        return '2k22/amd64'
    if 'server 2019' in v or b_int == 17763:
        return '2k19/amd64'
    if 'server 2016' in v or b_int == 14393:
        return '2k16/amd64'
    if 'server 2012 r2' in v or b_int == 9600:
        return '2k12R2/amd64'
    if 'server 2012' in v or b_int == 9200:
        return '2k12/amd64'
    if 'server 2008 r2' in v or b_int == 7601:
        return '2k8R2/amd64'
    if 'windows 11' in v or b_int >= 22000:
        return 'w11/amd64'
    if 'windows 10' in v or (10240 <= b_int <= 19999):
        return 'w10/amd64'
    if 'windows 8.1' in v or b_int == 9600:
        return 'w8.1/amd64'
    if 'windows 8' in v:
        return 'w8/amd64'
    if 'windows 7' in v or b_int == 7601:
        return 'w7/amd64'
    # Default — most modern guests
    return 'w11/amd64'


def _result_warning(task, msg):
    """Log msg and keep it on the task, whose result in the UI lists it next to the
    outcome. For a problem the migration finishes despite."""
    msg = getattr(task, '_redact', str)(msg)
    task.log(f"WARNING: {msg}")
    warnings = getattr(task, 'warnings', None)
    if not isinstance(warnings, list):
        warnings = task.warnings = []
    if msg not in warnings:
        warnings.append(msg)


def _virtio_not_injected(task, why):
    """MK Nov 2026 (#1245) - the drivers were asked for and the guest boots without them.
    That used to be one log line under a COMPLETED. Returns False for the caller."""
    why = str(why).strip()[:300].rstrip('. ') or 'an unexpected error'
    _result_warning(task, f"VirtIO drivers were not injected: {why}. "
                          "The guest boots without them, install them from the virtio-win "
                          "ISO after the first boot.")
    return False


# what the node script prints right before it gives up (first one in the output wins)
_VIRTIO_SCRIPT_FAILURES = (
    'ISO_MOUNT_FAILED', 'NOSYMFOLLOW_FAILED', 'NOT_A_BLOCK_DEVICE', 'RBD_PARSE_FAILED', 'RBD_MAP_FAILED',
    'NOT_A_FILE', 'qemu-nbd missing', 'NBD_CONNECT_FAILED', 'UNSUPPORTED_STORAGE_TYPE',
    'LOSETUP_FAILED', 'NO_NTFS_FOUND', 'NTFS_MOUNT_FAILED', 'NTFS_NOT_RW', 'NO_WINDOWS_DIR',
    'NO_DRIVERS_COPIED', 'HIVEX_MERGE_FAILED',
)


def _inject_virtio_drivers(pve_mgr, task):
    """Offline-inject VirtIO drivers into the boot disk's Windows install.

    Touches only the first attached disk (assumed boot). Returns True on success.
    On any error we log, put a warning into the result and return False. It never
    aborts the migration."""
    if not getattr(task, 'install_virtio_drivers', False):
        return False

    node = task.target_node
    # NS Apr 2026 — guard: if the Proxmox VM is already running we'd be writing
    # into a live NTFS underneath the running guest = corruption. Skip cleanly.
    try:
        st = pve_mgr._api_get(
            f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{node}/qemu/{task.proxmox_vmid}/status/current")
        running = (st.status_code == 200 and st.json().get('data', {}).get('status') == 'running')
        if running:
            task.log("[VirtIO] Skipped — VM is already running (sshfs_boot live-pivot path). "
                     "Use transfer_mode=offline/auto/snapshot_zero for offline pre-staging, "
                     "or install drivers post-boot via the virtio-win.iso CD-ROM.")
            return _virtio_not_injected(task, "the target VM was already running")
    except Exception:
        pass  # if the status probe fails, fall through and try injection anyway

    task.log("=== VirtIO driver injection (opt-in) ===")

    # 1) Tooling. losetup + ntfsfix come with util-linux/ntfs-3g.
    # python3-hivex for registry edits (Debian's libhivex-bin lacks hivexregedit
    # so we use the Python binding which is also more robust + idempotent), and
    # libhivex-bin for hivexsh, which the version probe below shells out to.
    # ceph-common (for `rbd map`) only installed on-demand inside the script
    # when STYPE=rbd, since most clusters don't use Ceph.
    #
    # MK Sep 2026 — this list used to carry qemu-utils and the probe used to require
    # qemu-nbd. On PVE that package conflicts with pve-qemu-kvm, so apt proposes to
    # remove it and takes proxmox-ve with it; pve-apt-hook aborts the whole run, which
    # is the only reason nodes survived this and also why python3-hivex and ntfs-3g
    # never got installed either. The #520 preflight 1700 lines up already tells
    # operators not to do exactly this — that fix never reached this call site. PVE
    # ships qemu-nbd via pve-qemu-kvm anyway, and the one branch that needs it checks
    # for it itself (file-based storage, below), so neither belongs here.
    #
    # hivexsh went the other way: used, never installed, and its failure swallowed by
    # 2>/dev/null — so VER_BUILD came back empty, the build table matched nothing and
    # every guest silently got the w11 driver variant with INJECTION_OK on top.
    # MK Nov 2026 (#1252) - checked and installed through _ensure_node_packages ('virtio' and
    # 'virtio_build' in v2p_packages), which keeps the last 25 lines of a failed apt-get
    ok_tools, missing_tools = _ensure_node_packages(pve_mgr, task, 'virtio', trust_apt=True, prefix='[VirtIO] ')
    if not ok_tools:
        why = ('could not be installed on the node' if _package_installs_allowed(task) else
               'are not installed on the node, and this migration may not install packages')
        return _virtio_not_injected(task, f"{' / '.join(missing_tools)} {why}")

    # hivexsh is checked separately and is NOT fatal. It only feeds the version probe,
    # and the script falls back to a driver variant without it — which for a Windows 11
    # guest is even the right one. Making it a hard requirement would abort migrations
    # on air-gapped nodes that worked before. Try to fetch it, then let the script say
    # NO_HIVEXSH and pick a fallback if it is still missing.
    if not _ensure_node_packages(pve_mgr, task, 'virtio_build', prefix='[VirtIO] ')[0]:
        task.log("[VirtIO] ! libhivex-bin not installed - the guest's Windows build "
                 "can't be read, so the driver variant is a guess")

    # 2) Locate ISO. User-set path wins (MK Nov 2026 - the search the Windows preset and the
    # in-guest preparation share, _find_virtio_iso)
    try:
        iso_path, iso_candidates = _find_virtio_iso(pve_mgr, task)
    except ValueError:
        task.log("[VirtIO] ✗ virtio_iso_path must be an absolute path to an .iso file - skipping")
        return _virtio_not_injected(task, "the virtio-win ISO path is not an absolute path to an .iso file")
    if not iso_path:
        task.log("[VirtIO] ⚠ virtio-win.iso not found — skipping. Searched: " + ", ".join(iso_candidates))
        task.log("[VirtIO]   Hint: drop virtio-win.iso into /var/lib/vz/template/iso/ or set virtio_iso_path")
        return _virtio_not_injected(task, "virtio-win.iso was not found on the node")
    task.log(f"[VirtIO] ISO: {iso_path}")

    # 3) Build a single shell script — easier to follow + we get one rc back.
    # NS Apr 2026 — storage-type-aware: lvm/iSCSI/zfs are already block devices,
    # rbd needs `rbd map`, file-based (dir/nfs/cifs/cephfs/glusterfs/btrfs with qcow2)
    # needs `qemu-nbd --connect`. After that, losetup -b 512 -fP wraps for 512b sectors.
    vol_id = task.boot_volume()
    if not vol_id:
        task.log("[VirtIO] no volume of the boot disk is known, skipping")
        return _virtio_not_injected(task, "no volume of the boot disk is known")
    rc, vol_path, _ = _pve_node_exec(pve_mgr, node,
        f"pvesm path {shlex.quote(vol_id)} 2>/dev/null", timeout=10)
    vol_path = str(vol_path or '').strip()
    if not vol_path:
        task.log("[VirtIO] ✗ Could not resolve boot disk path")
        return _virtio_not_injected(task, "the path of the boot disk could not be resolved")
    # Detect storage type so the script knows which exposure path to take
    storage_type = _pve_storage_type(pve_mgr, node, vol_id.split(':', 1)[0])
    task.log(f"[VirtIO] Target storage type: {storage_type or 'unknown'} ({vol_path})")
    rbd_map = ''
    if storage_type == 'rbd':
        krbd_opts = {} if vol_path.startswith('rbd:') else \
            _ceph_storage_opts(pve_mgr, node, task.target_storage)
        rbd_map = ' '.join(shlex.quote(a) for a in _rbd_map_args(vol_path, krbd_opts))
        # the rbd CLI, installed by the script itself until #1252; the script only says so now
        _ensure_node_packages(pve_mgr, task, 'rbd', prefix='[VirtIO] ')

    drivers_arg = ' '.join(_VIRTIO_DRIVERS)
    # MK Nov 2026 - the first boot on KVM (core/v2p_winprep.py): the node helper reads the saved
    # network out of the copied registry and registers the first boot service; firstboot.cmd
    # travels in base64 (its CRLF line ends intact). Neither holds a secret.
    import base64
    from pegaprox.core import v2p_twostage, v2p_winprep
    wp_helper = _write_node_script(pve_mgr, node, v2p_winprep.helper_source(), 'winprep')
    wp_fb64 = _write_node_script(pve_mgr, node, base64.b64encode(v2p_winprep.firstboot_bytes()).decode('ascii'),
                                 'firstboot')
    if not (wp_helper and wp_fb64):
        task.log("[VirtIO] the first boot helper could not be written on the node, the network is not carried over")
    wp_nics = v2p_winprep.nic_pairs(pve_mgr, task)
    script = (
        "#!/bin/bash\n"
        "set -u\n"
        f"VOL={shlex.quote(vol_path)}\n"
        f"WINPREP={shlex.quote(wp_helper or '')}\n"
        f"FB64={shlex.quote(wp_fb64 or '')}\n"
        f"RUN={shlex.quote(str(getattr(task, 'id', '') or ''))}\n"
        f"NICS={shlex.quote(wp_nics)}\n"
        f"UNINSTALL_TOOLS={'1' if v2p_winprep.uninstall_tools_ok(task) else '0'}\n"
        f"VOL_ID={shlex.quote(vol_id)}\n"
        f"STYPE={shlex.quote(storage_type)}\n"
        f"RBD_MAP=({rbd_map})\n"
        f"ISO={shlex.quote(iso_path)}\n"
        f"DRIVERS=\"{drivers_arg}\"\n"
        "TMP=$(mktemp -d /tmp/v2p-virtio-XXXXXX)\n"
        "ISO_MNT=\"$TMP/iso\"; WIN_MNT=\"$TMP/win\"; mkdir -p \"$ISO_MNT\" \"$WIN_MNT\"\n"
        "LOOP=\"\"; NBD=\"\"; RBD=\"\"\n"
        # NS Apr 2026 — cleanup unwinds losetup → qemu-nbd → rbd in correct order.
        # Each branch is conditional, no-op if not used.
        "cleanup(){ "
        "  sync 2>/dev/null||true; "
        "  umount \"$WIN_MNT\" 2>/dev/null||true; "
        "  umount \"$ISO_MNT\" 2>/dev/null||true; "
        "  [ -n \"$LOOP\" ] && losetup -d \"$LOOP\" 2>/dev/null||true; "
        "  [ -n \"$NBD\" ] && qemu-nbd --disconnect \"$NBD\" 2>/dev/null||true; "
        "  [ -n \"$RBD\" ] && rbd unmap \"$RBD\" 2>/dev/null||true; "
        "  rm -rf \"$TMP\"; "
        "}\n"
        "trap cleanup EXIT\n"
        # MK Jan 2027 - the ISO may be a file the caller uploaded and the volume is the guest's,
        # and root copies from the one into the other. A link in either was resolved against
        # the node's files (a drivers/viostor.sys pointing at authorized_keys, a *.sys on the
        # ISO pointing at authkey.key), a device node opened the node's device. Both mounts
        # follow no link and open no device before anything below them is touched.
        + _ssh.NOLINKS_SH +
        # NS Oct 2026 (#1090) - CD filesystems only: a disk image under an .iso name is
        # refused instead of handed to the kernel's other filesystem parsers as root
        "mount -t iso9660,udf -o ro,loop \"$ISO\" \"$ISO_MNT\" || { echo 'ISO_MOUNT_FAILED'; exit 3; }\n"
        "nolinks \"$ISO_MNT\" ro || { echo 'NOSYMFOLLOW_FAILED: the ISO mount would follow symbolic links'; exit 3; }\n"
        # ── Expose target disk as a partitioned block device (BLK) ──
        "BLK=\"\"\n"
        "case \"$STYPE\" in\n"
        # LVM family + iSCSI direct-LUN + ZFS zvol — already block-devices
        "  lvm|lvmthin|iscsi|iscsidirect|zfspool|zfs)\n"
        "    lvchange -ay \"$VOL\" 2>/dev/null||true\n"
        "    [ -b \"$VOL\" ] || { echo \"NOT_A_BLOCK_DEVICE: $VOL\"; exit 2; }\n"
        "    BLK=\"$VOL\"\n"
        "    ;;\n"
        # Ceph RBD — rbd map produces /dev/rbdN
        # MK Nov 2026 (#1245) - pool, namespace, image and the storage's conf, monitors and
        # keyring come from the pvesm path, for krbd from the storage config (RBD_MAP, see
        # _rbd_map_args). The volume id is <storage>:<image> and has no pool in it. A krbd
        # image PVE has mapped is used as it is, and that map stays; only a map made here
        # is undone by cleanup.
        "  rbd)\n"
        "    command -v rbd >/dev/null || echo 'rbd cli missing - ceph-common is not installed'\n"
        "    if [ -b \"$VOL\" ]; then\n"
        "      BLK=\"$VOL\"\n"
        "    else\n"
        "      [ ${#RBD_MAP[@]} -gt 0 ] || { echo \"RBD_PARSE_FAILED: $VOL\"; exit 2; }\n"
        "      BLK=$(rbd \"${RBD_MAP[@]}\" 2>\"$TMP/rbd.err\" | tail -1)\n"
        "      [ -b \"$BLK\" ] || { echo \"RBD_MAP_FAILED: $(tr '\\n' ' ' <\"$TMP/rbd.err\" | tail -c 300)$BLK\"; exit 2; }\n"
        "      RBD=\"$BLK\"\n"
        "    fi\n"
        "    ;;\n"
        # File-based (qcow2 / raw on dir/NFS/CIFS/cephfs/glusterfs/btrfs/cetrafs) - qemu-nbd
        "  dir|nfs|cifs|cephfs|glusterfs|btrfs|cetrafs)\n"
        "    [ -f \"$VOL\" ] || { echo \"NOT_A_FILE: $VOL\"; exit 2; }\n"
        "    command -v qemu-nbd >/dev/null || { echo 'qemu-nbd missing'; exit 2; }\n"
        "    modprobe nbd max_part=16 2>/dev/null||true\n"
        "    NBD=\"\"\n"
        "    for n in $(seq 0 15); do "
        "      [ -b \"/dev/nbd$n\" ] || continue; "
        # MK Dec 2026 - read-write is what qemu-nbd does without an option: --read-only takes no
        # argument, and --read-only=off failed every connect (NBD_CONNECT_FAILED since 0.9.8)
        "      if qemu-nbd --connect=\"/dev/nbd$n\" \"$VOL\" 2>/dev/null; then "
        "        NBD=\"/dev/nbd$n\"; break; "
        "      fi; "
        "    done\n"
        "    [ -n \"$NBD\" ] || { echo 'NBD_CONNECT_FAILED — all /dev/nbd* busy or qemu-nbd error'; exit 2; }\n"
        "    # let kernel re-read partition table\n"
        "    sleep 1\n"
        "    BLK=\"$NBD\"\n"
        "    ;;\n"
        "  *)\n"
        "    echo \"UNSUPPORTED_STORAGE_TYPE: $STYPE\"; exit 2\n"
        "    ;;\n"
        "esac\n"
        # NS Apr 2026 — losetup -b 512 -fP wraps the resolved block device with
        # forced 512b logical sectors + partscan. This works whether $BLK is an LV,
        # a /dev/zvol, /dev/rbdN, or /dev/nbdN. Forces partition layout consistency
        # for guests authored on 512b but living on 4K LUN/zvol/RBD blocks.
        "LOOP=$(losetup -b 512 -fP --show \"$BLK\" 2>&1)\n"
        "[ -b \"$LOOP\" ] || { echo \"LOSETUP_FAILED:$LOOP\"; exit 4; }\n"
        # Wait briefly for partition nodes to materialize
        "for i in 1 2 3 4 5; do ls -1 ${LOOP}p* 2>/dev/null | head -1 >/dev/null && break; sleep 1; done\n"
        # Find largest NTFS partition (Windows volume)
        "WIN_PART=$(for p in ${LOOP}p*; do "
        "[ -b \"$p\" ] || continue; "
        "FT=$(blkid -s TYPE -o value \"$p\" 2>/dev/null); "
        "[ \"$FT\" = ntfs ] || continue; "
        "SZ=$(blockdev --getsize64 \"$p\" 2>/dev/null); "
        "echo \"$SZ $p\"; "
        "done | sort -rn | head -1 | awk '{print $2}')\n"
        "[ -n \"$WIN_PART\" ] || { echo 'NO_NTFS_FOUND'; "
        "echo 'partitions seen:'; ls -la ${LOOP}p* 2>/dev/null; "
        "echo 'blkid output:'; for p in ${LOOP}p*; do blkid \"$p\" 2>/dev/null; done; "
        "exit 5; }\n"
        "echo \"WIN_PART=$WIN_PART\"\n"
        # MK Nov 2026 - ntfsfix only for a volume ntfs-3g will not open for writing as it is.
        # ntfsfix resets the journal and sets the dirty flag, so Windows checks the volume at
        # its next boot; run on every volume, it left a C: Windows had shut down cleanly with
        # "requires an Online Scan" after each migration. norecover: ntfs-3g would clear an
        # unclean journal on its own and set no flag. A volume left by Fast Startup or a
        # crash (ntfs-3g refuses it or mounts it read only) still goes through ntfsfix.
        "NTFS_FIX=''\n"
        "if mount -t ntfs-3g -o rw,norecover,remove_hiberfile \"$WIN_PART\" \"$WIN_MNT\" 2>\"$TMP/ntfs.err\"; then\n"
        "  nolinks \"$WIN_MNT\" rw || { echo 'NOSYMFOLLOW_FAILED: the guest volume would follow symbolic links'; exit 6; }\n"
        "  if touch \"$WIN_MNT/.pegaprox-rw-test\" 2>/dev/null; then rm -f \"$WIN_MNT/.pegaprox-rw-test\"; "
        "else umount \"$WIN_MNT\"; NTFS_FIX=ro; fi\n"
        "else NTFS_FIX=refused; fi\n"
        "if [ -n \"$NTFS_FIX\" ]; then\n"
        "  WHY=$(grep -v '^[[:space:]]*$' \"$TMP/ntfs.err\" | head -2 | tr '\\n' ' ' | cut -c1-240)\n"
        "  ntfsfix \"$WIN_PART\" >\"$TMP/ntfsfix.log\" 2>&1 || echo \"ntfsfix exit=$?\"\n"
        "  mount -t ntfs-3g -o rw,recover,remove_hiberfile \"$WIN_PART\" \"$WIN_MNT\" || "
        "{ echo 'NTFS_MOUNT_FAILED'; cat \"$TMP/ntfsfix.log\"; exit 6; }\n"
        "  nolinks \"$WIN_MNT\" rw || { echo 'NOSYMFOLLOW_FAILED: the guest volume would follow symbolic links'; exit 6; }\n"
        "  echo \"NTFS_CHECK_SCHEDULED ${WHY:-ntfs-3g mounted it read only}\"\n"
        "else echo 'NTFS_CLEAN'; fi\n"
        # Sanity check that we actually got RW
        "touch \"$WIN_MNT/.pegaprox-rw-test\" 2>/dev/null && rm -f \"$WIN_MNT/.pegaprox-rw-test\" || "
        "{ echo 'NTFS_NOT_RW'; exit 6; }\n"
        # Find Windows directory (case-sensitive on ntfs-3g)
        "WDIR=\"\"; for d in Windows WINDOWS windows; do "
        "[ -d \"$WIN_MNT/$d/System32/config\" ] && { WDIR=\"$d\"; break; }; "
        "done\n"
        "[ -n \"$WDIR\" ] || { echo 'NO_WINDOWS_DIR'; exit 7; }\n"
        "echo \"WDIR=$WDIR\"\n"
        # Detect version via SOFTWARE hive
        "SOFTWARE=\"$WIN_MNT/$WDIR/System32/config/SOFTWARE\"\n"
        # Say so rather than falling through to the default variant with a straight face.
        "command -v hivexsh >/dev/null || echo 'NO_HIVEXSH (install libhivex-bin) "
        "— cannot read the guest Windows build, driver variant will be a guess'\n"
        "VER_NAME=$(hivexsh \"$SOFTWARE\" <<HEOF 2>/dev/null\n"
        "cd \\\\Microsoft\\\\Windows NT\\\\CurrentVersion\n"
        "lsval ProductName\n"
        "HEOF\n"
        ")\n"
        "VER_BUILD=$(hivexsh \"$SOFTWARE\" <<HEOF 2>/dev/null\n"
        "cd \\\\Microsoft\\\\Windows NT\\\\CurrentVersion\n"
        "lsval CurrentBuildNumber\n"
        "HEOF\n"
        ")\n"
        "echo \"VER_NAME=$VER_NAME\"\n"
        "echo \"VER_BUILD=$VER_BUILD\"\n"
        # NS May 2026 (#222) — pick subdir from actual VER_BUILD; some isos
        # ship Server 2025 vioscsi only under 2k25/, w11/ might be missing it.
        # Try multiple subdirs per driver; first hit wins.
        "case \"$VER_BUILD\" in\n"
        "  26100|26200|26300|26400|26500) PRIMARY=\"2k25/amd64\"; FALLBACKS=\"w11/amd64\" ;;\n"
        "  20348)                          PRIMARY=\"2k22/amd64\"; FALLBACKS=\"w11/amd64\" ;;\n"
        "  17763)                          PRIMARY=\"2k19/amd64\"; FALLBACKS=\"w10/amd64\" ;;\n"
        "  14393)                          PRIMARY=\"2k16/amd64\"; FALLBACKS=\"w10/amd64\" ;;\n"
        "  9600)                           PRIMARY=\"2k12R2/amd64\"; FALLBACKS=\"w8.1/amd64\" ;;\n"
        "  *)\n"
        "    # consume Win-build hints when no Server match\n"
        "    if [ \"$VER_BUILD\" -ge 22000 ] 2>/dev/null; then\n"
        "      PRIMARY=\"w11/amd64\"; FALLBACKS=\"2k25/amd64 2k22/amd64\"\n"
        "    elif [ \"$VER_BUILD\" -ge 10240 ] 2>/dev/null; then\n"
        "      PRIMARY=\"w10/amd64\"; FALLBACKS=\"2k19/amd64 w11/amd64\"\n"
        "    else\n"
        "      PRIMARY=\"${VIRTIO_SUBDIR:-w11/amd64}\"; FALLBACKS=\"\"\n"
        "    fi\n"
        "    ;;\n"
        "esac\n"
        # Allow operator override (use :- to be safe under nounset/strict mode)
        "[ -n \"${VIRTIO_SUBDIR:-}\" ] && PRIMARY=\"$VIRTIO_SUBDIR\"\n"
        "echo \"SUBDIR_PRIMARY=$PRIMARY\"; echo \"SUBDIR_FALLBACKS=$FALLBACKS\"\n"
        # For backwards-compat with downstream log parsing
        "SUBDIR=\"$PRIMARY\"\n"
        "echo \"SUBDIR=$SUBDIR\"\n"
        # Copy SYS / INF / CAT for each driver — try PRIMARY first, then FALLBACKS
        "DRV_DEST=\"$WIN_MNT/$WDIR/System32/drivers\"\n"
        "INF_DEST=\"$WIN_MNT/$WDIR/INF\"\n"
        # Windows reads .cat from the catalogue store, not from beside the .sys. The
        # GUID is the driver-package class store and is fixed.
        "CAT_DEST=\"$WIN_MNT/$WDIR/System32/CatRoot/"
        "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\"\n"
        "mkdir -p \"$INF_DEST\" \"$CAT_DEST\" 2>/dev/null||true\n"
        "COPIED=0\n"
        "for D in $DRIVERS; do "
        "SRC=\"\"; "
        "for SUB in \"$PRIMARY\" $FALLBACKS; do "
        "  CAND=\"$ISO_MNT/$D/$SUB\"; "
        "  [ -d \"$CAND\" ] && [ -n \"$(ls $CAND/*.sys 2>/dev/null)\" ] && { SRC=\"$CAND\"; break; }; "
        "done; "
        "[ -n \"$SRC\" ] || { echo \"SKIP $D (none of: $PRIMARY $FALLBACKS)\"; continue; }; "
        "if cp -f \"$SRC\"/*.sys \"$DRV_DEST/\" 2>/dev/null; then "
        "  cp -f \"$SRC\"/*.inf \"$INF_DEST/\" 2>/dev/null||true; "
        "  cp -f \"$SRC\"/*.cat \"$CAT_DEST/\" 2>/dev/null||true; "
        "  COPIED=$((COPIED+1)); "
        "  echo \"COPIED $D ($SRC)\"; "
        "else "
        "  echo \"COPY_FAILED $D (mount RO?)\"; "
        "fi; "
        "done\n"
        "[ \"$COPIED\" -gt 0 ] || { echo 'NO_DRIVERS_COPIED'; exit 8; }\n"
        # Inject SYSTEM-hive registry: CriticalDeviceDatabase + Services for storage drivers.
        # MK Oct 2026 (#823) - into the control set(s) Select names, not a fixed
        # ControlSet001. Default is what the next boot loads, Current what the last boot
        # used (and what virt-v2v writes to); normally the same set. A set that is not
        # there is never created - Windows would not boot from it anyway.
        # NS Apr 2026 — using python3-hivex (well-supported on Debian/Proxmox) instead of
        # hivexregedit which Debian's libhivex-bin doesn't ship.
        "SYSTEM_HIVE=\"$WIN_MNT/$WDIR/System32/config/SYSTEM\"\n"
        "python3 - \"$SYSTEM_HIVE\" << 'PYEOF' || { echo 'HIVEX_MERGE_FAILED'; exit 9; }\n"
        "import sys, hivex\n"
        "from hivex.hive_types import REG_DWORD, REG_SZ, REG_EXPAND_SZ\n"
        "h = hivex.Hivex(sys.argv[1], write=True)\n"
        "def navigate(parent, parts):\n"
        "    n = parent\n"
        "    for p in parts:\n"
        "        ch = h.node_get_child(n, p)\n"
        "        if ch is None:\n"
        "            ch = h.node_add_child(n, p)\n"
        "        n = ch\n"
        "    return n\n"
        "def set_dword(node, key, val):\n"
        "    h.node_set_value(node, {'key': key, 't': REG_DWORD,\n"
        "        'value': val.to_bytes(4, 'little')})\n"
        "def set_sz(node, key, val):\n"
        "    h.node_set_value(node, {'key': key, 't': REG_SZ,\n"
        "        'value': (val + '\\u0000').encode('utf-16-le')})\n"
        "def set_expand_sz(node, key, val):\n"
        "    h.node_set_value(node, {'key': key, 't': REG_EXPAND_SZ,\n"
        "        'value': (val + '\\u0000').encode('utf-16-le')})\n"
        # NS May 2026 — only register drivers whose .sys actually got copied.
        # Setting Start=0 for a missing miniport bricks Windows boot
        # (BSOD INACCESSIBLE_BOOT_DEVICE before usermode), so we skip any
        # service whose backing file isn't present on the target FS.
        "import os\n"
        "drv_root = os.path.dirname(sys.argv[1]) + '/../drivers'\n"
        "have_viostor = os.path.exists(drv_root + '/viostor.sys')\n"
        "have_vioscsi = os.path.exists(drv_root + '/vioscsi.sys')\n"
        "print(f'HIVEX have_viostor={have_viostor} have_vioscsi={have_vioscsi}')\n"
        "root = h.root()\n"
        "def control_sets():\n"
        "    sel = h.node_get_child(root, 'Select')\n"
        "    picks = {}\n"
        "    if sel is not None:\n"
        "        for v in h.node_values(sel):\n"
        "            k = h.value_key(v).lower()\n"
        "            if k in ('default', 'current'):\n"
        "                try: picks[k] = h.value_dword(v)\n"
        "                except Exception: pass\n"
        "    names = []\n"
        "    for n in (picks.get('default'), picks.get('current')):\n"
        "        if not n or not 0 < n < 1000: continue\n"
        "        name = f'ControlSet{n:03d}'\n"
        "        if name not in names and h.node_get_child(root, name) is not None:\n"
        "            names.append(name)\n"
        "    if not names and h.node_get_child(root, 'ControlSet001') is not None:\n"
        "        names = ['ControlSet001']\n"
        "    return names\n"
        "cs_names = control_sets()\n"
        "print(f'HIVEX control sets: {cs_names}')\n"
        "if not cs_names:\n"
        "    print('HIVEX no ControlSet in this SYSTEM hive - nothing written')\n"
        "    sys.exit(3)\n"
        # MK Oct 2026 (#823) - BusType and DmaRemappingCompatible as each driver's own INF
        # writes them (viostor 1, vioscsi 0x0A); vioscsi with 1 stops at
        # INACCESSIBLE_BOOT_DEVICE. This alone does not make Win8+ bind vioscsi at early
        # boot (it ignores the CriticalDeviceDatabase, and no DriverDatabase entries are
        # written), so the scsihw auto-switch further down stays off.
        "_svcs = []\n"
        "if have_viostor: _svcs.append(('viostor', 0x58, 'system32\\\\drivers\\\\viostor.sys', 0x01))\n"
        "if have_vioscsi: _svcs.append(('vioscsi', 0x59, 'system32\\\\drivers\\\\vioscsi.sys', 0x0A))\n"
        "GUID = '{4D36E97B-E325-11CE-BFC1-08002BE10318}'\n"
        # The ids the INFs name, transitional (1001/1004) and modern (1042/1048), since
        # the machine type decides which one the guest sees. 1041 is virtio-net (netkvm)
        # and was mapped to vioscsi here by mistake.
        "_pci = []\n"
        "if have_viostor:\n"
        "    _pci += [('pci#ven_1af4&dev_1001', 'viostor'),\n"
        "             ('pci#ven_1af4&dev_1001&subsys_00021af4', 'viostor'),\n"
        "             ('pci#ven_1af4&dev_1001&subsys_00021af4&rev_00', 'viostor'),\n"
        "             ('pci#ven_1af4&dev_1042', 'viostor'),\n"
        "             ('pci#ven_1af4&dev_1042&subsys_11001af4', 'viostor'),\n"
        "             ('pci#ven_1af4&dev_1042&subsys_11001af4&rev_01', 'viostor')]\n"
        "if have_vioscsi:\n"
        "    _pci += [('pci#ven_1af4&dev_1004', 'vioscsi'),\n"
        "             ('pci#ven_1af4&dev_1004&subsys_00081af4', 'vioscsi'),\n"
        "             ('pci#ven_1af4&dev_1004&subsys_00081af4&rev_00', 'vioscsi'),\n"
        "             ('pci#ven_1af4&dev_1048', 'vioscsi'),\n"
        "             ('pci#ven_1af4&dev_1048&subsys_11001af4', 'vioscsi'),\n"
        "             ('pci#ven_1af4&dev_1048&subsys_11001af4&rev_01', 'vioscsi')]\n"
        "for cs_name in cs_names:\n"
        "    cs = h.node_get_child(root, cs_name)\n"
        "    services = navigate(cs, ['Services'])\n"
        "    cdb = navigate(cs, ['Control', 'CriticalDeviceDatabase'])\n"
        "    for svc, tag, img, bus_type in _svcs:\n"
        "        svc_node = navigate(services, [svc])\n"
        "        set_expand_sz(svc_node, 'ImagePath', img)\n"
        "        set_dword(svc_node, 'Type', 1)\n"
        "        set_dword(svc_node, 'Start', 0)\n"
        "        set_sz(svc_node, 'Group', 'SCSI miniport')\n"
        "        set_dword(svc_node, 'ErrorControl', 1)\n"
        "        set_dword(svc_node, 'Tag', tag)\n"
        "        params = navigate(svc_node, ['Parameters'])\n"
        "        set_dword(params, 'BusType', bus_type)\n"
        "        set_dword(params, 'DmaRemappingCompatible', 0)\n"
        "        pnp = navigate(params, ['PnpInterface'])\n"
        "        set_dword(pnp, '5', 1)\n"
        "    for pci_id, svc in _pci:\n"
        "        cd = navigate(cdb, [pci_id])\n"
        "        set_sz(cd, 'ClassGUID', GUID)\n"
        "        set_sz(cd, 'Service', svc)\n"
        "h.commit(None)\n"
        "print('hivex commit OK')\n"
        "PYEOF\n"
        # NS May 2026 — Bulk install via virtio-win-gt-x64.msi.
        # Cleanest approach: stage the official 4.4 MB MSI, register a
        # one-shot SYSTEM service that runs msiexec /quiet at first boot.
        # The MSI itself handles cert import, ALL driver installs and the
        # balloon service. Earlier we tried offline pnputil + RunOnce — that
        # ran into "registry corrupt" because RunOnce executes with the
        # logged-in user's standard token (no elevation), even for admins.
        # SYSTEM service has full token, no UAC.
        # MK Nov 2026 - staged in <ProgramData>\\KVMMigration with firstboot.cmd and its log
        # (migrate.log), no longer in C:\\PegaProx. Only the node helper writes there: every
        # user of the guest may make a folder in ProgramData (a junction to System32 included),
        # it checks the folder first and copies the packages in itself. MSI_STAGED comes from it.
        "MSI_SRC=''; AGENT_SRC=''\n"
        # Pick the right MSI by host arch — almost always x64 these days
        "for cand in virtio-win-gt-x64.msi virtio-win-gt-x86.msi; do "
        "  if [ -f \"$ISO_MNT/$cand\" ]; then MSI_SRC=\"$ISO_MNT/$cand\"; break; fi; "
        "done\n"
        "[ -n \"$MSI_SRC\" ] || echo 'MSI_MISSING (skipping bulk install)'\n"
        # JB Nov 2026 (#1247) - the driver MSI does not bring the guest agent, it is a package of its own on the ISO
        "if [ -f \"$ISO_MNT/guest-agent/qemu-ga-x86_64.msi\" ]; then "
        "  AGENT_SRC=\"$ISO_MNT/guest-agent/qemu-ga-x86_64.msi\"; "
        "else echo 'GUEST_AGENT_MSI_MISSING (skipping the guest agent)'; fi\n"
        # MK Nov 2026 - the first boot service, the saved network, firstboot.cmd and its data,
        # all through the node helper (core/v2p_winprep_node.py). Its failure leaves the drivers
        # in place and registers no service: the NICs and the controller stay as on the source.
        "SYSTEM_HIVE=\"$WIN_MNT/$WDIR/System32/config/SYSTEM\"\n"
        "if [ -n \"$WINPREP\" ] && [ -n \"$FB64\" ]; then "
        "  python3 \"$WINPREP\" --root \"$WIN_MNT\" --windows \"$WIN_MNT/$WDIR\" --run \"$RUN\" "
        "--firstboot \"$FB64\" --nics \"$NICS\" --driver-msi \"$MSI_SRC\" --agent-msi \"$AGENT_SRC\" "
        "--uninstall-tools \"$UNINSTALL_TOOLS\" || echo 'WINPREP_FAILED the node helper ended with an error'; "
        "else echo 'WINPREP_FAILED the node helper was not written'; fi\n"
        "echo 'INJECTION_OK'\n"
    )

    # MK Dec 2026 - the helper and the first boot file are on the node already: every way out
    # from here takes them along, the one where the main script could not be written as well
    _wp_rm = ' '.join(shlex.quote(f) for f in (wp_helper, wp_fb64) if f)
    sf = _write_node_script(pve_mgr, node, script, f"virtio-inject-{task.proxmox_vmid}")
    if not sf:
        _drop_node_files(pve_mgr, node, _wp_rm)
        task.log("[VirtIO] ✗ the injection script could not be written on the node")
        return _virtio_not_injected(task, "the injection script could not be written on the node")

    # Detect version first via a separate quick run (so we can pass VIRTIO_SUBDIR cleanly)
    # Simpler path: do a probe-only run then a real run. But to keep cost down we just
    # let the script default w11/amd64 most of the time, and override via env if we know.
    # In practice, virt-customize-style detection on Server 2025 needs the build number,
    # so do a quick probe via hivexsh from pegaprox:
    probe_cmd = (
        f"hivexsh \"$(losetup -b 512 -fP --show {shlex.quote(vol_path)})\" 2>/dev/null; true"
    )
    # Skip the probe — we drive it from the script itself which already prints VER_BUILD.
    # We do TWO runs: dry probe (just the mount + version detect lines), then the real run.
    # But that doubles I/O; instead: pre-set a sane subdir per detection, fall back to w11.
    # For now: pass detected hint from task.config.ostype if user set it explicitly.
    ostype_hint = (getattr(task, 'ostype', '') or '').lower()
    subdir_hint = ''
    if 'win11' in ostype_hint or 'w11' in ostype_hint:
        subdir_hint = 'w11/amd64'
    elif 'win10' in ostype_hint or 'w10' in ostype_hint:
        subdir_hint = 'w10/amd64'
    elif '2k25' in ostype_hint or '2025' in ostype_hint:
        subdir_hint = '2k25/amd64'
    elif '2k22' in ostype_hint or '2022' in ostype_hint:
        subdir_hint = '2k22/amd64'
    elif '2k19' in ostype_hint or '2019' in ostype_hint:
        subdir_hint = '2k19/amd64'

    env_prefix = f"VIRTIO_SUBDIR={shlex.quote(subdir_hint)} " if subdir_hint else ""
    try:
        rc, out, _ = _pve_node_exec(pve_mgr, node,
            f"{env_prefix}bash {sf} 2>&1; rc=$?; rm -f {sf} {_wp_rm}; exit $rc",
            timeout=300)
    except Exception:
        _drop_node_files(pve_mgr, node, f'{sf} {_wp_rm}'.strip())
        raise
    out_str = str(out or '')
    # MK Nov 2026 - what the first boot gets (v2p_twostage asks before its SATA boot)
    task._virtio_staged = {
        'drivers': rc == 0 and 'INJECTION_OK' in out_str,
        'driver_msi': any(ln.strip().startswith('MSI_STAGED virtio-win-gt-') for ln in out_str.splitlines()),
        'agent_msi': any(ln.strip() == 'MSI_STAGED qemu-ga-x86_64.msi' for ln in out_str.splitlines()),
        'first_boot': False,
    }
    if task._virtio_staged['drivers']:
        task._virtio_staged['first_boot'] = v2p_winprep.parse_result(task, out_str)
    # Surface the interesting lines — keep the log compact.
    # Most markers are once-per-run; COPIED/SKIP/COPY_FAILED are per-driver
    # so we log all of them (otherwise we'd hide which drivers actually staged).
    # JB Nov 2026 (#1247) - MSI_STAGED comes once per package, and every marker starts
    # its line: as a substring, MSI_MISSING also took the guest agent's line.
    _multi = ('COPIED ', 'SKIP ', 'COPY_FAILED ', 'MSI_STAGED ')
    for marker in ['WIN_PART=', 'WDIR=', 'VER_NAME=', 'VER_BUILD=', 'SUBDIR_PRIMARY=', 'SUBDIR_FALLBACKS=', 'SUBDIR=', 'COPIED ', 'SKIP ', 'COPY_FAILED ', 'MSI_STAGED ', 'MSI_MISSING', 'GUEST_AGENT_MSI_MISSING', 'INJECTION_OK']:
        for line in out_str.splitlines():
            if line.strip().startswith(marker):
                task.log(f"[VirtIO] {line.strip()}")
                if marker not in _multi:
                    break
    for line in out_str.splitlines():
        s = line.strip()
        if s == 'NTFS_CLEAN':
            task.log("[VirtIO] Windows volume closed cleanly, written as it was (no check at the next boot)")
            break
        if s.startswith('NTFS_CHECK_SCHEDULED'):
            why = s[len('NTFS_CHECK_SCHEDULED'):].strip()
            task.log(f"[VirtIO] Windows volume was not closed cleanly ({why}): ntfsfix reset its "
                     "journal, Windows checks the volume at its next boot")
            _result_warning(task, "Windows had not closed its volume cleanly (Fast Startup, hibernation "
                                  "or a power off): it was repaired with ntfsfix, and Windows checks it "
                                  "at the first boot")
            break

    if rc == 0 and 'INJECTION_OK' in out_str:
        task.log("[VirtIO] ✓ Drivers staged + registry merged.")
        # NS May 2026 — log which drivers actually got staged (per-driver bash output)
        copied_drivers = set()
        for line in out_str.splitlines():
            s = line.strip()
            if s.startswith('COPIED '):
                parts = s.split(None, 2)
                if len(parts) >= 2:
                    copied_drivers.add(parts[1].lower())
        task.log(f"[VirtIO]   Copied drivers: {sorted(copied_drivers) or '(none parsed)'}")

        # NS May 2026 — Auto-switch DEACTIVATED.
        # We previously flipped scsihw to virtio-scsi-single after a successful
        # injection, but that BSODs Server 2025 (INACCESSIBLE_BOOT_DEVICE) even
        # with vioscsi.sys correctly staged + registry merged + CDB entries —
        # something in the modern Win11/Server25 boot path doesn't bind vioscsi
        # reliably during early boot when the source OS was installed under
        # VMware pvscsi. Migration now ends with the same controller the source
        # had (typically pvscsi → pvscsi). Drivers are still copied + registered
        # so the boot disk can move once a boot bound vioscsi to a device (#1248).
        # If we ever want to re-enable: gate behind explicit task.config opt-in
        # AND verify the OS isn't Win11/Server2025-class.
        # MK Nov 2026 - what the auto switch could not do, the two-stage boot does: one boot on
        # SATA with a VirtIO SCSI device present, then the boot disk moves (core/v2p_twostage.py)
        _ts = getattr(task, '_two_stage', None) or {}
        if _ts.get('on'):
            _to = v2p_twostage.FINAL.get(_ts.get('final_bus'), v2p_twostage.FINAL['scsi'])['label']
            task.log(f"[VirtIO]   scsihw left as it is here: the two-stage boot moves the boot disk to {_to}")
        else:
            # (#1248) the old line said to switch by hand after the first boot, which Windows 11
            # and Server 2025 do not survive without that one boot
            task.log("[VirtIO]   scsihw left as it is: Windows 11 / Server 2025 need one boot with a VirtIO SCSI "
                     f"device before their boot disk can move there, see \"{v2p_twostage.RUNBOOK}\" in "
                     "docs/esxi-windows-prep.md")
        return True
    task.log(f"[VirtIO] ✗ Injection failed (rc={rc}). Last 400 chars of output:")
    task.log(out_str[-400:])
    why = next((ln.strip() for ln in out_str.splitlines()
                if ln.strip().startswith(_VIRTIO_SCRIPT_FAILURES)), '')
    return _virtio_not_injected(task, why or f"the node script ended with exit code {rc}")


def _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass, cmd, timeout=30):
    """Run a command on ESXi via sshpass+ssh from this PegaProx host. Returns (rc, stdout, stderr).

    NS Apr 2026 — ControlMaster opt-in. V2P migrations issue dozens of SSH calls
    to the same ESXi host (vim-cmd, ls, dd, rm). With ControlMaster the first
    call opens the master, all follow-ups (within 300 s) skip TCP+SSH-handshake.
    Major contributor to the AccountLockFailures we previously hit on ESXi.
    """
    import os, subprocess, shlex as _sh
    from pegaprox.utils.ssh_security import cli_hostkey_opts
    from pegaprox.utils.ssh import ssh_login_args
    try:
        login = ssh_login_args(esxi_user, esxi_host)
    except ValueError as e:
        return 1, '', str(e)
    # a password ESXi refused in this run is not sent again
    if _ssh.login_refused(esxi_host, esxi_user, esxi_pass):
        return 255, '', f'{esxi_user}@{esxi_host} refused this password a moment ago (authentication failed)'
    # MK Dec 2026 - `yes` where the ESXi host has a pin in that file (no -p: port 22)
    _hkc, _kh = cli_hostkey_opts(esxi_host, 22)
    # MK Jul 2026 — feed the ESXi password via SSHPASS env (`sshpass -e`), never
    # `-p <pw>` on argv: the argv of a running process is world-readable in
    # /proc/<pid>/cmdline, so any local user could scrape the ESXi root password
    # mid-migration. Same fix as the HA-fencing/smbios sinks.
    # One prompt: ssh asked up to three times, and sshpass only stops at the second, after
    # ESXi opened one more login for it. LogLevel=ERROR keeps the host's login banner off
    # stderr: sshpass_refused takes a line there that ssh does not write for command output
    full = ['sshpass', '-e', 'ssh',
            '-o', f'StrictHostKeyChecking={_hkc}', '-o', f'UserKnownHostsFile={_kh}', '-o', 'HashKnownHosts=no',
            '-o', 'BatchMode=no', '-o', 'ConnectTimeout=10', '-o', 'LogLevel=ERROR',
            '-o', 'PreferredAuthentications=keyboard-interactive,password', '-o', 'NumberOfPasswordPrompts=1']
    try:
        from pegaprox.utils.ssh_pool import controlmaster_args
        full.extend(controlmaster_args(esxi_host, esxi_user, esxi_pass))
    except Exception:
        pass  # graceful fallback
    full.extend(login + [cmd])
    try:
        # the transport guard of an automatic group, and the bound of a node command (#625)
        from pegaprox.core.ha_transport import node_cmd
        r = node_cmd(full, capture_output=True, timeout=timeout, text=True,
                     env={**os.environ, 'SSHPASS': esxi_pass or ''}, host=esxi_host)
    except Exception as e:
        return 1, '', str(e)
    if r.returncode and _ssh.sshpass_refused(r.returncode, r.stdout, r.stderr):
        _ssh.note_login_refused(esxi_host, esxi_user, esxi_pass)
    return r.returncode, r.stdout, r.stderr


def _flag_refusal(task, esxi_host, esxi_user, esxi_pass):
    """True when ESXi refused this password a moment ago. MK Dec 2026 - the task says so too
    (login_refused): a bulk run starts no further guest on it, where the next guest's run
    cleared the refusal and sent the password once more. Other failures leave the flag alone."""
    if not _ssh.login_refused(esxi_host, esxi_user, esxi_pass):
        return False
    if task is not None:
        task.login_refused = True
    return True


def _esxi_vmkfstools_clone(esxi_host, esxi_user, esxi_pass, datastore, vm_dir, desc_file, clone_basename, task=None, timeout=86400):
    """Clone the FROZEN BASE of a snapshotted (still-running) VMDK on the ESXi host.

    NS Jun 2026 — vmkfstools is vmkernel-aware, so it can read the active snapshot-chain
    base extent that a raw `dd`/HTTP/SSHFS open cannot ('Device or resource busy'). This is
    the VDDK-free way to copy a running VM's disk. Runs in the BACKGROUND on the host + polls,
    so a single long-held SSH session can't strand the clone (and survives ESXi-SSH flaps).
    MUST clone into the same <datastore>/<vm_dir> — the transfer helper derives the flat path
    there. Returns (clone_desc_path, clone_flat_path) or (None, None)."""
    import time as _t
    base = f"/vmfs/volumes/{datastore}/{vm_dir}"
    src = f"{base}/{desc_file}"
    dst = f"{base}/{clone_basename}.vmdk"
    dst_flat = f"{base}/{clone_basename}-flat.vmdk"
    logf = f"{base}/{clone_basename}.clonelog"
    pidf = f"{base}/{clone_basename}.clonepid"
    def _log(m):
        if task: task.log(m)
    launch = ("rm -f {d} {f} {l} {p}; "
              "nohup vmkfstools -i {s} {d} -d thin > {l} 2>&1 & echo $! > {p}; cat {p}").format(
        d=shlex.quote(dst), f=shlex.quote(dst_flat), l=shlex.quote(logf),
        p=shlex.quote(pidf), s=shlex.quote(src))
    rc, out, err = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass, launch, timeout=60)
    pid = (str(out or '').strip().splitlines() or [''])[-1].strip()
    if rc != 0 or not pid.isdigit():
        if _flag_refusal(task, esxi_host, esxi_user, esxi_pass):
            _log(f"  vmkfstools clone: {esxi_password_refused(esxi_user, esxi_host)}")
            return None, None
        _log(f"  vmkfstools clone launch failed (rc={rc}): {(err or out or '')[:200]}")
        return None, None
    _log(f"  vmkfstools cloning frozen base -> {clone_basename}.vmdk (PID {pid})")
    waited = 0
    while waited < timeout:
        rc_p, out_p, _ = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
            f"kill -0 {pid} 2>/dev/null && echo RUN || echo DONE", timeout=20)
        if 'DONE' in (out_p or ''):
            break
        if rc_p and _flag_refusal(task, esxi_host, esxi_user, esxi_pass):
            # polling on waits for nothing, and tries the password again each time the
            # refusal runs out, for up to a day
            _log(f"  vmkfstools clone: {esxi_password_refused(esxi_user, esxi_host)}")
            return None, None
        _t.sleep(10); waited += 10
    # success = log reports 100% done, no error keyword
    rc_l, out_l, _ = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
        f"sed 's/\\r/\\n/g' {shlex.quote(logf)} 2>/dev/null | tail -3", timeout=20)
    txt = out_l or ''
    if '100% done' not in txt or 'Failed' in txt or 'rror' in txt:
        _log(f"  vmkfstools clone did not confirm success: {txt.strip()[:200]}")
        return None, None
    return dst, dst_flat


def _esxi_rm_clone(esxi_host, esxi_user, esxi_pass, datastore, vm_dir, clone_basename):
    """Remove a vmkfstools clone (descriptor + extent + run files). Best-effort; called on
    EVERY exit path so a clone never fills the source datastore."""
    base = f"/vmfs/volumes/{datastore}/{vm_dir}"
    dst = f"{base}/{clone_basename}.vmdk"
    extras = " ".join(shlex.quote(f"{base}/{clone_basename}{suf}")
                      for suf in ('-flat.vmdk', '.clonelog', '.clonepid'))
    # vmkfstools -U cleanly drops the descriptor+extent pair; rm catches leftovers
    _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
        f"vmkfstools -U {shlex.quote(dst)} 2>/dev/null; rm -f {shlex.quote(dst)} {extras}",
        timeout=30)


def _vm_power_state(vmware_mgr, vm_id):
    """'POWERED_ON', 'POWERED_OFF', 'SUSPENDED', or '' when ESXi did not say."""
    try:
        return str((vmware_mgr.get_vm(vm_id).get('data') or {}).get('power_state') or '')
    except Exception:
        return ''


def _wait_power_state(vmware_mgr, vm_id, want, timeout, poll=2):
    deadline = time.monotonic() + timeout
    while _vm_power_state(vmware_mgr, vm_id) != want:
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll)
    return True


def _disk_backing_files(disks):
    """{disk key: '[ds] dir/file.vmdk'} from get_vm_disks_for_export's disk list."""
    return {(d.get('key') or f'#{i}'): (d.get('vmdk_file') or '').strip()
            for i, d in enumerate(disks or [])}


def _clone_snap_consolidated(vmware_mgr, vm_id, backing_before):
    """True once _pegaprox_clone_snap (and a catch-up snapshot of Snapshot-Iterative) is gone
    and every disk runs on the file it used before the snapshot again. A listing that fails
    reads as not yet."""
    try:
        snaps = vmware_mgr.get_snapshots(vm_id)
        if 'error' in snaps or any(s.get('name') in _OUR_SNAPS
                                   for s in (snaps.get('data') or [])):
            return False
        now = vmware_mgr.get_vm_disks_for_export(vm_id)
        if 'error' in now:
            return False
        files = _disk_backing_files((now.get('data') or {}).get('disks'))
    except Exception:
        return False
    return bool(backing_before) and all(files.get(k) == f for k, f in backing_before.items())


def _remove_still_running(err):
    # JB Nov 2026 (#1249) - ESXi's own words can say "timed out" too, and a task that ended in
    # failure is not running on: the long wait for it would be downtime with the source off
    err = str(err or '').lower()
    return 'timed out' in err and not err.startswith('remove failed')


def _consolidation_timeout(merge_bytes):
    # the remove call gives up after 120s while ESXi keeps folding the delta back. Sized from
    # what there is to merge at a slow 10 MiB/s (busy NFS or iSCSI), 10 min to 24 h; a 1 h
    # cap ran out on a large delta while ESXi was still at it.
    return min(86400, max(600, int(merge_bytes or 0) // (10 * 1024 ** 2)))


def _wait_clone_snap_consolidated(vmware_mgr, vm_id, backing_before, timeout, poll=10):
    deadline = time.monotonic() + timeout
    while not _clone_snap_consolidated(vmware_mgr, vm_id, backing_before):
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll)
    return True


def _clone_snap_delta_bytes(vmware_mgr, vm_id, backing_before, esxi_host, esxi_user, esxi_pass):
    """Size of the delta files the disks run on now, i.e. what removing the clone snapshot
    has to fold back. None when a disk could not be measured."""
    from pegaprox.utils.sanitization import validate_esxi_path_component
    try:
        now = vmware_mgr.get_vm_disks_for_export(vm_id)
        files = {} if 'error' in now else _disk_backing_files((now.get('data') or {}).get('disks'))
    except Exception:
        files = {}
    if not files:
        return None
    total = 0
    for key, f in files.items():
        if f == backing_before.get(key):
            continue
        m = re.match(r'^\[([^\]]+)\]\s+(.+)\.vmdk$', f)
        if not m:
            return None
        ds, stem = m.group(1).strip(), m.group(2).strip()
        if not validate_esxi_path_component(ds) or \
           not all(validate_esxi_path_component(p) for p in stem.split('/') if p):
            return None
        # app01-000001.vmdk keeps its data in app01-000001-sesparse.vmdk (or -delta.vmdk)
        _rc, out, _ = _ssh_esxi_exec(esxi_host, esxi_user, esxi_pass,
            f"stat -c '%s' {shlex.quote(f'/vmfs/volumes/{ds}/{stem}')}-*.vmdk 2>/dev/null", timeout=15)
        sizes = [int(x) for x in str(out or '').split() if x.isdigit()]
        if not sizes:
            return None
        total += sum(sizes)
    return total


_ESXI_BUSY_RE = re.compile(r'in progress|current state|TaskInProgress|InvalidState', re.I)


def _restart_source(vmware_mgr, vm_id, task, cap, backing_before):
    """Power the source back on after a switchover that failed. True once it runs.

    ESXi runs one task per VM and refuses PowerOn while it still folds the clone snapshot
    back, so a single start right after a merge that ran out of time fails. Ask again with
    growing pauses while ESXi is busy, give up after three refusals from an idle ESXi or
    when `cap` runs out."""
    deadline = time.monotonic() + cap
    pause, refused = 15, 0
    while True:
        if _vm_power_state(vmware_mgr, vm_id) == 'POWERED_ON':
            return True
        try:
            res = vmware_mgr.vm_power_action(vm_id, 'start')
            err = str(res.get('error') or '') if isinstance(res, dict) else ''
        except Exception as e:
            err = str(e)
        # a refused start is final for this round; the next round looks at the state first
        if not err and _wait_power_state(vmware_mgr, vm_id, 'POWERED_ON', 60):
            return True
        busy = bool(_ESXI_BUSY_RE.search(err)) or \
            not _clone_snap_consolidated(vmware_mgr, vm_id, backing_before)
        refused = 0 if busy else refused + 1
        if refused >= 3 or time.monotonic() + pause > deadline:
            task.log(f"  Powering the source back on failed: {err or 'it stayed powered off'}")
            return False
        task.log(f"  Source VM is not back on yet ({err or 'still powered off'})"
                 f"{', ESXi is still merging the clone snapshot' if busy else ''} - asking again in {pause}s")
        time.sleep(pause)
        pause = min(pause * 2, 300)


# MK Nov 2026 - Snapshot-Iterative (transfer_mode 'snapshot_zero') is the live clone plus ESXi's
# change tracking. The live clone copies the disks as the clone snapshot froze them. Catch-up
# rounds then copy, while the source runs, what was written since; the switchover copies the
# rest from the folded-back disk. Change tracking names the written areas, so neither side has
# to read the whole disk, and the downtime follows what the guest wrote since the last round.
#
# ESXi opens no file of a running VM's snapshot chain for a plain read ("Device or resource
# busy", the delta files included); vmkfstools reads them. A round therefore clones each disk as
# its snapshot holds it and copies the written areas out of that clone.
_CATCHUP_SNAP = '_pegaprox_catchup_snap'
# the snapshots the live clone and its rounds take; a round takes whichever name is free, so
# the two take turns as the state the copies are at
_OUR_SNAPS = ('_pegaprox_clone_snap', _CATCHUP_SNAP)
# the rounds end once what is left would copy in about this many seconds at the switchover,
SI_SWITCH_SECONDS = 30
# after this many copies,
SI_MAX_ROUNDS = 4
# or when a round would not bring what is left below this share of itself: the guest writes
# about as fast as a round (a clone of each disk plus the copy) gets through
SI_SHRINK = 0.6
# how long the switchover waits for the guest to shut itself down before it powers it off
SI_GUEST_SHUTDOWN_SECONDS = 300
# what a round's clone leaves free on the datastore at least, for the deltas of the running VM
_ROUND_SPACE_MARGIN = 10 * 1024 ** 3

# written areas become dd runs: widened to whole 64 KiB, joined across gaps of up to 256 KiB
# (one dd call costs more than reading that much) and cut at 32 MiB so a run that differs is
# small to find
_RUN_ALIGN = 64 * 1024
_RUN_JOIN = 256 * 1024
_RUN_MAX = 32 * 1024 ** 2


def _change_runs(areas, size):
    """[(start, length)] runs of the written areas of a disk of `size` bytes, in disk order."""
    size = int(size or 0)
    spans = []
    for s, ln in sorted((int(s), int(ln)) for s, ln in (areas or []) if int(ln) > 0):
        a = s // _RUN_ALIGN * _RUN_ALIGN
        b = min(size, -(-(s + ln) // _RUN_ALIGN) * _RUN_ALIGN)
        if a >= b:
            continue
        if spans and a <= spans[-1][1] + _RUN_JOIN:
            spans[-1][1] = max(spans[-1][1], b)
        else:
            spans.append([a, b])
    runs = []
    for a, b in spans:
        while a < b:
            e = min(b, a + _RUN_MAX)
            runs.append((a, e - a))
            a = e
    return runs


def _dd_run(start, length):
    """(bs, skip, count) for one run. Runs start on 64 KiB; only the last one of a disk whose
    size is not a multiple of it ends elsewhere, on a sector (ESXi sizes disks in KiB)."""
    for bs in (_RUN_ALIGN, 512, 1):
        if start % bs == 0 and length % bs == 0:
            return bs, start // bs, length // bs


def _write_node_file(pve_mgr, node, data, tag, timeout=60):
    """Like _write_node_script, but the content travels on stdin: a list of runs can be far
    longer than a command line takes."""
    tag = re.sub(r'[^a-z0-9-]', '', str(tag).lower()) or 'data'
    rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"umask 077; f=$(mktemp /tmp/v2p-{tag}-XXXXXXXXXX) && cat > \"$f\" && echo \"$f\"",
        timeout=timeout, stdin_data=data)
    path = (str(out or '').strip().splitlines() or [''])[-1].strip()
    return path if rc == 0 and _NODE_SCRIPT_RE.fullmatch(path) else None


def _copy_runs_script(runs_file, login, esxi_user, esxi_host, src_path, vol_path):
    """Node script copying the runs listed in runs_file ('bs skip count' per line) from
    src_path on ESXi into vol_path, then comparing the md5 of every run on both sides.
    login is ('password', file for sshpass) or ('key', private key file).

    ESXi reads the list on its stdin and sends the runs one after the other; the node reads
    the same list and writes each run where it belongs. fullblock makes every dd wait for its
    whole run on the pipe. The last line names the outcome: RUNS_MATCH <n>, or what failed."""
    q_src = shlex.quote(src_path)
    read = f"while read b s c; do dd if={q_src} bs=$b skip=$s count=$c 2>/dev/null || exit 7; done"
    sums = (f"while read b s c; do dd if={q_src} bs=$b skip=$s count=$c 2>/dev/null "
            f"| md5sum | cut -d' ' -f1; done")
    kind, secret = login
    via = (f"sshpass -f {shlex.quote(secret)} ssh " if kind == 'password' else
           f"ssh -i {shlex.quote(secret)} -o IdentitiesOnly=yes -o BatchMode=yes "
           f"-o PubkeyAcceptedAlgorithms=+ssh-rsa,ssh-ed25519 ")
    return (
        "#!/bin/bash\n"
        "set -o pipefail\n"
        f"RUNS={shlex.quote(runs_file)}\n"
        f"VOL={shlex.quote(vol_path)}\n"
        f"esxi() {{ {via}-o StrictHostKeyChecking={_node_hkc()} "
        f"-o ConnectTimeout=15 -o ServerAliveInterval=30 "
        f"-o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 "
        f"-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group14-sha256 "
        f"{esxi_user}@{esxi_host} \"$1\"; }}\n"
        "SE=$(mktemp /tmp/v2p-sums-XXXXXXXXXX) && SN=$(mktemp /tmp/v2p-sums-XXXXXXXXXX) || { echo NO_TEMP_FILES; exit 9; }\n"
        "trap 'rm -f \"$RUNS\" \"$SE\" \"$SN\"' EXIT\n"
        f"esxi {shlex.quote(read)} < \"$RUNS\" | {{ while read -r -u 3 b s c; do "
        "dd of=\"$VOL\" bs=$b seek=$s count=$c iflag=fullblock conv=notrunc status=none || exit 8; "
        "done 3< \"$RUNS\"; }\n"
        "st=(\"${PIPESTATUS[@]}\")\n"
        "[ \"${st[0]}\" = 0 ] && [ \"${st[1]}\" = 0 ] || { echo \"COPY_FAILED ${st[0]}/${st[1]}\"; exit 3; }\n"
        "sync\n"
        f"esxi {shlex.quote(sums)} < \"$RUNS\" > \"$SE\" || {{ echo ESXI_SUMS_FAILED; exit 4; }}\n"
        "while read -r b s c; do dd if=\"$VOL\" bs=$b skip=$s count=$c iflag=fullblock status=none "
        "| md5sum | cut -d' ' -f1; done < \"$RUNS\" > \"$SN\" || { echo NODE_SUMS_FAILED; exit 7; }\n"
        "n=$(wc -l < \"$RUNS\")\n"
        "[ \"$(wc -l < \"$SE\")\" = \"$n\" ] || { echo \"ESXI_SUMS_SHORT $(wc -l < \"$SE\") of $n\"; exit 5; }\n"
        "[ \"$(wc -l < \"$SN\")\" = \"$n\" ] || { echo \"NODE_SUMS_SHORT $(wc -l < \"$SN\") of $n\"; exit 7; }\n"
        "bad=$(paste -d' ' \"$SE\" \"$SN\" | awk '$1 != $2 {print NR}' | head -3 | tr '\\n' ' ')\n"
        "[ -z \"$bad\" ] || { echo \"RUNS_DIFFER $bad\"; exit 6; }\n"
        "echo \"RUNS_MATCH $n\"\n"
    )


def _copy_changed_areas(pve_mgr, task, esxi_host, esxi_user, esxi_pass, src_path, vol_path, runs,
                        disk_index):
    """Copy the runs of src_path on ESXi into vol_path on the target node and compare each run
    on both sides afterwards. (True, '') or (False, why)."""
    if not runs:
        return True, ''
    total = sum(ln for _s, ln in runs)
    listing = ''.join('%d %d %d\n' % _dd_run(s, ln) for s, ln in runs)
    runs_file = _write_node_file(pve_mgr, task.target_node, listing, f"runs-{task.id}-{disk_index}")
    if not runs_file:
        return False, 'the list of areas could not be written on the node'
    kind, key_path = _area_copy_login(pve_mgr, task, esxi_host, esxi_user, esxi_pass)
    pass_file = None
    try:
        if kind == 'password':
            pass_file = _node_secret_file(pve_mgr, task, f"runs-{disk_index}", esxi_pass)
            if not pass_file:
                return False, 'the password file for the copy could not be written on the node'
            login = ('password', pass_file)
        elif key_path:
            login = ('key', key_path)
        else:
            return False, 'the node has no sshpass and no key could be put on ESXi for it'
        script = _write_node_script(pve_mgr, task.target_node,
                                    _copy_runs_script(runs_file, login, esxi_user, esxi_host,
                                                      src_path, vol_path),
                                    f"runs-{task.id}-{disk_index}")
        if not script:
            return False, 'the copy script could not be written on the node'
        try:
            # ESXi reads every run twice (copy, then md5) and the node once more; one dd call
            # per run on each side on top
            budget = min(86400, max(600, total * 3 // (20 * 1024 ** 2) + len(runs) // 5))
            # timeout ends the script and its ssh and dd with it once the budget is gone: a
            # copy left running would go on writing an older state over what came after it
            rc, out, err = _pve_node_exec(pve_mgr, task.target_node,
                                          f"timeout -k 30 {budget} bash {script} 2>&1", timeout=budget + 60)
        finally:
            _pve_node_exec(pve_mgr, task.target_node, f"rm -f {shlex.quote(script)}", timeout=10)
        last = (str(out or '').strip().splitlines() or [str(err or '').strip()])[-1]
        if rc == 0 and last == f'RUNS_MATCH {len(runs)}':
            return True, ''
        return False, last[:300] or f'the copy ended with exit code {rc}'
    finally:
        # the script removes the list itself, this covers a script that never ran
        _pve_node_exec(pve_mgr, task.target_node, f"rm -f {shlex.quote(runs_file)}", timeout=10)
        _drop_node_secret(pve_mgr, task, pass_file)


def _area_copy_login(pve_mgr, task, esxi_host, esxi_user, esxi_pass):
    """('password', None) when the node has sshpass, else ('key', key file) with a key put on
    ESXi for this run, as the Live Mirror does; ('none', None) when neither works. Decided once
    a run: the apt attempt and a new key per disk and round cost minutes, part of them at the
    switchover. The end of the run takes the key away (_drop_area_copy_key)."""
    held = getattr(task, '_area_login', None)
    if held:
        return held
    if _ensure_node_packages(pve_mgr, task, 'sshpass', timeout=120)[0]:
        held = ('password', None)
    else:
        key = _setup_temp_ssh_key(pve_mgr, task.target_node, esxi_host, esxi_user, esxi_pass)
        held = ('key', key) if key else ('none', None)
        if key:
            task.log("  The node has no sshpass: the copies of written areas log in with a key put on ESXi for this run")
    task._area_login = held
    return held


def _drop_area_copy_key(pve_mgr, task, esxi_host, esxi_user):
    kind, key = getattr(task, '_area_login', None) or (None, None)
    if kind == 'key' and key:
        _cleanup_temp_ssh_key(pve_mgr, task.target_node, key, esxi_host, esxi_user)
    task._area_login = None


def _snapshot_iterative_refusal(vmware_mgr, vm_id, disks, keys=None):
    """Why Snapshot-Iterative cannot run on this VM, None when it can. Asked before anything
    is touched. keys, when given, are the device keys of the disks the run copies: a raw or
    independent disk the disk map leaves behind is no reason to refuse."""
    live = ' Live Clone works without change tracking. Nothing was copied, the source VM was not touched.'
    st = vmware_mgr.change_tracking_state(vm_id) if hasattr(vmware_mgr, 'change_tracking_state') \
        else {'error': 'this connection cannot read it'}
    if 'error' in st:
        return f"Snapshot-Iterative reads ESXi's change tracking of the disks, which failed: {st['error']}.{live}"
    st = st.get('data') or {}
    if not st.get('supported'):
        return ("Snapshot-Iterative reads ESXi's change tracking of the disks, and this VM does not "
                "support it (virtual hardware older than version 7)." + live)
    for key, d in sorted((st.get('disks') or {}).items()):
        if keys is not None and str(key) not in keys:
            continue
        name = d.get('file') or key
        if d.get('raw'):
            return f"Disk {name} maps a raw device, which no snapshot freezes." + live
        if str(d.get('mode') or '').startswith('independent'):
            return (f"Disk {name} is independent: snapshots leave it out, so nothing holds it still "
                    f"for the copy. Set it to dependent on ESXi, or use Offline Copy.")
    snaps = vmware_mgr.get_snapshots(vm_id)
    if 'error' in snaps:
        return f"The snapshots of the VM could not be listed: {snaps['error']}. The source VM was not touched."
    names = [str(s.get('name') or '') for s in (snaps.get('data') or [])]
    if names or any((d or {}).get('snapshot_delta') for d in (disks or [])
                    if keys is None or str((d or {}).get('key')) in keys):
        return (f"The VM has snapshots ({', '.join(names[:5]) or 'its disks run on delta files'}). The "
                f"switchover of Snapshot-Iterative reads each disk from its own file, which only holds "
                f"the disk once those are gone: delete or consolidate them on ESXi first, or use Live "
                f"Clone. Nothing was copied, the source VM was not touched.")
    return None


def _tracking_baseline(vmware_mgr, task, snap_name, disk_keys, at):
    """{'snap', 'ids': {disk index: change id}, 'at'} for the disks as snapshot snap_name holds
    them, or (None, why) when change tracking has no id for one of them."""
    state = vmware_mgr.snapshot_disk_state(task.vm_id, snap_name)
    if 'error' in state:
        return None, f"the change tracking ids of snapshot {snap_name} could not be read: {state['error']}"
    ids = {}
    for i, key in disk_keys.items():
        cid = ((state.get('data') or {}).get(str(key)) or {}).get('change_id')
        if not cid:
            return None, f"change tracking did not start for disk {i} (no change id at snapshot {snap_name})"
        ids[i] = cid
    return {'snap': snap_name, 'ids': ids, 'at': at,
            'files': {i: ((state.get('data') or {}).get(str(k)) or {}).get('file') for i, k in disk_keys.items()}}, None


def _drop_snapshot_waiting(vmware_mgr, task, name, merge_bytes):
    """Remove snapshot `name` and wait until ESXi no longer lists it. True once it is gone.

    The remove call gives up after 120s while ESXi keeps merging; the next snapshot or the
    switchover's power off would be refused until it is done, so this waits it out."""
    try:
        listing = vmware_mgr.get_snapshots(task.vm_id)
        snap = next((s for s in (listing.get('data') or []) if s.get('name') == name), None)
        if snap is None and 'error' not in listing:
            return True
        res = vmware_mgr.delete_snapshot(task.vm_id, str((snap or {}).get('snapshot') or (snap or {}).get('id') or ''))
    except Exception as e:
        res = {'error': str(e)}
    err = str(res.get('error') or '') if isinstance(res, dict) else ''
    limit = _consolidation_timeout(merge_bytes) if not err or _remove_still_running(err) else 60
    deadline = time.monotonic() + limit
    while True:
        names = _snapshot_names(vmware_mgr, task.vm_id)
        if names is not None and name not in names:
            return True
        if time.monotonic() >= deadline:
            task.log(f"  Snapshot {name} is still there after {limit}s{f' ({err})' if err else ''}")
            return False
        time.sleep(10)


def _must_drop(vmware_mgr, task, name, merge_bytes):
    """_drop_snapshot_waiting, or the run ends here, while the source still runs: ESXi takes
    no other task on the VM while it merges, the switchover could not power it off."""
    if not _drop_snapshot_waiting(vmware_mgr, task, name, merge_bytes):
        raise RuntimeError(f"ESXi did not finish removing snapshot {name} of the running source VM; "
                           f"nothing was stopped, the source runs on")


def _snapshot_names(vmware_mgr, vm_id):
    try:
        listing = vmware_mgr.get_snapshots(vm_id)
    except Exception:
        return None
    if 'error' in listing:
        return None
    return [s.get('name') for s in (listing.get('data') or [])]


def _snapshot_iterative_rounds(pve_mgr, vmware_mgr, task, esxi, disk_keys, vols, base, rates):
    """Catch-up rounds while the source runs. Returns the state the target disks are at:
    {'snap', 'ids': {disk index: change id}, 'at'}, what the switchover copies on from.

    A round takes a snapshot and asks change tracking what was written since `base`. It ends
    the rounds when that would copy in about SI_SWITCH_SECONDS, or when the guest writes so
    fast that a round would not shrink it below SI_SHRINK; SI_MAX_ROUNDS copies at most. Otherwise it
    clones each disk as the snapshot holds it, copies the written areas out of the clone and
    compares them on both sides; the snapshot becomes the new state and the old one is removed
    while the VM runs, which folds its delta into the disk below.

    No round can leave the target wrong: the switchover copies everything written since the
    state returned here, which covers what an unfinished round touched. A round that fails
    ends the rounds and keeps the state before it.

    vols is {disk index: (vol_id, vol_path, size)}, rates {'bps': copy bytes/s, 'clone_s':
    seconds the clones of all disks took}."""
    host, user, pw = esxi
    bps = max(5 * 1024 ** 2, min(500 * 1024 ** 2, rates.get('bps') or 50 * 1024 ** 2))
    clone_s = rates.get('clone_s') or 0
    for n in range(1, SI_MAX_ROUNDS + 1):
        new = _CATCHUP_SNAP if base['snap'] != _CATCHUP_SNAP else '_pegaprox_clone_snap'
        task.log(f"--- Catch-up round {n}: snapshot {new} ---")
        taken_at = time.monotonic()
        res = vmware_mgr.create_snapshot(task.vm_id, new, 'PegaProx catch-up round - do not delete',
                                         memory=False, quiesce=False)
        if new not in (_snapshot_names(vmware_mgr, task.vm_id) or []):
            why = res.get('error') if isinstance(res, dict) else res
            task.log(f"  The snapshot did not come up ({why}), the switchover copies what is left")
            return base
        if new not in task._extra_snapshots:
            task._extra_snapshots.append(new)
        nxt, why = _tracking_baseline(vmware_mgr, task, new, disk_keys, taken_at)
        areas, written = {}, 0
        if not why:
            for i in sorted(vols):
                got = vmware_mgr.changed_disk_areas(task.vm_id, disk_keys[i], base['ids'][i], vols[i][2],
                                                    snapshot_name=new)
                if 'error' in got:
                    why = f"change tracking did not answer for disk {i}: {got['error']}"
                    break
                areas[i] = _change_runs(got['data'], vols[i][2])
                written += sum(ln for _s, ln in areas[i])
        if why:
            task.log(f"  {why}; the switchover copies what is left")
            _must_drop(vmware_mgr, task, new, written)
            return base

        since = max(1.0, taken_at - base['at'])
        left_s = written / bps
        task.log(f"  {written / 1024 ** 2:.1f} MiB written in the {since:.0f}s since the copied state, "
                 f"about {left_s:.0f}s to copy")
        stop = None
        if left_s <= SI_SWITCH_SECONDS:
            stop = 'that is small enough for the switchover'
        else:
            # what the guest would write while a round runs: a clone of every disk plus the copy
            expect = written / since * (clone_s + left_s)
            if expect > written * SI_SHRINK:
                stop = (f"the guest writes about {written / since / 1024 ** 2:.1f} MiB/s, a round of about "
                        f"{clone_s + left_s:.0f}s would leave about {expect / 1024 ** 2:.0f} MiB: no shorter switchover")
        if stop:
            task.log(f"  No copy in this round: {stop}")
            _must_drop(vmware_mgr, task, new, written)
            return base

        t0 = time.monotonic()
        ok, took_clone, took_copy = _catch_up_copy(pve_mgr, task, esxi, nxt['files'], vols, areas,
                                                   rates.get('clone_used') or {})
        if not ok:
            task.log("  The round stopped, the switchover copies what is left")
            _must_drop(vmware_mgr, task, new, written)
            return base
        task.log(f"  Round {n}: {written / 1024 ** 2:.1f} MiB copied and checked in {time.monotonic() - t0:.0f}s")
        clone_s = took_clone
        if took_copy > 0 and written:
            bps = max(5 * 1024 ** 2, min(500 * 1024 ** 2, written / took_copy))
        old, base = base['snap'], nxt
        _must_drop(vmware_mgr, task, old, written)
    task.log(f"  The rounds end after {SI_MAX_ROUNDS} copies, the switchover copies what was written since")
    return base


def _catch_up_copy(pve_mgr, task, esxi, files, vols, areas, clone_used=None):
    """One round's copy: per disk with written areas, clone the disk as the round's snapshot
    holds it (`files`, '[ds] dir/name.vmdk' per disk index), copy the areas out of the clone
    and remove it. (ok, seconds of cloning, seconds of copying).

    The clone lands on the source datastore, next to the snapshot deltas of the running VM: a
    datastore that runs full stops the VM. A disk is only cloned with room for its first clone
    (clone_used, by disk index; the disk size where unknown) and a margin left over."""
    from pegaprox.utils.sanitization import validate_esxi_path_component
    host, user, pw = esxi
    took_clone = took_copy = 0.0
    for i in sorted(areas):
        if not areas[i]:
            continue
        m = _DISK_FILE_RE.match(str(files.get(i) or '').strip())
        if not m:
            task.log(f"  Disk {i}: the snapshot does not say which file holds it")
            return False, took_clone, took_copy
        ds, rest = m.group(1).strip(), m.group(2).strip()
        vm_dir, name = os.path.dirname(rest), os.path.basename(rest)
        if not validate_esxi_path_component(ds) or not validate_esxi_path_component(name) \
                or not all(validate_esxi_path_component(p) for p in vm_dir.split('/') if p):
            task.log(f"  Disk {i}: unsafe ESXi path [{ds}] {rest}")
            return False, took_clone, took_copy
        need = int((clone_used or {}).get(i) or vols[i][2]) * 11 // 10 + _ROUND_SPACE_MARGIN
        rc_df, out_df, _ = _ssh_esxi_exec(host, user, pw, f"df -k {shlex.quote(f'/vmfs/volumes/{ds}')} "
                                          f"2>/dev/null | tail -1", timeout=15)
        try:
            free = int(str(out_df or '').split()[3]) * 1024
        except (IndexError, ValueError):
            free = None
        if free is None or free < need:
            task.log(f"  Disk {i}: [{ds}] has {'unknown' if free is None else f'{free / 1024 ** 3:.1f} GiB'} free, "
                     f"a clone needs about {need / 1024 ** 3:.1f} GiB with room left for the running VM; no round")
            return False, took_clone, took_copy
        cb = f"_pegaprox_round_{task.proxmox_vmid}_{i}"
        t0 = time.monotonic()
        try:
            _cdesc, cflat = _esxi_vmkfstools_clone(host, user, pw, ds, vm_dir, name, cb, task=task)
            took_clone += time.monotonic() - t0
            if not cflat:
                task.log(f"  Disk {i}: the clone of {name} failed")
                return False, took_clone, took_copy
            runs = areas[i]
            task.log(f"  Disk {i}: copying {len(runs)} areas ({sum(ln for _s, ln in runs) / 1024 ** 2:.1f} MiB)")
            t1 = time.monotonic()
            ok, why = _copy_changed_areas(pve_mgr, task, host, user, pw, cflat, vols[i][1], runs, i)
            took_copy += time.monotonic() - t1
            if not ok:
                task.log(f"  Disk {i}: {why}")
                return False, took_clone, took_copy
        finally:
            _esxi_rm_clone(host, user, pw, ds, vm_dir, cb)
    return True, took_clone, took_copy


def _carry_over_changes(pve_mgr, vmware_mgr, task, esxi, i, key, change_id, src_path, vol_path, size):
    """Switchover of Snapshot-Iterative for disk i, the source off and folded back: copy what
    change tracking says was written since change_id from src_path. True when copied and
    checked; False sends the caller to the block compare."""
    host, user, pw = esxi
    got = vmware_mgr.changed_disk_areas(task.vm_id, key, change_id, size)
    if 'error' in got:
        _result_warning(task, f"Disk {i}: change tracking did not answer at the switchover ({got['error']}), "
                              f"every block was compared instead, which made the downtime longer")
        return False
    runs = _change_runs(got['data'], size)
    task.log(f"Disk {i}: {len(runs)} areas ({sum(ln for _s, ln in runs) / 1024 ** 2:.1f} MiB) written "
             f"since the last copy")
    ok, why = _copy_changed_areas(pve_mgr, task, host, user, pw, src_path, vol_path, runs, i)
    if ok:
        task.log(f"  Disk {i}: copied, every area matches on both sides")
        return True
    _result_warning(task, f"Disk {i}: copying the written areas failed ({why}), every block was compared "
                          f"instead, which made the downtime longer")
    return False


def _stop_source(vmware_mgr, task, wait=30):
    """Stop the running source VM for the copy or the switchover: its guest shuts down first,
    so what it holds in memory reaches the disk the copy reads, and the power-off comes only
    where its guest tools cannot take that or it does not finish. True once the VM is off.

    MK Nov 2026 - the offline copy, Live Clone, Auto and the Live Mirror fallback powered the
    source off, a pulled plug: a real Windows guest went off 2 s after the request, and the
    copy held what a crash would have left. Only Snapshot-Iterative shut its guest down."""
    if _shut_down_guest(vmware_mgr, task):
        task.log("  The guest shut down")
        return True
    vmware_mgr.vm_power_action(task.vm_id, 'stop')
    if _wait_power_state(vmware_mgr, task.vm_id, 'POWERED_OFF', wait, poll=2):
        task.log("  Source VM powered off")
        return True
    return False


def _shut_down_guest(vmware_mgr, task, timeout=SI_GUEST_SHUTDOWN_SECONDS):
    """Ask the guest to shut down and wait for it. True once the VM is off; False when the
    guest tools could not take the request or the guest did not finish in time (the caller
    powers it off then)."""
    res = vmware_mgr.shutdown_guest(task.vm_id) if hasattr(vmware_mgr, 'shutdown_guest') \
        else {'error': 'not offered by this connection'}
    if 'error' in res:
        task.log(f"  The guest cannot be shut down from outside ({res['error']}), powering it off")
        return False
    task.log(f"  Shutting the guest down (up to {timeout}s)...")
    if _wait_power_state(vmware_mgr, task.vm_id, 'POWERED_OFF', timeout, poll=3):
        return True
    task.log(f"  The guest did not shut down within {timeout}s, powering it off")
    return False


def _pve_vm_status(pve_mgr, node, vmid):
    """'running', 'stopped', ... from status/current, or '' when Proxmox did not answer."""
    try:
        r = pve_mgr._api_get(f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{node}"
                             f"/qemu/{vmid}/status/current")
        if r.status_code == 200:
            return str((r.json().get('data') or {}).get('status') or '')
    except Exception:
        pass
    return ''


def _remove_source_once_target_runs(pve_mgr, vmware_mgr, task, power_off=False, wait=60, poll=2):
    # JB Nov 2026 - these paths started the target without reading the answer, and then deleted the source
    # either way. Only a target that runs is a reason to let go of the copy that is known to work. Without start
    # after nothing here started it, and one somebody starts by hand in the meantime is no go-ahead either
    # by now the cutover has powered the source off or suspended it
    if not getattr(task, 'start_after', True):
        _result_warning(task, "Remove source VM: the target VM was not started here, so the source VM stays on "
                              "ESXi, powered off or suspended. Delete it there once the target runs.")
        return False
    deadline = time.monotonic() + wait
    while _pve_vm_status(pve_mgr, task.target_node, task.proxmox_vmid) != 'running':
        if time.monotonic() >= deadline:
            _result_warning(task, f"Remove source VM: the target VM did not run within {wait}s, so the source VM "
                                  "stays on ESXi, powered off or suspended. Power it on there again if the target "
                                  "does not come up, or delete it once the target runs.")
            return False
        time.sleep(poll)
    task.log("Deleting source VM on ESXi (remove_source=true)")
    try:
        if power_off:
            off = vmware_mgr.vm_power_action(task.vm_id, 'stop')
            if isinstance(off, dict) and off.get('error'):
                # a source that is off already answers this too, the delete has the last word
                task.log(f"  Power-off of the source VM answered: {str(off['error'])[:200]}")
            time.sleep(3)
        # the manager answers a refusal with {'error': ...}, it does not raise
        res = vmware_mgr.delete_vm(task.vm_id)
        err = res.get('error') if isinstance(res, dict) else None
    except Exception as e:
        err = str(e) or type(e).__name__
    if err:
        _result_warning(task, f"Remove source VM: ESXi did not delete the source VM ({str(err)[:200]}). "
                              "It stays there, delete it by hand.")
        return False
    return True


def _start_target_vm(pve_mgr, task, task_wait=300, run_wait=30, poll=2):
    """Start the target VM and find out whether it runs: ('running' | 'failed' | 'unknown', why).

    'failed' means Proxmox refused or its start task failed and the VM is not running, so the
    source may come back. 'unknown' is a start that may still be under way: no answer to the
    request, or a task that did not end in time."""
    base = f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
    upid, refused, why = '', False, ''
    try:
        r = pve_mgr._api_post(f"{base}/qemu/{task.proxmox_vmid}/status/start", timeout=60)
        if r.status_code in (200, 201):
            upid = str((r.json() or {}).get('data') or '')
            if not upid:
                why = 'Proxmox answered the start without a task id'
        else:
            refused = True
            why = f"Proxmox refused the start: HTTP {r.status_code} {str(getattr(r, 'text', '') or '').strip()[:300]}"
    except Exception as e:
        why = f"no answer to the start request ({e})"

    task_failed = False
    if upid:
        deadline = time.monotonic() + task_wait
        while True:
            st = {}
            try:
                sr = pve_mgr._api_get(f"{base}/tasks/{upid}/status")
                if sr.status_code == 200:
                    st = sr.json().get('data') or {}
            except Exception:
                pass
            if st.get('status') == 'stopped':
                if str(st.get('exitstatus') or '') != 'OK':
                    task_failed = True
                    why = f"the start task ended with: {st.get('exitstatus') or 'no exit status'}"
                break
            if time.monotonic() >= deadline:
                why = f"the start task did not end within {task_wait}s"
                break
            time.sleep(poll)

    # whatever the answers said, the VM's own status decides
    deadline = time.monotonic() + run_wait
    while True:
        state = _pve_vm_status(pve_mgr, task.target_node, task.proxmox_vmid)
        if state == 'running':
            return 'running', ''
        if state == 'stopped' and (refused or task_failed):
            return 'failed', why
        if time.monotonic() >= deadline:
            break
        time.sleep(poll)
    if state == 'stopped' and upid and not why:
        return 'failed', 'the start task ended but the VM is not running'
    if task_failed:
        return 'failed', why
    return 'unknown', why or f"status {state or 'unreadable'}"



def _start_or_warn(pve_mgr, task, started_line):
    """MK Nov 2026 - start the target VM where nothing comes back after a failed start: True
    once it runs. A refusal was not even seen there (the API call raises only when there is no
    answer), so the log said it started; and a failure was a log line under COMPLETED. It is a
    warning of the result now."""
    outcome, why = _start_target_vm(pve_mgr, task)
    if outcome == 'running':
        task.log(started_line)
        return True
    _result_warning(task, f"The target VM {task.proxmox_vmid} "
                          + ("did not start" if outcome == 'failed' else "may not be running")
                          + f": {why}. Look at it on Proxmox VE and start it there.")
    return False

def _descriptor_extents_are_local(pve_mgr, node, sshfs_descriptor_path):
    """True only if every extent a VMDK descriptor names is a plain file in its own directory.

    NS Oct 2026 (#1106) - qemu-img/qm read the descriptor as root on the PVE node and honour
    whatever extent paths it carries: an absolute path, a '../' escape, or a protocol prefix
    (file:/, http:, nbd:, ssh:) lets a crafted descriptor on an attacker-served datastore copy
    any node file or block device into the new VM's disk. A genuine ESXi descriptor names its
    extents as bare filenames sitting next to it, so anything else is refused.
    """
    return _read_descriptor_extents(pve_mgr, node, sshfs_descriptor_path) is not None


# MK Jan 2027 - an extent line as ESXi writes it for a base disk: RW, the size in sectors,
# FLAT with its offset or VMFS without one, and a file in the descriptor's own folder
_VMDK_EXTENT_RE = re.compile(r'[ \t]*RW[ \t]+([1-9][0-9]{0,18})[ \t]+(?:(FLAT)[ \t]+"([^"]+)"[ \t]+([0-9]{1,19})'
                             r'|(VMFS)[ \t]+"([^"]+)")[ \t]*\r?')
_VMDK_CONTROL_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')


def _descriptor_extents(text):
    """[(sectors, 'FLAT'|'VMFS', file name, offset or None)] of a VMDK descriptor, or None
    when it is not one PegaProx copies from.

    MK Jan 2027 - QEMU reads an extent with sscanf, which takes '+8', '8FLAT' and fields
    split over lines or by a form feed, and it follows parentFileNameHint to a parent; the
    check before skipped every line it did not match, so those named any node file. The
    whole descriptor has to be what ESXi writes for a base disk now: no control character
    but tab, CR and LF, no parent, and every line that starts with an access word an
    extent of the form above (_VMDK_EXTENT_RE) naming a plain file next to it; one at least."""
    text = str(text or '')
    if not text.strip() or _VMDK_CONTROL_RE.search(text) or 'parentfilenamehint' in text.lower():
        return None
    out = []
    for line in text.split('\n'):
        first = line.split(None, 1)[0].upper() if line.split() else ''
        if first not in ('RW', 'RDONLY', 'NOACCESS'):
            continue
        m = _VMDK_EXTENT_RE.fullmatch(line)
        if not m:
            return None
        sectors, kind, name, offset = (int(m.group(1)), m.group(2) or m.group(5),
                                       m.group(3) or m.group(6), m.group(4))
        # one file in the same directory: no path, no scheme, no dot file
        if '/' in name or '\\' in name or ':' in name or name.startswith('.') or '\t' in name or '\r' in name:
            return None
        out.append((sectors, kind, name, int(offset) if offset is not None else None))
    return out or None


def _read_descriptor_extents(pve_mgr, node, sshfs_descriptor_path):
    """_descriptor_extents of the descriptor at that path on the node, read once."""
    rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"cat {shlex.quote(sshfs_descriptor_path)} 2>/dev/null", timeout=15)
    if rc != 0:
        return None
    return _descriptor_extents(out)


def _descriptor_copy(pve_mgr, node, sshfs_descriptor_path):
    """A descriptor on the node itself with the extents the check accepted, each by its full
    path next to the served one, for qemu-img and qm to read: its path, or None.

    MK Jan 2027 - they read the served descriptor again after the check, and the host that
    serves it can answer that read with another one. The copy is written from what was
    checked, a new 0600 file (_write_node_file); the caller removes it once the copy is done.
    A folder QEMU cannot take in a quoted name (a quote, a control character, past its 511
    bytes) gets none."""
    extents = _read_descriptor_extents(pve_mgr, node, sshfs_descriptor_path)
    folder = str(sshfs_descriptor_path or '').rsplit('/', 1)[0]
    if not extents or not folder.startswith('/') or '"' in folder or _VMDK_CONTROL_RE.search(folder) \
            or '\t' in folder or '\n' in folder or '\r' in folder:
        return None
    lines = ['# Disk DescriptorFile', 'version=1', 'CID=fffffffe', 'parentCID=ffffffff',
             'createType="monolithicFlat"', '', '# Extent description']
    for sectors, kind, name, offset in extents:
        full = f"{folder}/{name}"
        if len(full.encode('utf-8', 'surrogateescape')) > 511:
            return None
        lines.append(f'RW {sectors} {kind} "{full}"' + (f' {offset}' if offset is not None else ''))
    return _write_node_file(pve_mgr, node, '\n'.join(lines) + '\n', 'desc')


def _rebuild_sector_args(pve_mgr, node, vmid):
    """Read VM config, regenerate -set device.<bus><idx>.{logical,physical}_block_size=512
    for the currently-attached disks, write back via qm set. Use this whenever the user
    changes disk bus (scsi0→sata0 etc.) and the static args reference a device that no
    longer exists ("there is no device 'scsi0' defined" at qemu-start).

    Returns (changed: bool, new_args: str, error: str|None).
    """
    try:
        rc, out, _ = _pve_node_exec(pve_mgr, node,
            f"cat /etc/pve/qemu-server/{int(vmid)}.conf 2>/dev/null", timeout=10)
        if rc != 0 or not out:
            return False, '', f'cannot read VM {vmid} config'
        cfg_text = str(out)
        disks = []
        cur_args = ''
        for line in cfg_text.splitlines():
            line_s = line.strip()
            if line_s.startswith('#') or not line_s:
                continue
            if line_s.startswith('args:'):
                cur_args = line_s[5:].strip()
                continue
            m = re.match(r'^(scsi|sata|virtio|ide)(\d+):\s*([^,\n]+)(.*)$', line_s)
            if not m:
                continue
            bus, idx, vol, rest = m.group(1), m.group(2), m.group(3), m.group(4)
            # Skip CD-ROMs / ISOs — they're not the boot disk and don't need sector emul
            if vol.lower().endswith('.iso') or 'media=cdrom' in rest.lower():
                continue
            disks.append((bus, int(idx)))
        if not disks:
            return False, cur_args, 'no disk attachments found'
        # Sort for deterministic output (bus then index)
        disks.sort()
        parts = []
        for bus, idx in disks:
            parts.append(f"-set device.{bus}{idx}.logical_block_size=512")
            parts.append(f"-set device.{bus}{idx}.physical_block_size=512")
        new_args = ' '.join(parts)
        if new_args == cur_args:
            return False, cur_args, None
        rc_s, out_s, err_s = _pve_node_exec(pve_mgr, node,
            f"qm set {int(vmid)} --args {shlex.quote(new_args)} 2>&1", timeout=15)
        if rc_s != 0:
            why = str(out_s or '').strip() or str(err_s or '').strip()
            return False, new_args, f'qm set failed: {why[:200]}'
        return True, new_args, None
    except Exception as e:
        return False, '', f'{type(e).__name__}: {e}'


def _ensure_guest_sector_size_512(pve_mgr, task, disk_bus, disk_count):
    try:
        # pvesm path returns the host-side path for the first disk
        vol_id = task.boot_volume()
        if not vol_id:
            return
        _rc, vol_path, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"pvesm path {shlex.quote(vol_id)} 2>/dev/null", timeout=10)
        vol_path = str(vol_path or '').strip()
        if not vol_path:
            return
        _rc, bs_out, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"lsblk -nd -o LOG-SEC {shlex.quote(vol_path)} 2>/dev/null", timeout=10)
        logical_sec = 0
        try:
            logical_sec = int(str(bs_out or '').strip().split()[0])
        except Exception:
            pass
        if logical_sec <= 0 or logical_sec == 512:
            return
        task.log(f"⚠ Target LUN reports {logical_sec}b logical sectors — "
                 f"injecting 512b emulation so guest GPT matches source VMDK layout")
        parts = []
        # only devices the VM has: a skipped disk leaves its slot empty, and -set on a
        # device that does not exist stops QEMU from starting
        for i in (task.kept_disks(disk_count) or [0]):
            parts.append(f"-set device.{disk_bus}{i}.logical_block_size=512")
            parts.append(f"-set device.{disk_bus}{i}.physical_block_size=512")
        args_str = ' '.join(parts)
        rc_args, out_args, err_args = _pve_node_exec(pve_mgr, task.target_node,
            f"qm set {task.proxmox_vmid} --args {shlex.quote(args_str)} 2>&1", timeout=10)
        # JB Nov 2026 - without it a guest with a 512 byte GPT does not boot from this LUN, so the log has to be true
        if rc_args != 0:
            # a call refused before qm ran (no SSH, backoff) has its reason in the error slot
            why = str(out_args or '').strip() or str(err_args or '').strip()
            task.log(f"⚠ 512b sector emulation could not be set, the guest may not boot from this LUN: {why[-200:]}")
            return
        task.log(f"Applied 512b sector emulation ({disk_count} disk(s)): {args_str}")
        # the two-stage boot rebuilds these after each bus change (v2p_twostage._sector_args)
        task._sector_args = True
        # If the customer later swaps scsi0 → sata0 via the Proxmox UI, these
        # static args break ("no device 'scsi0' defined"). They can recover via
        # the "Fix QEMU args" action in the PegaProx VM context menu — we
        # explicitly do NOT install anything on the node side for this.
    except Exception as e:
        task.log(f"Sector-size pre-check failed (non-fatal, VM may still boot): {e}")


def _qemu_device_spec(drive_id, disk_index, disk_bus):
    """Generate QEMU -device spec matching the VM's disk controller.
    VMware guests have SCSI drivers in initramfs -- use SCSI to avoid initramfs drops."""
    if disk_bus == 'scsi':
        # Attach to Proxmox's SCSI controller (scsihw0) so guest's pvscsi/lsi drivers work
        return f"scsi-hd,bus=scsihw0.0,scsi-id={disk_index},lun=0,drive={drive_id},bootindex={disk_index}"
    elif disk_bus == 'sata':
        return f"ide-hd,drive={drive_id},bus=ide.{disk_index // 2},unit={disk_index % 2},bootindex={disk_index}"
    else:  # ide or unknown
        return f"ide-hd,drive={drive_id},bus=ide.{disk_index // 2},unit={disk_index % 2},bootindex={disk_index}"


def _live_device_spec(task, drive_id, disk_index, disk_bus):
    """The -device of a Live Mirror disk: the boot disk of a Windows guest booted on SATA
    first (v2p_twostage.live_first_sata) on port 0 of the q35 AHCI controller"""
    if getattr(task, '_live_boot_di', None) == disk_index:
        return f"ide-hd,drive={drive_id},bus=ide.0,unit=0,bootindex={disk_index}"
    return _qemu_device_spec(drive_id, disk_index, disk_bus)


def _qm_monitor_cmd(pve_mgr, node, vmid, command, timeout=15):
    """Send HMP command to running QEMU VM. Returns (success: bool, output: str).
    NS Apr 2026 — switched from /monitor HTTPS API (returned HTTP 500 with no body)
    to SSH `qm monitor` because the API path is unreliable on PVE 9.x for some
    commands (drive_mirror, block_job_*). qm monitor over SSH always works."""
    try:
        # echo into qm monitor — interactive otherwise. -- prevents qm from interpreting
        # cmd flags. shlex.quote escapes the command safely.
        sh_cmd = f"echo {shlex.quote(command)} | qm monitor {vmid} 2>&1"
        rc, out, _ = _pve_node_exec(pve_mgr, node, sh_cmd, timeout=timeout)
        out_str = str(out or '')
        # qm monitor wraps output with: "qm> <cmd>\nqm> Entering QEMU Monitor for VM N - type 'help' for help\n<actual output>"
        # Strip those wrappers to give the caller the raw HMP response.
        cleaned_lines = []
        skip_next_qm = False
        for line in out_str.splitlines():
            stripped = line.strip()
            if stripped.startswith('qm> '):
                # could be the echoed command or the welcome banner
                continue
            if 'Entering QEMU Monitor for VM' in stripped:
                continue
            cleaned_lines.append(line)
        cleaned = '\n'.join(cleaned_lines).strip()
        if rc != 0 and not cleaned:
            return False, f"qm monitor exit={rc}: {out_str[-200:]}"
        return True, cleaned
    except Exception as e:
        return False, str(e)


# NS May 2026 — PVE 9.2 ships QEMU 11 which dropped HMP `block_job_complete` and
# `block_job_cancel` in favour of the generic `job_complete` / `job_cancel`. The
# `block_job_set_speed` HMP still exists in 11, only the two action-completers
# were renamed. Try the old form first so existing clusters (PVE 9.0/9.1 / QEMU
# 9.x/10.x) keep their fast path; fall back on "unknown command".
_QM_JOB_NEW_FORM = {'complete': 'job_complete', 'cancel': 'job_cancel'}


def _qm_block_job(pve_mgr, node, vmid, action, drive_id, timeout=15, extra=''):
    """block_job_<action> HMP with job_<action> fallback for QEMU 11+."""
    suffix = f" {extra}".rstrip()
    old_cmd = f"block_job_{action} {drive_id}{suffix}"
    ok, out = _qm_monitor_cmd(pve_mgr, node, vmid, old_cmd, timeout=timeout)
    new_form = _QM_JOB_NEW_FORM.get(action)
    if (not ok) and new_form:
        low = (out or '').lower()
        if 'unknown command' in low or "type 'help'" in low or "unrecognized" in low:
            new_cmd = f"{new_form} {drive_id}{suffix}"
            return _qm_monitor_cmd(pve_mgr, node, vmid, new_cmd, timeout=timeout)
    return ok, out


def _drive_mirror_to_local(pve_mgr, task, node, vmid, drive_id, target_path, disk_total):
    """Start a single drive-mirror job. Does NOT wait for completion.
    Use _poll_drive_mirrors() to wait for all mirrors to finish.
    Returns True if mirror started successfully."""
    
    # Separate "monitor failed" from "drive missing" — old code parsed the
    # error msg as a drive list (#…).
    ok, block_info = _qm_monitor_cmd(pve_mgr, node, vmid, "info block")
    if not ok:
        task.log(f"  drive-mirror: qm monitor failed: {str(block_info)[:200]}")
        return False
    if drive_id not in block_info:
        drives = []
        for line in block_info.splitlines():
            l = line.strip()
            if ':' not in l or 'Removable' in l:
                continue
            name = l.split(':', 1)[0].strip()
            if name and ' ' not in name and len(name) <= 64:
                drives.append(name)
        task.log(f"  drive-mirror: '{drive_id}' not in VM (have: {', '.join(drives[:10]) or 'none'})")
        return False
    
    # Start drive-mirror: -n = reuse existing target, -f = skip size check
    # MK May 2026 (#438 crcro): logging the exact command we sent + the full qmp
    # response (not truncated to 150) so we can actually diagnose when the job
    # doesn't register. Also raising the visible-in-block-jobs wait from 4s to
    # 10s — larger sshfs-backed mirrors can take longer to enter the active
    # state on slow target storage.
    mirror_cmd = f"drive_mirror -n -f {drive_id} {target_path} raw"
    task.log(f"  drive-mirror cmd: qm monitor → {mirror_cmd}")
    ok, out = _qm_monitor_cmd(pve_mgr, node, vmid, mirror_cmd, timeout=30)
    out_str = str(out or '').strip()

    # MK Nov 2026 - an answer that came too late is no refusal: a lab node under load (a Windows
    # guest booting from SSHFS) answered after the 30s while the job ran, the retry then met the
    # job's own filter node ("Need a root block node") and every mirror was cancelled. What runs
    # is asked before a retry and after a failure
    def _job_runs():
        # True / False from a reply of QEMU only; None while it gives none (a qm timeout is no
        # "no job"). QEMU answers in order, so the first reply after the drive_mirror says
        # whether it made the job
        for _try in range(12):
            okj, jobs = _qm_monitor_cmd(pve_mgr, node, vmid, "info block-jobs")
            jobs = str(jobs or '')
            if okj and ('No active jobs' in jobs or 'device ' in jobs):
                return re.search(rf'(?<![\w-]){re.escape(drive_id)}(?![\w-])', jobs) is not None
            time.sleep(5)
        return None

    if not ok:
        runs = _job_runs()
        if runs:
            task.log(f"  drive-mirror answered late ({out_str[:120]}), the job runs: {drive_id}")
            ok, out_str = True, ''
        elif runs is None:
            task.log(f"  drive-mirror: QEMU did not answer ({out_str[:200]}), {drive_id} is not mirrored")
            return False
        else:
            # Try without -f (older QEMU)
            mirror_cmd = f"drive_mirror -n {drive_id} {target_path} raw"
            task.log(f"  drive-mirror retry without -f: {mirror_cmd}")
            ok, out = _qm_monitor_cmd(pve_mgr, node, vmid, mirror_cmd, timeout=30)
            out_str = str(out or '').strip()

    if (not ok or 'error' in out_str.lower()) and _job_runs():
        task.log(f"  drive-mirror said {out_str[:200]!r}, but the job of {drive_id} runs")
        ok, out_str = True, ''

    if not ok:
        task.log(f"  drive-mirror command failed: {out_str[:500]}")
        return False

    if 'error' in out_str.lower():
        task.log(f"  drive-mirror error: {out_str[:500]}")
        return False

    # Log the response (important for debugging — full, not truncated)
    if out_str:
        task.log(f"  drive-mirror response: {out_str[:500]}")

    # Set speed to unlimited
    _qm_monitor_cmd(pve_mgr, node, vmid, f"block_job_set_speed {drive_id} 0")

    # Verify job actually started — poll up to 10s with three checks
    # (1s, then +3s, then +6s). Larger mirrors over slow storage can take a
    # while to register in block-jobs.
    time.sleep(1)
    ok2, jobs = _qm_monitor_cmd(pve_mgr, node, vmid, "info block-jobs")
    if ok2 and drive_id in str(jobs):
        task.log(f"  drive-mirror started: {drive_id} → {target_path}")
        return True

    time.sleep(3)
    ok3, jobs2 = _qm_monitor_cmd(pve_mgr, node, vmid, "info block-jobs")
    if ok3 and drive_id in str(jobs2):
        task.log(f"  drive-mirror started (delayed 4s): {drive_id} → {target_path}")
        return True

    time.sleep(6)
    ok4, jobs3 = _qm_monitor_cmd(pve_mgr, node, vmid, "info block-jobs")
    if ok4 and drive_id in str(jobs3):
        task.log(f"  drive-mirror started (delayed 10s): {drive_id} → {target_path}")
        return True

    # Job didn't start within 10s — log the FULL block-jobs output (not 200-trunc'd)
    task.log(f"  drive-mirror: job not visible in block-jobs after 10s")
    task.log(f"  block-jobs output: {str(jobs3 or jobs2 or jobs or '(empty)')[:600]}")
    
    rc_log, out_log, _ = _pve_node_exec(pve_mgr, node,
        f"tail -10 /var/log/pve/qemu-server/{vmid}.log 2>/dev/null | grep -i 'mirror\\|error\\|block' | tail -3", timeout=10)
    qemu_log = str(out_log or '').strip()
    if qemu_log:
        task.log(f"  QEMU log: {qemu_log[:200]}")
    
    return False


def _qemu_refused(ok, out):
    """True when QEMU itself turned a monitor command down: its HMP errors read 'Error: ...' (or
    an unknown command). No answer at all, or qm's own 'ERROR: ... got timeout', says nothing
    about whether QEMU took the command."""
    text = str(out or '')
    return bool(ok) and ('Error: ' in text or 'unknown command' in text.lower())


def _job_list(ok, out):
    """The drive ids an `info block-jobs` reply lists, None when the reply is no job list"""
    text = str(out or '')
    if not ok or ('No active jobs' not in text and 'device ' not in text):
        return None
    return set(re.findall(r'device ([^:\s]+):', text))


def _pivot_moved(task):
    """MK Dec 2026 - {disk index: 'local' | 'unknown' | 'source'} of a Live Mirror whose switch
    to the local copies moved a disk or may have, None when it moved none. 'local' is a disk the
    guest runs on from its local copy, 'unknown' one whose switch was under way or not confirmed
    when the run lost sight of it, 'source' one still on the ESXi disk (_poll_drive_mirrors)."""
    backing = getattr(task, '_pivot_backing', None)
    if isinstance(backing, dict) and any(v != 'source' for v in backing.values()):
        return dict(backing)
    return None


def _poll_drive_mirrors(pve_mgr, task, node, vmid, mirrors, timeout=7200):
    """poll drive-mirror jobs until ready, then pivot. for FUSE/SSHFS uses pause-pivot-resume (the guest pauses until QEMU takes the pivot)"""
    import time, re

    # MK Dec 2026 - where each disk is once this returns, for the caller (_pivot_moved): a False
    # after some pivots went through leaves the guest on those local copies, and every copy
    # fallback reads ESXi as the newest state of each disk
    task._pivot_backing = {m[2]: 'source' for m in mirrors}

    def _note_backing(finished, unsure):
        for d, _, di in mirrors:
            if d in finished:
                task._pivot_backing[di] = 'local'
            elif d in unsure:
                task._pivot_backing[di] = 'unknown'

    drive_ids = {m[0] for m in mirrors}
    start_t = time.time()
    last_log = 0
    ready_drives = set()
    at_100_since = {}  # drive_id -> timestamp when first reached ~100%
    PAUSE_PIVOT_AFTER = 60  # seconds at 100% before trying pause-pivot
    PIVOT_WAIT = 10  # seconds the paused guest waits for QEMU to take the pivot
    
    for poll in range(timeout // 2):
        time.sleep(2)
        ok, jobs = _qm_monitor_cmd(pve_mgr, node, vmid, "info block-jobs")
        if not ok:
            continue
        # NS Nov 2026 - qm monitor prints its own errors as text and exits 0. Only the reply of
        # info block-jobs itself may say that a job is gone, an error text is no news.
        if 'No active jobs' not in jobs and 'device ' not in jobs:
            continue
        
        # Check each mirror
        all_near_100 = True
        for drive_id, disk_total, di in mirrors:
            if drive_id in ready_drives:
                continue
            
            if drive_id not in jobs:
                elapsed = time.time() - start_t
                if elapsed < 10:
                    all_near_100 = False
                    continue
                # JB Nov 2026 - nothing completed this job yet, so it ended by a cancel or an
                # error and its copy is not the disk. Counting it ready let a one-disk mirror
                # report the pivot as done and the config point at the unfinished copy.
                rc_log, out_log, _ = _pve_node_exec(pve_mgr, node,
                    f"tail -5 /var/log/pve/qemu-server/{vmid}.log 2>/dev/null | "
                    f"grep -i 'mirror\\|error\\|block\\|job' | tail -2", timeout=5)
                qlog = str(out_log or '').strip()
                task.log(f"  {drive_id}: the mirror job ended without a pivot"
                         + (f" - {qlog[:150]}" if qlog else ''))
                return False
            
            # Check if this specific drive is ready
            for job_line in jobs.split('\n'):
                if drive_id in job_line and 'ready' in job_line.lower():
                    ready_drives.add(drive_id)
                    break
            
            # Track progress toward 100%
            m_done = re.search(rf'{re.escape(drive_id)}.*?Completed\s+(\d+)\s+of\s+(\d+)', jobs)
            if m_done:
                done = int(m_done.group(1))
                total = int(m_done.group(2))
                if total > 0 and done >= total * 0.995:
                    if drive_id not in at_100_since:
                        at_100_since[drive_id] = time.time()
                else:
                    at_100_since.pop(drive_id, None)
                    all_near_100 = False
            else:
                all_near_100 = False
        
        # === PAUSE-PIVOT-RESUME: stuck at 100% on all drives ===
        # FUSE/SSHFS can't track dirty blocks → mirror never becomes "ready"
        # Solution: pause VM → no new writes → pivot → resume
        not_ready = drive_ids - ready_drives
        if not_ready and all_near_100 and at_100_since:
            oldest_100 = min(at_100_since.values()) if at_100_since else time.time()
            if time.time() - oldest_100 > PAUSE_PIVOT_AFTER:
                task.log(f"  All disks at 100% but not 'ready' - using pause-pivot-resume...")
                # a mirror job ends only by complete, cancel or an error, and nothing completed
                # one yet: a disk whose job is gone has no copy to pivot to (#1250)
                gone = [d for d, _, _ in mirrors if not re.search(rf'device {re.escape(d)}:', jobs)]
                if gone:
                    task.log(f"  {', '.join(gone)}: the mirror job ended without a pivot - not pausing")
                    return False
                task.log(f"  Pausing VM for atomic pivot...")

                # Step 1: Pause VM (HMP "stop" = freeze CPUs, NOT qm stop!)
                _qm_monitor_cmd(pve_mgr, node, vmid, "stop", timeout=10)
                paused_at = time.monotonic()

                # Step 2+3: pivot every drive.
                # JB Nov 2026 (#1250) - HMP `info block-jobs` never says whether a job is ready, so
                # waiting for that word kept the guest stopped for the whole 10 s window, and the
                # refusal QEMU gives is not worded "not ready". QEMU refuses complete until the job
                # is ready, so ask it again until it takes it; it answers nothing when it does.
                pending = [d for d, _, _ in mirrors]
                taken = []
                unanswered = set()  # a complete without a word from QEMU: it may have taken it
                pivot_ok = True
                last_out = {}
                while pending:
                    for drive_id in list(pending):
                        ok_p, out_p = _qm_block_job(pve_mgr, node, vmid,
                            'complete', drive_id, timeout=30)
                        low = str(out_p or '').lower()
                        if ok_p and 'error' not in low and 'unknown command' not in low:
                            pending.remove(drive_id)
                            taken.append(drive_id)
                        elif ok_p and 'not found' in low:
                            # a mirror job ends only by complete, cancel or an error: this one
                            # is gone without its pivot, so its copy is not the disk
                            pending.remove(drive_id)
                            task.log(f"  {drive_id}: the mirror job ended without a pivot"
                                     if drive_id not in unanswered else
                                     f"  {drive_id}: the mirror job is gone after a complete QEMU did not "
                                     f"answer, it may have switched")
                            pivot_ok = False
                        else:
                            last_out[drive_id] = str(out_p or '')
                            if not _qemu_refused(ok_p, out_p):
                                unanswered.add(drive_id)
                    if not pending or not pivot_ok or time.monotonic() - paused_at >= PIVOT_WAIT:
                        break
                    time.sleep(0.5)
                for drive_id in pending:
                    task.log(f"  {drive_id}: QEMU did not take the pivot: {last_out.get(drive_id, '')[:150]}")
                    pivot_ok = False
                
                # Step 4: Wait for the taken pivots to complete, also when another disk failed:
                # the caller cancels every job after a failure, a pivot in flight included
                remaining = list(taken)
                while remaining:
                    ok3, jobs3 = _qm_monitor_cmd(pve_mgr, node, vmid, "info block-jobs")
                    # MK Dec 2026 - a job list only: qm's error text in its place listed no job and
                    # counted every pivot in flight as finished
                    listed = _job_list(ok3, jobs3)
                    if listed is not None:
                        remaining = [d for d in taken if d in listed]
                    if not remaining or time.monotonic() - paused_at >= PIVOT_WAIT + 5:
                        break
                    time.sleep(0.5)
                _note_backing([d for d in taken if d not in remaining], set(remaining) | unanswered)

                # Step 5: Resume VM, asked until QEMU says it runs (MK Nov 2026): a cont the
                # monitor did not take, one SSH round trip that failed, left the guest stopped
                # while the log said it resumed
                resumed, resumed_at = False, None
                for _try in range(3):
                    _qm_monitor_cmd(pve_mgr, node, vmid, "cont", timeout=10)
                    resumed_at = time.monotonic()
                    ok_s, st_s = _qm_monitor_cmd(pve_mgr, node, vmid, "info status", timeout=10)
                    if ok_s and 'status: running' in str(st_s or ''):
                        resumed = True
                        break
                    time.sleep(1)
                paused_for = resumed_at - paused_at
                if not resumed:
                    _result_warning(task, f"Live Mirror: QEMU did not say the guest of VM {vmid} runs again after the "
                                          f"pause for the switch to its local disks. Look at the VM on Proxmox VE and "
                                          f"resume it there (qm resume {vmid}) if it is still paused.")
                if getattr(task, '_down_parts', None) is not None:
                    from pegaprox.core import v2p_twostage
                    _resumed = time.time()
                    v2p_twostage.live_downtime(task, 'pivot', _resumed - paused_for, _resumed)
                
                if not remaining and pivot_ok:
                    elapsed = time.time() - start_t
                    total_gb = sum(m[1] for m in mirrors) / (1024**3)
                    task.log(f"  Pause-pivot-resume complete! "
                             f"({total_gb:.1f} GB in {elapsed:.0f}s, guest paused {paused_for:.1f}s) - "
                             + ("VM resumed on local storage ✓" if resumed else "the VM is on local storage, its resume "
                                                                               "is not confirmed"))
                    for drive_id, disk_total, di in mirrors:
                        task.update_progress(f'disk{di}', disk_total, disk_total)
                    return True
                else:
                    task.log(f"  Pivot during pause failed - {'VM resumed' if resumed else 'resume not confirmed'}, "
                             + ("falling back" if not _pivot_moved(task) else
                                "and a disk switched or may have: no fallback"))
                    return False
        
        # Log progress periodically
        elapsed = time.time() - start_t
        if elapsed - last_log >= 10:
            for drive_id, disk_total, di in mirrors:
                if drive_id in ready_drives:
                    continue
                m = re.search(rf'{re.escape(drive_id)}.*?Completed\s+(\d+)\s+of\s+(\d+)', jobs)
                if m:
                    done = int(m.group(1))
                    total = int(m.group(2))
                    pct = done * 100 / max(total, 1)
                    speed = done / (1024*1024) / max(elapsed, 1)
                    task.log(f"  disk{di}: {pct:.1f}% ({speed:.0f} MB/s)")
                    task.update_progress(f'disk{di}', done, total)
            last_log = elapsed
        
        # All ready?
        if ready_drives >= drive_ids:
            break
    
    if ready_drives < drive_ids:
        missing = drive_ids - ready_drives
        task.log(f"  Timed out waiting for: {missing}")
        for d in missing:
            _qm_block_job(pve_mgr, node, vmid, 'cancel', d)
        return False

    elapsed = time.time() - start_t
    total_gb = sum(m[1] for m in mirrors) / (1024**3)
    task.log(f"  All {len(mirrors)} disks synced in {elapsed:.0f}s ({total_gb:.1f} GB) - pivoting...")

    # Pivot ALL drives atomically
    taken, unanswered = [], set()
    for drive_id, disk_total, di in mirrors:
        ok, out = _qm_block_job(pve_mgr, node, vmid, 'complete', drive_id, timeout=30)
        low = str(out or '').lower()
        if ok and 'error' not in low and 'unknown command' not in low:
            taken.append(drive_id)
        else:
            task.log(f"  WARNING: pivot {drive_id} failed: {str(out or '')[:150]}")
            if not _qemu_refused(ok, out):
                unanswered.add(drive_id)

    # Wait for pivots to complete
    time.sleep(3)
    listed = _job_list(*_qm_monitor_cmd(pve_mgr, node, vmid, "info block-jobs"))
    if listed is None or listed & set(taken):
        time.sleep(5)
        listed = _job_list(*_qm_monitor_cmd(pve_mgr, node, vmid, "info block-jobs"))

    # MK Dec 2026 - a pivot that failed or was still pending was a warning, and the run went on as
    # if every disk had switched: its config named copies the guest did not run on
    finished = [d for d in taken if listed is not None and d not in listed]
    _note_backing(finished, unanswered | (set(taken) - set(finished)))
    if len(finished) == len(mirrors):
        task.log(f"  All pivots complete - VM now on local storage ✓")
        return True
    task.log(f"  WARNING: the switch to the local copy is confirmed for {len(finished)} of {len(mirrors)} disks")
    return False


def _scsi_controller_args(pve_mgr, node, vmid, disk_bus):
    """Return QEMU args prefix to create SCSI controller if needed.
    When using custom args:, Proxmox won't auto-create the SCSI controller
    because we remove scsiN: disk lines from config."""
    if disk_bus != 'scsi':
        return ""
    # Read scsihw type from VM config
    rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"grep '^scsihw:' /etc/pve/qemu-server/{vmid}.conf 2>/dev/null", timeout=5)
    scsihw_type = str(out or '').strip().split(':')[-1].strip() or 'pvscsi'
    scsi_device_map = {
        'pvscsi': 'pvscsi',
        'virtio-scsi-pci': 'virtio-scsi-pci',
        'virtio-scsi-single': 'virtio-scsi-pci',
        'lsi': 'lsi53c895a',
        'lsi53c810': 'lsi53c810',
        'megasas': 'megasas',
    }
    qemu_dev = scsi_device_map.get(scsihw_type, 'pvscsi')
    return f"-device {qemu_dev},id=scsihw0 "


def _ensure_block_device(pve_mgr, node, vol_id, dev_path, storage_type):
    """Make sure dev_path is a REAL block device before any dd writes to it.

    NS 2026-07-17 (#538 oetti77): for a krbd RBD storage `pvesm path` returns
    /dev/rbd-pve/<fsid>/<pool>/<image>, but that node only exists once the image
    is actually kernel-mapped. `pvesm activate-volume` is best-effort (its rc is
    unchecked), so on a udev race / transient map failure the path is NOT a
    block device — and a later `dd of=<that path>` silently creates a PHANTOM
    REGULAR FILE: dd reports the full byte count, but the bytes never reach Ceph
    and the RBD image stays blank (guest then fails to start with
    "'host_device' driver requires ... to be either a character or block device").

    Returns True only when `test -b dev_path` actually passes. For RBD it polls
    for the map to settle, then retries activate-volume + an explicit `rbd map`
    (pool/image parsed from the rbd-pve path). Callers MUST treat False as a hard
    allocation failure rather than writing to the path.
    """
    def _is_block():
        rc, out, _ = _pve_node_exec(pve_mgr, node,
            f"test -b {shlex.quote(dev_path)} && echo BLK || echo NOBLK", timeout=10)
        s = str(out or '')
        return ('BLK' in s) and ('NOBLK' not in s)
    # udev can lag the map by a moment — poll briefly before doing anything.
    for _ in range(6):
        if _is_block():
            return True
        time.sleep(1)
    # Still not a block device. For RBD, re-run activate then map explicitly.
    if storage_type == 'rbd' or str(dev_path).startswith('/dev/rbd'):
        _pve_node_exec(pve_mgr, node,
            f"pvesm activate-volume {shlex.quote(vol_id)} 2>&1", timeout=30)
        for _ in range(4):
            if _is_block():
                return True
            time.sleep(1)
        # Explicit krbd map. Parse pool + image from the authoritative rbd-pve
        # path (/dev/rbd-pve/<fsid>/<pool>/<image>); fall back to the vol_id
        # image name. Relies on the node's ceph.conf + storage keyring, same as
        # PVE's own activate — no --id needed for the common client.admin case.
        m = re.match(r'/dev/rbd-pve/[^/]+/([^/]+)/([^/]+)', str(dev_path or ''))
        pool, img = (m.group(1), m.group(2)) if m else (None, None)
        if not img and ':' in str(vol_id or ''):
            img = vol_id.split(':', 1)[1]
        if pool and img:
            _pve_node_exec(pve_mgr, node,
                f"rbd map -p {shlex.quote(pool)} {shlex.quote(img)} 2>/dev/null; "
                f"udevadm settle 2>/dev/null || true", timeout=40)
            for _ in range(5):
                if _is_block():
                    return True
                time.sleep(1)
    return _is_block()


def _parse_rbd_uri(rbd_uri):
    """Split a librbd `pvesm path` URI into (pool, image, opts).

    A non-krbd RBD storage returns `rbd:<pool>/<image>[:k=v[:k=v...]]` from
    `pvesm path` (conf / id / keyring / mon_host are the ones PVE emits). Returns
    (pool, image, {k: v}) or (None, None, {}) when there's no parseable
    pool/image. Kept separate from the mapping so it's unit-testable without a node.

    MK Nov 2026 (#1245) - PVE writes the colons inside mon_host (host:port, IPv6) as
    '\\:', so only a bare ':' ends a field. A namespace stays in front of the image
    (<ns>/<image>), _rbd_map_args takes it apart.
    """
    body = rbd_uri[4:] if str(rbd_uri or '').startswith('rbd:') else str(rbd_uri or '')
    parts = [p.replace('\\:', ':') for p in re.split(r'(?<!\\):', body)]
    pool_image = parts[0].strip()
    if '/' not in pool_image:
        return None, None, {}
    pool, image = pool_image.split('/', 1)
    opts = {}
    for p in parts[1:]:
        if '=' in p:
            k, v = p.split('=', 1)
            k, v = k.strip(), v.strip()
            if k and v:
                opts[k] = v
    if not (pool and image):
        return None, None, {}
    return pool, image, opts


def _rbd_map_command(pool, image, opts):
    """Build the `rbd map` command line for a librbd URI, honouring whatever
    conf / id / keyring / mon_host the URI carried (a PVE-managed pool needs the
    storage's own conf+keyring; the default client.admin case carries none)."""
    flags = ""
    if opts.get('id'):
        flags += f" --id {shlex.quote(opts['id'])}"
    if opts.get('conf'):
        flags += f" --conf {shlex.quote(opts['conf'])}"
    if opts.get('keyring'):
        flags += f" --keyring {shlex.quote(opts['keyring'])}"
    if opts.get('mon_host'):
        flags += f" -m {shlex.quote(opts['mon_host'])}"
    return f"rbd map{flags} -p {shlex.quote(pool)} {shlex.quote(image)}"


def _rbd_map_args(vol_path, storage_opts=None):
    """The `rbd` arguments that kernel-map the image behind a `pvesm path` answer, in the
    order PVE's own map_volume passes them: -p, --namespace, -c, -m,
    --auth_client_required, --id, --keyring, then `map <image>`. [] when the path names
    no pool and image.

    librbd paths are rbd:<pool>[/<ns>]/<image>[:k=v...] and carry the storage's conf,
    monitors and keyring. krbd ones are /dev/rbd-pve/<fsid>/<pool>[/<ns>]/<image> and carry
    none of it, so for those the settings come from storage_opts (_ceph_storage_opts)."""
    path = str(vol_path or '').strip()
    if path.startswith('rbd:'):
        pool, image, opts = _parse_rbd_uri(path)
        # PVE before Ceph 19.2.6 wrote auth_supported, which that Ceph no longer reads
        if opts.get('auth_supported') and not opts.get('auth_client_required'):
            opts['auth_client_required'] = opts['auth_supported']
    else:
        m = re.match(r'/dev/rbd(?:-pve/[^/]+)?/([^/]+)/(.+)$', path)
        pool, image = (m.group(1), m.group(2)) if m else (None, None)
        opts = dict(storage_opts or {})
    ns, _, image = str(image or '').rpartition('/')
    if not (pool and image):
        return []
    args = ['-p', pool] + (['--namespace', ns] if ns else [])
    for flag, key in (('-c', 'conf'), ('-m', 'mon_host'),
                      ('--auth_client_required', 'auth_client_required'),
                      ('--id', 'id'), ('--keyring', 'keyring')):
        val = opts.get(key)
        if val:
            # the path lists monitors with ';', PVE hands them to the CLI with ','
            args += [flag, val.replace(';', ',') if key == 'mon_host' else val]
    return args + ['map', image]


# where PVE keeps a Ceph storage's own keyring and, for an external cluster, its conf
_CEPH_PRIV_DIR = '/etc/pve/priv/ceph'


def _ceph_mon(host):
    # PVE's hostlist puts a bare IPv6 monitor in brackets, a port stays behind it
    return f"[{host}]" if host.count(':') > 1 and not host.startswith('[') else host


def _ceph_storage_opts(pve_mgr, node, storage):
    """conf, monitors, client and keyring of an RBD storage, picked as PVE's
    ceph_connect_option picks them. Only a krbd map needs this, its /dev path has none of
    them. {} when the storage config cannot be read; the map then relies on the node's
    own ceph.conf."""
    sid = str(storage or '')
    keyring = f"{_CEPH_PRIV_DIR}/{sid}.keyring"
    conf = f"{_CEPH_PRIV_DIR}/{sid}.conf"
    _rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"pvesh get /storage/{shlex.quote(sid)} --output-format json 2>/dev/null; echo; "
        f"for f in {shlex.quote(keyring)} {shlex.quote(conf)}; do "
        f"[ -e \"$f\" ] && echo \"HAVE $f\"; done", timeout=20)
    lines = [ln.strip() for ln in str(out or '').splitlines()]
    try:
        scfg = json.loads(next(ln for ln in lines if ln.startswith('{')))
    except (StopIteration, ValueError):
        return {}
    if not isinstance(scfg, dict):
        return {}
    have = {ln[5:] for ln in lines if ln.startswith('HAVE ')}
    monhost = str(scfg.get('monhost') or '').strip()
    opts = {'id': str(scfg.get('username') or 'admin')}
    if keyring in have:
        opts['keyring'] = keyring
    if not monhost:
        # pveceph-managed: the cluster's own conf, which also sets its auth
        opts['conf'] = '/etc/pve/ceph.conf'
        return opts
    if conf in have:
        opts['conf'] = conf
    opts['mon_host'] = ','.join(_ceph_mon(h) for h in re.split(r'[\s,;]+', monhost) if h)
    opts['auth_client_required'] = 'cephx' if 'keyring' in opts else 'none'
    return opts


def _map_rbd_uri_to_device(pve_mgr, node, vol_id, rbd_uri):
    """Map a NON-krbd RBD librbd URI to a kernel /dev/rbdN block device.

    MK 2026-08-23 (#722 mluenzer) — a krbd=0 (librbd/qemu) Ceph storage makes
    `pvesm path` return `rbd:<pool>/<image>:conf=...:id=...:keyring=...` instead
    of a /dev path, because the image is never kernel-mapped for such a storage.
    The raw dd V2P copy still needs an actual block device, so map it explicitly
    and return the resulting /dev/rbdN (None if it can't be mapped). `rbd map`
    prints the device it created on success; if the image is already mapped it
    errors with no stdout, so fall back to `rbd device list` to resolve it.

    CAVEAT (validate in E2E, #722): this leaves a kernel map on the image that
    PVE — which drives this storage through librbd, not the kernel — won't tear
    down. The migration teardown should `rbd unmap` it once the copy is done.
    """
    pool, image, opts = _parse_rbd_uri(rbd_uri)
    if not (pool and image):
        logging.warning(f"[V2P] unparseable RBD URI (no pool/image): {str(rbd_uri)[:80]}")
        return None
    rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"{_rbd_map_command(pool, image, opts)} 2>/dev/null; "
        f"udevadm settle 2>/dev/null || true", timeout=45)
    for line in str(out or '').splitlines():
        line = line.strip()
        if line.startswith('/dev/rbd'):
            return line
    # No device on stdout (already mapped / older rbd) — resolve from the kernel
    # map table. `rbd device list` reads local /sys, so it needs no cluster auth.
    rc2, out2, _ = _pve_node_exec(pve_mgr, node,
        "rbd device list --format json 2>/dev/null", timeout=20)
    try:
        import json as _json
        for row in _json.loads(str(out2 or '').strip() or '[]'):
            if row.get('pool') == pool and row.get('image') == image and row.get('device'):
                return str(row['device']).strip()
    except Exception as _e:
        logging.debug(f"[V2P] rbd device list parse failed: {_e}")
    return None


def _rbd_map_sink(task):
    """List on the task that collects the /dev/rbdN devices _pvesm_alloc_disk kernel-maps for a
    non-krbd RBD target, so the migration teardown can rbd-unmap exactly those (#722 follow-up)."""
    devs = getattr(task, '_mapped_rbd_devs', None)
    if devs is None:
        devs = task._mapped_rbd_devs = []
    return devs


def _unmap_v2p_rbd_devices(pve_mgr, node, task):
    """Release the kernel rbd maps we created for a non-krbd RBD target once the copy is done.
    Safe: the migrated guest runs through librbd, not this kernel map — and we only touch devices
    _pvesm_alloc_disk mapped itself, so a krbd storage (whose running guest DOES use the kernel map)
    is never disturbed. Best-effort and idempotent."""
    devs = getattr(task, '_mapped_rbd_devs', None)
    if not devs:
        return
    for dev in list(devs):
        try:
            _pve_node_exec(pve_mgr, node, f"rbd unmap {shlex.quote(dev)} 2>/dev/null || true", timeout=30)
            task.log(f"  released kernel rbd map {dev}")
        except Exception as _e:
            logging.debug(f"[V2P] rbd unmap {dev} failed: {_e}")
    task._mapped_rbd_devs = []


def _pve_storage_type(pve_mgr, node, storage):
    """The type column of `pvesm status` for one storage (lvmthin, dir, zfspool, rbd, ...),
    '' when it cannot be read.

    MK Oct 2026 - pvesm prints plugin and volume group warnings on stdout ahead of its
    header on some nodes ("unsupported storage of vg ..."), so neither "the line after the
    header" nor "the second word" is the storage's type. The row is the one that names
    the storage in its first column."""
    _rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"pvesm status --storage {shlex.quote(str(storage))} 2>/dev/null", timeout=10)
    for line in str(out or '').splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == storage:
            return parts[1].lower()
    return ''


# how far past disk_index an allocation looks for a name nothing on the storage has
_ALLOC_NAMES = 64
# the storages whose volumes are files: the name carries the format, the volume id the VMID folder
# btrfs keeps its images as files too (storage:<vmid>/vm-N-disk-M.raw) and refuses a name
# without the suffix. cetrafs (experimental plugin) is a directory storage on a shared LUN
_FILE_STORAGE_TYPES = ('dir', 'nfs', 'cifs', 'glusterfs', 'btrfs', 'pbs', 'cetrafs')


def _taken_disk_numbers(pve_mgr, node, storage, vmid):
    """The N of every vm-<vmid>-disk-N and base-<vmid>-disk-N on the storage, whatever its
    format, or None when the storage's volumes cannot be listed."""
    vmid = int(vmid)
    rc, out, _ = _pve_node_exec(pve_mgr, node,
        f"pvesm list {shlex.quote(str(storage))} --vmid {vmid} 2>/dev/null", timeout=60)
    if rc != 0:
        return None
    pat = re.compile(rf'(?:vm|base)-{vmid}-disk-(\d+)(?:\.\w+)?')
    taken = set()
    for line in str(out or '').splitlines():
        volid = (line.split() or [''])[0]
        if ':' not in volid:
            continue
        m = pat.fullmatch(volid.split(':', 1)[1].rsplit('/', 1)[-1])
        if m:
            taken.add(int(m.group(1)))
    return taken


def _pvesm_alloc_disk(pve_mgr, node, storage, vmid, disk_index, size_bytes, errbuf=None, mapped_rbd=None):
    """Robustly allocate a disk via pvesm alloc.

    Handles all storage types (LVM-thin, ZFS, Dir, Ceph, NFS) and
    various Proxmox versions by trying multiple command formats.

    Returns (vol_id, dev_path) or (None, None) on failure. If `errbuf` is a
    list, the actual pvesm error from the last failed attempt is appended on
    failure — MK 2026-06-04 (#529): it used to land only in the server log via
    logging.error, so the migration task log said "allocation failed" with no
    reason. Pass errbuf to surface the real cause to the user.

    MK Oct 2026 - it never frees or takes over a volume it did not create. It used to free
    a vm-<vmid>-disk-<index> that was there already, as the leftover of an earlier try. On
    target_storage that name is the TPM state Proxmox creates with the VM, so disk 0 freed
    it and was written over it. The disk gets the first vm-<vmid>-disk-N from disk_index on
    that the storage's list of the VMID does not have, and a name the storage then says
    exists after all is passed over as well. A storage whose list cannot be read gets
    nothing: there is no telling a free name from one in use.
    """
    try:
        storage_type = _pve_storage_type(pve_mgr, node, storage) or 'unknown'
    except Exception:
        storage_type = 'unknown'
    taken = _taken_disk_numbers(pve_mgr, node, storage, vmid)
    if taken is None:
        msg = (f"the volumes of VM {vmid} on storage {storage} could not be listed, so a free disk "
               f"name cannot be told from one in use - nothing was allocated")
        logging.error(f"[V2P] {msg}")
        if errbuf is not None:
            errbuf.append(msg)
        return None, None
    n = int(disk_index)
    for _ in range(_ALLOC_NAMES):
        while n in taken:
            n += 1
        got = _pvesm_alloc_named(pve_mgr, node, storage, storage_type, vmid, n, size_bytes,
                                 errbuf=errbuf, mapped_rbd=mapped_rbd)
        if got != 'taken':
            return got
        # there although the list did not show it (an LV of another thin pool of the same
        # volume group): somebody else's
        logging.info(f"[V2P] vm-{vmid}-disk-{n} exists on {storage} already, trying the next name")
        taken.add(n)
    msg = f"no free disk name from vm-{vmid}-disk-{disk_index} on storage {storage}"
    logging.error(f"[V2P] {msg}")
    if errbuf is not None:
        errbuf.append(msg)
    return None, None


def _pvesm_alloc_named(pve_mgr, node, storage, storage_type, vmid, disk_index, size_bytes,
                       errbuf=None, mapped_rbd=None):
    """pvesm alloc of vm-<vmid>-disk-<disk_index> on the storage: (vol_id, dev_path), (None,
    None) when it failed, or 'taken' when the storage has that name before any attempt of
    this call could have made it."""
    import math

    size_gb = max(1, math.ceil(size_bytes / (1024**3)))
    size_mb = max(1, int(size_bytes / (1024*1024)))
    size_kb = max(1024, int(size_bytes / 1024))

    # Build filename based on storage type
    if storage_type in _FILE_STORAGE_TYPES:
        # File-based storage needs extension
        fn_raw = f"vm-{vmid}-disk-{disk_index}.raw"
    else:
        # Block-based storage (lvmthin, zfspool, rbd, iscsi, etc)
        fn_raw = f"vm-{vmid}-disk-{disk_index}"
    stem = f"vm-{vmid}-disk-{disk_index}"

    def _volid(fn):
        # a file storage keeps the volume in the VMID's folder
        return f"{storage}:{vmid}/{fn}" if storage_type in _FILE_STORAGE_TYPES else f"{storage}:{fn}"

    def _ours(vol):
        # what alloc answered names the volume asked for, never another one
        name = str(vol or '').split(':', 1)[-1].rsplit('/', 1)[-1]
        return re.sub(r'\.(raw|qcow2|vmdk)$', '', name) == stem

    # MK: Apr 2026 — always try raw first, only fall back to qcow2 if raw fails on all attempts (#222)
    # Mixed formats (raw+qcow2) cause confusion and the dd/importdisk path always uses --format raw
    # MK Oct 2026 (#816) - and say so on every attempt. PVE 9 can put qcow2 on LVM, so an alloc
    # without --format may hand back a .qcow2 volume that the raw dd then writes over.
    # the storage can come from a per-disk choice now; checked against the node's list at the
    # API, quoted here all the same
    # MK Dec 2026 - no qcow2 on a file storage either: every copy after this writes the disk raw,
    # so a .qcow2 file got raw bytes and the guest a disk it could not open ("Image is not in
    # qcow2 format"), the same as #816 on LVM. The raw names carry the .raw suffix such a
    # storage asks for; one that refuses raw gets nothing and says why.
    q_st = shlex.quote(str(storage))
    alloc_attempts = [
        f"pvesm alloc {q_st} {vmid} {fn_raw} {size_gb}G --format raw 2>&1",
        f"pvesm alloc {q_st} {vmid} {fn_raw} {size_kb} --format raw 2>&1",
        f"pvesm alloc {q_st} {vmid} {fn_raw} {size_mb}M --format raw 2>&1",
    ]
    
    last_error = ''
    for attempt_no, attempt_cmd in enumerate(alloc_attempts):
        # NS May 2026 — bumped from 30s; shared LVM (Proxmox cluster) takes
        # longer to acquire metadata lock when a sibling disk on the same
        # storage was just allocated/attached. 30s caused false-negative
        # "allocation failed" on disk 1 of multi-disk migrations.
        rc, out, _ = _pve_node_exec(pve_mgr, node, attempt_cmd, timeout=90)
        out_str = str(out or '').strip()
        out_low = out_str.lower()

        # MK 2026-06-05 (#529): the old gate was `rc == 0 and no error/failed text`.
        # On cdickerson's base iSCSI-LVM, `pvesm alloc` emits a BENIGN notice
        # ("Rounding up size to full physical extent <100.02 GiB" — lvm aligning
        # the LV to the extent boundary) and returns non-zero, while the LV is
        # still created. That tripped the rc==0 check → every disk "failed".
        # Now: only hard-error keywords short-circuit; everything else is treated
        # as maybe-ok and confirmed authoritatively via `pvesm path` (the volume
        # either exists or it doesn't — that's the real source of truth).
        real_err = ('400' in out_str or 'error' in out_low or 'failed' in out_low
                    or 'not supported' in out_low or 'no space' in out_low
                    or 'insufficient' in out_low)
        # MK #636 — PVE reports an already-present volume as
        # `... error: Logical Volume "vm-N-disk-M" already exists`, which trips the
        # 'error' keyword above. On a multi-disk migration an earlier attempt in THIS
        # loop can create the LV, so the next attempt hits "already exists" and we used
        # to treat it as a hard failure and give up on the whole disk. It's not a
        # failure — the volume is there — so fall through to the authoritative
        # `pvesm path` confirmation below and reuse it.
        already_exists = ('already exist' in out_low or 'already in use' in out_low
                          or 'volume already' in out_low)
        if already_exists and attempt_no == 0:
            # MK Oct 2026 - no attempt of this call ran yet: it is not ours to take over
            return 'taken'
        if not real_err or already_exists:
            # extract vol_id
            vol_id = None
            # MK #636 — on an already-exists result the output is the ERROR text
            # (e.g. `lvcreate 'pve/vm-112-disk-1' error: Logical Volume "vm-112-disk-1"
            # already exists`), NOT a `storage:vm-N-disk-M` token. Parsing it yields
            # garbage (the elif below would grab the error line), so `pvesm path` fails
            # and the disk aborts anyway. The target volume is fully determined by
            # storage+vmid+disk_index, so name it directly and let `pvesm path` confirm.
            if already_exists:
                vol_id = _volid(fn_raw)
            else:
                # a file storage answers storage:<vmid>/vm-N-disk-M.raw
                m = re.search(r"([\w.-]+:(?:\d+/)?vm-\d+-disk-\d+(?:\.\w+)?)", out_str)
                if m:
                    vol_id = m.group(1).strip("'\"")
                elif out_str and ':' in out_str and 'vm-' in out_str:
                    # output is just the vol_id on its own line
                    vol_id = out_str.split('\n')[-1].strip().strip("'\"")
            if not vol_id or not _ours(vol_id):
                vol_id = _volid(fn_raw)

            # Get device path — quote vol_id to prevent shell splitting (#251).
            # This is the authoritative check: a real /dev or file path means the
            # volume exists, regardless of the alloc command's rc/warnings.
            rc_p, out_p, _ = _pve_node_exec(pve_mgr, node,
                f"pvesm path {shlex.quote(vol_id)} 2>&1", timeout=10)
            # NS 2026-07-17: `2>&1` merges stderr, so a mis-behaving storage plugin's
            # warning (e.g. a custom plugin "implementing an older storage API") can be
            # printed BEFORE the path and mask it. Pick the line that actually looks like
            # a device path / librbd URI rather than blindly taking line 0.
            _plines = [l.strip() for l in str(out_p or '').split('\n') if l.strip()]
            dev_path = next((l for l in _plines if l.startswith('/') or l.startswith('rbd:')),
                            (_plines[0] if _plines else ''))
            if dev_path.startswith('/') and rc_p == 0:
                # MK 2026-06-10 (#538 oetti77 / #272): `pvesm path` only computes the path
                # string; for RBD (and other block storages) the kernel device isn't mapped
                # until the volume is ACTIVATED. Without this, dd opened the resolved
                # /dev/rbd-pve/<uuid>/... and got "No such file or directory". activate-volume
                # krbd-maps RBD / activates the LV (no-op if already up). Best-effort — don't
                # fail the alloc if activation errors (file storages don't need it).
                _pve_node_exec(pve_mgr, node,
                    f"pvesm activate-volume {shlex.quote(vol_id)} 2>/dev/null", timeout=30)
                # NS 2026-07-17 (#538 oetti77): for RBD (and any /dev/rbd path)
                # confirm the kernel device really exists before handing the path
                # back — otherwise a caller's `dd of=<path>` would create a phantom
                # regular file on a stale /dev path and silently lose all the data
                # (the RBD image stays blank; the guest won't boot). Scoped to RBD
                # so the proven LVM/ZFS/dir paths are untouched.
                if storage_type == 'rbd' or dev_path.startswith('/dev/rbd'):
                    if not _ensure_block_device(pve_mgr, node, vol_id, dev_path, storage_type):
                        logging.error(f"[V2P] {vol_id} → {dev_path} is not a block device after "
                                      f"activate/map — failing alloc to avoid phantom-file data loss")
                        if errbuf is not None:
                            errbuf.append(
                                f"volume {vol_id} allocated but its device {dev_path} never mapped to "
                                f"a block device — refusing to write (would silently lose the data). "
                                f"Ensure the RBD storage has 'krbd' enabled and the ceph keyring is "
                                f"present on {node}.")
                        # drop the empty volume so it doesn't orphan
                        _pve_node_exec(pve_mgr, node,
                            f"pvesm free {shlex.quote(vol_id)} 2>/dev/null", timeout=60)
                        return None, None
                logging.info(f"[V2P] Disk allocated: {vol_id} → {dev_path} (via: {attempt_cmd[:60]})")
                return vol_id, dev_path

            # MK 2026-08-23 (#722 mluenzer) — non-krbd RBD storage: `pvesm path`
            # returns a librbd URI (rbd:<pool>/<image>:conf=...:keyring=...) rather
            # than a /dev path, so the `startswith('/')` gate above rejected the
            # valid URI and the alloc died with "volume path could not be resolved".
            # Map the URI to a real /dev/rbdN so the raw dd copy has a block device.
            if dev_path.startswith('rbd:') and rc_p == 0:
                mapped = _map_rbd_uri_to_device(pve_mgr, node, vol_id, dev_path)
                if mapped and _ensure_block_device(pve_mgr, node, vol_id, mapped, 'rbd'):
                    logging.info(f"[V2P] Disk allocated (non-krbd RBD mapped): {vol_id} → {mapped}")
                    if mapped_rbd is not None:
                        mapped_rbd.append(mapped)
                    return vol_id, mapped
                logging.error(f"[V2P] {vol_id}: non-krbd RBD URI could not be mapped to a "
                              f"block device — failing alloc to avoid a phantom-file write")
                if errbuf is not None:
                    errbuf.append(
                        f"volume {vol_id} is on a non-krbd RBD storage and its image could not be "
                        f"kernel-mapped for the raw copy — enable 'krbd' on the storage, or make sure "
                        f"the ceph keyring/conf the storage references is readable on {node}.")
                # drop the empty volume so it doesn't orphan (same as the krbd guard)
                _pve_node_exec(pve_mgr, node,
                    f"pvesm free {shlex.quote(vol_id)} 2>/dev/null", timeout=60)
                return None, None

            # path didn't resolve. Only trust a storage-type-derived path when
            # the alloc itself was genuinely clean (rc==0) — for a non-zero
            # benign-warning result we can't assume the LV exists, so fall through
            # and let the next attempt (or the failure path) handle it.
            if rc == 0:
                logging.warning(f"[V2P] pvesm path failed for {vol_id}: {dev_path[:100]}")
                # not cetrafs: a storage of its plugin may mount elsewhere than /mnt/pve, and the
                # guess could name a file that is not this volume
                if storage_type in ('dir', 'nfs', 'cifs', 'glusterfs'):
                    derived, kind = f"/mnt/pve/{storage}/images/{vmid}/{fn_raw}", '-f'
                elif storage_type in ('lvmthin', 'lvm'):
                    derived, kind = f"/dev/{storage}/{stem}", '-b'
                elif storage_type == 'zfspool':
                    derived, kind = f"/dev/zvol/{storage}/{stem}", '-b'
                else:
                    derived = kind = None
                # MK Oct 2026 - the guess names the storage ID where the VG, the pool or the
                # dir path belongs, and they differ often (local-lvm is VG pve). Taken only
                # when the node has a block device or a file there: a dd onto a path that
                # is not there writes a plain file and loses the disk, as in the RBD case
                if derived:
                    rc_d, out_d, _ = _pve_node_exec(pve_mgr, node,
                        f"test {kind} {shlex.quote(derived)} && echo present", timeout=15)
                    if rc_d == 0 and 'present' in str(out_d or ''):
                        logging.info(f"[V2P] Using derived path: {derived}")
                        return vol_id, derived
                    logging.error(f"[V2P] {vol_id}: the derived path {derived} is not there")
                if errbuf is not None:
                    errbuf.append(f"alloc succeeded ({vol_id}) but volume path could not be resolved")
                # the volume is this call's: drop it so it doesn't orphan
                _pve_node_exec(pve_mgr, node,
                    f"pvesm free {shlex.quote(vol_id)} 2>/dev/null", timeout=60)
                return None, None
            last_error = (out_str or f"pvesm alloc rc={rc}, volume {vol_id} not found afterwards")[:150]
        else:
            last_error = out_str[:150]
    
    # Last resort: Try via Proxmox REST API
    try:
        api_data = {
            'vmid': str(vmid),
            'filename': fn_raw,
            'size': f"{size_gb}G",
            'format': 'raw'
        }
        from urllib.parse import quote as _uq
        resp = pve_mgr._api_post(
            f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{node}/storage/{_uq(str(storage), safe='')}/content",
            data=api_data)
        if resp.status_code in (200, 201):
            result = resp.json().get('data', '')
            if result and _ours(str(result).strip("'\"")):
                vol_id = str(result).strip("'\"")
                rc_p, out_p, _ = _pve_node_exec(pve_mgr, node,
                    f"pvesm path {shlex.quote(vol_id)} 2>&1", timeout=10)
                dev_path = str(out_p or '').strip().split('\n')[0]
                if dev_path.startswith('/'):
                    logging.info(f"[V2P] Disk allocated via API: {vol_id} → {dev_path}")
                    return vol_id, dev_path
                # #722 — non-krbd RBD here too: map the librbd URI to a block device.
                if dev_path.startswith('rbd:'):
                    mapped = _map_rbd_uri_to_device(pve_mgr, node, vol_id, dev_path)
                    if mapped and _ensure_block_device(pve_mgr, node, vol_id, mapped, 'rbd'):
                        logging.info(f"[V2P] Disk allocated via API (non-krbd RBD mapped): {vol_id} → {mapped}")
                        if mapped_rbd is not None:
                            mapped_rbd.append(mapped)
                        return vol_id, mapped
                logging.warning(f"[V2P] API alloc OK but path invalid: {vol_id} → {dev_path[:100]}")
    except Exception as e:
        logging.debug(f"[V2P] API alloc failed: {e}")
    
    logging.error(f"[V2P] All allocation methods failed for disk {disk_index} on {storage}. Last: {last_error}")
    if errbuf is not None:
        errbuf.append(last_error or 'all pvesm alloc attempts + REST API failed (no error text captured)')
    return None, None


def _setup_temp_ssh_key(pve_mgr, node, esxi_host, esxi_user, esxi_pass):
    """Create temporary SSH key and deploy to ESXi for passwordless access.
    Returns key_path or None on failure.
    
    Strategy: Generate key on Proxmox node, deploy to ESXi via paramiko
    (which handles keyboard-interactive auth that ESXi requires).
    sshpass can't reliably handle keyboard-interactive, so we use paramiko
    from the management server to run the deployment commands on ESXi.
    """
    import uuid
    key_id = str(uuid.uuid4())
    key_path = f"/tmp/v2p-key-{key_id}"
    
    # SSH options for key-based verification (after deployment)
    ESXI_SSH_OPTS = (
        f"-o StrictHostKeyChecking={_node_hkc()} "
        "-o LogLevel=ERROR "
        "-o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519,ecdsa-sha2-nistp256 "
        "-o PubkeyAcceptedAlgorithms=+ssh-rsa,ssh-ed25519 "
        "-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group14-sha256,ecdh-sha2-nistp256 "
    )
    
    # Step 1: Test SSH connectivity via paramiko (keyboard-interactive)
    logging.info(f"[V2P] Testing SSH to {esxi_host} via paramiko...")
    rc_test, out_test, err_test = _ssh_exec(esxi_host, esxi_user, esxi_pass, 'echo SSH_OK', timeout=15)
    if rc_test != 0 or 'SSH_OK' not in str(out_test or ''):
        logging.error(f"[V2P] Cannot SSH to ESXi: {err_test or out_test}")
        return None
    logging.info(f"[V2P] SSH to ESXi OK (paramiko)")
    
    # Generate key on Proxmox node -- RSA first (best ESXi compatibility)
    key_generated = False
    for key_type, key_opts in [("rsa -b 4096", "rsa"), ("ed25519", "ed25519")]:
        rc, out, _ = _pve_node_exec(pve_mgr, node,
            f"ssh-keygen -t {key_type} -f {key_path} -N '' -q -C 'pegaprox-v2p-{key_id}' 2>&1",
            timeout=10)
        if rc == 0:
            key_generated = True
            logging.info(f"[V2P] Generated {key_opts} key: {key_path}")
            break
        else:
            _pve_node_exec(pve_mgr, node, f"rm -f {key_path} {key_path}.pub", timeout=5)
    
    if not key_generated:
        logging.error("[V2P] Failed to generate SSH key")
        return None
    
    # Read public key from Proxmox node
    rc_pk, pub_key, _ = _pve_node_exec(pve_mgr, node, f"cat {key_path}.pub", timeout=5)
    pub = str(pub_key or '').strip()
    if not pub:
        _pve_node_exec(pve_mgr, node, f"rm -f {key_path} {key_path}.pub", timeout=5)
        return None
    
    # Step 3: Deploy public key to ESXi via paramiko (handles keyboard-interactive)
    deployed = False
    
    # Method A: ESXi standard path /etc/ssh/keys-<username>/authorized_keys
    # MK Nov 2026 - each append waits for the lock of the key removal (see _esxi_keys_locked): a
    # removal of another run moving its filtered copy over the file took a key added meanwhile with it.
    # The wait runs past the lock's stale age, hence the longer timeouts; after it the append goes ahead.
    def _append(cmd):
        return _esxi_keys_locked(cmd, unlocked=cmd)

    deploy_cmd_a = (
        f"mkdir -p /etc/ssh/keys-{shlex.quote(esxi_user)} 2>/dev/null; "
        + _append(
            f"echo {shlex.quote(pub)} >> /etc/ssh/keys-{shlex.quote(esxi_user)}/authorized_keys; ") +
        "echo DEPLOYED"
    )
    rc_a, out_a, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass, deploy_cmd_a, timeout=120)
    if 'DEPLOYED' in str(out_a or ''):
        deployed = True
        logging.info(f"[V2P] Key deployed via ESXi keys-{esxi_user} path (paramiko)")
    else:
        logging.debug(f"[V2P] Method A failed: {str(out_a or '')[:150]}")
    
    # Method B: ~/.ssh/authorized_keys (custom ESXi builds)
    if not deployed:
        deploy_cmd_b = (
            f"mkdir -p ~/.ssh 2>/dev/null; chmod 700 ~/.ssh 2>/dev/null; "
            + _append(f"echo {shlex.quote(pub)} >> ~/.ssh/authorized_keys; ") +
            "chmod 600 ~/.ssh/authorized_keys 2>/dev/null; "
            "echo DEPLOYED"
        )
        rc_b, out_b, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass, deploy_cmd_b, timeout=120)
        if 'DEPLOYED' in str(out_b or ''):
            deployed = True
            logging.info("[V2P] Key deployed via ~/.ssh/authorized_keys (paramiko)")
        else:
            logging.debug(f"[V2P] Method B failed: {str(out_b or '')[:150]}")
    
    # Method C: Both paths at once
    if not deployed:
        deploy_cmd_c = (
            f"mkdir -p /etc/ssh/keys-{shlex.quote(esxi_user)} ~/.ssh 2>/dev/null; "
            + _append(
                f"echo {shlex.quote(pub)} >> /etc/ssh/keys-{shlex.quote(esxi_user)}/authorized_keys 2>/dev/null; "
                f"echo {shlex.quote(pub)} >> ~/.ssh/authorized_keys 2>/dev/null; ") +
            "echo DEPLOYED"
        )
        rc_c, out_c, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass, deploy_cmd_c, timeout=120)
        if 'DEPLOYED' in str(out_c or ''):
            deployed = True
            logging.info("[V2P] Key deployed via both paths (paramiko)")
        else:
            logging.debug(f"[V2P] Method C failed: {str(out_c or '')[:150]}")
    
    if not deployed:
        logging.error("[V2P] All SSH key deployment methods failed")
        _pve_node_exec(pve_mgr, node, f"rm -f {key_path} {key_path}.pub", timeout=5)
        return None
    
    # Step 4: Verify key-based login from Proxmox node
    rc_v, out_v, _ = _pve_node_exec(pve_mgr, node,
        f"ssh -i {key_path} {ESXI_SSH_OPTS} "
        f"-o BatchMode=yes -o ConnectTimeout=10 "
        f"{esxi_user}@{esxi_host} 'echo KEYOK' 2>&1", timeout=20)
    v_out = str(out_v or '')
    if 'KEYOK' not in v_out:
        # Try without BatchMode (can be too strict on some ESXi)
        rc_v2, out_v2, _ = _pve_node_exec(pve_mgr, node,
            f"ssh -i {key_path} {ESXI_SSH_OPTS} "
            f"-o PasswordAuthentication=no -o ConnectTimeout=10 "
            f"{esxi_user}@{esxi_host} 'echo KEYOK' 2>&1", timeout=20)
        if 'KEYOK' not in str(out_v2 or ''):
            logging.error(f"[V2P] Key deployed but verification failed: {v_out[:200]} / {str(out_v2 or '')[:200]}")
            _pve_node_exec(pve_mgr, node, f"rm -f {key_path} {key_path}.pub", timeout=5)
            return None
    
    # Step 6: Write an SSH config snippet for QEMU (includes algorithm workarounds)
    ssh_config_path = f"/tmp/v2p-sshcfg-{key_id}"
    ssh_config = (
        f"Host {esxi_host}\n"
        f"  HostName {esxi_host}\n"
        f"  User {esxi_user}\n"
        f"  IdentityFile {key_path}\n"
        f"  StrictHostKeyChecking {_node_hkc()}\n"
        f"  HostKeyAlgorithms +ssh-rsa,ssh-ed25519,ecdsa-sha2-nistp256\n"
        f"  PubkeyAcceptedAlgorithms +ssh-rsa,ssh-ed25519\n"
        f"  KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group14-sha256\n"
        f"  LogLevel ERROR\n"
    )
    _pve_node_exec(pve_mgr, node,
        f"cat > {ssh_config_path} << 'SSHCFG'\n{ssh_config}SSHCFG", timeout=5)
    _pve_node_exec(pve_mgr, node, f"chmod 600 {ssh_config_path}", timeout=5)
    
    logging.info(f"[V2P] SSH key ready: {key_path} (config: {ssh_config_path})")
    return key_path


def _qemu_open_reason(output):
    # JB Nov 2026 (#1269) - qemu-img repeats the whole json spec before it says why, which used up any cut-off.
    # NS Nov 2026 - callers hand it redacted output: cut first and a password at the cut would keep a piece of itself
    _, sep, reason = output.rpartition("}': ")
    reason = reason.strip()
    return reason[:300] if sep and reason else output[-300:]


# MK Nov 2026 - the key removal reads authorized_keys and moves a filtered copy over it. A bulk
# run migrates up to five VMs of one host at once, and a second removal (or a key added) between
# the read and the move of the first one came back or got lost. mkdir is atomic in busybox ash
# too, so a directory is the lock, and its holder puts a file named o.<epoch>.<pid> in it.
# A holder needs milliseconds; one whose file is older than a minute died with the lock.
# Taking such a lock over used to be "looks stale, rmdir": two waiters saw the same dead lock,
# the first broke it and made its own, the second's rmdir then removed that fresh one and both
# rewrote at once. Now the dead holder's file is renamed to the new holder's name, and only one
# mv can find it. rmdir is left for an empty directory (a shell that died between its mkdir and
# its file); that one can still meet a fresh lock in the same gap, so a shell runs the body only
# once its file is the single entry in the directory, and backs off otherwise.
# The wait runs past the stale age, so a dead holder's lock is taken over within it. The removal
# never rewrites without the lock: the key is then reported as maybe left. The appends of the
# deploy go ahead after the wait, an append cannot bring a key back and no rewrite runs unlocked.
_ESXI_KEYS_LOCK = '/tmp/pegaprox-v2p-keys.lock'
_ESXI_KEYS_LOCK_STALE = 60    # seconds
_ESXI_KEYS_LOCK_WAIT = 70     # seconds, past the stale age


def _esxi_keys_locked(body, unlocked=''):
    """body (shell, ends with '; ') run on ESXi with the lock on the authorized_keys files held;
    `unlocked` runs in its place when the lock could not be had within the wait."""
    return (
        f'LD={_ESXI_KEYS_LOCK}; LH=; LN=0; LB=; LS=-; LF=0; '
        f'while [ $LN -lt {2 * _ESXI_KEYS_LOCK_WAIT + 10} ]; do LN=$((LN+1)); LW=; LX=; '
        # LE is now, LT the name of our file; no number from date means no clock to judge age by
        'LE=$(date +%s 2>/dev/null); case "$LE" in ""|*[!0-9]*) LE=0;; esac; '
        'LB=${LB:-$LE}; LT=o.$LE.$$; '
        # `true`, not `:`: a failed redirection on a special builtin ends dash and busybox ash
        # whatever 2>/dev/null says, and the directory can be gone by now (another waiter's rmdir
        # of an empty dead lock). The check below then finds no file of ours and we back off.
        'if mkdir "$LD" 2>/dev/null; then true 2>/dev/null > "$LD/$LT"; LW=1; '
        'else LO=$(ls "$LD" 2>/dev/null); '
        # LF: since when the lock looked like this to us, LA: when its holder took it (the older
        # of the two, so a file with an odd name or a clock set back still ages)
        '[ "$LO" = "$LS" ] || { LS=$LO; LF=$LE; }; '
        'LA=${LO#o.}; LA=${LA%%.*}; case "$LA" in ""|0*|*[!0-9]*) LA=$LF;; esac; '
        '[ "$LA" -lt "$LF" ] || LA=$LF; '
        f'[ $((LE-LA)) -gt {_ESXI_KEYS_LOCK_STALE} ] && LX=1; '
        '[ -z "$LO" ] && [ -n "$(find "$LD" -maxdepth 0 -mmin +1 2>/dev/null)" ] && LX=1; '
        'if [ -n "$LX" ]; then case "$LO" in '
        '"") rmdir "$LD" 2>/dev/null && continue;; '
        'o.*) mv "$LD/$LO" "$LD/$LT" 2>/dev/null && LW=1;; esac; fi; fi; '
        'if [ -n "$LW" ]; then [ "$(ls "$LD" 2>/dev/null)" = "$LT" ] && LH=1 && break; '
        'rm -f "$LD/$LT" 2>/dev/null; rmdir "$LD" 2>/dev/null; fi; '
        f'[ $((LE-LB)) -gt {_ESXI_KEYS_LOCK_WAIT} ] && break; '
        # the rounds of half a second reach past the wait too, the cap when the clock gives no number
        'sleep 0.5 2>/dev/null || { sleep 1; LN=$((LN+1)); }; done; '
        'if [ -n "$LH" ]; then ' + body +
        'rm "$LD/$LT" 2>/dev/null && rmdir "$LD" 2>/dev/null; '
        'else ' + (unlocked or ': ; ') + 'fi; '
    )


def _cleanup_temp_ssh_key(pve_mgr, node, key_path, esxi_host, esxi_user):
    """Remove temporary SSH key from Proxmox and ESXi."""
    if not key_path:
        return
    
    # Extract key_id from path for config cleanup
    key_id = key_path.replace('/tmp/v2p-key-', '')
    ssh_config_path = f"/tmp/v2p-sshcfg-{key_id}"
    
    ESXI_SSH_OPTS = (
        f"-o StrictHostKeyChecking={_node_hkc()} "
        "-o LogLevel=ERROR "
        "-o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 "
        "-o PubkeyAcceptedAlgorithms=+ssh-rsa,ssh-ed25519 "
        "-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group14-sha256 "
        # This command authenticates with -i <key>, so publickey has to be offered — the list
        # was copied from the password-auth helpers and excluded it, which meant the key
        # removal below could never authenticate no matter how it was invoked.
        "-o PreferredAuthentications=publickey,keyboard-interactive,password "
    )
    
    # sec (audit): this used to read {key_path}.pub first and skip the remote removal unless
    # the read succeeded — but the removal below greps for the pegaprox-v2p-<key_id> COMMENT and
    # never uses the key material, so the guard only ever caused us to leave an authorized key
    # behind on the customer's ESXi host whenever the local .pub had already gone. Always try,
    # and say so in the log when it does not work, rather than failing silently.
    # Remove from ESXi -- both paths
    # MK Nov 2026 - grep -v answers 1 when no line is left, which it is whenever our key was the
    # only one in the file. The `&& mv` skipped the swap then: the key stayed authorized on ESXi,
    # its filtered copy stayed next to it, and CLEANED was echoed anyway. 0 and 1 both mean the
    # file was read. CLEANED now means our key is in neither file any more.
    # MK Nov 2026 - the swap runs under the lock, the check once the lock is given back: CLEANED
    # is what the files hold after we are done with them. No lock within the wait (it runs past
    # the stale age), no swap: the key then stays and the warning below says so.
    _files = f"/etc/ssh/keys-{esxi_user}/authorized_keys ~/.ssh/authorized_keys"
    _swap = _esxi_keys_locked(
        f"for F in {_files}; do "
        f"[ -f \"$F\" ] || continue; "
        f"grep -v \"pegaprox-v2p-{key_id}\" \"$F\" > \"$F.{key_id}\" 2>/dev/null; "
        f"if [ $? -le 1 ]; then mv \"$F.{key_id}\" \"$F\" 2>/dev/null; fi; "
        f"rm -f \"$F.{key_id}\" 2>/dev/null; "
        f"done; ",
        unlocked=f"echo \"{_ESXI_KEYS_LOCK} stays held by another run, the key files were not touched\"; ")
    _rc_rm, _out_rm, _err_rm = _pve_node_exec(pve_mgr, node,
        f"ssh -i {key_path} {ESXI_SSH_OPTS} "
        f"{esxi_user}@{esxi_host} "
        f"'{_swap}L=; for F in {_files}; do "
        f"grep -q \"pegaprox-v2p-{key_id}\" \"$F\" 2>/dev/null && L=1; "
        f"done; [ -n \"$L\" ] || echo CLEANED' 2>&1", timeout=120)
    if _rc_rm != 0 or 'CLEANED' not in (_out_rm or ''):
        logging.warning(
            f"[V2P] could not remove the temporary migration key from {esxi_host} "
            f"(pegaprox-v2p-{key_id}) — it may still be authorized there: "
            f"rc={_rc_rm} {(_err_rm or _out_rm or '')[:200]}")

    # Remove local key files + SSH config
    _pve_node_exec(pve_mgr, node,
        f"rm -f {key_path} {key_path}.pub {ssh_config_path}", timeout=5)


def _setup_copy_isolation(pve_mgr, node, esxi_host, vmid):
    """Setup resource isolation so copy process doesn't impact the running VM.
    
    Creates:
    - cgroup v2 with I/O weight 10 (VM default=100, so VM gets 10x priority)
    - Network QoS: limit migration traffic to 80% of link
    - I/O scheduler: mq-deadline for target device
    - OOM score: copy processes die first if memory is tight
    
    Returns dict with cleanup info.
    """
    iso = {'cgroup': None, 'tc_dev': None, 'scheduler_restore': None}
    
    # --- cgroup v2: low I/O weight for copy ---
    cg_name = f"v2p-copy-{vmid}"
    rc, _, _ = _pve_node_exec(pve_mgr, node,
        f"if [ -d /sys/fs/cgroup ]; then "
        f"  mkdir -p /sys/fs/cgroup/{cg_name} 2>/dev/null; "
        f"  echo '10' > /sys/fs/cgroup/{cg_name}/io.weight 2>/dev/null; "
        f"  echo '100' > /sys/fs/cgroup/{cg_name}/io.bfq.weight 2>/dev/null; "
        f"  echo 'OK'; "
        f"fi", timeout=5)
    if rc == 0:
        iso['cgroup'] = cg_name
    
    # --- Network QoS: limit outgoing migration traffic to ~80% link ---
    # Find network interface to ESXi
    rc_dev, out_dev, _ = _pve_node_exec(pve_mgr, node,
        f"ip route get {esxi_host} 2>/dev/null | grep -oP 'dev \\K\\S+'", timeout=5)
    net_dev = str(out_dev or '').strip()
    if net_dev:
        # Detect link speed
        rc_sp, out_sp, _ = _pve_node_exec(pve_mgr, node,
            f"cat /sys/class/net/{net_dev}/speed 2>/dev/null || echo 1000", timeout=3)
        link_mbps = int(str(out_sp or '1000').strip() or '1000')
        limit_mbit = int(link_mbps * 0.8)
        
        # tc: rate-limit the interface for migration traffic (dest port range)
        # Uses a simple tbf (token bucket filter) -- won't affect VM traffic much
        # since VM uses different ports
        _pve_node_exec(pve_mgr, node,
            f"tc qdisc del dev {net_dev} root 2>/dev/null; "
            f"tc qdisc add dev {net_dev} root handle 1: htb default 10; "
            f"tc class add dev {net_dev} parent 1: classid 1:1 htb rate {link_mbps}mbit; "
            f"tc class add dev {net_dev} parent 1:1 classid 1:10 htb rate {link_mbps}mbit; "
            f"tc class add dev {net_dev} parent 1:1 classid 1:20 htb rate {limit_mbit}mbit ceil {link_mbps}mbit; "
            f"tc filter add dev {net_dev} parent 1: protocol ip u32 "
            f"match ip dst {esxi_host}/32 flowid 1:20 2>/dev/null || true",
            timeout=10)
        iso['tc_dev'] = net_dev
    
    # --- I/O scheduler: mq-deadline is best for sequential bulk writes ---
    rc_tgt, out_tgt, _ = _pve_node_exec(pve_mgr, node,
        "lsblk -ndo NAME $(pvesm path local-lvm:nonexist 2>/dev/null | "
        "sed 's|/dev/||;s|/.*||') 2>/dev/null | head -1 || "
        "lsblk -ndo NAME /dev/sda 2>/dev/null | head -1", timeout=5)
    blk_dev = str(out_tgt or '').strip()
    if blk_dev:
        rc_sched, out_sched, _ = _pve_node_exec(pve_mgr, node,
            f"cat /sys/block/{blk_dev}/queue/scheduler 2>/dev/null", timeout=3)
        old_sched = str(out_sched or '').strip()
        # Extract current scheduler (in brackets)
        import re
        m = re.search(r'\[(\w+)\]', old_sched)
        if m:
            iso['scheduler_restore'] = (blk_dev, m.group(1))
        _pve_node_exec(pve_mgr, node,
            f"echo mq-deadline > /sys/block/{blk_dev}/queue/scheduler 2>/dev/null || true",
            timeout=3)
    
    return iso


def _cleanup_copy_isolation(pve_mgr, node, iso):
    """Remove resource isolation after copy completes."""
    
    # Remove cgroup
    if iso.get('cgroup'):
        _pve_node_exec(pve_mgr, node,
            f"rmdir /sys/fs/cgroup/{iso['cgroup']} 2>/dev/null || true", timeout=5)
    
    # Remove tc QoS
    if iso.get('tc_dev'):
        _pve_node_exec(pve_mgr, node,
            f"tc qdisc del dev {iso['tc_dev']} root 2>/dev/null || true", timeout=5)
    
    # Restore I/O scheduler
    if iso.get('scheduler_restore'):
        blk, sched = iso['scheduler_restore']
        _pve_node_exec(pve_mgr, node,
            f"echo {sched} > /sys/block/{blk}/queue/scheduler 2>/dev/null || true", timeout=3)
    
    # Drop page caches (free RAM back to VM)
    _pve_node_exec(pve_mgr, node,
        "sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true", timeout=5)


def _qemu_img_ssh_copy(pve_mgr, task, esxi_host, esxi_user, key_path,
                        datastore, vm_dir, descriptor_files, disk_bus, pass_file=None):
    """Copy disks from ESXi to Proxmox -- maximum speed, minimal VM impact.
    
    Speed stack:
    - Compression (lz4/gzip): 32GB disk with 8GB data → ~3-5GB over wire
    - conv=sparse + oflag=direct: skip zeros, bypass page cache (no VM RAM pressure)
    - nice -n19 ionice -c3: idle priority (VM I/O always has priority)
    - Parallel streams: saturate link
    - Large blocks (4MB) + iflag=fullblock: no short reads
    - Pipe buffer 1MB: fewer context switches
    - mbuffer 128MB: smooth out burst I/O
    - TCP tuning: 16MB window
    - xxhash verify: fast integrity check after copy
    
    Methods tried in order:
    1. SSH + compression + parallel streams
    2. SSH single stream (always works)
    
    Without key_path, ssh logs in with the password in pass_file (_node_secret_file).

    Returns True on success, False on failure.
    """
    import time, re, math

    BS_MB = 4

    # Build SSH command prefix -- works with key or password
    # Include legacy algorithm options for ESXi compatibility (OpenSSH 9.x → ESXi)
    ESXI_ALGO_OPTS = (
        "-o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519,ecdsa-sha2-nistp256 "
        "-o PubkeyAcceptedAlgorithms=+ssh-rsa,ssh-ed25519 "
        "-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group14-sha256,ecdh-sha2-nistp256 "
        "-o PreferredAuthentications=keyboard-interactive,password "
    )
    if key_path:
        ssh_base = (
            f"-i {key_path} -o StrictHostKeyChecking={_node_hkc()} "
            f"-o ServerAliveInterval=30 -o ServerAliveCountMax=5 "
            f"{ESXI_ALGO_OPTS}"
        )
        SSH_PREFIX = "ssh"
    else:
        if not pass_file:
            task.log("  No SSH key and no password file on the node for the copy")
            return False
        ssh_base = (
            f"-o StrictHostKeyChecking={_node_hkc()} "
            f"-o ServerAliveInterval=30 -o ServerAliveCountMax=5 "
            f"{ESXI_ALGO_OPTS}"
        )
        # the password stays in its 0600 file, the scripts below only name it
        SSH_PREFIX = f"sshpass -f {shlex.quote(pass_file)} ssh"
    ssh_fast = f"{ssh_base} -o Compression=no -c aes128-gcm@openssh.com"
    
    # nice/ionice: idle priority so VM I/O is never impacted
    NICE = "nice -n 19 ionice -c 3"
    # dd flags: iflag=fullblock prevents short reads, oflag=direct bypasses page cache
    DD_READ = f"dd iflag=fullblock bs={BS_MB}M"
    DD_WRITE_SPARSE = f"dd oflag=direct bs={BS_MB}M conv=sparse,notrunc"
    DD_WRITE_SEEK = f"dd oflag=direct bs={BS_MB}M conv=notrunc"
    
    # ================================================================
    # TOOL DETECTION (run once, reuse for all disks)
    # ================================================================
    esxi_pass = task.esxi_password
    
    # ESXi capabilities
    rc_tools, tools_out, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass,
        "echo LZ4=$(which lz4 2>/dev/null || echo NO);"
        "echo GZIP=$(which gzip 2>/dev/null || echo NO);"
        "echo PIGZ=$(which pigz 2>/dev/null || echo NO);"
        "echo XXHASH=$(which xxhsum 2>/dev/null || which xxh128sum 2>/dev/null || echo NO)",
        timeout=10)
    tools_str = str(tools_out or '')
    esxi_lz4 = 'LZ4=/' in tools_str
    esxi_gzip = 'GZIP=/' in tools_str
    esxi_pigz = 'PIGZ=/' in tools_str
    esxi_xxhash = 'XXHASH=/' in tools_str
    
    task.log(f"ESXi tools: lz4={esxi_lz4}, gzip={esxi_gzip}, pigz={esxi_pigz}")
    
    # MK Nov 2026 (#1252) - the node needs lz4 only to unpack what an lz4 on ESXi packed;
    # without it the copy takes gzip or none. mbuffer was installed here and never used.
    if esxi_lz4 and not _ensure_node_packages(pve_mgr, task, 'lz4', timeout=120)[0]:
        esxi_lz4 = False

    # Compression strategy: lz4 > pigz > gzip-1 > none
    if esxi_lz4:
        esxi_compress = "lz4 -1 -"
        pve_decompress = "lz4 -d -"
        compress_name = "lz4"
    elif esxi_pigz:
        esxi_compress = "pigz -1"
        pve_decompress = "pigz -d"
        compress_name = "pigz"
    elif esxi_gzip:
        esxi_compress = "gzip -1"
        pve_decompress = "gunzip"
        compress_name = "gzip-1"
    else:
        esxi_compress = "cat"
        pve_decompress = "cat"
        compress_name = "none"
    
    task.log(f"Compression: {compress_name}")
    
    # TCP tuning + pipe buffer on Proxmox
    _pve_node_exec(pve_mgr, task.target_node,
        "sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216 "
        "net.ipv4.tcp_rmem='4096 87380 16777216' "
        "net.ipv4.tcp_wmem='4096 87380 16777216' "
        "net.ipv4.tcp_window_scaling=1 2>/dev/null || true;"
        # Increase default pipe buffer from 64KB to 1MB
        "sysctl -w fs.pipe-max-size=1048576 2>/dev/null || true", timeout=5)
    
    # ESXi: set readahead on datastore device for sequential reads
    _ssh_exec(esxi_host, esxi_user, esxi_pass,
        f"DISK=$(df /vmfs/volumes/{shlex.quote(datastore)} 2>/dev/null | tail -1 | awk '{{print $1}}');"
        f"[ -n \"$DISK\" ] && blockdev --setra 16384 $DISK 2>/dev/null || true",
        timeout=10)
    
    # ================================================================
    # RESOURCE ISOLATION -- keep copy from impacting VM
    # ================================================================
    iso = _setup_copy_isolation(pve_mgr, task.target_node, esxi_host, task.proxmox_vmid)
    cg = iso.get('cgroup')
    # Prefix for running commands in cgroup with low OOM score
    CG_EXEC = ""
    if cg:
        CG_EXEC = f"echo $$ > /sys/fs/cgroup/{cg}/cgroup.procs 2>/dev/null; "
        task.log(f"Resource isolation: cgroup={cg}, io.weight=10")
    if iso.get('tc_dev'):
        task.log(f"Network QoS: migration limited to 80% on {iso['tc_dev']}")
    
    for di, desc_file in enumerate(descriptor_files):
        d_store = task.disk_target(di)
        if d_store is None:
            continue
        dk = f'disk{di}'
        flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
        esxi_path = f"/vmfs/volumes/{datastore}/{vm_dir}/{flat_file}"
        disk_total = task.disk_progress[dk]['total']
        disk_gb = disk_total / (1024**3)
        
        task.log(f"Disk {di}: {flat_file} ({disk_gb:.1f} GB)")
        
        # Allocate volume using robust helper
        _alloc_err = []
        vol_id, dev_path = _pvesm_alloc_disk(pve_mgr, task.target_node,
            d_store, task.proxmox_vmid, di, disk_total, errbuf=_alloc_err, mapped_rbd=_rbd_map_sink(task))

        task.log(f"  Target: {vol_id} → {dev_path}")
        if not vol_id or not dev_path:
            # NS Mar 2026 - #132: surface the actual pvesm error so user can debug.
            # MK 2026-06-04 (#529): use the real last_error from the helper instead
            # of a throwaway 1G re-probe (which had its own side effect + could
            # succeed where the real-size alloc failed, masking the cause).
            task.log(f"  Disk allocation failed for disk {di}")
            task.log(f"  Storage: {d_store}, VMID: {task.proxmox_vmid}")
            if _alloc_err and _alloc_err[0]:
                task.log(f"  Reason: {_alloc_err[0]}")
            _cleanup_copy_isolation(pve_mgr, task.target_node, iso)
            return False
        
        copied = False
        
        # NS Oct 2026 (#1097) - the netcat method that ran first here streamed the disk
        # unauthenticated and in clear over a listener on every interface of the node.
        # The SSH stream below carries the same compressed pipe.
        # ==============================================================
        # METHOD 1: SSH + compression + parallel streams
        # ==============================================================
        if not copied:
            total_blocks = math.ceil(disk_total / (BS_MB * 1024 * 1024))
            NUM_STREAMS = min(4, max(1, total_blocks // 4))
            bps = math.ceil(total_blocks / NUM_STREAMS)
            
            task.log(f"  Method 1: SSH+{compress_name} × {NUM_STREAMS} streams")
            
            lines = [
                "#!/bin/bash",
                # sec/correctness (audit): each stream below is a PIPELINE (ssh | dd), so
                # without pipefail the shell reports only the local dd's status and a failed
                # remote read looks like success. And the bare `wait` this used to end with
                # always returns 0 — so a disk that copied nothing at all was reported as a
                # completed migration. Track each job and propagate a real exit status.
                "set -o pipefail",
                f"{CG_EXEC}",
                "echo 1000 > /proc/self/oom_score_adj 2>/dev/null || true",
                "ulimit -p 1048576 2>/dev/null || true",
                "pids=''",
            ]
            for s in range(NUM_STREAMS):
                skip = s * bps
                count = min(bps, total_blocks - skip)
                if count <= 0: break
                # ESXi's shell parses the remote command once more: quoted for both
                remote = f"{NICE} {DD_READ} if={shlex.quote(esxi_path)} skip={skip} count={count} 2>/dev/null"
                if compress_name != 'none':
                    lines.append(
                        f'{NICE} {SSH_PREFIX} {ssh_fast} {esxi_user}@{esxi_host} '
                        f'{shlex.quote(f"{remote} | {esxi_compress}")} '
                        f'| {pve_decompress} '
                        f'| {NICE} {DD_WRITE_SEEK} of={dev_path} seek={skip} 2>/dev/null &'
                    )
                    lines.append('pids="$pids $!"')
                else:
                    lines.append(
                        f'{NICE} {SSH_PREFIX} {ssh_fast} {esxi_user}@{esxi_host} '
                        f'{shlex.quote(remote)} '
                        f'| {NICE} {DD_WRITE_SEEK} of={dev_path} seek={skip} 2>/dev/null &'
                    )
                    lines.append('pids="$pids $!"')
            lines.append('rc=0')
            lines.append('for p in $pids; do wait "$p" || rc=1; done')
            lines.append('exit $rc')
            
            script = _write_node_script(pve_mgr, task.target_node, "\n".join(lines),
                                        f"ssh-{task.id[:8]}-d{di}", timeout=10)

            start_time = time.time()
            rc_ssh = 1
            if script:
                rc_ssh, _, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"bash {script} 2>&1", timeout=86400)
                _pve_node_exec(pve_mgr, task.target_node, f"rm -f {script}", timeout=5)
            elapsed = time.time() - start_time
            
            if rc_ssh == 0:
                speed = disk_gb * 1024 / max(elapsed, 1)
                task.log(f"  ✓ SSH+{compress_name}: {elapsed:.0f}s, {speed:.0f} MB/s effective")
                copied = True
            else:
                task.log(f"  SSH parallel failed (rc={rc_ssh})")
        
        # ==============================================================
        # METHOD 2: Single SSH + compression (always works)
        # ==============================================================
        if not copied:
            task.log(f"  Method 2: SSH single + {compress_name}")
            remote = f"{NICE} {DD_READ} if={shlex.quote(esxi_path)} 2>/dev/null"
            if compress_name != 'none':
                pipe = (
                    f'{NICE} {SSH_PREFIX} {ssh_fast} {esxi_user}@{esxi_host} '
                    f'{shlex.quote(f"{remote} | {esxi_compress}")} '
                    f'| {pve_decompress} | {NICE} {DD_WRITE_SPARSE} of={dev_path} 2>/dev/null'
                )
            else:
                pipe = (
                    f'{NICE} {SSH_PREFIX} {ssh_fast} {esxi_user}@{esxi_host} '
                    f'{shlex.quote(remote)} '
                    f'| {NICE} {DD_WRITE_SPARSE} of={dev_path} 2>/dev/null'
                )
            script = _write_node_script(pve_mgr, task.target_node,
                f"#!/bin/bash\n{CG_EXEC}\n"
                f"echo 1000 > /proc/self/oom_score_adj 2>/dev/null || true\n"
                f"{pipe}\n", f"s-{task.id[:8]}-d{di}", timeout=10)

            start_time = time.time()
            rc_s = 1
            if script:
                rc_s, _, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"bash {script} 2>&1", timeout=86400)
                _pve_node_exec(pve_mgr, task.target_node, f"rm -f {script}", timeout=5)
            elapsed = time.time() - start_time
            
            if rc_s == 0:
                speed = disk_gb * 1024 / max(elapsed, 1)
                task.log(f"  ✓ {elapsed:.0f}s, {speed:.0f} MB/s effective")
                copied = True
            else:
                task.log(f"  All methods failed!")
                _cleanup_copy_isolation(pve_mgr, task.target_node, iso)
                return False
        
        task.update_progress(dk, disk_total, disk_total)
        
        # ==============================================================
        # VERIFY: Quick hash check (xxhash = ~10 GB/s, negligible time)
        # ==============================================================
        # verify=off skips this spot check; 'full' never reaches this path (sshfs_boot)
        rc_xxh = 1
        if getattr(task, 'verify_mode', 'sample') != 'off':
            rc_xxh, _, _ = _pve_node_exec(pve_mgr, task.target_node,
                "which xxhsum >/dev/null 2>&1 || which xxh128sum >/dev/null 2>&1", timeout=3)
        if rc_xxh == 0 and esxi_xxhash and disk_gb < 100:  # Only for disks < 100GB
            task.log(f"  Verifying integrity (xxhash)...")
            # Hash first 64MB + last 64MB (spot check, not full hash)
            q_esx = shlex.quote(esxi_path)
            tail_skip = disk_total // 1048576 - 64
            esx_read = shlex.quote(f"{{ dd if={q_esx} bs=1M count=64 2>/dev/null; "
                                   f"dd if={q_esx} bs=1M skip={tail_skip} count=64 2>/dev/null; }}")
            verify_body = f"""#!/bin/bash
# Hash first 64MB + last 64MB on both sides
ESX_HASH=$({SSH_PREFIX} {ssh_base} {esxi_user}@{esxi_host} {esx_read} | xxhsum 2>/dev/null | awk '{{print $1}}')

PVE_HASH=$({{
  dd if={dev_path} bs=1M count=64 2>/dev/null;
  dd if={dev_path} bs=1M skip=$((({disk_total} / 1048576) - 64)) count=64 2>/dev/null;
}} | xxhsum 2>/dev/null | awk '{{print $1}}')

if [ "$ESX_HASH" = "$PVE_HASH" ] && [ -n "$ESX_HASH" ]; then
  echo "MATCH:$ESX_HASH"
else
  echo "MISMATCH:ESX=$ESX_HASH PVE=$PVE_HASH"
fi
"""
            verify_script = _write_node_script(pve_mgr, task.target_node, verify_body,
                                               f"verify-{task.id[:8]}-d{di}", timeout=10)
            out_v = ''
            if verify_script:
                rc_v, out_v, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"bash {verify_script} 2>&1", timeout=120)
                _pve_node_exec(pve_mgr, task.target_node, f"rm -f {verify_script}", timeout=5)
            v_out = str(out_v or '').strip()
            if 'MATCH:' in v_out:
                task.log(f"  ✓ Verified: {v_out.split(':',1)[1][:16]}")
            elif 'MISMATCH' in v_out:
                task.log(f"  ⚠ Hash mismatch! {v_out} - disk may need re-copy")
            else:
                task.log(f"  Verify skipped (tools not available)")
        
        # Attach to VM
        _pve_node_exec(pve_mgr, task.target_node,
            f"qm set {task.proxmox_vmid} --{disk_bus}{di} {shlex.quote(vol_id)}{task._disk_attach_opts(vol=vol_id)} 2>&1", timeout=15)
        task.log(f"  Attached {disk_bus}{di}: {vol_id}")
        task.record_disk_volume(di, vol_id)
    
    # Cleanup resource isolation
    _cleanup_copy_isolation(pve_mgr, task.target_node, iso)
    task.log("Resource isolation cleaned up, page cache dropped")
    
    return True


def _resolved_bios(task):
    # JB Nov 2026 (#1268) - 'auto' is a value of its own here: it means take what was detected
    override = getattr(task, 'bios_override', None)
    if override and override != 'auto':
        return override
    return getattr(task, '_detected_bios', 'seabios')


# MK Nov 2026 (#1253) - a firmware picked by hand is applied as asked, also when the guest
# boots with the other one on ESXi. The plan and the run say what that leads to
_FIRMWARE_LABELS = {'seabios': 'Legacy BIOS (SeaBIOS)', 'ovmf': 'UEFI (OVMF)'}


def source_firmware(vm_detail):
    """'efi', 'bios' or None for the guest data get_vm answers with. A SOAP connection has it
    in hardware.firmware, a REST one only in boot.type. None when neither says it: a guess
    would warn about a guest that is fine."""
    vd = vm_detail if isinstance(vm_detail, dict) else {}
    hw = vd.get('hardware') if isinstance(vd.get('hardware'), dict) else {}
    boot = vd.get('boot') if isinstance(vd.get('boot'), dict) else {}
    fw = str(hw.get('firmware') or boot.get('type') or '').strip().lower()
    return fw if fw in ('efi', 'bios') else None


def firmware_mismatch(vm_detail, bios):
    """The warning for a firmware the source does not boot with, or None. `bios` is the
    request's value (auto, seabios, ovmf); Auto resolves as _run_v2p_migration resolves it,
    from hardware.firmware alone."""
    vd = vm_detail if isinstance(vm_detail, dict) else {}
    src = source_firmware(vd)
    if src is None:
        return None
    hw = vd.get('hardware') if isinstance(vd.get('hardware'), dict) else {}
    auto = 'ovmf' if hw.get('firmware') == 'efi' else 'seabios'
    asked = str(bios or 'auto')
    picked = auto if asked == 'auto' else asked
    want = 'ovmf' if src == 'efi' else 'seabios'
    if picked == want or picked not in _FIRMWARE_LABELS:
        return None
    boots = 'UEFI' if src == 'efi' else 'legacy BIOS'
    if asked == 'auto':
        # only where the hardware details are missing and boot.type said it
        return (f"Firmware: this guest boots with {boots} on ESXi, but its hardware details were not "
                f"read, so Auto gives it {_FIRMWARE_LABELS[picked]}. It will most likely not boot on "
                f"Proxmox: choose {_FIRMWARE_LABELS[want]}, which matches the source")
    also = ' (what Auto picks)' if auto == want else ''
    return (f"Firmware: this guest boots with {boots} on ESXi and {_FIRMWARE_LABELS[picked]} is chosen. "
            f"It will most likely not boot on Proxmox; {_FIRMWARE_LABELS[want]}{also} matches the source")


def _efidisk_pre_keys(task):
    # JB Nov 2026 - what the config step worked out from Secure Boot and the guest counts here too: the live
    # pivot only looked at Windows, so Secure Boot ticked on a Linux guest came up without the keys
    decided = (getattr(task, '_pending_efidisk', None) or {}).get('pre_enrolled_keys')
    if decided:
        return decided
    is_win = str(getattr(task, 'ostype_resolved', '') or '').lower().startswith('win') \
        or str(getattr(task, 'ostype', '') or '').lower().startswith('win')
    return '1' if is_win else '0'


def _log_efidisk_result(task, rc, out, pre_keys):
    if rc == 0:
        task.log(f"  EFI disk allocated (OVMF, pre-enrolled-keys={pre_keys})")
    else:
        _result_warning(task, f"EFI disk could not be allocated, boot entries will not persist: {str(out or '').strip()[-200:]}")


def _catch_up_target(pve_mgr, task, vol_id):
    """The block device (or raw file) of an imported volume the catch-up may compare and write, ''
    when there is none. qm importdisk leaves its volume deactivated: a krbd image unmapped, a thick
    LV inactive, and a librbd storage has no device at all; a dd onto the stale /dev path wrote a
    regular file in /dev and its read-back passed (#538). Resolved the way an allocation is."""
    node = task.target_node
    rc, out, _ = _pve_node_exec(pve_mgr, node, f"pvesm path {shlex.quote(vol_id)} 2>/dev/null", timeout=15)
    path = str(out or '').strip().splitlines()[-1].strip() if rc == 0 and str(out or '').strip() else ''
    if path.startswith('rbd:'):
        mapped = _map_rbd_uri_to_device(pve_mgr, node, vol_id, path)
        if not mapped or not _ensure_block_device(pve_mgr, node, vol_id, mapped, 'rbd'):
            return ''
        _rbd_map_sink(task).append(mapped)    # unmapped by the teardown
        return mapped
    if path.startswith('/dev/'):
        parts = path.split('/')
        if len(parts) == 4 and not path.startswith('/dev/rbd'):
            # a thick LV importdisk deactivated: the LVM plugin activates it the same way
            rc_b, out_b, _ = _pve_node_exec(pve_mgr, node, f"test -b {shlex.quote(path)} && echo BLK || echo NOBLK",
                                            timeout=10)
            if 'NOBLK' in str(out_b or '') or 'BLK' not in str(out_b or ''):
                _pve_node_exec(pve_mgr, node, f"lvchange -aly {shlex.quote(parts[2] + '/' + parts[3])} 2>&1",
                               timeout=30)
        return path if _ensure_block_device(pve_mgr, node, vol_id, path,
                                            'rbd' if path.startswith('/dev/rbd') else '') else ''
    if path.startswith('/') and not path.endswith(('.qcow2', '.vmdk')):
        # a raw image file of a directory storage; a qcow2 file holds no disk block by block
        rc_f, out_f, _ = _pve_node_exec(pve_mgr, node, f"test -f {shlex.quote(path)} && echo FILE", timeout=10)
        return path if 'FILE' in str(out_f or '') else ''
    return ''


def _live_stop_unconfirmed(task):
    """MK Dec 2026 - Live Mirror could not see its VM stopped for the switch to the local copies.
    Nothing is compared, copied or attached: the guest may still run from the source disks on
    ESXi (its key stays there for it), and the run ends saying so."""
    task.set_phase('failed', f"VM {task.proxmox_vmid} could not be seen stopped for the switch to its local disks, "
                             f"so nothing was compared, copied or attached: it may still run from the source disks on "
                             f"ESXi. Stop it on Proxmox VE and run the migration again; the source VM stays off on "
                             f"ESXi while the VM on Proxmox VE runs from its disks.")


def _stop_live_guest(pve_mgr, task, shutdown_wait=300, stop_wait=20, poll=2):
    """Shut the VM of a Live Mirror down, ACPI first and then a hard stop: True once Proxmox VE
    says it is stopped."""
    base = (f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
            f"/qemu/{task.proxmox_vmid}/status")
    for action, data, wait in (('shutdown', {'timeout': shutdown_wait}, shutdown_wait), ('stop', None, stop_wait)):
        try:
            pve_mgr._api_post(f"{base}/{action}", **({'data': data} if data else {}))
        except Exception:
            pass
        deadline = time.monotonic() + wait
        while True:
            time.sleep(poll)
            if _pve_vm_status(pve_mgr, task.target_node, task.proxmox_vmid) == 'stopped':
                return True
            if time.monotonic() >= deadline:
                break
        if action == 'shutdown':
            task.log("  The guest did not shut down in time - stopping the VM")
    return False


def _partial_pivot_failed(task, backing, stopped, local_volumes, datastore, vm_dir, descriptor_files):
    """MK Dec 2026 - the switch of a Live Mirror to the local copies went through for some disks
    only, or could not be confirmed for one. The guest wrote to the copies it switched to, and
    every way on from there (the copy fallbacks, importdisk, the catch-up) takes ESXi for the
    newest state of each disk: it would write over those copies or free them. Nothing is copied,
    caught up or freed, the run ends saying where the newest data of each disk is."""
    vmid = task.proxmox_vmid
    where = []
    for di in sorted(backing):
        vol = (local_volumes[di][0] if di < len(local_volumes) else '') or 'its local volume'
        src = f"[{datastore}] {vm_dir}/{descriptor_files[di]}" if di < len(descriptor_files) else 'ESXi'
        if backing[di] == 'local':
            line = f"disk {di}: newest data on {vol} on Proxmox VE, the guest ran from it after the switch"
        elif backing[di] == 'source':
            line = f"disk {di}: newest data on ESXi in {src}, the guest never left it ({vol} holds an older copy)"
        else:
            line = (f"disk {di}: newest data on {vol} or on ESXi in {src}, its switch was under way or not "
                    f"confirmed when the run lost sight of it: compare the two before you use either")
        task.log(f"  {line}")
        where.append(line)
    if stopped:
        first = (f"VM {vmid} is stopped, and its config still reads every disk from ESXi (its args: line): do "
                 f"not start it like that.")
    else:
        first = (f"VM {vmid} could not be seen stopped and may still run with its disks in both places: stop it on "
                 f"Proxmox VE first, and do not start it again as it is configured (its args: line reads every "
                 f"disk from ESXi).")
    _result_warning(task, f"Live Mirror did not switch every disk of VM {vmid} to its local copy, so nothing was "
                          f"copied, caught up or freed: {'; '.join(where)}. {first} Attach the volume of each disk "
                          f"whose newest data is on Proxmox VE, bring the others over from ESXi with the source VM "
                          f"off, then remove the args: line and set the boot order. Running the whole migration "
                          f"again would copy every disk from ESXi, the older ones too. The source VM stays off on "
                          f"ESXi: not every disk there is current.")
    task.set_phase('failed', f"The switch of VM {vmid} to its local disks went through for some of them only or "
                             f"could not be confirmed, so nothing was copied, caught up or freed and the VM "
                             f"{'is stopped' if stopped else 'could not be seen stopped'}. The warnings of this run "
                             f"say where the newest data of each disk is.")


def _catch_up_live_copies(pve_mgr, task, esxi_host, esxi_user, esxi_pass, datastore, vm_dir,
                          descriptor_files, local_volumes, key_path=None):
    """MK Nov 2026 - Live Mirror without a mirror copies the source disks while the guest runs on
    them over SSH and writes to blocks that were copied already. With the VM stopped, what differs
    goes over from the source files on ESXi before the copies are attached: True once every copy
    holds what the source holds. A lab copy of 28 minutes was attached without it, a torn disk."""
    _pve_node_exec(pve_mgr, task.target_node, "sync", timeout=120)
    for di in task.kept_disks(len(descriptor_files)):
        vol_id, dev_path = local_volumes[di] if di < len(local_volumes) else ('', '')
        if not vol_id:
            continue
        if not dev_path:
            dev_path = _catch_up_target(pve_mgr, task, vol_id)
            if not dev_path:
                task.log(f"  Disk {di}: {vol_id} has no device or raw file here to compare, its copy cannot be "
                         f"brought up to date")
                return False
        flat_file = descriptor_files[di].replace('.vmdk', '-flat.vmdk')
        task.log(f"  Disk {di}: copying what the guest wrote during the copy")
        if not _delta_sync_blocks(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                                  f"/vmfs/volumes/{datastore}/{vm_dir}/{flat_file}", dev_path,
                                  task.disk_progress[f'disk{di}']['total'], di, key_path=key_path):
            return False
    return True


def _do_sshfs_boot_migration(pve_mgr, task, vmware_mgr, esxi_host, esxi_user, esxi_pass,
                              datastore, vm_dir, descriptor_files, disk_bus, mnt_path,
                              v2p_tmpdir='/var/tmp'):
    """Near-zero downtime migration using QEMU's native SSH block driver.
    
    QEMU has a built-in SSH block driver (libssh) that is MUCH faster than SSHFS/FUSE
    for random I/O because:
    - No FUSE kernel roundtrips
    - QEMU cache=writeback caches reads in host RAM
    - Async I/O with multiple reads in flight
    - Block-layer readahead
    
    Flow:
    1. Deploy SSH key to ESXi
    2. Allocate empty local volumes (target)
    3. Start Proxmox VM with QEMU args pointing to SSH drive (cache=writeback)
    4. VM boots from SSH; the downtime runs until the guest is up (v2p_twostage.live_started)
    5. Background: drive-mirror copies SSH → local (VM keeps running)
    6. When mirror done: brief stop, reconfig to local disk, restart
    
    VMware VM must already be stopped before calling this.
    """
    import time

    # this path never stages drivers, and auto mode lands here too, where the form showed
    # no notice about it
    if getattr(task, 'install_virtio_drivers', False):
        _virtio_not_injected(task, "the live mirror boots the VM before the drivers can be staged")
    # MK Nov 2026 - no two-stage boot here, and without the in-guest preparation the guest
    # keeps the controller and NICs of the source (Auto lands here with the VM made for VirtIO)
    try:
        from pegaprox.core import v2p_twostage
        v2p_twostage.not_with_live_mirror(pve_mgr, task)
    except Exception as _lme:
        # MK Nov 2026 - a warning of the run: as a log line the run said COMPLETED while a guest
        # without its VirtIO drivers was booting on the VirtIO devices
        _result_warning(task, f"Live Mirror could not give VM {task.proxmox_vmid} the disk controller and NICs "
                              f"of the source ({str(_lme)[:200]}): a guest without its VirtIO drivers may not boot "
                              f"on the VirtIO ones. Check its SCSI controller and NIC model on Proxmox VE.")

    # NS Apr 2026 — resolve bios at function entry. The live-pivot post-mirror block
    # references `bios` (line ~4055) which previously was only defined later in the
    # post-stop-and-restart fallback path. Live pivot returns before that.
    bios = _resolved_bios(task)

    # #562 — sshfs-boot requires the source already stopped (see docstring), so a
    # confirmation hold here would only add downtime: log-and-commit, never block.
    task.await_cutover_confirmation(source_running=False)
    task.set_phase('cutover')
    
    # ================================================================
    # Setup SSH key for passwordless access  -- NS Feb 2026
    # ================================================================
    task.log("=== NEAR-ZERO DOWNTIME: QEMU SSH boot + live mirror ===")
    
    # Ensure sshpass available
    _ensure_node_packages(pve_mgr, task, 'sshpass', timeout=60)

    task.log("Deploying SSH key to ESXi...")
    key_path = _setup_temp_ssh_key(pve_mgr, task.target_node, esxi_host, esxi_user, esxi_pass)
    ssh_tunnel_port = None
    
    if not key_path:
        task.log("SSH key deployment failed - trying SSH tunnel workaround...")
        
        # WORKAROUND: Create a local SSH tunnel using sshpass, 
        # then QEMU connects to localhost with a temporary key
        # This works because QEMU SSH driver connects to a LOCAL sshd/socat proxy
        import random
        tunnel_port = random.randint(10000, 60000)
        
        # Generate a local-only key pair (no ESXi deployment needed)
        local_key = f"/tmp/v2p-localkey-{task.id[:8]}"
        _pve_node_exec(pve_mgr, task.target_node,
            f"ssh-keygen -t rsa -b 2048 -f {local_key} -N '' -q -C 'v2p-local' 2>&1", timeout=10)
        
        # Option A: Use socat + sshpass as a TCP-to-SSH-SFTP bridge
        # Option B: Just fall back to offline copy (simpler, proven)
        
        task.log("SSH key setup failed - using sshpass for direct copy")
        task.log("(QEMU SSH boot requires key auth; falling back to offline copy)")
        _do_offline_qemuimg_copy(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                                  datastore, vm_dir, descriptor_files, disk_bus, mnt_path)
        _pve_node_exec(pve_mgr, task.target_node, f"rm -f {local_key} {local_key}.pub", timeout=5)
        return
    else:
        task.log(f"SSH key ready: {key_path}")
    
    # ================================================================
    # Allocate local target volumes  -- NS Feb 2026
    # ================================================================
    local_volumes = []  # [(vol_id, dev_path), ...] by disk index; ('', '') for a skipped disk
    for di, desc_file in enumerate(descriptor_files):
        if task.disk_target(di) is None:
            local_volumes.append(('', ''))
            continue
        dk = f'disk{di}'
        disk_total = task.disk_progress[dk]['total']
        
        task.log(f"Disk {di}: allocating {disk_total / (1024**3):.1f} GB on {task.disk_target(di)}")
        
        vol_id, dev_path = _pvesm_alloc_disk(pve_mgr, task.target_node,
            task.disk_target(di), task.proxmox_vmid, di, disk_total, mapped_rbd=_rbd_map_sink(task))
        
        if vol_id and dev_path:
            task.log(f"  Disk {di}: {vol_id} → {dev_path}")
            local_volumes.append((vol_id, dev_path))
        else:
            task.log(f"Disk {di}: Allocation failed - VM will run on SSH only")
            task.log(f"  (Background copy will retry allocation later)")
            local_volumes.append(('', ''))
    
    # ================================================================
    # Write VM config with QEMU SSH drive args  -- NS Feb 2026
    # ================================================================
    # Build QEMU args for each disk via SSH
    # QEMU's SSH block driver: file.driver=ssh, with cache=writeback for host-side caching
    ssh_key_opt = f",file.identity-file={key_path}" if key_path else ""

    # When using SCSI bus with custom args, Proxmox won't auto-create the SCSI
    # controller because we removed scsiN: lines. Add it explicitly.
    scsi_prefix = _scsi_controller_args(pve_mgr, task.target_node, task.proxmox_vmid, disk_bus)
    if scsi_prefix:
        task.log(f"  SCSI controller added: {scsi_prefix.strip()}")
    # MK Nov 2026 - a Windows guest prepared in ESXi boots with its boot disk on SATA, the
    # other disks on VirtIO SCSI; the boot disk moves to VirtIO SCSI for the next start
    from pegaprox.core import v2p_twostage
    task._live_boot_di = None
    if disk_bus == 'scsi' and v2p_twostage.live_first_sata(task, scsi_prefix):
        task._live_boot_di = next(iter(task.kept_disks(len(descriptor_files))), None)
        if task._live_boot_di is not None:
            task.log(f"  Windows guest: disk {task._live_boot_di} boots on SATA, VirtIO SCSI binds next to it "
                     f"(a boot disk on VirtIO SCSI from the start stops Windows with INACCESSIBLE_BOOT_DEVICE)")
    task._live_boot_choice = None

    def _decide_live_boot(running):
        """'sata' or 'scsi' for the boot disk of a guest booted on SATA first, asked once: the
        guest agent while the guest runs (live_switch), SATA when it cannot be asked"""
        if task._live_boot_di is None or task._live_boot_choice is not None:
            return task._live_boot_choice
        try:
            task._live_boot_choice = v2p_twostage.live_switch(pve_mgr, task) if running else 'sata'
        except Exception as _lse:
            task.log(f"  The guest could not be checked ({_lse}), the boot disk stays on SATA")
            task._live_boot_choice = 'sata'
        return task._live_boot_choice

    def _slot(di):
        """The config slot of disk di after the boot from the datastore: sata0 for a boot disk
        that stays on SATA, else the bus of the run"""
        return 'sata0' if (di == task._live_boot_di and task._live_boot_choice == 'sata') else f"{disk_bus}{di}"

    def _slot_opts(di, vol=None):
        return task._disk_attach_opts(bus='sata', vol=vol) if _slot(di) == 'sata0' else task._disk_attach_opts(vol=vol)

    args_parts = []
    for di, desc_file in enumerate(descriptor_files):
        if task.disk_target(di) is None:
            continue
        flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
        esxi_path = f"/vmfs/volumes/{datastore}/{vm_dir}/{flat_file}"
        drive_id = f"ssh-disk{di}"
        
        # QEMU drive spec with SSH backend + write-back cache
        # NS Oct 2026 (#1112) - known_hosts, not none: the node's root known_hosts holds
        # the ESXi key since the key check in _setup_temp_ssh_key, so a changed key is
        # refused here as everywhere else. The pre-flight below asks the same way, and a
        # host libssh will not accept falls through to the next boot method.
        drive_spec = (
            f"file.driver=ssh,"
            f"file.host={esxi_host},"
            f"file.port=22,"
            f"file.path={esxi_path},"
            f"file.user={esxi_user},"
            f"file.host-key-check.mode=known_hosts"
            f"{ssh_key_opt},"
            f"format=raw,"
            f"if=none,"
            f"id={drive_id},"
            f"cache=writeback,"
            f"aio=threads"
        )
        
        # Match the original disk controller so guest OS finds root device
        device_spec = _live_device_spec(task, drive_id, di, disk_bus)
        
        # qemu-server splits the args: line into words like a shell does: a path with a
        # space stays one word only quoted (the names hold no quote or backslash)
        args_parts.append(f"-drive {shlex.quote(drive_spec)}")
        args_parts.append(f"-device {device_spec}")
    
    args_line = scsi_prefix + " ".join(args_parts)
    
    # Write directly to VM config
    conf_path = f"/etc/pve/qemu-server/{task.proxmox_vmid}.conf"
    
    # Remove any existing disk config and add args
    for di in range(len(descriptor_files)):
        _pve_node_exec(pve_mgr, task.target_node,
            f"sed -i '/^{disk_bus}{di}:/d' {conf_path}", timeout=5)
        _pve_node_exec(pve_mgr, task.target_node,
            f"sed -i '/^scsi{di}:/d' {conf_path}", timeout=5)
        _pve_node_exec(pve_mgr, task.target_node,
            f"sed -i '/^virtio{di}:/d' {conf_path}", timeout=5)
    
    # Remove old args/boot lines  
    _pve_node_exec(pve_mgr, task.target_node,
        f"sed -i '/^args:/d' {conf_path}", timeout=5)
    _pve_node_exec(pve_mgr, task.target_node,
        f"sed -i '/^boot:/d' {conf_path}", timeout=5)
    
    # Add SSH drive args + boot from first disk
    escaped_args = args_line.replace("'", "'\\''")
    _pve_node_exec(pve_mgr, task.target_node,
        f"echo 'args: {escaped_args}' >> {conf_path}", timeout=5)
    # No boot: line needed -- args: -device bootindex=0 controls boot order
    
    # Log config
    rc_cf, out_cf, _ = _pve_node_exec(pve_mgr, task.target_node,
        f"cat {conf_path} 2>&1", timeout=5)
    task.log(f"VM config ({len(str(out_cf or '').split(chr(10)))} lines):")
    for line in str(out_cf or '').strip().split('\n'):
        if 'args:' in line:
            task.log(f"  {line[:120]}...")
        elif line.strip() and not line.startswith('#'):
            task.log(f"  {line.strip()}")
    
    # ================================================================
    # Start VM -- boots from remote VMDK  -- NS Feb 2026
    # ================================================================
    
    # Pre-flight: Test if QEMU's SSH driver can actually connect to ESXi
    # QEMU uses libssh (NOT OpenSSH), so our -o HostKeyAlgorithms options don't help
    task.log("Testing QEMU SSH connectivity to ESXi...")
    flat0 = descriptor_files[0].replace('.vmdk', '-flat.vmdk')
    esxi_test_path = f"/vmfs/volumes/{datastore}/{vm_dir}/{flat0}"
    
    qemu_ssh_works = False
    no_ssh_driver = False
    qtest_spec = json.dumps({'file.driver': 'ssh', 'file.host': esxi_host, 'file.port': 22,
                             'file.path': esxi_test_path, 'file.user': esxi_user,
                             'file.host-key-check.mode': 'known_hosts',
                             'file.identity-file': key_path})
    rc_qtest, out_qtest, err_qtest = _pve_node_exec(pve_mgr, task.target_node,
        f"timeout 10 qemu-img info {shlex.quote('json:' + qtest_spec)} 2>&1",
        timeout=20, ignore_node_backoff=True)
    qtest_out = (str(out_qtest or '') + str(err_qtest or '')).strip()
    if rc_qtest == 0 and ('virtual size' in qtest_out or 'file format' in qtest_out):
        qemu_ssh_works = True
        task.log("QEMU SSH driver: connection OK")
    else:
        task.log(f"QEMU SSH driver test failed: {_qemu_open_reason(task._redact(qtest_out))}")
        # JB Nov 2026 (#1269) - the QEMU of PVE 9 is built without the ssh block driver: no URL
        # syntax can connect then, and "libssh cannot connect" below would send people looking for a network fault
        no_ssh_driver = "Unknown driver 'ssh'" in qtest_out
    if not qemu_ssh_works and not no_ssh_driver:
        # Try alternative: qemu-img with simpler SSH URL syntax
        import urllib.parse
        qt2_url = f"ssh://{esxi_user}@{esxi_host}{urllib.parse.quote(esxi_test_path, safe='/')}"
        rc_qt2, out_qt2, err_qt2 = _pve_node_exec(pve_mgr, task.target_node,
            f"timeout 10 qemu-img info {shlex.quote(qt2_url)} 2>&1",
            timeout=20, ignore_node_backoff=True)
        qt2_out = (str(out_qt2 or '') + str(err_qt2 or '')).strip()
        if rc_qt2 == 0 and ('virtual size' in qt2_out or 'file format' in qt2_out):
            qemu_ssh_works = True
            task.log("QEMU SSH driver: connection OK (URL syntax)")
    
    # ----------------------------------------------------------------
    # Method 2: HTTPS-backed boot (ESXi datastore browser, no FUSE!)
    # ESXi serves files at /folder/ -- QEMU reads directly via HTTPS.
    # No SSHFS, no FUSE overhead → 150-300 MB/s on 1GbE/10GbE.
    # ----------------------------------------------------------------
    https_boot = False
    https_flat_paths = []
    ssh_why = "QEMU on this node has no ssh driver" if no_ssh_driver else "libssh cannot connect"
    
    if not qemu_ssh_works:
        task.log(f"{ssh_why} - trying HTTPS-backed boot (ESXi datastore)...")

        import urllib.parse
        # NS Oct 2026 (#1098) - the password sat in the URL as basic auth, so it landed in
        # the args: line of the VM config (served by the config API) and in qemu-img error
        # text. QEMU reads it from a root-only secret file now, gone when the task ends
        # (_scrub_credentials).
        secret_id = 'v2pesxipw'
        secret_path = _node_secret_file(pve_mgr, task, 'qemu', esxi_pass)
        secret_obj = f"secret,id={secret_id},file={secret_path}"
        ssl_opt = 'on' if getattr(vmware_mgr, 'ssl_verify', False) else 'off'

        # ESXi datastore browser URL format
        # https://host/folder/VM-dir/VM-flat.vmdk?dcPath=ha-datacenter&dsName=datastore
        ds_name = urllib.parse.quote(datastore, safe='')

        # Test: can QEMU open the HTTPS URL?
        test_flat = descriptor_files[0].replace('.vmdk', '-flat.vmdk')
        test_url = (
            f"https://{esxi_host}"
            f"/folder/{urllib.parse.quote(vm_dir, safe='')}"
            f"/{urllib.parse.quote(test_flat, safe='')}"
            f"?dcPath=ha-datacenter&dsName={ds_name}"
        )

        rc_ht, out_ht, err_ht = _pve_node_exec(pve_mgr, task.target_node,
            f"timeout 10 qemu-img info --force-share --object {secret_obj} "
            f"'json:{{\"file.driver\":\"https\",\"file.url\":\"{test_url}\","
            f"\"file.username\":\"{esxi_user}\",\"file.password-secret\":\"{secret_id}\","
            f"\"file.sslverify\":\"{ssl_opt}\"}}' 2>&1",
            timeout=15, ignore_node_backoff=True) if secret_path else \
            (1, '', 'the secret file for QEMU could not be written on the node')
        ht_out = (str(out_ht or '') + str(err_ht or '')).strip()
        
        if rc_ht == 0 and ('virtual size' in ht_out or 'file format' in ht_out):
            task.log("QEMU HTTPS driver: connection OK ✓")
            https_boot = True
            
            # Build HTTPS paths for all disks
            for di, desc_file in enumerate(descriptor_files):
                if task.disk_target(di) is None:
                    continue
                flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
                flat_url = (
                    f"https://{esxi_host}"
                    f"/folder/{urllib.parse.quote(vm_dir, safe='')}"
                    f"/{urllib.parse.quote(flat_file, safe='')}"
                    f"?dcPath=ha-datacenter&dsName={ds_name}"
                )
                https_flat_paths.append((di, flat_url))
                disk_sz = task.disk_progress.get(f'disk{di}', {}).get('total', 0)
                task.log(f"  HTTPS disk {di}: {flat_file} ({disk_sz / (1024**3):.1f} GB)")
            
            # Write QEMU args with HTTPS driver
            _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^args:/d' {conf_path}", timeout=5)
            _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^boot:/d' {conf_path}", timeout=5)
            
            args_parts = [f"-object {secret_obj}"]
            for di, flat_url in https_flat_paths:
                drive_id = f"sshfs-disk{di}"  # Keep same ID for drive-mirror compat
                # QEMU HTTPS driver -- kernel-level TCP, no FUSE
                drive_spec = (
                    f"file.driver=https,"
                    f"file.url={flat_url},"
                    f"file.username={esxi_user},"
                    f"file.password-secret={secret_id},"
                    f"file.sslverify={ssl_opt},"
                    f"file.readahead=1048576,"
                    f"format=raw,"
                    f"if=none,"
                    f"id={drive_id},"
                    f"cache=writeback,"
                    f"aio=threads,"
                    f"detect-zeroes=on"
                )
                device_spec = _live_device_spec(task, drive_id, di, disk_bus)
                args_parts.append(f"-drive {drive_spec}")
                args_parts.append(f"-device {device_spec}")
            
            args_line = scsi_prefix + " ".join(args_parts)
            escaped_args = args_line.replace("'", "'\\''")
            _pve_node_exec(pve_mgr, task.target_node,
                f"echo 'args: {escaped_args}' >> {conf_path}", timeout=5)
            
            task.log("HTTPS boot config written")
        else:
            task.log(f"QEMU HTTPS test failed: {_qemu_open_reason(task._redact(ht_out))}")
    
    # ----------------------------------------------------------------
    # Method 3: SSHFS-backed boot (OpenSSH handles ESXi algorithms)
    # SSHFS is already mounted at mnt_path -- QEMU reads the FUSE file
    # ----------------------------------------------------------------
    sshfs_boot = False
    sshfs_flat_paths = []
    
    if not qemu_ssh_works and not https_boot:
        task.log(f"{ssh_why} - trying SSHFS-backed boot (OpenSSH)...")
        
        # Verify SSHFS mount is still alive
        sshfs_ok = True
        for di, desc_file in enumerate(descriptor_files):
            if task.disk_target(di) is None:
                continue
            flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
            local_fuse_path = f"{mnt_path}/{vm_dir}/{flat_file}"
            
            q_fuse, q_mnt = shlex.quote(local_fuse_path), shlex.quote(mnt_path)
            rc_chk, out_chk, err_chk = _pve_node_exec(pve_mgr, task.target_node,
                f"for i in 1 2 3 4 5 6 7 8 9 10; do "
                f"test -f {q_fuse} && stat --format='%s' {q_fuse} && exit 0; "
                f"sleep 1; "
                f"done; "
                f"echo NOTFOUND; "
                f"echo '--- mount ---'; mount | grep {q_mnt} 2>&1 || true; "
                f"echo '--- mnt_path ---'; ls -la {q_mnt} 2>&1 || true; "
                f"echo '--- vm_dir ---'; ls -la {shlex.quote(mnt_path + '/' + vm_dir)} 2>&1 || true; "
                f"echo '--- target_file ---'; ls -lh {q_fuse} 2>&1 || true; "
                f"exit 1",
                timeout=20, ignore_node_backoff=True)
            chk_out = (str(out_chk or '') + str(err_chk or '')).strip()
            
            if rc_chk == 0 and chk_out.isdigit() and int(chk_out) > 0:
                sshfs_flat_paths.append((di, local_fuse_path))
                task.log(f"  SSHFS disk {di}: {local_fuse_path} ({int(chk_out) / (1024**3):.1f} GB)")
            else:
                task.log(f"  SSHFS disk {di}: NOT accessible at {local_fuse_path}; debug: {chk_out[:1500]}")
                sshfs_ok = False
                break
        
        if sshfs_ok and sshfs_flat_paths:
            # Rewrite VM config with SSHFS file paths instead of SSH driver
            _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^args:/d' {conf_path}", timeout=5)
            _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^boot:/d' {conf_path}", timeout=5)
            
            args_parts = []
            for di, fuse_path in sshfs_flat_paths:
                drive_id = f"sshfs-disk{di}"
                # QEMU reads from local FUSE path -- OpenSSH handles ESXi connection
                drive_spec = (
                    f"file={fuse_path},"
                    f"format=raw,"
                    f"if=none,"
                    f"id={drive_id},"
                    f"cache=writeback,"
                    f"aio=threads,"
                    f"detect-zeroes=on"
                )
                device_spec = _live_device_spec(task, drive_id, di, disk_bus)
                args_parts.append(f"-drive {shlex.quote(drive_spec)}")
                args_parts.append(f"-device {device_spec}")
            
            args_line = scsi_prefix + " ".join(args_parts)
            escaped_args = args_line.replace("'", "'\\''")
            _pve_node_exec(pve_mgr, task.target_node,
                f"echo 'args: {escaped_args}' >> {conf_path}", timeout=5)
            # No boot: line needed -- args: -device bootindex=0 controls boot order
            
            # Test: can QEMU open the SSHFS file?
            rc_ftest, out_ftest, err_ftest = _pve_node_exec(pve_mgr, task.target_node,
                f"timeout 30 qemu-img info -f raw {shlex.quote(sshfs_flat_paths[0][1])} 2>&1",
                timeout=40, ignore_node_backoff=True)
            ftest_out = (str(out_ftest or '') + str(err_ftest or '')).strip()
            if 'virtual size' in ftest_out or 'file format' in ftest_out:
                sshfs_boot = True
                task.log("SSHFS QEMU test: OK")
            else:
                task.log(f"SSHFS QEMU test failed: {ftest_out[:1000]}")
    
    # ----------------------------------------------------------------
    # Fallback 2: NBD bridge (most robust -- bypasses AppArmor & FUSE)
    # qemu-nbd reads the SSHFS file, QEMU connects via Unix socket
    # ----------------------------------------------------------------
    nbd_boot = False
    nbd_sockets = []   # list of socket paths for cleanup
    
    if not qemu_ssh_works and not sshfs_boot and sshfs_flat_paths:
        task.log("SSHFS direct failed - trying NBD bridge...")
        
        # Check qemu-nbd is available
        rc_nbd, out_nbd, err_nbd = _pve_node_exec(pve_mgr, task.target_node,
            "command -v qemu-nbd 2>/dev/null", timeout=5,
            ignore_node_backoff=True)
        
        if rc_nbd == 0:
            # Load nbd kernel module
            _pve_node_exec(pve_mgr, task.target_node,
                "modprobe nbd max_part=0 2>/dev/null", timeout=5,
                ignore_node_backoff=True)
            
            nbd_ok = True
            nbd_args_parts = []
            
            for di, fuse_path in sshfs_flat_paths:
                sock_path = f"/tmp/v2p-nbd-{task.proxmox_vmid}-{di}.sock"
                nbd_sockets.append(sock_path)
                
                # Kill any leftover nbd on this socket
                _pve_node_exec(pve_mgr, task.target_node,
                    f"fuser -k {sock_path} 2>/dev/null; rm -f {sock_path}", timeout=5,
                    ignore_node_backoff=True)
                
                # Start qemu-nbd serving the flat VMDK via Unix socket
                rc_ns, out_ns, err_ns = _pve_node_exec(pve_mgr, task.target_node,
                    f"qemu-nbd --fork --persistent "
                    f"--socket={sock_path} "
                    f"--format=raw "
                    f"--cache=writeback "
                    f"--aio=threads "
                    f"{shlex.quote(fuse_path)} 2>&1", timeout=15,
                    ignore_node_backoff=True)
                ns_out = (str(out_ns or '') + str(err_ns or '')).strip()
                
                if rc_ns != 0:
                    task.log(f"  NBD disk {di}: qemu-nbd failed: {ns_out[:150]}")
                    nbd_ok = False
                    break
                
                # Verify socket exists
                time.sleep(1)
                rc_sc, out_sc, err_sc = _pve_node_exec(pve_mgr, task.target_node,
                    f"test -S {sock_path}", timeout=5,
                    ignore_node_backoff=True)
                if rc_sc != 0:
                    sc_out = (str(out_sc or '') + str(err_sc or '')).strip()
                    task.log(f"  NBD disk {di}: socket not created at {sock_path}: {sc_out[:150]}")
                    nbd_ok = False
                    break
                
                task.log(f"  NBD disk {di}: {sock_path} serving {fuse_path}")
                
                drive_id = f"nbd-disk{di}"
                drive_spec = (
                    f"file.driver=nbd,"
                    f"file.path={sock_path},"
                    f"format=raw,"
                    f"if=none,"
                    f"id={drive_id},"
                    f"cache=writeback,"
                    f"aio=threads"
                )
                device_spec = _live_device_spec(task, drive_id, di, disk_bus)
                nbd_args_parts.append(f"-drive {drive_spec}")
                nbd_args_parts.append(f"-device {device_spec}")
            
            if nbd_ok and nbd_args_parts:
                # Write NBD drive config
                _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^args:/d' {conf_path}", timeout=5)
                _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^boot:/d' {conf_path}", timeout=5)
                
                nbd_args_line = scsi_prefix + " ".join(nbd_args_parts)
                escaped = nbd_args_line.replace("'", "'\\''")
                _pve_node_exec(pve_mgr, task.target_node,
                    f"echo 'args: {escaped}' >> {conf_path}", timeout=5)
                # No boot: line needed -- args: -device bootindex=0 controls boot order
                
                nbd_boot = True
                task.log("NBD bridge ready - QEMU will connect via Unix sockets")
        else:
            nbd_out = (str(out_nbd or '') + str(err_nbd or '')).strip()
            task.log(f"qemu-nbd not available: {nbd_out[:150]}")
    elif not qemu_ssh_works and not sshfs_boot and not sshfs_flat_paths:
        # SSHFS mount failed entirely -- try remounting
        task.log("SSHFS not available - trying to remount...")
        # resolve symlink for SSHFS (same as main mount)
        rc_rl2, out_rl2, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass,
            f"readlink /vmfs/volumes/{shlex.quote(datastore)} 2>/dev/null || "
            f"realpath /vmfs/volumes/{shlex.quote(datastore)} 2>/dev/null || "
            f"echo {shlex.quote(datastore)}",
            timeout=10)
        resolved2 = str(out_rl2 or '').strip().split('\n')[0]
        if resolved2 and not resolved2.startswith('/'):
            resolved2 = f"/vmfs/volumes/{resolved2}"
        ds_remount = resolved2 if resolved2 and resolved2.startswith('/vmfs/') else f"/vmfs/volumes/{datastore}"
        # sshfs reads the password from stdin, which is where it goes
        # MK Nov 2026 - the same mount command as the first mount: unquoted, the algorithm
        # list here ended every remount with "fuse: unknown option(s)"
        rc_remount, _, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"fusermount -u {mnt_path} 2>/dev/null; " + _sshfs_mount_cmd(
                mnt_path, f"StrictHostKeyChecking={_node_hkc()},reconnect,ServerAliveInterval=15,cache=yes",
                f"{esxi_user}@{esxi_host}:{shlex.quote(ds_remount)}", ssh_opts=SSHFS_LEGACY_SSH),
            timeout=20, stdin_data=esxi_pass)
        if rc_remount == 0:
            # Retry with NBD after remount
            for di, desc_file in enumerate(descriptor_files):
                if task.disk_target(di) is None:
                    continue
                flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
                fp = f"{mnt_path}/{vm_dir}/{flat_file}"
                rc_t, _, _ = _pve_node_exec(pve_mgr, task.target_node, f"test -f {shlex.quote(fp)}", timeout=5)
                if rc_t == 0:
                    sshfs_flat_paths.append((di, fp))
            task.log(f"SSHFS remounted - {len(sshfs_flat_paths)} disks found")
    
    vm_running_on_ssh = False
    boot_method = None
    
    if qemu_ssh_works or https_boot or sshfs_boot or nbd_boot:
        if qemu_ssh_works:
            boot_method = "qemu-ssh"
        elif https_boot:
            boot_method = "https"
            # HTTPS boot: QEMU reads directly from ESXi HTTPS -- no AppArmor needed
            task.log("HTTPS boot: no AppArmor changes needed (kernel-level TCP)")
        elif sshfs_boot:
            boot_method = "sshfs"
            # SSHFS boot: QEMU needs to read files from /tmp FUSE mount
            # AppArmor on Proxmox blocks this by default -- set complain mode
            task.log("Setting AppArmor complain mode for FUSE access...")
            _pve_node_exec(pve_mgr, task.target_node,
                "aa-complain /etc/apparmor.d/usr.bin.kvm 2>/dev/null; "
                "aa-complain /etc/apparmor.d/abstractions/libvirt-qemu 2>/dev/null; "
                # Also add FUSE path to AppArmor if in enforce mode
                "if [ -f /etc/apparmor.d/local/usr.bin.kvm ]; then "
                f"  echo '{mnt_path}/** rk,' >> /etc/apparmor.d/local/usr.bin.kvm 2>/dev/null; "
                f"  echo '/tmp/v2p-*/** rk,' >> /etc/apparmor.d/local/usr.bin.kvm 2>/dev/null; "
                "  apparmor_parser -r /etc/apparmor.d/usr.bin.kvm 2>/dev/null; "
                "fi",
                timeout=10)
        elif nbd_boot:
            boot_method = "nbd"
            # NBD bridge uses Unix sockets -- no AppArmor issues
        
        # NS Oct 2026 (#1029) - the key stays 0600 as ssh-keygen made it. A chmod 644 here
        # left a passphrase-less ESXi root key readable to every local account on the node
        # for the whole run. Everything that reads it on a PVE node is root: the node
        # commands, qemu-img, and kvm, which qemu-server starts as root.

        task.log(f"Starting Proxmox VM ({boot_method} backend + cache=writeback)...")
        try:
            pve_mgr._api_post(
                f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                f"/qemu/{task.proxmox_vmid}/status/start")
            
            # Wait and verify VM is actually running (not just start-queued)
            time.sleep(8)
            try:
                st = pve_mgr._api_get(
                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                    f"/qemu/{task.proxmox_vmid}/status/current")
                vm_st = st.json().get('data', {}).get('status', 'unknown')
                
                if vm_st == 'running':
                    vm_running_on_ssh = True
                    task.log(f"VM {task.proxmox_vmid} STARTED via {boot_method}")
                    task.log(f"(Running on {boot_method}-backed storage with writeback cache)")
                else:
                    task.log(f"VM failed to stay running (status: {vm_st})")
                    # Check QEMU logs for the reason -- multiple sources
                    for log_cmd in [
                        # Proxmox VM-specific task log
                        f"tail -20 /var/log/pve/qemu-server/{task.proxmox_vmid}.log 2>/dev/null | tail -5",
                        # Systemd journal for QEMU
                        f"journalctl -t qemu-system-x86_64 -n 10 --no-pager 2>/dev/null | tail -5",
                        # Syslog (catch-all)
                        f"grep -i 'kvm\\|qemu\\|{task.proxmox_vmid}' /var/log/syslog 2>/dev/null | tail -5",
                    ]:
                        rc_log, out_log, _ = _pve_node_exec(pve_mgr, task.target_node, log_cmd, timeout=10)
                        log_out = str(out_log or '').strip()
                        if log_out and len(log_out) > 5:
                            for line in log_out.split('\n')[:3]:
                                line_s = line.strip()[:150]
                                if line_s:
                                    task.log(f"  QEMU log: {line_s}")
                            break
                    
                    # SSHFS boot may fail due to other FUSE issues
                    if sshfs_boot and not vm_running_on_ssh:
                        task.log("SSHFS boot failed - trying NBD bridge fallback...")
                        
                        # Try NBD bridge if not already using it
                        if boot_method != "nbd" and sshfs_flat_paths:
                            _pve_node_exec(pve_mgr, task.target_node,
                                "modprobe nbd max_part=0 2>/dev/null", timeout=5)
                            
                            nbd_retry_ok = True
                            nbd_retry_parts = []
                            for rdi, rfpath in sshfs_flat_paths:
                                rsock = f"/tmp/v2p-nbd-{task.proxmox_vmid}-{rdi}.sock"
                                nbd_sockets.append(rsock)
                                _pve_node_exec(pve_mgr, task.target_node,
                                    f"fuser -k {rsock} 2>/dev/null; rm -f {rsock}", timeout=5)
                                rc_rn, out_rn, _ = _pve_node_exec(pve_mgr, task.target_node,
                                    f"qemu-nbd --fork --persistent "
                                    f"--socket={rsock} --format=raw "
                                    f"--cache=writeback --aio=threads "
                                    f"{shlex.quote(rfpath)} 2>&1", timeout=15)
                                time.sleep(1)
                                rc_rs, _, _ = _pve_node_exec(pve_mgr, task.target_node,
                                    f"test -S {rsock}", timeout=5)
                                if rc_rn != 0 or rc_rs != 0:
                                    nbd_retry_ok = False
                                    break
                                did = f"nbd-disk{rdi}"
                                nbd_retry_parts.append(
                                    f"-drive file.driver=nbd,file.path={rsock},"
                                    f"format=raw,if=none,id={did},"
                                    f"cache=writeback,aio=threads")
                                nbd_retry_parts.append(
                                    f"-device {_live_device_spec(task, did, rdi, disk_bus)}")
                            
                            if nbd_retry_ok and nbd_retry_parts:
                                _pve_node_exec(pve_mgr, task.target_node,
                                    f"sed -i '/^args:/d' {conf_path}", timeout=5)
                                nbd_args_r = (scsi_prefix + " ".join(nbd_retry_parts)).replace("'", "'\\''")
                                _pve_node_exec(pve_mgr, task.target_node,
                                    f"echo 'args: {nbd_args_r}' >> {conf_path}", timeout=5)
                                boot_method = "nbd"
                                task.log("NBD bridge ready - retrying VM start...")
                                try:
                                    pve_mgr._api_post(
                                        f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                                        f"/qemu/{task.proxmox_vmid}/status/start")
                                    time.sleep(8)
                                    st3 = pve_mgr._api_get(
                                        f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                                        f"/qemu/{task.proxmox_vmid}/status/current")
                                    if st3.json().get('data', {}).get('status') == 'running':
                                        vm_running_on_ssh = True
                                        task.log(f"VM {task.proxmox_vmid} STARTED via NBD bridge")
                                    else:
                                        task.log("NBD boot also failed")
                                except Exception:
                                    pass
                        
                        if not vm_running_on_ssh:
                            # Last try: chmod + AppArmor fix + retry original method
                            _pve_node_exec(pve_mgr, task.target_node,
                                f"chmod -R a+r {shlex.quote(mnt_path + '/' + vm_dir)}/ 2>/dev/null; "
                                f"aa-complain /etc/apparmor.d/usr.bin.kvm 2>/dev/null",
                                timeout=5)
                            try:
                                pve_mgr._api_post(
                                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                                    f"/qemu/{task.proxmox_vmid}/status/start")
                                time.sleep(8)
                                st2 = pve_mgr._api_get(
                                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                                    f"/qemu/{task.proxmox_vmid}/status/current")
                                if st2.json().get('data', {}).get('status') == 'running':
                                    vm_running_on_ssh = True
                                    task.log(f"VM {task.proxmox_vmid} STARTED via {boot_method} (retry)")
                                else:
                                    task.log("VM still not running after all retries")
                            except Exception:
                                pass
            except Exception:
                pass
            
        except Exception as e:
            task.log(f"VM start API error: {e}")
    else:
        task.log("No remote boot method available (QEMU-SSH/SSHFS/NBD all failed)")
        # MK Nov 2026 - this hint used to suggest qemu-utils, which conflicts with pve-qemu-kvm (#520)
        task.log("Hint: sshfs and sshpass on the node give more transfer options "
                 "(apt-get install --no-install-recommends sshfs sshpass); qemu-img comes with pve-qemu-kvm")
    
    # MK Nov 2026 - from the stop of a running source (set by the caller) until the guest is up
    # again, each restart below included; a source that was off has no downtime to count
    _down_t0 = getattr(task, '_live_down_t0', None)

    def _down_started(key, since, what, report=True):
        if _down_t0 is not None and since is not None:
            from pegaprox.core import v2p_twostage
            v2p_twostage.live_started(pve_mgr, task, key, since, what, report=report)

    if vm_running_on_ssh:
        # the guest runs from the disks of the source now: what it writes lands there, its first
        # boot on Proxmox VE included (v2p_guestprep.roll_back keeps such a source off)
        task._source_disks_used = True
        _down_started('boot', _down_t0, 'the source stopped')

    if not vm_running_on_ssh:
        task.log("Switching to offline mode: copy first, then start VM")
        # Remove SSH/SSHFS args from config -- VM will start with local disks after copy
        _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^args:/d' {conf_path}", timeout=5)
        _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^boot:/d' {conf_path}", timeout=5)
    
    # ================================================================
    # Background copy -- compressed transfer to local volumes  -- NS Feb 2026
    #         (Runs while VM boots/runs from SSH cache, or before VM start)
    # ================================================================
    if vm_running_on_ssh and not sshfs_boot:
        task.log(f"=== BACKGROUND COPY: SSH → {task.target_storage} ===")
        task.log("(VM runs on SSH cache while disks copy to local storage)")
    elif not vm_running_on_ssh:
        task.log(f"=== DISK COPY: SSH → {task.target_storage} ===")
        task.log("(Copying disks, VM will start after copy completes)")
    
    import math
    BS_MB = 64  # 64MB blocks -- less syscall overhead than 4MB
    BS = BS_MB * 1024 * 1024
    
    bg_ssh_base = (
        f"-i {key_path} -o StrictHostKeyChecking={_node_hkc()} "
        f"-o ServerAliveInterval=30 -o ServerAliveCountMax=5 "
        f"-o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 "
        f"-o PubkeyAcceptedAlgorithms=+ssh-rsa,ssh-ed25519 "
        f"-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group14-sha256"
    )
    # Fast SSH: no compression (we do it ourselves), fastest cipher, large TCP buffer
    bg_ssh_fast = (
        f"{bg_ssh_base} -o Compression=no "
        f"-o IPQoS=throughput "
        f"-c aes128-gcm@openssh.com"
    )
    
    # Detect tools on ESXi
    bg_pass = task.esxi_password
    rc_t, t_out, _ = _ssh_exec(esxi_host, esxi_user, bg_pass,
        "echo GZIP=$(which gzip 2>/dev/null || echo NO);"
        "echo LZ4=$(which lz4 2>/dev/null || echo NO);"
        "echo PIGZ=$(which pigz 2>/dev/null || echo NO);"
        "echo ZSTD=$(which zstd 2>/dev/null || echo NO)", timeout=10)
    t_str = str(t_out or '')
    bg_has_lz4_esxi = 'LZ4=/' in t_str
    bg_has_pigz_esxi = 'PIGZ=/' in t_str
    bg_has_zstd_esxi = 'ZSTD=/' in t_str
    bg_has_gzip = 'GZIP=/' in t_str
    
    # Detect tools on Proxmox
    rc_pt, pt_out, _ = _pve_node_exec(pve_mgr, task.target_node,
        "echo LZ4=$(which lz4 2>/dev/null || echo NO);"
        "echo PIGZ=$(which pigz 2>/dev/null || echo NO);"
        "echo ZSTD=$(which zstd 2>/dev/null || echo NO);"
        "echo GZIP=$(which gzip 2>/dev/null || echo NO)", timeout=5)
    pt_str = str(pt_out or '')
    pve_has_lz4 = 'LZ4=/' in pt_str
    pve_has_pigz = 'PIGZ=/' in pt_str
    pve_has_zstd = 'ZSTD=/' in pt_str
    
    # Choose best compression (priority: lz4 > pigz > zstd > gzip > none)
    # lz4: ~800 MB/s compress, ~4 GB/s decompress (10x faster than gzip)
    # pigz: parallel gzip, ~3-4x faster than gzip
    # zstd -1: ~500 MB/s, better ratio than lz4
    if bg_has_lz4_esxi and pve_has_lz4:
        bg_compress = "lz4 -1 -"
        bg_decompress = "lz4 -d -"
        compress_name = "lz4"
    elif bg_has_pigz_esxi and pve_has_pigz:
        bg_compress = "pigz -1"
        bg_decompress = "pigz -d"
        compress_name = "pigz"
    elif bg_has_zstd_esxi and pve_has_zstd:
        bg_compress = "zstd -1 -T0 -"
        bg_decompress = "zstd -d -T0 -"
        compress_name = "zstd"
    elif bg_has_gzip:
        bg_compress = "gzip -1"
        bg_decompress = "gunzip"
        compress_name = "gzip"
    else:
        bg_compress = "cat"
        bg_decompress = "cat"
        compress_name = "none"
    
    task.log(f"Transfer: bs={BS_MB}MB, compress={compress_name}, over SSH")
    
    # Resource isolation for background copy (critical: VM is running!)
    bg_iso = _setup_copy_isolation(pve_mgr, task.target_node, esxi_host, task.proxmox_vmid)
    bg_cg = bg_iso.get('cgroup')
    BG_CG_EXEC = f"echo $$ > /sys/fs/cgroup/{bg_cg}/cgroup.procs 2>/dev/null; " if bg_cg else ""
    BG_NICE = "nice -n 19 ionice -c 3"
    BG_DD_READ = f"dd iflag=fullblock bs={BS_MB}M"
    BG_DD_WRITE = f"dd oflag=direct bs={BS_MB}M conv=sparse,notrunc"
    BG_DD_SEEK = f"dd oflag=direct bs={BS_MB}M conv=notrunc"
    if bg_cg:
        task.log(f"Background copy isolation: cgroup={bg_cg}, io.weight=10")
    
    copy_ok = True
    
    # ================================================================
    # Storage migration: drive-mirror for ALL boot methods (zero downtime)
    # drive-mirror works at QEMU's internal block layer -- doesn't matter
    # if source is FUSE/SSHFS/SSH/HTTPS, QEMU already has the file open.
    # Fallback for SSHFS: qemu-img convert -U (brief restart at end)
    # Fallback for others: qm importdisk
    # ================================================================
    mirror_success = False
    import re as _re
    
    if vm_running_on_ssh:
        task.log("Starting live storage migration (drive-mirror)...")
        
        mirrors = []
        all_started = True
        
        for di in range(len(descriptor_files)):
            if task.disk_target(di) is None:
                continue
            dk = f'disk{di}'
            disk_total = task.disk_progress[dk]['total']
            disk_gb = disk_total / (1024**3)
            drive_id = f"sshfs-disk{di}"
            
            vol_id, dev_path = local_volumes[di]
            if not vol_id or not dev_path:
                vol_id, dev_path = _pvesm_alloc_disk(pve_mgr, task.target_node,
                    task.disk_target(di), task.proxmox_vmid, di, disk_total, mapped_rbd=_rbd_map_sink(task))
                if vol_id and dev_path:
                    local_volumes[di] = (vol_id, dev_path)
                else:
                    task.log(f"  Disk {di}: allocation failed")
                    all_started = False
                    break
            
            task.log(f"  Disk {di}: {drive_id} → {dev_path} ({disk_gb:.1f} GB)")
            
            ok = _drive_mirror_to_local(
                pve_mgr, task, task.target_node, task.proxmox_vmid,
                drive_id, dev_path, disk_total)
            
            if ok:
                mirrors.append((drive_id, disk_total, di))
            else:
                task.log(f"  Disk {di}: drive-mirror failed to start")
                # MK Nov 2026 - a drive_mirror QEMU answered too late may still start its job:
                # cancelled like the started ones, or it writes next to the fallback copy
                _qm_block_job(pve_mgr, task.target_node, task.proxmox_vmid, 'cancel', drive_id)
                all_started = False
                break
        
        if all_started and mirrors:
            mirror_success = _poll_drive_mirrors(
                pve_mgr, task, task.target_node, task.proxmox_vmid, mirrors)
            if mirror_success:
                for drive_id, disk_total, di in mirrors:
                    task.update_progress(f'disk{di}', disk_total, disk_total)
        
        if not mirror_success and mirrors:
            for drive_id, _, _ in mirrors:
                _qm_block_job(pve_mgr, task.target_node, task.proxmox_vmid,
                              'cancel', drive_id)
            task.log("  Cancelled mirror jobs")

    # MK Dec 2026 - a switch that went through for some disks only (or may have) leaves the guest
    # on those local copies. Everything below reads ESXi as the newest state of every disk: the
    # SSHFS copy and the dd copy write over the volumes, importdisk frees them first, the catch-up
    # replays ESXi blocks onto them, and a restart attaches what that left. The run stops here
    _moved = _pivot_moved(task) if vm_running_on_ssh and not mirror_success else None
    if _moved:
        task.log("=== Not every disk switched to its local copy for sure - stopping the VM, "
                 "no volume is touched ===")
        _stopped = _stop_live_guest(pve_mgr, task)
        _cleanup_copy_isolation(pve_mgr, task.target_node, bg_iso)
        if _stopped:
            # the NBD bridges and the key serve a guest that runs, which it no longer does
            for sock in nbd_sockets:
                _pve_node_exec(pve_mgr, task.target_node, f"fuser -k {sock} 2>/dev/null; rm -f {sock}", timeout=5)
            _cleanup_temp_ssh_key(pve_mgr, task.target_node, key_path, esxi_host, esxi_user)
        _partial_pivot_failed(task, _moved, _stopped, local_volumes, datastore, vm_dir, descriptor_files)
        return

    # ================================================================
    # Fallback for SSHFS: qemu-img convert -U (VM keeps running during copy)
    # Only brief restart (~5s) at end to swap disk config
    # ================================================================
    if vm_running_on_ssh and sshfs_boot and not mirror_success:
        task.log("drive-mirror failed - using qemu-img convert -U (VM stays running)")
        task.log("=== BACKGROUND COPY: SSHFS → local storage ===")
        task.log("(VM keeps running on SSHFS while disks copy to local storage)")
        
        import_ok = True
        
        for di, desc_file in enumerate(descriptor_files):
            if task.disk_target(di) is None:
                continue
            dk = f'disk{di}'
            disk_total = task.disk_progress[dk]['total']
            disk_gb = disk_total / (1024**3)
            
            # Source: flat file on SSHFS mount (raw format)
            flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
            sshfs_src = f"{mnt_path}/{vm_dir}/{flat_file}"

            qsshfs_src = shlex.quote(sshfs_src)
            desc_copy = None
            rc_chk, out_chk, err_chk = _pve_node_exec(pve_mgr, task.target_node,
                f"test -f {qsshfs_src} && stat --format='%s' {qsshfs_src} 2>&1", timeout=10)
            if rc_chk != 0:
                # Try descriptor VMDK as source (qemu-img can read VMDK descriptors)
                desc_path = f"{mnt_path}/{vm_dir}/{desc_file}"
                qdesc = shlex.quote(desc_path)
                rc_d, out_d, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"test -f {qdesc} && head -5 {qdesc} 2>/dev/null", timeout=10)
                d_head = str(out_d or '').strip().lower()
                if rc_d == 0 and any(kw in d_head for kw in ['descriptor', 'vmdk', 'extent', 'version=']):
                    # #1106 - qemu-img follows the descriptor's extent paths as root; only use it
                    # when every extent is a plain file in the same directory, and read the
                    # node's copy of what was checked (MK Jan 2027)
                    desc_copy = _descriptor_copy(pve_mgr, task.target_node, desc_path)
                    if not desc_copy:
                        task.set_phase('failed',
                            f'Disk {di}: descriptor {desc_file} names a non-local extent - refusing')
                        import_ok = False
                        continue
                    sshfs_src = desc_copy
                    task.log(f"  Disk {di}: using descriptor VMDK ({desc_file})")
                else:
                    quoted_mnt = shlex.quote(mnt_path)
                    rc_root, out_root, _ = _pve_node_exec(pve_mgr, task.target_node,
                        f"ls -1 {quoted_mnt}/ 2>&1 | head -40", timeout=10)
                    rc_mnt, out_mnt, _ = _pve_node_exec(pve_mgr, task.target_node,
                        f"mount | grep {quoted_mnt} 2>&1", timeout=5)
                    task.log(f"  Disk {di}: source not found: {sshfs_src}")
                    if rc_mnt != 0 or not str(out_mnt or '').strip():
                        task.log(f"    SSHFS mount at {mnt_path} is gone")
                    elif rc_root == 0 and str(out_root or '').strip():
                        entries = [e.strip() for e in str(out_root).splitlines() if e.strip() and not e.startswith('total')]
                        vm_lc = vm_dir.lower()
                        tokens = [t for t in vm_lc.replace('-', ' ').replace('_', ' ').split() if len(t) >= 3]
                        for e in entries:
                            if any(t in e.lower() for t in tokens):
                                task.log(f"    hint: try esxi_vm_dir={e!r}")
                                break
                    import_ok = False
                    continue
            
            # Target: allocate local volume
            vol_id, dev_path = local_volumes[di]
            if not vol_id or not dev_path:
                vol_id, dev_path = _pvesm_alloc_disk(pve_mgr, task.target_node,
                    task.disk_target(di), task.proxmox_vmid, di, disk_total, mapped_rbd=_rbd_map_sink(task))
                if vol_id and dev_path:
                    local_volumes[di] = (vol_id, dev_path)
                else:
                    task.log(f"  Disk {di}: allocation failed!")
                    import_ok = False
                    continue
            
            task.log(f"  Disk {di}: {sshfs_src} → {dev_path} ({disk_gb:.1f} GB)")
            
            # NS Apr 2026 — switched from qemu-img convert to dd for 4K-LUN-safe writes.
            # qemu-img convert was failing with "Invalid argument" at random offsets on
            # 4Kn-formatted iSCSI LUN targets (TrueNAS, enterprise SAN) — internal-buffering
            # alignment issues. dd with bs=4M is rock-solid against any block-size target
            # because the kernel handles alignment via buffered I/O. For VMDK-descriptor
            # sources (snapshot chains), we still need qemu-img — there we add -W
            # (out-of-order, buffered writes) which mostly avoids the same trap.
            progress_log = f"/tmp/v2p-import-{task.proxmox_vmid}-{di}.log"
            _pve_node_exec(pve_mgr, task.target_node, f"rm -f {progress_log}", timeout=5)

            # Detect source format (flat = raw, descriptor = vmdk): the descriptor is the
            # node's copy of it, whose name has no .vmdk
            src_format = "vmdk" if desc_copy else "raw"

            if src_format == "raw":
                # dd path — preferred for raw flat-vmdk sources, works on any sector size
                script_body = (
                    f"#!/bin/bash\n"
                    f"export TMPDIR={shlex.quote(v2p_tmpdir)}\n"
                    f"dd if={shlex.quote(sshfs_src)} of='{dev_path}' bs=4M conv=notrunc status=progress "
                    f"&> '{progress_log}'\n"
                    f"echo \"EXIT_CODE=$?\" >> '{progress_log}'\n"
                )
            else:
                # qemu-img path — for VMDK-descriptor sources only (snapshot chains).
                # -W = out-of-order writes (skips O_DIRECT alignment), -T writeback = buffered target IO
                script_body = (
                    f"#!/bin/bash\n"
                    f"export TMPDIR={shlex.quote(v2p_tmpdir)}\n"
                    f"qemu-img convert -W -U -p -n -t writeback -T writeback "
                    f"-f {src_format} -O raw "
                    f"{shlex.quote(sshfs_src)} '{dev_path}' "
                    f"&> '{progress_log}'\n"
                    f"echo \"EXIT_CODE=$?\" >> '{progress_log}'\n"
                    f"rm -f {shlex.quote(sshfs_src)}\n"
                )
            # the name keeps v2p-copy-<vmid>-<di>, which the pgrep fallbacks below look for
            copy_script = _write_node_script(pve_mgr, task.target_node, script_body,
                                             f"copy-{task.proxmox_vmid}-{di}", timeout=10)
            if copy_script:
                _pve_node_exec(pve_mgr, task.target_node,
                    f"nohup bash {copy_script} > /dev/null 2>&1 &", timeout=10)

            # Verify process actually started (look for either dd or qemu-img depending on src_format)
            time.sleep(2)
            proc_pattern = "dd if=" if src_format == "raw" else "qemu-img convert"
            rc_ps, _, _ = _pve_node_exec(pve_mgr, task.target_node,
                f"pgrep -f '{proc_pattern}.*{di}' >/dev/null 2>&1 || "
                f"pgrep -f 'v2p-copy-{task.proxmox_vmid}-{di}' >/dev/null 2>&1", timeout=5)
            if rc_ps != 0:
                # Process didn't start -- check error
                rc_err, out_err, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"cat {progress_log} 2>/dev/null", timeout=5)
                err_msg = str(out_err or '').strip()
                task.log(f"  ⚠ copy did not start: {err_msg[:200]}")

                # Fallback: simpler dd command (drop progress=, drop conv=notrunc)
                task.log(f"  Retrying with minimal dd...")
                script_body_min = (
                    f"#!/bin/bash\n"
                    f"export TMPDIR={shlex.quote(v2p_tmpdir)}\n"
                    f"dd if={shlex.quote(sshfs_src)} of='{dev_path}' bs=4M "
                    f"&> '{progress_log}'\n"
                    f"echo \"EXIT_CODE=$?\" >> '{progress_log}'\n"
                )
                if copy_script:
                    _pve_node_exec(pve_mgr, task.target_node, f"rm -f {copy_script}", timeout=5)
                copy_script = _write_node_script(pve_mgr, task.target_node, script_body_min,
                                                 f"copy-{task.proxmox_vmid}-{di}", timeout=10)
                if copy_script:
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"nohup bash {copy_script} > /dev/null 2>&1 &", timeout=10)
                time.sleep(2)

            task.log(f"  Background copy started ({'dd' if src_format == 'raw' else 'qemu-img'}: {src_format} → raw)")
            
            # Poll progress via /proc/PID/io (reliable, no buffering issues)
            start_t = time.time()
            last_pct = -1
            copy_done = False
            qimg_pid = ''
            
            while time.time() - start_t < 86400:
                time.sleep(5)

                # Find copy PID if not known.
                # MK May 2026 (#438 crcro): previous code pgrepped `v2p-copy-VMID-DI`
                # FIRST, which matched the *bash wrapper script's* PID — not dd's.
                # Then /proc/<bash>/io has near-zero write_bytes (bash itself doesn't
                # write data), Method-1 returned 0, Method-2's regex (only qemu-img
                # style) didn't match dd's `status=progress` output either, and the
                # polling loop went silent forever. Match the actual dd/qemu-img
                # process directly. The wrapper-script pgrep is left as a last-
                # resort fallback only.
                if not qimg_pid:
                    pgrep_pat = f"dd if=.*{di}|qemu-img convert.*{di}"
                    rc_pid, out_pid, _ = _pve_node_exec(pve_mgr, task.target_node,
                        f"pgrep -f '{pgrep_pat}' 2>/dev/null | head -1; "
                        f"pgrep -f 'v2p-copy-{task.proxmox_vmid}-{di}' 2>/dev/null | head -1",
                        timeout=5)
                    for line in str(out_pid or '').splitlines():
                        s = line.strip()
                        if s.isdigit():
                            qimg_pid = s; break

                # Method 1: Read /proc/PID/io for write_bytes (most reliable)
                written = 0
                if qimg_pid:
                    rc_io, out_io, _ = _pve_node_exec(pve_mgr, task.target_node,
                        f"cat /proc/{qimg_pid}/io 2>/dev/null | grep write_bytes", timeout=5)
                    io_str = str(out_io or '').strip()
                    m_wb = _re.search(r'write_bytes:\s*(\d+)', io_str)
                    if m_wb:
                        written = int(m_wb.group(1))
                    else:
                        qimg_pid = ''  # PID stale, re-detect next loop

                # Method 2: Fallback — parse progress file.
                # MK May 2026 (#438): regex was qemu-img-only ('(N/100%)'). For
                # src_format=raw we use dd with `status=progress`, which writes
                # lines like "1234567890 bytes (1.2 GB, 1.1 GiB) copied, 12 s, 100 MB/s".
                # Match dd's byte format too — keeps qemu-img matching for
                # vmdk-descriptor sources.
                if written == 0:
                    rc_p, out_p, _ = _pve_node_exec(pve_mgr, task.target_node,
                        f"tail -c 500 {progress_log} 2>/dev/null", timeout=10)
                    progress_str = str(out_p or '')
                    # Try qemu-img convert -p format first
                    pct_matches = _re.findall(r'\((\d+\.?\d*)/100%\)', progress_str)
                    if pct_matches:
                        written = int(disk_total * float(pct_matches[-1]) / 100)
                    else:
                        # dd status=progress format — take the LAST bytes-copied number
                        # (status=progress prints repeatedly with \r so the tail is
                        # the most recent)
                        dd_matches = _re.findall(r'(\d+)\s+bytes(?:\s+\([^)]*\))?\s+copied', progress_str)
                        if dd_matches:
                            written = int(dd_matches[-1])
                
                if written > 0:
                    current_pct = min(written * 100 / max(disk_total, 1), 100)
                    if current_pct - last_pct >= 10 or (current_pct >= 99 and last_pct < 99):
                        elapsed = time.time() - start_t
                        speed = written / max(elapsed, 1) / (1024*1024)
                        task.log(f"    {current_pct:.0f}% ({elapsed:.0f}s, ~{speed:.0f} MB/s)")
                    last_pct = current_pct
                    task.update_progress(dk, min(written, disk_total), disk_total)
                    
                    if current_pct >= 99.5:
                        copy_done = True
                        break
                
                # Check if process exited (dd or qemu-img)
                rc_chk, _, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"pgrep -f 'v2p-copy-{task.proxmox_vmid}-{di}' >/dev/null 2>&1 || "
                    f"pgrep -f 'dd if=.*{di}' >/dev/null 2>&1 || "
                    f"pgrep -f 'qemu-img convert' >/dev/null 2>&1", timeout=5)
                if rc_chk != 0 and time.time() - start_t > 15:
                    # Process exited -- check EXIT_CODE
                    rc_fin, out_fin, _ = _pve_node_exec(pve_mgr, task.target_node,
                        f"tail -c 200 {progress_log} 2>/dev/null", timeout=10)
                    final_str = str(out_fin or '')
                    if 'EXIT_CODE=0' in final_str:
                        copy_done = True
                    elif 'EXIT_CODE=' in final_str:
                        task.log(f"  qemu-img exited with error: {final_str[-200:]}")
                    else:
                        # No EXIT_CODE marker -- check if all bytes written
                        if last_pct >= 95:
                            copy_done = True
                    break
            
            elapsed = time.time() - start_t
            
            if copy_done or last_pct >= 99:
                speed = (disk_total / (1024*1024)) / max(elapsed, 1)
                task.log(f"  ✓ Disk {di}: {elapsed:.0f}s, ~{speed:.0f} MB/s → {vol_id}")
                task.update_progress(dk, disk_total, disk_total)
            else:
                rc_err, out_err, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"cat {progress_log} 2>/dev/null | tail -5", timeout=10)
                task.log(f"  ✗ Disk {di} FAILED: {str(out_err or '')[-300:]}")
                import_ok = False
            
            # Cleanup temp files
            _pve_node_exec(pve_mgr, task.target_node,
                f"rm -f {progress_log} {copy_script or ''}", timeout=5)
        
        if import_ok:
            task.log("=== ALL DISKS COPIED - switching to local storage (brief restart) ===")
            # MK Nov 2026 - asked before the stop, while the guest still answers: the restart
            # below must not boot a Windows guest from VirtIO SCSI that vioscsi did not bind
            _decide_live_boot(vm_running_on_ssh)
            from pegaprox.core import v2p_twostage
            v2p_twostage.live_wait(task)
            _restart_t0 = time.time()

            # Graceful shutdown: sync FS, ACPI shutdown, fallback to force stop
            # This prevents filesystem corruption (initramfs on next boot!)
            try:
                pve_mgr._api_post(
                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                    f"/qemu/{task.proxmox_vmid}/agent/fsfreeze-freeze", timeout=10)
                time.sleep(1)
                pve_mgr._api_post(
                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                    f"/qemu/{task.proxmox_vmid}/agent/fsfreeze-thaw", timeout=10)
                task.log("  Guest filesystem synced (fsfreeze)")
            except:
                pass  # Guest agent not available -- continue anyway
            
            # Try graceful ACPI shutdown first
            # MK Nov 2026 - up to 5 min, as the snapshot modes wait for a guest: a Windows guest
            # running from SSHFS did not get down in the 30s and was stopped hard (lab)
            task.log("  Sending ACPI shutdown...")
            try:
                pve_mgr._api_post(
                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                    f"/qemu/{task.proxmox_vmid}/status/shutdown",
                    data={'timeout': 300})
            except:
                pass
            
            # Wait for clean shutdown (up to 5 min)
            stopped = False
            for _w in range(150):
                time.sleep(2)
                try:
                    st = pve_mgr._api_get(
                        f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                        f"/qemu/{task.proxmox_vmid}/status/current")
                    if st.json().get('data', {}).get('status') == 'stopped':
                        stopped = True
                        task.log(f"  VM stopped gracefully ({(_w+1)*2}s)")
                        break
                except:
                    pass
            
            # Force stop if graceful shutdown didn't work
            if not stopped:
                task.log("  Graceful shutdown timed out - force stopping...")
                try:
                    pve_mgr._api_post(
                        f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                        f"/qemu/{task.proxmox_vmid}/status/stop")
                except: pass
                for _w in range(10):
                    time.sleep(2)
                    try:
                        st = pve_mgr._api_get(
                            f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                            f"/qemu/{task.proxmox_vmid}/status/current")
                        if st.json().get('data', {}).get('status') == 'stopped':
                            stopped = True
                            break
                    except: pass
            # MK Dec 2026 - only a VM seen stopped is caught up and switched: the guest may still
            # write to the source disks it runs on, and nothing read from them now is consistent
            if not stopped:
                _live_stop_unconfirmed(task)
                return
            
            # MK Nov 2026 - the copies are brought up to what the guest wrote during them; copies
            # that cannot be are not attached: the importdisk fallback below reads the stopped
            # source in full instead
            if not _catch_up_live_copies(pve_mgr, task, esxi_host, esxi_user, esxi_pass, datastore, vm_dir,
                                         descriptor_files, local_volumes, key_path=key_path or None):
                task.log("  The copies could not be brought up to what the guest wrote: importing the disks "
                         "again from the stopped source, the VM stays off until then")
                copy_ok = False
            else:
                # Reconfigure: remove SSH args, set local disks, set boot order
                _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^args:/d' {conf_path}", timeout=5)
                _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^boot:/d' {conf_path}", timeout=5)
                _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^unused/d' {conf_path}", timeout=5)
                for di in range(len(descriptor_files)):
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"sed -i '/^{disk_bus}{di}:/d' {conf_path}", timeout=5)
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"sed -i '/^scsi{di}:/d' {conf_path}", timeout=5)
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"sed -i '/^virtio{di}:/d' {conf_path}", timeout=5)
            
                # MK Dec 2026 - each attach and the boot order are read back: a refused qm set
                # was logged as attached and the VM started without the disk, the run completed
                refused = []
                for di in task.kept_disks(len(descriptor_files)):
                    vol_id = local_volumes[di][0] if di < len(local_volumes) else ''
                    task.record_disk_volume(di, vol_id)
                    if vol_id:
                        rc_set, out_set, _ = _pve_node_exec(pve_mgr, task.target_node,
                            f"qm set {task.proxmox_vmid} --{_slot(di)} {shlex.quote(vol_id)}{_slot_opts(di, vol_id)} 2>&1", timeout=15)
                        said = str(out_set or '').strip()
                        if rc_set == 0 and 'error' not in said.lower():
                            task.log(f"  {_slot(di)}: {vol_id}")
                        else:
                            refused.append(f"{_slot(di)} {vol_id} ({said[-160:] or f'exit code {rc_set}'})")
            
                _bslot = _slot(task._live_boot_di if task._live_boot_di is not None else 0)
                rc_bo, out_bo, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"qm set {task.proxmox_vmid} --boot order={_bslot} 2>&1", timeout=10)
                if rc_bo != 0 or 'error' in str(out_bo or '').lower():
                    refused.append(f"boot order={_bslot} ({str(out_bo or '').strip()[-160:] or f'exit code {rc_bo}'})")
                if refused:
                    _cleanup_temp_ssh_key(pve_mgr, task.target_node, key_path, esxi_host, esxi_user)
                    task.set_phase('failed', f"VM {task.proxmox_vmid} was not started on its local disks: Proxmox VE "
                                             f"refused {'; '.join(refused)}. The copies are up to date and stay in "
                                             f"place; attach them and set the boot order on Proxmox VE, then start it. "
                                             f"The source VM stays off on ESXi.")
                    return
            
                # Start on local storage
                if _start_or_warn(pve_mgr, task, f"VM {task.proxmox_vmid} RESTARTED on local storage (full speed)"):
                    _down_started('restart', _restart_t0, 'the VM stopped for the switch to its local disks',
                                  report=False)
            
                # Skip all remaining copy/config steps -- VM already reconfigured and running
                mirror_success = True
                copy_ok = True
                vm_running_on_ssh = False  # VM was stopped and restarted on local storage
        else:
            copy_ok = False
    
    # ================================================================
    # Fallback: importdisk (when drive-mirror failed, and qemu-img convert
    # either failed or wasn't applicable)
    # importdisk creates its own volume -- doesn't need pvesm alloc
    # Works for any boot method that has SSHFS paths available
    # ================================================================
    if vm_running_on_ssh and sshfs_flat_paths and not mirror_success:
        task.log("Falling back to importdisk (requires brief restart)...")
        copy_ok = True
        
        for di, sshfs_path in sshfs_flat_paths:
                dk = f'disk{di}'
                disk_total = task.disk_progress[dk]['total']
                disk_gb = disk_total / (1024**3)
                
                desc_file = descriptor_files[di] if di < len(descriptor_files) else ''
                desc_path = f"{mnt_path}/{vm_dir}/{desc_file}" if desc_file else ''
                import_path = desc_copy = None
                
                if desc_path:
                    qdesc = shlex.quote(desc_path)
                    rc_d, out_d, _ = _pve_node_exec(pve_mgr, task.target_node,
                        f"test -f {qdesc} && head -5 {qdesc} 2>/dev/null", timeout=10)
                    d_head = str(out_d or '').strip().lower()
                    if rc_d == 0 and any(kw in d_head for kw in ['descriptor', 'vmdk', 'extent', 'version=']):
                        # #1106, and the node's copy of what was checked (MK Jan 2027)
                        desc_copy = _descriptor_copy(pve_mgr, task.target_node, desc_path)
                        import_path = desc_copy

                raw_link = ''
                if not import_path:
                    # MK Jan 2027 - importdisk wants a .raw name, a link made for it. It stands
                    # beside the mount: below it no link is followed (_sshfs_mount_cmd), and
                    # inside it the link was a file left on the ESXi datastore
                    raw_link = f"{mnt_path}-disk{di}.raw"
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"ln -sfT {shlex.quote(sshfs_path)} {shlex.quote(raw_link)}", timeout=5)
                    import_path = raw_link

                old_vol = local_volumes[di][0] if di < len(local_volumes) else ''
                if old_vol:
                    _pve_node_exec(pve_mgr, task.target_node,
                        f"pvesm free {shlex.quote(old_vol)} 2>&1", timeout=15)
                    local_volumes[di] = ('', '')

                task.log(f"  Importing disk {di} ({disk_gb:.1f} GB) → {task.disk_target(di)}")
                start_t = time.time()
                rc_imp, out_imp, err_imp = _pve_node_exec(pve_mgr, task.target_node,
                    f"TMPDIR={shlex.quote(v2p_tmpdir)} qm importdisk {task.proxmox_vmid} {shlex.quote(import_path)} {shlex.quote(task.disk_target(di))} --format raw 2>&1",
                    timeout=86400)
                elapsed = time.time() - start_t
                if desc_copy:
                    _pve_node_exec(pve_mgr, task.target_node, f"rm -f {shlex.quote(desc_copy)}", timeout=10)
                if raw_link:
                    _pve_node_exec(pve_mgr, task.target_node, f"rm -f {shlex.quote(raw_link)}", timeout=10)
                out_str = str(out_imp or '').strip()
                err_str = str(err_imp or '').strip()

                imported_vol = ''
                for imp_line in out_str.split('\n'):
                    m = _re.search(r"([\w-]+:vm-\d+-disk-\d+(?:\.\w+)?)", imp_line)
                    if m:
                        imported_vol = m.group(1).strip("'\"")

                if imported_vol and rc_imp == 0:
                    local_volumes[di] = (imported_vol, '')
                    speed = (disk_total / (1024*1024)) / max(elapsed, 1)
                    task.log(f"  ✓ {elapsed:.0f}s, {speed:.0f} MB/s → {imported_vol}")
                    task.update_progress(dk, disk_total, disk_total)
                else:
                    detail = (out_str or err_str or '(no output)').strip()
                    task.log(f"  FAILED (rc={rc_imp}): {detail[-400:]}")
                    if rc_imp == 255 and not out_str:
                        task.log(f"    SSH to {task.target_node} died — retry / check sshd")
                    copy_ok = False
    
    # ================================================================
    # DD-based copy fallback (offline or if both mirror + importdisk failed)
    # ================================================================
    if not copy_ok and not mirror_success and not vm_running_on_ssh:
        task.log("Falling back to SSH dd-based copy...")
        copy_ok = True

    # MK Nov 2026 - a guest running on the QEMU SSH, HTTPS or NBD backend has no SSHFS files for
    # the two fallbacks above: with the mirror failed nothing copied its disks, "ALL DISKS COPIED"
    # followed and the empty volumes were attached. The dd copy reads the source on ESXi while the
    # guest runs; the switch below brings it up to date with the VM stopped
    _nothing_copied = vm_running_on_ssh and not sshfs_boot and not sshfs_flat_paths
    if _nothing_copied and not mirror_success:
        task.log("drive-mirror failed - copying the disks from ESXi while the VM keeps running")
    if not mirror_success and (not vm_running_on_ssh or not copy_ok or _nothing_copied):
      for di, desc_file in enumerate(descriptor_files):
        if task.disk_target(di) is None:
            continue
        dk = f'disk{di}'
        disk_total = task.disk_progress[dk]['total']
        disk_gb = disk_total / (1024**3)
        vol_id, dev_path = local_volumes[di]
        flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
        esxi_path = f"/vmfs/volumes/{datastore}/{vm_dir}/{flat_file}"
        
        if not vol_id or not dev_path:
            vol_id, dev_path = _pvesm_alloc_disk(pve_mgr, task.target_node,
                task.disk_target(di), task.proxmox_vmid, di, disk_total, mapped_rbd=_rbd_map_sink(task))
            if vol_id and dev_path:
                local_volumes[di] = (vol_id, dev_path)
            else:
                copy_ok = False
                continue
        
        task.log(f"Copying disk {di} ({disk_gb:.1f} GB) → {vol_id}")
        bg_copied = False
        
        # no netcat leg here either: unauthenticated and in clear (#1097)
        # SSH + compression parallel
        if not bg_copied:
            total_blocks = math.ceil(disk_total / BS)
            streams = min(8, max(1, total_blocks // 4))
            bps = math.ceil(total_blocks / streams)
            task.log(f"  SSH+compress × {streams}")
            lines = [
                "#!/bin/bash",
                f"{BG_CG_EXEC}",
                "echo 1000 > /proc/self/oom_score_adj 2>/dev/null || true"
            ]
            for s in range(streams):
                sk = s * bps; ct = min(bps, total_blocks - sk)
                if ct <= 0: break
                # Always pipe through compress/decompress (if none, they're "cat")
                # ESXi's shell parses the remote command once more: quoted for both
                remote = (f"{BG_NICE} {BG_DD_READ} if={shlex.quote(esxi_path)} skip={sk} count={ct} "
                          f"2>/dev/null | {bg_compress}")
                lines.append(
                    f'{BG_NICE} ssh {bg_ssh_fast} {esxi_user}@{esxi_host} '
                    f'{shlex.quote(remote)} '
                    f'| {bg_decompress} '
                    f'| {BG_NICE} {BG_DD_SEEK} of={dev_path} seek={sk} 2>/dev/null &'
                )
            lines.append("wait")
            # MK May 2026 (#411 crcro): two bugs here, fixing both.
            # (1) the chmod line was a concat with a non-f-string, so `{ss}`
            #     was being passed as a literal to the remote shell, making
            #     chmod fail (cosmetic — bash still ran the script without
            #     exec bit, but it polluted stderr and obscured real errors).
            # (2) stdout+stderr of the failed bash run was being thrown
            #     away. When SSH+compress fails fast (auth, missing
            #     binaries, network), the user sees only "Copy failed!"
            #     with no clue what failed. Capture and surface the tail
            #     of the output on rc!=0 so the next ticket on this has
            #     something actionable.
            ss = _write_node_script(pve_mgr, task.target_node, "\n".join(lines),
                                    f"bgssh-{task.id[:8]}-d{di}", timeout=10)
            start_time = time.time()
            rc_bg, bg_out, bg_err = 1, '', 'the copy script could not be written on the node'
            if ss:
                rc_bg, bg_out, bg_err = _pve_node_exec(pve_mgr, task.target_node,
                    f"bash {ss} 2>&1", timeout=86400)
                _pve_node_exec(pve_mgr, task.target_node, f"rm -f {ss}", timeout=5)
            elapsed = time.time() - start_time
            if rc_bg == 0:
                speed = disk_gb * 1024 / max(elapsed, 1)
                task.log(f"  ✓ {elapsed:.0f}s, {speed:.0f} MB/s effective")
                bg_copied = True
            else:
                # Surface what actually broke instead of just "Copy failed".
                tail = ((bg_err or bg_out) or '').strip()
                if tail:
                    # last ~10 lines, trimmed length — keeps the task log readable
                    excerpt = '\n'.join(tail.splitlines()[-10:])[:600]
                    task.log(f"  SSH+compress rc={rc_bg} after {elapsed:.0f}s, output tail:")
                    for line in excerpt.splitlines():
                        task.log(f"    {line}")
                else:
                    task.log(f"  SSH+compress rc={rc_bg} after {elapsed:.0f}s (no output captured)")
        
        if bg_copied:
            task.update_progress(dk, disk_total, disk_total)
        else:
            task.log(f"  Copy failed!")
            copy_ok = False
            break
    
    if not copy_ok:
        if vm_running_on_ssh:
            task.log("Background copy failed - VM still running on SSH")
        else:
            task.log("Disk copy failed")
        _cleanup_copy_isolation(pve_mgr, task.target_node, bg_iso)
        if nbd_sockets:
            for sock in nbd_sockets:
                _pve_node_exec(pve_mgr, task.target_node,
                    f"fuser -k {sock} 2>/dev/null; rm -f {sock}", timeout=5)
        _cleanup_temp_ssh_key(pve_mgr, task.target_node, key_path, esxi_host, esxi_user)
        task.set_phase('failed', 'Disk copy to local storage failed. Check logs above for details. Ensure sshfs and sshpass are installed on the Proxmox node (qemu-img comes with pve-qemu-kvm).')
        return
    
    _cleanup_copy_isolation(pve_mgr, task.target_node, bg_iso)
    if mirror_success:
        task.log("=== ALL DISKS MIGRATED TO LOCAL STORAGE (live pivot) ===")
    else:
        task.log("=== ALL DISKS COPIED TO LOCAL STORAGE ===")
    
    # ================================================================
    # Configure local disks and (if needed) restart VM  -- NS Feb 2026
    # ================================================================
    # MK Nov 2026 - the boot disk of a guest that booted on SATA first (live_first_sata): on
    # VirtIO SCSI for the next start once vioscsi is bound, else it stays on SATA
    # (the copy fallback above may have asked already, while the guest still ran)
    _boot_di = task._live_boot_di
    _decide_live_boot(vm_running_on_ssh)
    _boot_sata = _slot(_boot_di) == 'sata0' if _boot_di is not None else False
    _boot_slot = _slot(_boot_di if _boot_di is not None else 0)

    if mirror_success and vm_running_on_ssh:
        # drive-mirror already pivoted -- VM is live on local storage!
        # Update config FILE ONLY (no qm set -- avoid hot-plug conflicts).
        # Changes persist across reboots.
        task.log("=== LIVE PIVOT COMPLETE - updating config (no restart needed) ===")
        
        # Clean config: remove SSH args, boot, unused
        _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^args:/d' {conf_path}", timeout=5)
        _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^boot:/d' {conf_path}", timeout=5)
        _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^unused/d' {conf_path}", timeout=5)
        for di in range(len(descriptor_files)):
            _pve_node_exec(pve_mgr, task.target_node,
                f"sed -i '/^{disk_bus}{di}:/d' {conf_path}", timeout=5)
        
        # Write disk and boot lines directly to config file
        for di in task.kept_disks(len(descriptor_files)):
            vol_id = local_volumes[di][0] if di < len(local_volumes) else ''
            task.record_disk_volume(di, vol_id)
            if vol_id:
                # Include size= parameter (required for Proxmox to manage disk properly)
                dk = f'disk{di}'
                disk_total = task.disk_progress.get(dk, {}).get('total', 0)
                size_gb = max(1, math.ceil(disk_total / (1024**3)))
                disk_line = f"{_slot(di)}: {vol_id},size={size_gb}G{_slot_opts(di, vol_id)}"
                _pve_node_exec(pve_mgr, task.target_node,
                    f"echo '{disk_line}' >> {conf_path}", timeout=5)
                task.log(f"  Disk {di}: {disk_line} ✓")
        
        _pve_node_exec(pve_mgr, task.target_node,
            f"echo 'boot: order={_boot_slot}' >> {conf_path}", timeout=5)
        # MK: ensure BIOS config is preserved after sed cleanup (#222)
        if bios == 'ovmf':
            _pve_node_exec(pve_mgr, task.target_node,
                f"grep -q '^bios:' {conf_path} || echo 'bios: ovmf' >> {conf_path}", timeout=5)
            _pve_node_exec(pve_mgr, task.target_node,
                f"grep -q '^machine:' {conf_path} || echo 'machine: q35' >> {conf_path}", timeout=5)
            # NS Apr 2026 — live-pivot path also needs the post-migrate fixes that the
            # restart path applies later: persistent efidisk0, sector-size emulation,
            # and BOOTX64.EFI fallback. Without these the VM works on this boot
            # (already running) but won't survive a reboot.
            _pve_node_exec(pve_mgr, task.target_node,
                f"grep -q '^efidisk0:' {conf_path}", timeout=5)
            rc_ef, _, _ = _pve_node_exec(pve_mgr, task.target_node,
                f"grep -q '^efidisk0:' {conf_path}", timeout=5)
            if rc_ef != 0:
                pre_keys = _efidisk_pre_keys(task)
                rc_alloc, out_alloc, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"qm set {task.proxmox_vmid} --efidisk0 {shlex.quote(task.target_storage)}:1,efitype=4m,pre-enrolled-keys={pre_keys} 2>&1",
                    timeout=15)
                _log_efidisk_result(task, rc_alloc, out_alloc, pre_keys)
            try:
                _ensure_guest_sector_size_512(pve_mgr, task, disk_bus, len(descriptor_files))
                if _boot_sata and getattr(task, '_sector_args', False):
                    # the emulation names the devices by bus: the boot disk is sata0 here
                    _rebuild_sector_args(pve_mgr, task.target_node, task.proxmox_vmid)
            except Exception as _se:
                task.log(f"  sector-size emulation skipped: {_se}")
            try:
                _register_uefi_fallback_loader(pve_mgr, task, guest_running=True)
            except Exception as _fe:
                task.log(f"  EFI fallback loader skipped: {_fe}")
            # VirtIO injection intentionally NOT called here — VM is live (sshfs_boot
            # live-pivot path), offline NTFS edits would corrupt the running guest.
            # Inject runs only on offline/auto/snapshot_zero paths where the VM is off.
        task.log(f"  Boot: order={_boot_slot}")
        task.log(f"  VM {task.proxmox_vmid} continues running on its local disks, no restart for the switch")
        
    elif vm_running_on_ssh:
        task.log("Switching VM from SSH to local storage (brief restart)...")
        from pegaprox.core import v2p_twostage
        v2p_twostage.live_wait(task)
        _restart_t0 = time.time()
        
        # Graceful shutdown to prevent filesystem corruption
        try:
            pve_mgr._api_post(
                f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                f"/qemu/{task.proxmox_vmid}/agent/fsfreeze-freeze", timeout=10)
            time.sleep(1)
            pve_mgr._api_post(
                f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                f"/qemu/{task.proxmox_vmid}/agent/fsfreeze-thaw", timeout=10)
            task.log("  Guest filesystem synced (fsfreeze)")
        except:
            pass  # Guest agent not available
        
        # Try ACPI shutdown first (MK Nov 2026: up to 5 min, as the snapshot modes wait)
        try:
            pve_mgr._api_post(
                f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                f"/qemu/{task.proxmox_vmid}/status/shutdown",
                data={'timeout': 300})
        except: pass
        
        stopped = False
        for attempt in range(150):
            time.sleep(2)
            try:
                st = pve_mgr._api_get(
                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                    f"/qemu/{task.proxmox_vmid}/status/current")
                if st.json().get('data', {}).get('status') == 'stopped':
                    task.log(f"  VM stopped gracefully ({(attempt+1)*2}s)")
                    stopped = True
                    break
            except: pass
        
        if not stopped:
            task.log("  Graceful shutdown timed out - force stopping...")
            try:
                pve_mgr._api_post(
                    f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                    f"/qemu/{task.proxmox_vmid}/status/stop")
            except: pass
            for _w in range(10):
                time.sleep(2)
                try:
                    st = pve_mgr._api_get(
                        f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{task.target_node}"
                        f"/qemu/{task.proxmox_vmid}/status/current")
                    if st.json().get('data', {}).get('status') == 'stopped':
                        stopped = True
                        break
                except: pass
        if not stopped:
            _live_stop_unconfirmed(task)
            return
        
        time.sleep(2)
        _pve_node_exec(pve_mgr, task.target_node, "sync", timeout=10)
        # MK Nov 2026 - the background copy and the importdisk fallback read the source while the
        # guest ran on it: brought up to date now, or nothing torn is attached
        if not _catch_up_live_copies(pve_mgr, task, esxi_host, esxi_user, esxi_pass, datastore, vm_dir,
                                     descriptor_files, local_volumes, key_path=key_path or None):
            if nbd_sockets:
                for sock in nbd_sockets:
                    _pve_node_exec(pve_mgr, task.target_node, f"fuser -k {sock} 2>/dev/null; rm -f {sock}", timeout=5)
            _cleanup_temp_ssh_key(pve_mgr, task.target_node, key_path, esxi_host, esxi_user)
            task.set_phase('failed', f"The copied disks could not be brought up to what the guest wrote while they "
                                     f"were copied, so they were not attached. VM {task.proxmox_vmid} is stopped; the "
                                     f"source disks on ESXi hold the guest's data. Run the migration again (Offline "
                                     f"Copy reads the stopped source in one go).")
            return
    else:
        task.log("Configuring VM with local disks...")

        # MK May 2026 (#438 @crcro) — drive_mirror -n live-pivots QEMU's runtime
        # view to the local disk but DOES NOT update the persistent VM config.
        # Without this block, the post-migration config still references the old
        # sshfs source and the new scsi0:<local-vol-id> never gets written. The
        # VM keeps running off the in-memory pivot just fine, but a reboot
        # finds no disk in config and won't boot. Reporter saw exactly this:
        # VM works post-migration, restart loses disks, .raw/.qcow2 left orphaned.
        try:
            # 1) clean stale args/boot/unused/old-scsi sshfs entries from config
            _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^args:/d' {conf_path}", timeout=5)
            _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^boot:/d' {conf_path}", timeout=5)
            _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^unused/d' {conf_path}", timeout=5)
            for di in range(len(descriptor_files)):
                _pve_node_exec(pve_mgr, task.target_node,
                    f"sed -i '/^{disk_bus}{di}:/d' {conf_path}", timeout=5)

            # 2) write the local vol_id refs the live-pivot mirrored to
            attached_count = 0
            for di in task.kept_disks(len(descriptor_files)):
                vol_id = local_volumes[di][0] if di < len(local_volumes) else ''
                task.record_disk_volume(di, vol_id)
                if not vol_id:
                    task.log(f"  WARNING: post-pivot no volume for disk {di} — skipping")
                    continue
                rc_at, out_at, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"qm set {task.proxmox_vmid} --{_slot(di)} {shlex.quote(vol_id)}{_slot_opts(di, vol_id)} 2>&1", timeout=15)
                at_out = str(out_at or '').strip()
                if rc_at == 0 and 'error' not in at_out.lower():
                    task.log(f"  Disk {di}: {_slot(di)} → {vol_id} ✓ (persisted)")
                    attached_count += 1
                else:
                    task.log(f"  WARNING: post-pivot qm set --{_slot(di)} {vol_id} failed: {at_out[:150]}")

            # 3) boot order so the next reboot finds the disk
            rc_bo, out_bo, _ = _pve_node_exec(pve_mgr, task.target_node,
                f"qm set {task.proxmox_vmid} --boot order={_boot_slot} 2>&1", timeout=10)
            task.log(f"  Post-pivot persistent config updated: {attached_count}/{len(descriptor_files)} disk(s) wired, boot order={_boot_slot}")
            # MK Dec 2026 - the guest runs on the pivot, a reboot reads the config: what is not
            # in it is a warning of the run, not a log line
            _kept = len(task.kept_disks(len(descriptor_files)))
            if attached_count < _kept or rc_bo != 0 or 'error' in str(out_bo or '').lower():
                _result_warning(task, f"VM {task.proxmox_vmid} runs on its local disks, but its config holds "
                                      f"{attached_count} of {_kept} of them"
                                      f"{'' if rc_bo == 0 else ' and no boot order'}: it would not boot from them "
                                      f"after a restart. Attach the missing ones (the log names them) before it "
                                      f"is restarted.")
        except Exception as e:
            task.log(f"  WARNING: post-pivot config update failed: {e} — VM runs now but reboot will fail")

    if not mirror_success:
        # Clean config: remove SSH args, boot, and unused disk lines
        _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^args:/d' {conf_path}", timeout=5)
        _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^boot:/d' {conf_path}", timeout=5)
        _pve_node_exec(pve_mgr, task.target_node, f"sed -i '/^unused/d' {conf_path}", timeout=5)
        for di in range(len(descriptor_files)):
            _pve_node_exec(pve_mgr, task.target_node,
                f"sed -i '/^{disk_bus}{di}:/d' {conf_path}", timeout=5)
    
        # MK: Apr 2026 — attach ALL disks that have volume IDs, not just when ALL are present (#222)
        # Old logic: `all(...)` required every disk to succeed → if one failed, none got attached
        task.log("Attaching volumes...")
        attached_count = 0
        _on_drive, _said = set(), {}
        for di in task.kept_disks(len(descriptor_files)):
            vol_id = local_volumes[di][0] if di < len(local_volumes) else ''
            task.record_disk_volume(di, vol_id)
            if not vol_id:
                task.log(f"  WARNING: No volume for disk {di} — skipping")
                continue
            # remove any unused: line that importdisk may have created
            escaped_vol = vol_id.replace('/', '\\/')
            _pve_node_exec(pve_mgr, task.target_node,
                f"sed -i '/^unused.*{escaped_vol}/d' {conf_path}", timeout=5)
            rc_at, out_at, _ = _pve_node_exec(pve_mgr, task.target_node,
                f"qm set {task.proxmox_vmid} --{_slot(di)} {shlex.quote(vol_id)}{_slot_opts(di, vol_id)} 2>&1", timeout=15)
            at_out = str(out_at or '').strip()
            if rc_at == 0 and 'error' not in at_out.lower():
                task.log(f"  Disk {di}: {_slot(di)} → {vol_id} ✓")
                attached_count += 1
                _on_drive.add(vol_id)
            else:
                _said[vol_id] = at_out[-160:] or f'exit code {rc_at}'
                task.log(f"  WARNING: qm set --{_slot(di)} {vol_id} failed: {at_out[:150]}")

        # fallback: scan for any remaining unused disks and try to attach them
        if attached_count == 0:
            task.log("No disks attached via volume IDs — scanning for unused disks...")
            rc_cfg, cfg_out, _ = _pve_node_exec(pve_mgr, task.target_node,
                f"qm config {task.proxmox_vmid} 2>&1", timeout=10)
            cfg_text = str(cfg_out or '')
            import re as _re
            for um in _re.finditer(r'unused(\d+):\s*(\S+)', cfg_text):
                unused_idx = int(um.group(1))
                unused_vol = um.group(2)
                di = unused_idx  # map unused0 → disk0, etc.
                rc_rescue, out_rescue, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"qm set {task.proxmox_vmid} --{disk_bus}{di} {shlex.quote(unused_vol)}{task._disk_attach_opts(vol=unused_vol)} 2>&1", timeout=15)
                # MK Dec 2026 - taken as the attach above takes it: an answer that says error is no
                # disk on a drive, or the VM was started without it all the same
                if rc_rescue == 0 and 'error' not in str(out_rescue or '').lower():
                    task.log(f"  Rescued unused{unused_idx} → {disk_bus}{di}: {unused_vol} ✓")
                    attached_count += 1
                    _on_drive.add(unused_vol)
                else:
                    task.log(f"  WARNING: rescue attach failed: {str(out_rescue or '')[:150]}")

        # set boot order
        rc_boot, out_boot, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"qm set {task.proxmox_vmid} --boot order={_boot_slot} 2>&1", timeout=10)
        boot_out = str(out_boot or '').strip()
        if rc_boot == 0 and 'error' not in boot_out.lower():
            task.log(f"  Boot: order={_boot_slot}")
        else:
            task.log(f"  WARNING: boot order failed: {boot_out[:150]}")

        # MK Dec 2026 - every kept disk on a drive and the boot order taken, or the VM is not
        # started: a refused qm set was a log line, and the run started it without the disk
        _want = [local_volumes[di][0] for di in task.kept_disks(len(descriptor_files))
                 if di < len(local_volumes) and local_volumes[di][0]]
        _missing = [v for v in _want if v not in _on_drive]
        _boot_ok = rc_boot == 0 and 'error' not in boot_out.lower()
        if _missing or not _boot_ok:
            what = [f"{v} is on no drive" + (f" ({_said[v]})" if v in _said else '') for v in _missing]
            if not _boot_ok:
                what.append(f"boot order={_boot_slot} was refused ({boot_out[-160:] or f'exit code {rc_boot}'})")
            for sock in nbd_sockets:
                _pve_node_exec(pve_mgr, task.target_node, f"fuser -k {sock} 2>/dev/null; rm -f {sock}", timeout=5)
            _cleanup_temp_ssh_key(pve_mgr, task.target_node, key_path, esxi_host, esxi_user)
            task.set_phase('failed', f"VM {task.proxmox_vmid} was not started on its local disks: {'; '.join(what)}. "
                                     f"The copies stay in place; attach them and set the boot order on Proxmox VE, "
                                     f"then start it. The source VM stays off on ESXi.")
            return

        # MK Apr 2026 / NS Apr 2026 — ensure BIOS/OVMF + EFI disk after disk operations (#222, offline-transfer bug)
        # We intentionally did NOT set efidisk0 at VM create time (volume-name collision with imported disk).
        # Now that the system disk has a unique vm-XXX-disk-0 name, allocate the EFI disk — it will get disk-1.
        if bios == 'ovmf':
            _pve_node_exec(pve_mgr, task.target_node,
                f"qm set {task.proxmox_vmid} --bios ovmf --machine q35 2>&1", timeout=10)

            # fetch current config to decide
            rc_cfg, cfg_full, _ = _pve_node_exec(pve_mgr, task.target_node,
                f"qm config {task.proxmox_vmid} 2>&1", timeout=10)
            cfg_full = str(cfg_full or '')
            efi_line = ''
            for line in cfg_full.splitlines():
                if line.startswith('efidisk0:'):
                    efi_line = line
                    break

            # NS Apr 2026 — Windows-aware default (see main path)
            _is_win = str(getattr(task, 'ostype_resolved', '') or '').lower().startswith('win') \
                      or str(getattr(task, 'ostype', '') or '').lower().startswith('win')
            _default_keys = '1' if _is_win else '0'
            pending = getattr(task, '_pending_efidisk', None) or {'efitype': '4m', 'pre_enrolled_keys': _default_keys}
            pre_keys = pending.get('pre_enrolled_keys', _default_keys)

            # if an efidisk0 line exists but points at the system disk (any attached system vol),
            # clear it before re-allocating. Signal: efi size mentioned as GB (should be 1M–4M).
            if efi_line and ('size=' in efi_line.lower()) and ('G,' in efi_line or 'G ' in efi_line or efi_line.rstrip().endswith('G')):
                task.log(f"  Detected corrupt efidisk0 ({efi_line.strip()[:120]}) — removing")
                _pve_node_exec(pve_mgr, task.target_node,
                    f"qm set {task.proxmox_vmid} --delete efidisk0 2>&1", timeout=15)
                efi_line = ''

            if not efi_line:
                rc_alloc, out_alloc, _ = _pve_node_exec(pve_mgr, task.target_node,
                    f"qm set {task.proxmox_vmid} --efidisk0 {shlex.quote(task.target_storage)}:1,efitype=4m,pre-enrolled-keys={pre_keys} 2>&1",
                    timeout=15)
                _log_efidisk_result(task, rc_alloc, out_alloc, pre_keys)
            task.log(f"  BIOS: ovmf, Machine: q35 ✓")

        # NS Apr 2026 — apply 4K-LUN sector emulation + UEFI fallback loader on the
        # sshfs-boot path too. Without this Windows VMs failed to boot post-cutover
        # when the target LUN is 4Kn (very common with TrueNAS / enterprise SAN iSCSI).
        try:
            _ensure_guest_sector_size_512(pve_mgr, task, disk_bus, len(descriptor_files))
            if _boot_sata and getattr(task, '_sector_args', False):
                # the emulation names the devices by bus: the boot disk is sata0 here
                _rebuild_sector_args(pve_mgr, task.target_node, task.proxmox_vmid)
        except Exception as _e:
            task.log(f"sector-size emulation skipped: {_e}")
        try:
            _register_uefi_fallback_loader(pve_mgr, task)
        except Exception as _e:
            task.log(f"EFI fallback registration skipped: {_e}")
        # VirtIO injection skipped here on purpose — sshfs_boot post-pivot path,
        # VM is already running. See helper docstring + guard.

        # Start VM on local storage
        if task.start_after or vm_running_on_ssh:
            if vm_running_on_ssh:
                if _start_or_warn(pve_mgr, task, f"VM {task.proxmox_vmid} RESTARTED on local storage (full speed)"):
                    _down_started('restart', _restart_t0, 'the VM stopped for the switch to its local disks',
                                  report=False)
            elif _start_or_warn(pve_mgr, task, f"VM {task.proxmox_vmid} STARTED on local storage"):
                _down_started('boot', _down_t0, 'the source stopped')
        else:
            task.log(f"VM {task.proxmox_vmid} configured - not starting (start_after=false)")
    
    # Verify final config (both paths)
    rc_cf, out_cf, _ = _pve_node_exec(pve_mgr, task.target_node,
        f"cat {conf_path} 2>&1", timeout=5)
    cfg_text = str(out_cf or '').strip()
    task.log(f"  Final VM config:")
    for cline in cfg_text.split('\n'):
        cs = cline.strip()
        if cs and not cs.startswith('#'):
            task.log(f"    {cs[:120]}")
    
    # Cleanup
    # Kill NBD bridge processes
    if nbd_sockets:
        for sock in nbd_sockets:
            _pve_node_exec(pve_mgr, task.target_node,
                f"fuser -k {sock} 2>/dev/null; rm -f {sock}", timeout=5)
        task.log(f"  Cleaned up {len(nbd_sockets)} NBD sockets")
    _cleanup_temp_ssh_key(pve_mgr, task.target_node, key_path, esxi_host, esxi_user)
    
    # After live-pivot, QEMU may still hold file handles to SSHFS source.
    # Lazy-unmount keeps mount accessible for open handles, cleans up when released.
    if mirror_success and mnt_path:
        _pve_node_exec(pve_mgr, task.target_node,
            f"umount -l '{mnt_path}' 2>/dev/null; sleep 3; "
            f"fusermount -uz '{mnt_path}' 2>/dev/null; "
            f"rm -rf '{mnt_path}' 2>/dev/null", timeout=15)
    else:
        _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
    
    # the guest is up before the run ends (each wait is bounded), so its downtime is in the result
    from pegaprox.core import v2p_twostage
    v2p_twostage.live_wait(task)
    _dt = f" (downtime {task.total_downtime_seconds:.0f}s)" if getattr(task, '_down_parts', None) else ''
    task.set_phase('completed')
    task.log(f"COMPLETED: {task.vm_name} -> VMID {task.proxmox_vmid}")
    if mirror_success:
        task.log(f"Migration used live storage migration{_dt}")
    elif vm_running_on_ssh:
        task.log(f"Migration used {boot_method} boot + importdisk{_dt}")
    else:
        task.log("Migration used offline copy (QEMU SSH not available for this ESXi version)")


def _maybe_convert_disks_to_qcow2(pve_mgr, task):
    """Honour a requested qcow2 disk format AFTER the (raw) copy is done.

    The migration copy paths all write raw (dd / qemu-img / importdisk --format
    raw) — correct, and works on every storage. When the user picked qcow2 we
    convert the freshly-copied data disks in place via `qm move-disk
    --format qcow2`, letting PVE handle the raw→qcow2 conversion + config swap
    (incl. PVE 9 qcow2-on-LVM). Fail-safe by design: any problem leaves the disk
    as raw and the migration still succeeds — qcow2 is a nicety, never a hard
    gate. MUST only run with the disks at rest (offline modes), never while a
    background copy is still writing. MK 2026-06-05 (#529).
    """
    import re
    fmt = str(getattr(task, 'disk_format', 'raw') or 'raw').lower()
    if fmt != 'qcow2':
        return
    vmid = task.proxmox_vmid
    storage = task.target_storage
    # with per-disk storages each disk is converted where it lies
    disk_stores = {storage} | {e['storage'] for e in (getattr(task, 'disk_map', None) or {}).values()
                               if e.get('storage') and not e.get('skip')}
    try:
        rc, out, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"qm config {vmid} 2>&1", timeout=20)
        if rc != 0 or not out:
            task.log("  qcow2: couldn't read VM config — leaving disks as raw")
            return
        keys = []
        for line in str(out).splitlines():
            line = line.strip()
            m = re.match(r'^(scsi\d+|virtio\d+|sata\d+|ide\d+):\s*(\S+)', line)
            if not m or 'media=cdrom' in line:
                continue
            key, volspec = m.group(1), m.group(2)
            # only our just-migrated data volumes on the target storage(s)
            vol_store = volspec.split(':', 1)[0]
            if vol_store in disk_stores and ':' in volspec and 'vm-' in volspec and 'disk' in volspec:
                keys.append((key, vol_store))
        if not keys:
            return
        for key, vol_store in keys:
            task.log(f"  Converting {key} → qcow2 (requested format)…")
            moved = False
            # PVE renamed the subcommand over versions; try both forms. A wrong
            # form errors instantly (usage error, no copy started), so this is cheap.
            for cmd in (f"qm move-disk {vmid} {key} {shlex.quote(vol_store)} --format qcow2 --delete 1 2>&1",
                        f"qm disk move {vmid} {key} {shlex.quote(vol_store)} --format qcow2 --delete 1 2>&1"):
                rcm, outm, _ = _pve_node_exec(pve_mgr, task.target_node, cmd, timeout=21600)
                o = str(outm or '').strip(); ol = o.lower()
                if rcm == 0 and 'error' not in ol and 'unable' not in ol:
                    task.log(f"  {key} is now qcow2"); moved = True; break
                if 'unknown command' in ol or 'no such' in ol or 'usage:' in ol or 'implement' in ol:
                    continue  # wrong subcommand spelling for this PVE — try the other
                # real error (e.g. storage can't do qcow2) — stop, keep raw
                task.log(f"  {key} kept as raw — qcow2 not available here ({o[:120]})")
                break
            if not moved:
                task.log(f"  {key} left as raw")
    except Exception as e:
        task.log(f"  qcow2 conversion skipped (kept raw): {str(e)[:150]}")


def _do_offline_qemuimg_copy(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                              datastore, vm_dir, descriptor_files, disk_bus, mnt_path):
    """Fallback: copy disks via SSH (key or sshpass), then start VM."""
    import time
    
    task.log("=== OFFLINE COPY: SSH transfer ===")
    
    # Try SSH key, but continue with sshpass if it fails
    key_path = _setup_temp_ssh_key(pve_mgr, task.target_node, esxi_host, esxi_user, esxi_pass)
    if key_path:
        task.log(f"SSH key deployed: {key_path}")
    else:
        task.log("SSH key not available - using sshpass for transfer")
    
    pass_file = None if key_path else _node_secret_file(pve_mgr, task, 'copy', esxi_pass)
    try:
        ok = _qemu_img_ssh_copy(pve_mgr, task, esxi_host, esxi_user, key_path,
                                 datastore, vm_dir, descriptor_files, disk_bus, pass_file=pass_file)
    finally:
        _drop_node_secret(pve_mgr, task, pass_file)

    if key_path:
        _cleanup_temp_ssh_key(pve_mgr, task.target_node, key_path, esxi_host, esxi_user)
    _cleanup_sshfs(pve_mgr, task.target_node, mnt_path)
    
    if not ok:
        task.set_phase('failed', 'Disk copy failed')
        return

    _pve_node_exec(pve_mgr, task.target_node,
        f"qm set {task.proxmox_vmid} --boot order={disk_bus}0 2>&1", timeout=10)

    # NS Apr 2026: OVMF/EFI post-copy fix — same logic as NZD path.
    # Previously the offline copy path never reset bios/machine/efidisk after disk import,
    # so the corrupted initial efidisk0 from qm create stayed and the VM couldn't boot.
    bios = _resolved_bios(task)
    if bios == 'ovmf':
        _pve_node_exec(pve_mgr, task.target_node,
            f"qm set {task.proxmox_vmid} --bios ovmf --machine q35 2>&1", timeout=10)

        rc_cfg, cfg_full, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"qm config {task.proxmox_vmid} 2>&1", timeout=10)
        cfg_full = str(cfg_full or '')
        efi_line = ''
        for line in cfg_full.splitlines():
            if line.startswith('efidisk0:'):
                efi_line = line
                break

        # NS Apr 2026 — pre-enrolled-keys default mirrors the main path: '1' when
        # the guest is Windows (ostype starts with 'win') so Microsoft KEK ends up
        # in NVRAM and OVMF can validate bootmgfw.efi.
        _is_win = str(getattr(task, 'ostype_resolved', '') or '').lower().startswith('win') \
                  or str(getattr(task, 'ostype', '') or '').lower().startswith('win')
        _default_keys = '1' if _is_win else '0'
        pending = getattr(task, '_pending_efidisk', None) or {'efitype': '4m', 'pre_enrolled_keys': _default_keys}
        pre_keys = pending.get('pre_enrolled_keys', _default_keys)

        # corrupt efidisk0 = pointing at a multi-GB volume (real EFI is 1-4 MB)
        if efi_line and ('size=' in efi_line.lower()) and ('G,' in efi_line or 'G ' in efi_line or efi_line.rstrip().endswith('G')):
            task.log(f"  Detected corrupt efidisk0 ({efi_line.strip()[:120]}) — removing")
            _pve_node_exec(pve_mgr, task.target_node,
                f"qm set {task.proxmox_vmid} --delete efidisk0 2>&1", timeout=15)
            efi_line = ''

        if not efi_line:
            rc_alloc, out_alloc, _ = _pve_node_exec(pve_mgr, task.target_node,
                f"qm set {task.proxmox_vmid} --efidisk0 {shlex.quote(task.target_storage)}:1,efitype=4m,pre-enrolled-keys={pre_keys} 2>&1",
                timeout=15)
            _log_efidisk_result(task, rc_alloc, out_alloc, pre_keys)
        task.log(f"  BIOS: ovmf, Machine: q35 ✓")

    # honour qcow2 selection while the VM is still stopped (disks at rest)
    _maybe_convert_disks_to_qcow2(pve_mgr, task)

    if task.start_after:
        task.log("Starting VM on local storage...")
        _start_or_warn(pve_mgr, task, f"VM {task.proxmox_vmid} STARTED")

    task.set_phase('completed')
    task.log(f"COMPLETED: {task.vm_name} -> VMID {task.proxmox_vmid} (offline copy)")


def _monitor_disk_write(pve_mgr, node, vol_path, disk_size, task, disk_key, stop_evt):
    """Poll destination size during dd/qemu-img transfer for live progress updates.

    NS Mar 2026 - #132: without this, migration sits at 0% until entire disk finishes.

    MK May 2026 (#438 follow-up / lab finding):
    - Was only calling task.update_progress(), never task.log() — so the
      progress field was visible via API polling but invisible in the task
      log feed (which is what most operators watch). Now also logs:
          * on each 10% threshold crossing
          * a "no data yet" heartbeat every 60s while written stays at 0
          * a "still copying" heartbeat every 30s while between thresholds
    - For block-device targets (`vol_path` starts with `/dev/`), `stat -c %s`
      returns the device size instead of bytes-written → useless. Detect that
      once at start and emit a degraded-monitor notice so the operator knows
      we can't estimate progress, but at least gets a heartbeat that the
      monitor itself is still alive.
    """
    import time as _time
    from pegaprox.core import ha

    def probe(cmd):
        # stat, lvs and a cat of the dd log only read. This thread carries neither the
        # import job's mark nor a token, so in an automatic group they say so (#625)
        with ha.reading():
            return _pve_node_exec(pve_mgr, node, cmd, timeout=8)

    # Detect block-device target once
    is_block_dev = bool(vol_path) and vol_path.startswith('/dev/')

    last_logged_pct = -1
    last_log_t = _time.monotonic()
    last_written = -1
    start_t = _time.monotonic()

    if is_block_dev:
        task.log(f"  monitor: block-device target ({vol_path}) — progress estimate degraded, heartbeats only")

    while not stop_evt.is_set():
        written = -1
        try:
            if is_block_dev:
                # Best-effort: ask lvs for thin-volume data_percent. Path shape
                # /dev/<vg>/<lv>. If lvs is unavailable or this isn't an LVM
                # thin volume, fall through to heartbeat-only mode.
                parts = vol_path.split('/')
                # /dev/pve/vm-100-disk-0 → ['', 'dev', 'pve', 'vm-100-disk-0']
                if len(parts) >= 4 and parts[1] == 'dev':
                    vg, lv = parts[2], parts[3]
                    rc, out, _ = probe(f"lvs --noheadings -o data_percent {vg}/{lv} 2>/dev/null")
                    s = str(out or '').strip()
                    if rc == 0 and s and s != '':
                        try:
                            pct = float(s)
                            written = int(disk_size * pct / 100)
                        except ValueError:
                            pass
                # MK Jun 2026 — thick LVM and raw RBD have no data_percent, so the
                # lvs probe above stays empty and the transfer looked frozen at 0%
                # the whole time (the LVM-thick + #538 RBD case). Fall back to the
                # dd progress log instead — dd now runs with status=progress, so
                # whichever transfer method is active is dripping "N bytes copied"
                # into one of these three logs on the node.
                if written < 0:
                    _idx = disk_key.replace('disk', '') or '0'
                    rc2, out2, _ = probe(
                        f"cat /tmp/v2p-{task.id}-sshdd-{_idx}.log /tmp/v2p-{task.id}-dl-{_idx}.log "
                        f"/tmp/v2p-{task.id}-dd3-{_idx}.log 2>/dev/null | tr '\\r' '\\n' "
                        f"| grep -oE '[0-9]+ bytes' | tail -1")
                    m = re.search(r'(\d+)', str(out2 or ''))
                    if m:
                        written = int(m.group(1))
            else:
                rc, out, _ = probe(f"stat -c '%s' '{vol_path}' 2>/dev/null || echo 0")
                if rc == 0 and str(out or '').strip().isdigit():
                    written = int(out.strip())
        except Exception:
            pass  # SSH hiccup, ignore one tick

        if written >= 0 and disk_size > 0:
            task.update_progress(disk_key, min(written, disk_size), disk_size)
            now = _time.monotonic()
            elapsed = now - start_t
            if written > 0:
                pct = min(written * 100 / disk_size, 100)
                pct_bucket = int(pct // 10)
                last_bucket = int(last_logged_pct // 10) if last_logged_pct >= 0 else -1
                speed_mb = (written / max(elapsed, 1)) / (1024 * 1024)
                # threshold crossing
                if pct_bucket > last_bucket:
                    task.log(f"    {disk_key}: {pct:.0f}% ({written/(1024**3):.2f}/{disk_size/(1024**3):.2f} GB, ~{speed_mb:.0f} MB/s)")
                    last_logged_pct = pct
                    last_log_t = now
                elif now - last_log_t >= 30:
                    # between thresholds, but it's been a while — heartbeat
                    task.log(f"    {disk_key}: still copying… {pct:.0f}% ({written/(1024**3):.2f}/{disk_size/(1024**3):.2f} GB, ~{speed_mb:.0f} MB/s)")
                    last_log_t = now
            else:
                # written == 0 — log a "no data yet" line every 60s so the
                # user knows the monitor is alive but nothing is moving
                if now - last_log_t >= 60:
                    task.log(f"    {disk_key}: monitor alive, 0 bytes written so far ({elapsed:.0f}s elapsed)")
                    last_log_t = now
            last_written = written
        elif is_block_dev:
            # written never rose above -1 (no data_percent, dd log not writing yet)
            # — emit a liveness heartbeat so a block-device transfer doesn't look
            # frozen during the clone/pre-dd window. MK Jun 2026.
            now = _time.monotonic()
            if now - last_log_t >= 60:
                task.log(f"    {disk_key}: transferring… (live % not yet available for this storage type, {now - start_t:.0f}s elapsed)")
                last_log_t = now
        stop_evt.wait(5)


def _dd_tail(output, lines=4):
    """The last lines of a copy's output for the log, each as it ended: dd's status=progress
    rewrites one line with carriage returns, and the raw tail put a run of those lines,
    cut mid-number, in front of the summary"""
    out = [ln.rsplit('\r', 1)[-1].strip() for ln in str(output or '').splitlines()]
    return ' | '.join([ln for ln in out if ln][-lines:])[-400:]


def _copy_complete(task, how, output, copied, size):
    # JB Nov 2026 - 90% used to count as done, and a disk with its last tenth missing went on to completed
    status = re.search(r'(?:PIPE|RC)=(\d+)/(\d+)', output)
    if not status:
        # every copy command prints its exit status, output without one was cut off or never came
        task.log(f"  {how} incomplete: {copied} of {size} bytes, no exit status in the output")
        return False
    failed = status.groups() != ('0', '0')
    if copied >= size and not failed:
        return True
    task.log(f"  {how} incomplete: {copied} of {size} bytes" + (f", {status.group(0)}" if failed else ""))
    return False


# a descriptor is a few hundred bytes of text, a disk with its data in that file is not
_DESCRIPTOR_ONLY_BELOW = 1024 * 1024


def _esxi_curl_pin(task, esxi_host):
    """What goes behind the -k of a curl the node runs against esxi_host: '' for a server
    registered with ssl_verify off, ' --pinnedpubkey sha256//<key>' where it is on (or the
    server is gone meanwhile), None where the key did not verify here.

    MK Jan 2027 - the node's curl took any certificate whatever the server's "SSL
    verification" says, and the -K file sends the login with the first request, before the
    choice between HTTPS and ssh: whoever answered on 443 for the node got the ESXi root
    password. The key is the one PegaProx verified itself (verified_key_pin), so the
    node needs none of its CAs, and curl refuses any other peer before it sends a byte."""
    mgr = vmware_managers.get(getattr(task, 'vmware_id', None))
    if mgr is not None and not getattr(mgr, 'ssl_verify', False):
        return ''
    from pegaprox.core.vmware import verified_key_pin
    try:
        return f" --pinnedpubkey {shlex.quote(verified_key_pin(_ssh.bare_host(esxi_host)))}"
    except Exception as e:
        task.log(f"  The certificate of {esxi_host} did not verify here ({_first_lines(str(e))[:200]}): "
                 f"nothing goes to it over HTTPS, the copy goes over ssh")
        return None


def _ssh_pipe_transfer(pve_mgr, task, esxi_host, esxi_user, esxi_pass, datastore, vm_dir, desc_file, disk_index):
    """Transfer a flat VMDK from ESXi to Proxmox storage.

    Strategy (in order):
    1. SSH dd pipe when the 1 MB HTTPS test read the file (stopped VM, snapshot base, clone)
    2. HTTPS /folder endpoint with cookie-session auth: without SSH, or when the pipe could
       not read the file (a running VM without a snapshot holds it locked)
    3. SSHFS dd (FUSE, last resort)

    Returns (vol_id, vol_path) on success or (None, None) on failure.
    """
    import re, urllib.parse
    
    flat_file = desc_file.replace('.vmdk', '-flat.vmdk')
    esxi_flat_path = f"/vmfs/volumes/{datastore}/{vm_dir}/{flat_file}"
    
    # 1. Get flat file size
    rc, out, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass,
        f"stat -c'%s' {shlex.quote(esxi_flat_path)} 2>/dev/null", timeout=15)
    if rc != 0 or not str(out or '').strip().isdigit():
        esxi_flat_path = f"/vmfs/volumes/{datastore}/{vm_dir}/{desc_file}"
        flat_file = desc_file
        rc, out, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass,
            f"stat -c'%s' {shlex.quote(esxi_flat_path)} 2>/dev/null", timeout=10)
    if rc != 0 or not str(out or '').strip().isdigit():
        task.log(f"  Cannot stat VMDK on ESXi")
        return None, None
    
    flat_size = int(out.strip())
    if flat_file == desc_file and flat_size < _DESCRIPTOR_ONLY_BELOW:
        task.log(f"  {desc_file} is only a descriptor ({flat_size} bytes) and its data file was not found")
        return None, None
    flat_size_gb = flat_size / (1024**3)
    size_kb = (flat_size + 1023) // 1024
    task.log(f"  Source: {flat_file} ({flat_size_gb:.1f} GB)")
    
    # 2. Resolve datastore friendly name
    rc_ds, out_ds, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass,
        "esxcli storage filesystem list 2>/dev/null", timeout=15)
    ds_name = None
    if out_ds:
        for line in str(out_ds).split('\n'):
            if datastore in line:
                parts = line.strip().split()
                if len(parts) >= 2:
                    for p in parts[1:]:
                        if p and not p.startswith('/') and not p.isdigit():
                            ds_name = p; break
                break
    if not ds_name:
        rc_v, out_v, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass,
            "vim-cmd hostsvc/datastore/listsummary 2>/dev/null", timeout=15)
        if out_v:
            current_name = None
            for line in str(out_v).split('\n'):
                line_s = line.strip()
                if 'name =' in line_s or 'name=' in line_s:
                    current_name = line_s.split('=')[-1].strip().strip('"\',' )
                if datastore in line_s and current_name:
                    ds_name = current_name; break
    if not ds_name:
        ds_name = datastore
    task.log(f"  Datastore: {ds_name}")
    
    # 3. Allocate raw volume on Proxmox using robust helper
    storage = task.disk_target(disk_index)
    if storage is None:
        task.log(f"  Disk {disk_index} is skipped, nothing to copy")
        return None, None
    _alloc_err = []
    vol_id, vol_path = _pvesm_alloc_disk(pve_mgr, task.target_node,
        storage, task.proxmox_vmid, disk_index, flat_size, errbuf=_alloc_err, mapped_rbd=_rbd_map_sink(task))
    if not vol_id or not vol_path:
        # surface pvesm error for debugging (#132, #529)
        rc_dbg, out_dbg, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"pvesm status --storage {shlex.quote(storage)} 2>&1", timeout=10)
        task.log(f"  Disk allocation failed for disk {disk_index}")
        # #529: the real reason from pvesm alloc, not just storage health
        if _alloc_err and _alloc_err[0]:
            task.log(f"  Reason: {_alloc_err[0]}")
        task.log(f"  Storage: {storage} | pvesm: {str(out_dbg or '').strip()[:200]}")
        return None, None
    task.log(f"  Allocated: {vol_id}")
    task.log(f"  Target: {vol_path}")
    
    # 5. Build HTTPS URL
    url_path = urllib.parse.quote(f"{vm_dir}/{flat_file}", safe='/')
    ds_param = urllib.parse.quote(ds_name)
    url = f"https://{esxi_host}/folder/{url_path}?dcPath=ha-datacenter&dsName={ds_param}"
    task.log(f"  URL: .../{vm_dir}/{flat_file}?dsName={ds_name}")
    
    # 6. Store credentials on Proxmox node
    # NS Oct 2026 (#1029) - both in /run, 0600 from creation: curl writes the jar (an ESXi
    # session) with the default umask, and a /tmp name could be taken first. The login is
    # a curl config file written from stdin, so the password is on no command line, curl's
    # included, and a space in it is no word break.
    cookie_jar = f"/run/pegaprox-v2p-{task.id}-cookies-{disk_index}"
    # MK Jan 2027 - behind the -k of every curl below, see _esxi_curl_pin; None: no HTTPS call
    # at all, so no login file either, and the copy goes over ssh
    pin = _esxi_curl_pin(task, esxi_host)
    auth_file, curl_login, test_bytes = None, '', 0
    if pin is not None:
        auth_file = _node_secret_file(pve_mgr, task, f"curl-{disk_index}",
                                      _curl_login_config(esxi_user, esxi_pass))
        curl_login = f"-K {auth_file}" if auth_file else ''
        _pve_node_exec(pve_mgr, task.target_node, f"umask 077; : > {cookie_jar}", timeout=10)

        # 7. Establish cookie session
        task.log(f"  Establishing ESXi session...")
        _pve_node_exec(pve_mgr, task.target_node,
            f"curl -sk{pin} {curl_login} "
            f"-c {cookie_jar} -o /dev/null "
            f"'https://{esxi_host}/folder?dcPath=ha-datacenter&dsName={ds_param}' 2>/dev/null",
            timeout=15)

        # 8. DIAGNOSTIC: Test 1MB download
        # NS Jan 2027 - only the size counts here and curl prints it itself, so the body (the
        # first MiB of the guest's disk) goes to /dev/null. It used to land in /tmp under
        # root's default umask, readable by every account on the node until a later rm.
        # A size counts only when curl exited 0, as the old '&& echo' had it.
        task.log(f"  Testing 1MB download...")

        # Try cookie+auth (most likely to work)
        test_cmd = (
            f"curl -sk{pin} -b {cookie_jar} {curl_login} -r 0-1048575 "
            f"-o /dev/null -w 'HTTP=%{{http_code}} FSIZE=%{{size_download}}' "
            f"'{url}' 2>/dev/null"
        )
        rc_t, out_t, _ = _pve_node_exec(pve_mgr, task.target_node, test_cmd, timeout=30)
        test_result = str(out_t or '').strip()
        task.log(f"  Test result: {test_result}")

        # If failed, try cookie only
        fsize_m = re.search(r'FSIZE=(\d+)', test_result)
        test_bytes = int(fsize_m.group(1)) if fsize_m and rc_t == 0 else 0

        if test_bytes == 0:
            test_cmd2 = (
                f"curl -sk{pin} -b {cookie_jar} -r 0-1048575 "
                f"-o /dev/null -w 'HTTP=%{{http_code}} FSIZE=%{{size_download}}' "
                f"'{url}' 2>/dev/null"
            )
            rc_t2, out_t2, _ = _pve_node_exec(pve_mgr, task.target_node, test_cmd2, timeout=30)
            test_result2 = str(out_t2 or '').strip()
            task.log(f"  Cookie-only test: {test_result2}")
            fsize_m2 = re.search(r'FSIZE=(\d+)', test_result2)
            test_bytes = int(fsize_m2.group(1)) if fsize_m2 and rc_t2 == 0 else 0

        # If still 0, verbose diagnostic
        if test_bytes == 0:
            task.log(f"  0 bytes - running verbose curl diagnostic...")
            diag_cmd = (
                f"curl -vsk{pin} -b {cookie_jar} {curl_login} -r 0-1023 "
                f"'{url}' 2>&1 | head -40"
            )
            rc_d, out_d, _ = _pve_node_exec(pve_mgr, task.target_node, diag_cmd, timeout=15)
            diag = str(out_d or '').strip()
            task.log(f"  Verbose: {diag[:600]}")
            if pin and 'pinned public key' in diag.lower():
                task.log(f"  The node reached a TLS peer for {esxi_host} that does not show the key PegaProx "
                         f"verified: curl sent it nothing")
    
    downloaded = 0
    dl_success = False

    # Live progress monitoring (#132) - polls vol_path size every 5s
    dk = f'disk{disk_index}'
    _stop_mon = threading.Event()
    _mon_t = threading.Thread(target=_monitor_disk_write, daemon=True,
        args=(pve_mgr, task.target_node, vol_path, flat_size, task, dk, _stop_mon))
    _mon_t.start()

    # NS May 2026 (#222): HTTPS /folder endpoint on ESXi 7/8 with iSCSI VMFS
    # consistently throttles bulk downloads to ~3 MB/s in our lab — at that
    # rate a 150 GB disk would take 14h. SSH dd pipe is 30x faster on the same
    # link, so it goes first whenever the HTTPS test read the file.
    # MK Nov 2026 - that choice was meant to hang on the source running, read through a
    # manager reference no caller ever set: the source always counted as off. What the pipe
    # reads is a frozen base under a snapshot, a clone or a stopped VM's disk, readable over
    # SSH; a running VM without a snapshot holds its disk locked. When the pipe cannot read
    # the file, the HTTPS download that just read it comes next; it used to be skipped and
    # the copy ended in "ALL methods failed".
    # MK Nov 2026 - the SSH pipe logged in through sshpass only. On a node without it (and
    # without a repository to fetch it from) the pipe failed and the copy never came back to
    # the HTTPS download that had just worked. Such a node gets a key on ESXi for the copy, as
    # the Live Mirror does; without that too, the copy stays on HTTPS.
    ssh_key = None
    over_ssh = False
    if test_bytes > 0:
        rc_sp, _o, _e = _pve_node_exec(pve_mgr, task.target_node,
            "command -v sshpass >/dev/null 2>&1", timeout=15)
        if rc_sp != 0:
            ssh_key = _setup_temp_ssh_key(pve_mgr, task.target_node, esxi_host, esxi_user, esxi_pass)
        if rc_sp == 0 or ssh_key:
            task.log(f"  HTTPS test OK - copying over the SSH dd pipe (faster)"
                     f"{', logged in with a temporary key (no sshpass on the node)' if ssh_key else ''}.")
            over_ssh = True  # METHOD 2
        else:
            task.log("  HTTPS test OK; the node has no sshpass and no key could be put on ESXi, "
                     "so the copy stays on HTTPS")

    def _https_full():
        nonlocal downloaded
        task.log(f"  HTTPS test OK ({test_bytes}B) - full download {flat_size_gb:.1f} GB...")
        dd_log = f"/tmp/v2p-{task.id}-dl-{disk_index}.log"

        dl_cmd = (
            f"curl -sk{pin} -b {cookie_jar} {curl_login} "
            f"--connect-timeout 30 --max-time 86400 "
            f"'{url}' 2>/dev/null "
            f"| dd of='{vol_path}' bs=4M status=progress 2>{dd_log}; "
            f"echo RC=${{PIPESTATUS[0]}}/${{PIPESTATUS[1]}}; "
            f"cat {dd_log}; rm -f {dd_log}"
        )
        # MK May 2026 (#438 follow-up): capture stderr too - when this
        # path fails silently (HTTPS auth, network drop, curl killed),
        # the previous `_` discard left the operator with no diagnostic.
        rc_dl, out_dl, err_dl = _pve_node_exec(pve_mgr, task.target_node, dl_cmd, timeout=86400)
        dl_out = str(out_dl or '').strip()
        task.log(f"  HTTPS: {_dd_tail(dl_out)}")

        # MK 2026-06-11 (#538 oetti77): dd can print several "N bytes copied"
        # lines (SIGUSR1 progress / final summary), so take the LAST match -
        # re.search() grabbed the FIRST progress block and undercounted a
        # finished transfer, which tripped a false "incomplete" and made the
        # cleanup delete a fully-written volume.
        _bytes_all = re.findall(r'(\d+) bytes', dl_out)
        if _bytes_all:
            downloaded = int(_bytes_all[-1])
        if _copy_complete(task, 'HTTPS', dl_out, downloaded, flat_size):
            task.log(f"  HTTPS OK: {downloaded/(1024**3):.2f} GB")
            return True
        # Surface stderr tail when the dl is short - saves a re-bundle round
        err_tail = (err_dl or '').strip()
        if err_tail:
            for line in err_tail.splitlines()[-6:]:
                task.log(f"    HTTPS stderr: {line[:200]}")
        return False

    try:
        # ================================================================
        # METHOD 1: HTTPS full download (if test download got data)
        # ================================================================
        if test_bytes > 0 and not over_ssh:
            dl_success = _https_full()
        elif not over_ssh and pin is not None:
            # MK Nov 2026 - only when the test really got nothing: the switch to the dd pipe
            # above said "HTTPS test OK", and this line after it read as its contradiction
            task.log(f"  HTTPS test 0 bytes - skipping HTTPS full download")

        # ================================================================
        # METHOD 2: SSH dd pipe (direct, no FUSE, no HTTP)
        # ================================================================
        if not dl_success:
            task.log(f"  SSH dd pipe ({flat_size_gb:.1f} GB)...")
            if not ssh_key:
                if not _ensure_node_packages(pve_mgr, task, 'sshpass', timeout=60)[0]:
                    ssh_key = _setup_temp_ssh_key(pve_mgr, task.target_node, esxi_host, esxi_user, esxi_pass)

            dd_log2 = f"/tmp/v2p-{task.id}-sshdd-{disk_index}.log"
            # sshpass reads the password from its 0600 file: SSHPASS=<pw> in the command
            # was on the node shell's command line for the whole copy
            pass_file = None if ssh_key else _node_secret_file(pve_mgr, task, f"ssh-{disk_index}", esxi_pass)
            q_pass = shlex.quote(pass_file or '')
            # ESXi's shell parses the remote command once more: quoted for both
            remote = f"dd if={shlex.quote(esxi_flat_path)} bs=4M"
            login = (f"ssh -i {shlex.quote(ssh_key)} -o IdentitiesOnly=yes -o BatchMode=yes "
                     f"-o PubkeyAcceptedAlgorithms=+ssh-rsa,ssh-ed25519 " if ssh_key else
                     f"sshpass -f {q_pass} ssh ")

            ssh_cmd = (
                f"{login}-o StrictHostKeyChecking={_node_hkc()} "
                f"-o ConnectTimeout=15 "
                f"-o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 "
                f"-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group14-sha256 "
                f"{esxi_user}@{esxi_host} "
                f"{shlex.quote(remote)} 2>/dev/null "
                f"| dd of='{vol_path}' bs=4M status=progress 2>{dd_log2}; "
                f"echo PIPE=${{PIPESTATUS[0]}}/${{PIPESTATUS[1]}}; "
                f"rm -f {q_pass}; cat {dd_log2}; rm -f {dd_log2}"
            )
            # MK May 2026 (#438 follow-up): capture stderr — sshpass + ssh
            # failure modes (auth denied, host key mismatch, missing binary)
            # land on stderr, not stdout. The previous `_` discard meant the
            # task log showed only "SSH: " with empty tail and no actionable
            # diagnostic.
            rc_s, out_s, err_s = (_pve_node_exec(pve_mgr, task.target_node, ssh_cmd, timeout=86400)
                                  if pass_file or ssh_key
                                  else (1, '', 'the password file could not be written on the node'))
            _drop_node_secret(pve_mgr, task, pass_file)
            ssh_out = str(out_s or '').strip()
            task.log(f"  SSH: {_dd_tail(ssh_out)}")

            _bytes_all2 = re.findall(r'(\d+) bytes', ssh_out)  # #538: last line, not first
            # this attempt's own count, never what an earlier method got
            downloaded = int(_bytes_all2[-1]) if _bytes_all2 else 0
            if _copy_complete(task, 'SSH', ssh_out, downloaded, flat_size):
                dl_success = True
                task.log(f"  SSH OK: {downloaded/(1024**3):.2f} GB")
            else:
                task.log(f"  SSH: only {downloaded/(1024**3):.2f} GB (VMDK locked?)")
                err_tail = (err_s or '').strip()
                if err_tail:
                    for line in err_tail.splitlines()[-6:]:
                        task.log(f"    SSH stderr: {line[:200]}")
                if over_ssh:  # HTTPS was skipped for the pipe, it has not been tried yet
                    task.log("  The SSH pipe could not read the whole file (a running VM without a "
                             "snapshot holds it locked); trying the HTTPS download that read it")
                    dl_success = _https_full()

        # ================================================================
        # METHOD 3: SSHFS dd (FUSE mount)
        # ================================================================
        if not dl_success:
            sshfs_src = f"/tmp/v2p-{task.id}/{vm_dir}/{flat_file}"
            task.log(f"  SSHFS dd from {sshfs_src}...")
            rc_chk, out_chk, _ = _pve_node_exec(pve_mgr, task.target_node,
                f"ls -la {shlex.quote(sshfs_src)} 2>&1", timeout=10)
            if rc_chk == 0:
                dd_log3 = f"/tmp/v2p-{task.id}-dd3-{disk_index}.log"
                # MK May 2026 (#438 follow-up): capture stderr for the dd-via-SSHFS
                # path too — same anti-pattern as METHOD 1 + 2 above.
                rc_dd, out_dd, err_dd = _pve_node_exec(pve_mgr, task.target_node,
                    f"dd if={shlex.quote(sshfs_src)} of='{vol_path}' bs=4M status=progress 2>{dd_log3}; echo RC=$?/0; "
                    f"cat {dd_log3}; rm -f {dd_log3}", timeout=86400)
                dd_out = str(out_dd or '').strip()
                task.log(f"  SSHFS: {_dd_tail(dd_out)}")
                _bytes_all3 = re.findall(r'(\d+) bytes', dd_out)  # #538: last, not first
                downloaded = int(_bytes_all3[-1]) if _bytes_all3 else 0
                if _copy_complete(task, 'SSHFS', dd_out, downloaded, flat_size):
                    dl_success = True
                else:
                    err_tail = (err_dd or '').strip()
                    if err_tail:
                        for line in err_tail.splitlines()[-6:]:
                            task.log(f"    SSHFS stderr: {line[:200]}")
            else:
                task.log(f"  SSHFS not accessible: {str(out_chk or '')[:100]}")
    finally:
        _stop_mon.set()
        _mon_t.join(timeout=3)
        # Cleanup
        _drop_node_secret(pve_mgr, task, auth_file)
        _pve_node_exec(pve_mgr, task.target_node, f"rm -f {cookie_jar}", timeout=5)
        if ssh_key:
            _cleanup_temp_ssh_key(pve_mgr, task.target_node, ssh_key, esxi_host, esxi_user)

    if not dl_success:
        task.log(f"  ALL methods failed ({downloaded} of {flat_size} bytes)")
        task.log(f"  Hint: VMDK locked by running VM. The ESXi HTTPS /folder endpoint should")
        task.log(f"  serve files even while locked - check verbose curl output above for details.")
        _pve_node_exec(pve_mgr, task.target_node, f"pvesm free '{vol_id}' 2>/dev/null", timeout=30)
        return None, None

    # what this copy read, for verify=full and the post-copy fixes
    if not isinstance(getattr(task, '_copy_sources', None), dict):
        task._copy_sources = {}
    task._copy_sources[disk_index] = (esxi_flat_path, flat_size)
    task.record_disk_volume(disk_index, vol_id)
    return vol_id, vol_path


# the replay compares block by block, so the ESXi side, the node side and checksums taken
# ahead of the switchover all have to use the same block size and loop
DELTA_BLOCK_SIZE = 256 * 1024 * 1024


def _block_md5_script(path, num_blocks):
    """Shell loop printing the md5 of every DELTA_BLOCK_SIZE block of `path`, one per line.
    Plain dd + md5sum, so the same loop runs on the ESXi BusyBox and on the node."""
    return (
        f"i=0; while [ $i -lt {num_blocks} ]; do "
        f"dd if={shlex.quote(path)} bs={DELTA_BLOCK_SIZE} skip=$i count=1 2>/dev/null | md5sum | cut -d' ' -f1; "
        f"i=$((i+1)); done"
    )


def _checksum_timeout(size_bytes):
    # a fixed 600s ran out above ~100 GB and every replay fell back to a full copy.
    # Assume 50 MiB/s, never less than the old 600s
    return min(86400, max(600, int(size_bytes or 0) // (50 * 1024 * 1024)))


def _pve_block_checksums(pve_mgr, node, vol_path, size_bytes):
    """Block md5s of a target volume in the form _delta_sync_blocks takes, or None."""
    num_blocks = (size_bytes + DELTA_BLOCK_SIZE - 1) // DELTA_BLOCK_SIZE
    rc, out, _ = _pve_node_exec(pve_mgr, node, _block_md5_script(vol_path, num_blocks),
                                timeout=_checksum_timeout(size_bytes))
    if rc != 0 or not out:
        return None
    return [s.strip() for s in str(out).strip().split('\n') if s.strip()]


def _pve_block_checksums_at(pve_mgr, node, vol_path, blocks, size_bytes):
    """md5 of the listed blocks of a target volume, in the order given, or None.

    A partial last block is hashed over the bytes ESXi hashed and no further: the volume
    can be larger than the disk (LVM rounds up to its extent size)."""
    bs = DELTA_BLOCK_SIZE
    q = shlex.quote(vol_path)
    full = [i for i in blocks if (i + 1) * bs <= size_bytes]
    tail = [i for i in blocks if (i + 1) * bs > size_bytes]
    parts = []
    if full:
        parts.append(f"for i in {' '.join(str(i) for i in full)}; do "
                     f"dd if={q} bs={bs} skip=$i count=1 iflag=fullblock 2>/dev/null "
                     f"| md5sum | cut -d' ' -f1; done")
    for i in tail:
        parts.append(f"dd if={q} bs={bs} skip={i} count=1 iflag=fullblock 2>/dev/null "
                     f"| head -c {max(0, size_bytes - i * bs)} | md5sum | cut -d' ' -f1")
    if not parts:
        return []
    rc, out, _ = _pve_node_exec(pve_mgr, node, '; '.join(parts),
                                timeout=_checksum_timeout(len(blocks) * bs))
    sums = [s.strip() for s in str(out or '').strip().split('\n') if s.strip()]
    if rc != 0 or len(sums) != len(full) + len(tail):
        return None
    by_block = dict(zip(full + tail, sums))
    return [by_block[i] for i in blocks]


def _full_check_timeout(size_bytes):
    # both sides read the whole disk once; a slow 20 MiB/s, never under 10 min, never over a week
    return min(7 * 86400, max(600, int(size_bytes or 0) // (20 * 1024 ** 2) + 300))


def _volume_format(vol_id):
    """How Proxmox reads a volume: a file volume names its format in the extension, a
    block volume is raw (the copy allocates raw)."""
    name = str(vol_id or '').rsplit(':', 1)[-1]
    for fmt in ('qcow2', 'vmdk'):
        if name.endswith('.' + fmt):
            return fmt
    return 'raw'


def _target_block_sums_script(vol_path, fmt, size_bytes, stop_file=None):
    """Node script printing the md5 of every DELTA_BLOCK_SIZE block of the first size_bytes
    bytes the guest will see, one per line, then VERIFY_DONE.

    A raw volume, file or block device, is read as it is. A qcow2 or vmdk file is attached
    read-only through qemu-nbd, so the sums are of the guest's bytes and not of the
    container. The last block stops at size_bytes: an LV is rounded up to its extent size and
    what lies past the disk is not part of it. Once stop_file exists the script removes it
    and ends with STOPPED before its next block (the ESXi side failed, nobody waits for it)."""
    if fmt not in ('raw', 'qcow2', 'vmdk'):
        raise ValueError(f'unknown volume format {fmt!r}')
    size = int(size_bytes)
    n = (size + DELTA_BLOCK_SIZE - 1) // DELTA_BLOCK_SIZE
    return (
        "#!/bin/bash\n"
        "set -o pipefail\n"
        f"VOL={shlex.quote(str(vol_path))}\n"
        f"FMT={fmt}\n"
        f"SIZE={size}\n"
        f"BS={DELTA_BLOCK_SIZE}\n"
        f"N={n}\n"
        + (f"STOP={shlex.quote(str(stop_file))}\n" if stop_file else "STOP=\n") +
        "SRC=\"$VOL\"; NBD=\"\"\n"
        "cleanup() { [ -n \"$NBD\" ] && qemu-nbd --disconnect \"$NBD\" >/dev/null 2>&1; true; }\n"
        "trap cleanup EXIT\n"
        "if [ \"$FMT\" != raw ]; then\n"
        "  [ -f \"$VOL\" ] || { echo NOT_A_FILE; exit 3; }\n"
        "  command -v qemu-nbd >/dev/null 2>&1 || { echo NO_QEMU_NBD; exit 3; }\n"
        "  modprobe nbd max_part=0 >/dev/null 2>&1 || true\n"
        "  for n in $(seq 0 15); do\n"
        "    [ -b \"/dev/nbd$n\" ] || continue\n"
        "    [ \"$(cat /sys/block/nbd$n/size 2>/dev/null)\" = 0 ] || continue\n"
        "    if timeout 60 qemu-nbd --read-only --format=\"$FMT\" --connect=\"/dev/nbd$n\" \"$VOL\" >/dev/null 2>&1; then\n"
        "      NBD=\"/dev/nbd$n\"; break\n"
        "    fi\n"
        "  done\n"
        "  [ -n \"$NBD\" ] || { echo NBD_CONNECT_FAILED; exit 3; }\n"
        "  for t in 1 2 3 4 5 6 7 8 9 10; do\n"
        "    [ \"$(blockdev --getsize64 \"$NBD\" 2>/dev/null || echo 0)\" -gt 0 ] && break; sleep 1\n"
        "  done\n"
        "  SRC=\"$NBD\"\n"
        "fi\n"
        "if [ -b \"$SRC\" ]; then HAVE=$(blockdev --getsize64 \"$SRC\" 2>/dev/null)\n"
        "elif [ -f \"$SRC\" ]; then HAVE=$(stat -c %s \"$SRC\" 2>/dev/null)\n"
        "else echo NOT_READABLE; exit 3; fi\n"
        "[ -n \"$HAVE\" ] && [ \"$HAVE\" -ge \"$SIZE\" ] || { echo \"SHORT ${HAVE:-unknown}\"; exit 4; }\n"
        "i=0\n"
        "while [ $i -lt $N ]; do\n"
        "  if [ -n \"$STOP\" ] && [ -e \"$STOP\" ]; then rm -f \"$STOP\"; echo STOPPED; exit 6; fi\n"
        "  REM=$((SIZE - i * BS)); [ $REM -gt $BS ] && REM=$BS\n"
        "  dd if=\"$SRC\" bs=$BS skip=$i count=$REM iflag=fullblock,count_bytes 2>/dev/null "
        "| md5sum | cut -d' ' -f1 || exit 5\n"
        "  i=$((i + 1))\n"
        "done\n"
        "echo VERIFY_DONE\n"
    )


def _esxi_block_sums_command(path, n, stop_file):
    """The ESXi side of a full check: the size of the source file, then the md5 of each
    block. It ends before its next block once stop_file exists (the node side failed and
    nobody waits for the rest), and once the channel it prints to is gone."""
    q, qs = shlex.quote(path), shlex.quote(stop_file)
    return (f"stat -c '%s' {q} 2>/dev/null || exit 2; i=0; while [ $i -lt {n} ]; do "
            f"if [ -e {qs} ]; then rm -f {qs}; exit 9; fi; "
            f"dd if={q} bs={DELTA_BLOCK_SIZE} skip=$i count=1 2>/dev/null | md5sum | cut -d' ' -f1 || exit 1; "
            f"i=$((i+1)); done")


# how long a full check waits for the other side to stop once one side failed
_FULL_CHECK_STOP_GRACE = 120


def _full_check_disk(pve_mgr, task, esxi_host, esxi_user, esxi_pass, i, vol_id, vol_path):
    """Compare every byte of disk i on Proxmox with the ESXi file its copy was read from.

    Both sides hash the same 256 MiB blocks at the same time, the ESXi side over SSH, the
    node side through _target_block_sums_script. Returns (True, block sums) or (False, why);
    anything that cannot be read counts as a failure.

    MK Oct 2026 - the first side that fails ends the check: the other one is told to stop
    and is waited for only as long as it takes to get there. It used to hash on to the end
    of the disk, and an offline source could not be started again while ESXi still read
    its disk."""
    import secrets
    from pegaprox.core import ha
    src = (getattr(task, '_copy_sources', None) or {}).get(i)
    if not src:
        return False, 'there is no record of the file the copy was read from'
    esxi_path, size = src
    size = int(size or 0)
    if size <= 0:
        return False, f'the source size of {esxi_path} is unknown'
    n = (size + DELTA_BLOCK_SIZE - 1) // DELTA_BLOCK_SIZE
    fmt = _volume_format(vol_id)
    limit = _full_check_timeout(size)
    task.log(f"  Disk {i}: comparing {size / 1024 ** 3:.2f} GiB ({n} blocks) of {vol_id} ({fmt}) "
             f"with {os.path.basename(esxi_path)} on ESXi")
    tag = secrets.token_hex(8)
    stops = {'esxi': f"/tmp/pegaprox-fc-{tag}.stop", 'node': f"/run/pegaprox-fc-{tag}.stop"}
    script = _write_node_script(pve_mgr, task.target_node,
                                _target_block_sums_script(vol_path, fmt, size, stop_file=stops['node']),
                                f"fullcheck-{task.id[:8]}-d{i}", timeout=15)
    if not script:
        return False, 'the check script could not be written on the node'

    got = {}
    cond = threading.Condition()

    def _done(side, res):
        with cond:
            got[side] = res
            cond.notify_all()

    def _esxi_side():
        try:
            # a stat and md5 over the source file, a read. This thread carries no job mark,
            # so in an automatic group it says so
            with ha.reading():
                res = _ssh_exec(esxi_host, esxi_user, esxi_pass,
                                _esxi_block_sums_command(esxi_path, n, stops['esxi']), timeout=limit)
        except Exception as e:
            res = (1, '', str(e))
        _done('esxi', res)

    def _node_side():
        try:
            res = _pve_node_exec(pve_mgr, task.target_node, f"bash {script} 2>&1", timeout=limit)
        except Exception as e:
            res = (1, '', str(e))
        _done('node', res)

    def _node_answer(res):
        rc_n, out_n, _ = res
        lines = [l.strip() for l in str(out_n or '').splitlines() if l.strip()]
        if rc_n != 0 or not lines or lines[-1] != 'VERIFY_DONE':
            return None, f"Proxmox side could not be read (rc={rc_n}): {' '.join(lines[-2:])[:200]}"
        return lines[:-1], None

    def _esxi_answer(res):
        rc_e, out_e, err_e = res
        lines = [l.strip() for l in str(out_e or '').splitlines() if l.strip()]
        if rc_e != 0 or not lines or not lines[0].isdigit():
            return None, f"ESXi side could not be read (rc={rc_e}): {str(err_e or '').strip()[:200]}"
        return lines, None

    answer = {'node': _node_answer, 'esxi': _esxi_answer}

    def _wait(until, budget):
        # counts the waits that ran out: a jump of the wall clock neither cuts this short
        # nor stretches it
        waited = 0
        with cond:
            while not until() and waited < budget:
                if not cond.wait(5):
                    waited += 5

    def _failed():
        for side in ('node', 'esxi'):
            if side in got and answer[side](got[side])[1]:
                return side
        return None

    t0 = time.time()
    # the node side carries this job's mark: in an automatic group it asks as the job does
    threading.Thread(target=_esxi_side, daemon=True).start()
    threading.Thread(target=ha.carry(_node_side), daemon=True).start()
    try:
        _wait(lambda: _failed() or len(got) == 2, limit + 60)
        with cond:
            failed, have = _failed(), dict(got)
        if failed or len(have) < 2:
            # stop what still runs and give it the time to get to its next block
            told = [s for s in ('esxi', 'node') if s not in have]
            for side in told:
                try:
                    if side == 'esxi':
                        _ssh_exec(esxi_host, esxi_user, esxi_pass, f"touch {shlex.quote(stops['esxi'])}", timeout=30)
                    else:
                        _pve_node_exec(pve_mgr, task.target_node, f"touch {shlex.quote(stops['node'])}", timeout=15)
                except Exception as e:
                    task.log(f"  Disk {i}: the {side} side could not be told to stop: {e}")
            _wait(lambda: len(got) == 2, _FULL_CHECK_STOP_GRACE)
            with cond:
                have = dict(got)
            for side in [s for s in ('esxi', 'node') if s not in have]:
                task.log(f"  Disk {i}: the {side} side did not stop within {_FULL_CHECK_STOP_GRACE}s, "
                         f"it ends at its next block")
            # a side that ended before it saw its stop file leaves the file behind
            if 'esxi' in told and 'esxi' in have and have['esxi'][0] != 9:
                try:
                    _ssh_exec(esxi_host, esxi_user, esxi_pass, f"rm -f {shlex.quote(stops['esxi'])}", timeout=30)
                except Exception:
                    pass
            if 'node' in told and 'node' in have and have['node'][0] != 6:
                _pve_node_exec(pve_mgr, task.target_node, f"rm -f {shlex.quote(stops['node'])}", timeout=10)
            if failed:
                return False, answer[failed](have[failed])[1]
            return False, f"the {' and the '.join(told)} side did not finish within {limit + 60}s"
    finally:
        _pve_node_exec(pve_mgr, task.target_node, f"rm -f {script}", timeout=10)

    node_sums, _ = _node_answer(have['node'])
    esxi_lines, _ = _esxi_answer(have['esxi'])
    if int(esxi_lines[0]) != size:
        return False, f"the source is {esxi_lines[0]} bytes now, the copy read {size}"
    esxi_sums = esxi_lines[1:]
    if len(node_sums) != n or len(esxi_sums) != n:
        return False, f"expected {n} block sums, got {len(node_sums)} from Proxmox and {len(esxi_sums)} from ESXi"
    bad = [b for b in range(n) if node_sums[b] != esxi_sums[b]]
    if bad:
        return False, (f"{len(bad)} of {n} blocks differ from the source, the first at byte "
                       f"{bad[0] * DELTA_BLOCK_SIZE}")
    task.log(f"  Disk {i}: all {n} blocks match the source ({time.time() - t0:.0f}s)")
    return True, node_sums


def _full_check(pve_mgr, task, esxi_host, esxi_user, esxi_pass, vols, what):
    """verify=full over {disk index: (vol_id, vol_path)}: (ok, why, {index: block sums}).
    Stops at the first disk that does not match."""
    task.log(f"=== FULL CHECK ({what}): every copied disk against its source ===")
    sums = {}
    for i in sorted(vols):
        vol_id, vol_path = vols[i]
        ok, res = _full_check_disk(pve_mgr, task, esxi_host, esxi_user, esxi_pass, i, vol_id, vol_path)
        if not ok:
            task.log(f"  Disk {i}: FULL CHECK FAILED - {res}")
            return False, f"Full check failed on disk {i}: {res}", sums
        sums[i] = res
    task.log(f"=== FULL CHECK PASSED: {len(sums)} disk(s) match their source ===")
    return True, '', sums


def _delta_sync_blocks(pve_mgr, task, esxi_host, esxi_user, esxi_pass,
                        esxi_flat_path, vol_path, flat_size, disk_index,
                        pve_checksums=None, key_path=None):
    """Block-level delta sync: only transfer changed blocks.
    
    Compares checksums of fixed-size blocks between ESXi source and Proxmox LV.
    Only re-downloads blocks that differ. VM must be stopped (no VMDK lock).
    
    If pve_checksums is provided, skips Proxmox checksum computation (pre-computed).
    Returns True on success, False on failure.

    MK Dec 2026 - key_path: the temporary key a Live Mirror run has on ESXi; the blocks then go
    with it, no sshpass (a node the run may not install it on copied with the key and failed
    here on the first block that differed) and no password file.
    """
    BLOCK_SIZE = DELTA_BLOCK_SIZE  # 256 MB blocks (fewer checksums = faster downtime)
    num_blocks = (flat_size + BLOCK_SIZE - 1) // BLOCK_SIZE
    bs_mb = BLOCK_SIZE // (1024 * 1024)
    
    task.log(f"  Delta sync: {num_blocks} blocks of {bs_mb}MB each")
    
    # 1. Generate checksums on ESXi (one SSH call, BusyBox-compatible)
    task.log(f"  Computing checksums on ESXi ({num_blocks} blocks)...")
    rc_e, out_e, _ = _ssh_exec(esxi_host, esxi_user, esxi_pass,
        _block_md5_script(esxi_flat_path, num_blocks), timeout=_checksum_timeout(flat_size))
    
    if rc_e != 0 or not out_e:
        task.log(f"  ESXi checksum failed: rc={rc_e}")
        return False
    
    esxi_sums = [s.strip() for s in out_e.strip().split('\n') if s.strip()]
    task.log(f"  ESXi: got {len(esxi_sums)} checksums")
    
    if len(esxi_sums) < num_blocks:
        task.log(f"  WARNING: Expected {num_blocks} checksums, got {len(esxi_sums)}")
        # Pad with empty to force re-download of remaining blocks
        while len(esxi_sums) < num_blocks:
            esxi_sums.append('MISSING')
    
    # 2. Generate checksums on Proxmox LV (use pre-computed if available)
    if pve_checksums and len(pve_checksums) >= num_blocks:
        pve_sums = pve_checksums[:num_blocks]
        task.log(f"  Proxmox: using {len(pve_sums)} pre-computed checksums (no downtime cost)")
    else:
        task.log(f"  Computing checksums on Proxmox...")
        rc_p, out_p, _ = _pve_node_exec(pve_mgr, task.target_node,
            _block_md5_script(vol_path, num_blocks), timeout=_checksum_timeout(flat_size))
        
        if rc_p != 0 or not out_p:
            task.log(f"  Proxmox checksum failed: rc={rc_p}")
            return False
        
        pve_sums = [s.strip() for s in out_p.strip().split('\n') if s.strip()]
        task.log(f"  Proxmox: got {len(pve_sums)} checksums")
    
    while len(pve_sums) < num_blocks:
        pve_sums.append('ZERO')
    
    # 3. Find differing blocks
    diff_blocks = []
    for i in range(num_blocks):
        if i >= len(esxi_sums) or i >= len(pve_sums) or esxi_sums[i] != pve_sums[i]:
            diff_blocks.append(i)
    
    diff_size_mb = len(diff_blocks) * bs_mb
    pct = (len(diff_blocks) / num_blocks * 100) if num_blocks > 0 else 0
    task.log(f"  Delta: {len(diff_blocks)}/{num_blocks} blocks differ ({diff_size_mb} MB, {pct:.1f}%)")
    
    if not diff_blocks:
        task.log(f"  No changes detected - disk is identical")
        return True
    
    # 4. Transfer only changed blocks via SSH dd
    # Password file on the node, in /run and 0600 from the first byte. It goes there over
    # stdin: an echo of it, base64 or not, was on the command line of the write.
    pass_file = None if key_path else _node_secret_file(pve_mgr, task, f"delta-{disk_index}", esxi_pass)
    if not key_path and not pass_file:
        task.log("  The password file for the block copy could not be written on the node")
        return False
    
    # Build a script that transfers all differing blocks
    # MK Oct 2026 (#1124) - a pipe read returns at most 64 KiB and count=1 took that as the
    # whole block, so only the head of each block landed. fullblock reads until the block is
    # complete, pipefail makes a failed ssh count instead of an empty write that exits 0.
    xfer_lines = ['#!/bin/bash', 'set -o pipefail', 'ERRORS=0']
    _hk = _node_hkc()
    q_flat = shlex.quote(esxi_flat_path)
    login = (f"ssh -i {shlex.quote(key_path)} -o BatchMode=yes" if key_path
             else f"sshpass -f {shlex.quote(pass_file)} ssh")
    for i in diff_blocks:
        # ESXi's shell parses the remote command once more: quoted for both
        remote = f"dd if={q_flat} bs={BLOCK_SIZE} skip={i} count=1 2>/dev/null"
        xfer_lines.append(
            f"{login} -o StrictHostKeyChecking={_hk} "
            f"-o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 "
            f"-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group14-sha256 "
            f"{esxi_user}@{esxi_host} "
            f"{shlex.quote(remote)} "
            f"| dd of={shlex.quote(vol_path)} bs={BLOCK_SIZE} seek={i} count=1 conv=notrunc iflag=fullblock 2>/dev/null "
            f"|| ERRORS=$((ERRORS+1))"
        )
    if pass_file:
        xfer_lines.append(f'rm -f {shlex.quote(pass_file)}')
    xfer_lines.append('echo "DELTA_DONE errors=$ERRORS"')
    xfer_lines.append('exit $ERRORS')
    
    xfer_script = '\n'.join(xfer_lines) + '\n'
    script_file = _write_node_script(pve_mgr, task.target_node, xfer_script,
                                     f"delta-{task.id}-{disk_index}", timeout=10)

    task.log(f"  Transferring {len(diff_blocks)} changed blocks ({diff_size_mb} MB)...")
    rc_x, out_x = 1, 'the delta script could not be written on the node'
    if script_file:
        rc_x, out_x, _ = _pve_node_exec(pve_mgr, task.target_node,
            f"bash {script_file} 2>&1", timeout=86400)

    result = str(out_x or '').strip()
    task.log(f"  Delta result: rc={rc_x}, {result[-200:]}")

    # Cleanup
    if script_file:
        _pve_node_exec(pve_mgr, task.target_node, f"rm -f {script_file}", timeout=5)
    if pass_file:
        _drop_node_secret(pve_mgr, task, pass_file)

    if not (rc_x == 0 or 'DELTA_DONE errors=0' in result):
        return False
    # every command in the pipe can exit 0 and a block still arrive short. Read the changed
    # blocks back and hold them against ESXi; a mismatch sends the caller to the full copy.
    got = _pve_block_checksums_at(pve_mgr, task.target_node, vol_path, diff_blocks, flat_size)
    if got is None:
        task.log("  Read-back check failed: the copied blocks could not be checksummed on the node")
        return False
    bad = [i for i, s in zip(diff_blocks, got) if s != esxi_sums[i]]
    if bad:
        task.log(f"  Read-back check: {len(bad)} of {len(diff_blocks)} copied blocks do not match ESXi "
                 f"(first: block {bad[0]})")
        return False
    task.log(f"  Read-back check: all {len(diff_blocks)} copied blocks match ESXi")
    return True


def _cleanup_sshfs(pve_mgr, node, mnt_path):
    """Unmount SSHFS and clean up mount point."""
    _pve_node_exec(pve_mgr, node,
        f"fusermount -u {mnt_path} 2>/dev/null; rmdir {mnt_path} 2>/dev/null", timeout=15)


def _attach_imported_disk(pve_mgr, task, disk_index, disk_bus, importdisk_output):
    """Parse qm importdisk output and attach the disk to the VM.
    
    qm importdisk outputs: Successfully imported disk as 'unused0:local-lvm:vm-100-disk-0'
    We extract storage:volume and attach it with qm set.
    """
    import re
    disk_ref = None
    
    # Parse: Successfully imported disk as 'unused0:local-lvm:vm-100-disk-0'
    # We need the part after 'unusedN:' -> 'local-lvm:vm-100-disk-0'
    match = re.search(r"unused\d+:(\S+)", importdisk_output)
    if match:
        disk_ref = match.group(1).strip("'\"")
    
    # Fallback: look for storage:vm-NNN-disk-N pattern directly
    if not disk_ref:
        match2 = re.search(re.escape(task.target_storage) + r':vm-\d+-disk-\d+', importdisk_output)
        if match2:
            disk_ref = match2.group(0)
    
    if disk_ref:
        attach_cmd = f"qm set {task.proxmox_vmid} --{disk_bus}{disk_index} {disk_ref} 2>&1"
        rc, out, err = _pve_node_exec(pve_mgr, task.target_node, attach_cmd, timeout=30)
        if rc == 0:
            task.log(f"Disk {disk_index} attached as {disk_bus}{disk_index} ({disk_ref})")
        else:
            task.log(f"WARNING: attach failed: {out} {err}")
    else:
        task.log(f"WARNING: Could not parse disk ref from importdisk output: {importdisk_output[-200:]}")

