# -*- coding: utf-8 -*-
"""
Incus VM moves across hypervisors - Layer 5
A cold move of a VM from Proxmox VE to Incus and back, the directions pve_to_incus and
incus_to_pve of the Cross-Hypervisor Migration (core/xhm.py runs them as its tasks).

MK Dec 2026 - Incus support, phase 4a (#542). Functions, no state of their own:

  plan_pve_to_incus, plan_incus_to_pve
                 what the dialog shows before anything is written: the disk, the
                 firmware, the NICs, the targets (projects, members, pools and networks of
                 an Incus target; nodes, storages and bridges of a Proxmox VE one) and
                 warnings. Refused in the plan: a running guest, a disk that is not raw
                 (qcow2, vmdk and RBD, with the advice to move it first), a guest with more
                 than its root disk (the list of the others, code XHM_DISKS_REFUSED)
  run_pve_to_incus(task)
                 the root disk read raw with dd on the PVE node, once the import asks for
                 its first byte, and handed to IncusManager.xhm_import as a VmDisk of its
                 exact size (blockdev or stat on the node). Seabios becomes security.csm=true
                 with security.secureboot=false, OVMF becomes UEFI with secure boot only for
                 pre-enrolled keys; Incus puts the root on virtio-scsi. A cluster member left
                 open is picked here (the pool's most room): an import lands on the member
                 that gets the upload, Incus does not pick
  run_incus_to_pve(task)
                 IncusManager.xhm_export of the VM, its disk written with dd onto a raw
                 volume of the PVE node and attached as scsi0 (virtio-scsi-single) of a new
                 vmid; the temporary backup is deleted once the disk is read, and on every
                 other exit. With remove_source a VM with backups is refused before anything
                 is read (Incus deletes them with the guest), and they are read again before
                 the delete

Every NIC needs a network in the task's network map (the source network or bridge, else the
NIC index), else the run refuses before anything is read or written. A MAC is kept only when
the source goes, else the guest gets a new one. The source goes last: only once the target
was read back (running when asked) and checked by its identity, and the source by its own
(the Incus uuid, the smbios1, vmgenid and meta of PVE). A run that fails or is cancelled takes
back what it made: the partial volume, the new guest, the temporary backup, the scratch
directory of a spool. Commands on a node are constants with quoted values only.
"""

import logging
import re
import shlex
import time

from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_tarball as tb
from pegaprox.core import xhm
from pegaprox.core.incus_backups import xhm_max_bytes
from pegaprox.core.incus_client import valid_member, valid_network_name
from pegaprox.core.incus_transfer import VmDisk
from pegaprox.globals import cluster_managers
from pegaprox.utils.ssh import ssh_blocked_for

logger = logging.getLogger(__name__)

CHUNK = 4 << 20
NODE_WAIT = 30                  # a short command on a node
DD_TIMEOUT = 7200               # a read or a write of the disk stream that stalls this long ends it
RUN_WAIT = 60                   # a started target is seen running within this
OP_WAIT = 300                   # an Incus start, stop or delete, a PVE task
POLL = 1.0
NICS_MAX = 32

SOURCE_RUNNING = 'XHM_SOURCE_RUNNING'
DISKS_REFUSED = 'XHM_DISKS_REFUSED'
DISK_FORMAT = 'XHM_DISK_FORMAT'
NO_DISK = 'XHM_NO_DISK'
ARCH_REFUSED = 'XHM_ARCH_REFUSED'
UNREAD = 'INCUS_UNREAD'

_DISK_RE = re.compile(r'^(scsi|virtio|sata|ide)(\d+)$')
_NET_RE = re.compile(r'^net(\d+)$')
_UNUSED_RE = re.compile(r'^unused\d+$')
_PASSTHROUGH_RE = re.compile(r'^(hostpci|usb)\d+$')
_BRIDGE_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_.-]{0,14}\Z')
_MAC_RE = re.compile(r'^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\Z')
_KEYS_RE = re.compile(r'(?:^|,)pre-enrolled-keys=([01])(?:,|$)')
_NIC_MODELS = ('virtio', 'e1000', 'e1000e', 'vmxnet3', 'rtl8139', 'ne2k_pci', 'pcnet', 'i82551', 'i82557b',
               'i82559er')
_BUS_ORDER = {'scsi': 0, 'virtio': 1, 'sata': 2, 'ide': 3}
_WINDOWS = ('win', 'w2k', 'wxp', 'wvista')
_LVM = ('lvm', 'lvmthin')
# what a NIC of Incus names with network=; a bridge of Incus has its dnsmasq, and two NICs on
# one such bridge do not start (lab: DNS name conflict)
_NIC_NETWORKS = ('bridge', 'macvlan', 'sriov', 'ovn', 'physical')


def _refusal(text, status=400, code=None, **more):
    out = {'success': False, 'error': text, 'http_status': status}
    if code:
        out['code'] = code
    out.update(more)
    return out


def _fail(task, text):
    task.set_phase('failed', text)


def _pair(source_cluster_id, target_cluster_id, src_kind, tgt_kind):
    """(source manager, target manager, None) of a leg, or (None, None, refusal)."""
    words = {'proxmox': 'a Proxmox VE cluster', 'incus': 'an Incus cluster'}
    src, tgt = cluster_managers.get(source_cluster_id), cluster_managers.get(target_cluster_id)
    if src is None or getattr(src, 'cluster_type', 'proxmox') != src_kind:
        return None, None, _refusal(f'The source must be {words[src_kind]}')
    if tgt is None or getattr(tgt, 'cluster_type', 'proxmox') != tgt_kind:
        return None, None, _refusal(f'The target must be {words[tgt_kind]}')
    for side, mgr in (('source', src), ('target', tgt)):
        if not getattr(mgr, 'is_connected', False):
            return None, None, _refusal(f'The {side} cluster is not connected', 503)
    return src, tgt, None


def _caller_refusal(caller, mgr):
    """None when `caller` may move a guest to or from the Incus cluster `mgr`: an admin's
    Caller made for it. None at all is a 403 (fail closed)."""
    why = pol.caller_refusal(caller, mgr.id)
    if why:
        return why.result()
    if not caller.is_admin:
        return pol.Refusal("Only an admin moves a guest to or from Incus", pol.ADMIN_ONLY).result()
    return None


def _unread(value):
    return bool(getattr(value, 'unavailable', False))


def _windows(ostype):
    return str(ostype or '').startswith(_WINDOWS)


# -- the Proxmox VE side --------------------------------------------------------------------

def _api(mgr, path):
    return f"https://{mgr.host}:{mgr.api_port}/api2/json{path}"


def _pve_raw(mgr, node, vmid):
    """(raw config, None) of a PVE VM as it is now, or (None, why not)."""
    try:
        r = mgr.get_vm_config(node, int(vmid), 'qemu')
    except Exception as e:
        return None, f'{type(e).__name__}: {str(e)[:200]}'
    if not isinstance(r, dict) or not r.get('success'):
        return None, str((r or {}).get('error') or 'its config could not be read')[:300]
    cfg = r.get('config') if isinstance(r.get('config'), dict) else {}
    raw = cfg.get('raw', cfg)
    return (raw, None) if isinstance(raw, dict) else (None, 'its config could not be read')


def _pve_status(mgr, node, vmid):
    """'running', 'stopped', ... of a PVE VM, None when it was not read (or is gone)."""
    try:
        r = mgr._api_get(_api(mgr, f'/nodes/{node}/qemu/{int(vmid)}/status/current'))
        if r.status_code == 200:
            return str((r.json().get('data') or {}).get('status') or '') or None
    except Exception:
        pass
    return None


def _pve_exists(mgr, node, vmid):
    """True when node has VM vmid, False when PVE says it has none, None when not read."""
    try:
        r = mgr._api_get(_api(mgr, f'/nodes/{node}/qemu/{int(vmid)}/config'))
    except Exception:
        return None
    if r.status_code == 200:
        return True
    return False if 'does not exist' in xhm._pve_said(r) else None


def pve_disks(raw):
    """(disks, cd drives) of a PVE config: disks [{key, volume, size, bus, index}] in the
    order scsi, virtio, sata, ide; the keys of the CD drives (a cloud-init drive is one)."""
    disks, cds = [], []
    for key, val in raw.items():
        m = _DISK_RE.match(key)
        if not m or not isinstance(val, str):
            continue
        first = val.split(',')[0].strip()
        if 'media=cdrom' in val or first == 'none':
            cds.append(key)
            continue
        size = 0
        for part in val.split(',')[1:]:
            if part.strip().startswith('size='):
                size = xhm._parse_pve_size(part.strip()[5:])
        disks.append({'key': key, 'volume': first, 'size': size, 'bus': m.group(1), 'index': int(m.group(2))})
    disks.sort(key=lambda d: (_BUS_ORDER[d['bus']], d['index']))
    return disks, sorted(cds)


def pve_nics(raw):
    """The NICs of a PVE config: [{id, index, model, mac, bridge, tag}] by index."""
    out = []
    for key, val in raw.items():
        m = _NET_RE.match(key)
        if not m or not isinstance(val, str):
            continue
        nic = {'id': key, 'index': int(m.group(1)), 'model': '', 'mac': '', 'bridge': '', 'tag': ''}
        for part in val.split(','):
            k, sep, v = part.strip().partition('=')
            if not sep:
                continue
            if k in _NIC_MODELS and not nic['model']:
                nic['model'], nic['mac'] = k, v.strip() if _MAC_RE.match(v.strip()) else ''
            elif k in ('bridge', 'tag'):
                nic[k] = v.strip()
        out.append(nic)
    return sorted(out, key=lambda n: n['index'])


def pve_firmware(raw):
    """{'csm', 'secureboot'} of the Incus VM for a PVE VM (D7): seabios boots there with
    security.csm and without secure boot, OVMF as UEFI, with secure boot where the EFI disk
    has the keys pre-enrolled."""
    if str(raw.get('bios') or 'seabios') != 'ovmf':
        return {'csm': True, 'secureboot': False}
    keys = _KEYS_RE.search(str(raw.get('efidisk0') or ''))
    return {'csm': False, 'secureboot': bool(keys and keys.group(1) == '1')}


def incus_firmware(spec):
    """{'bios', 'keys'} of the PVE VM for an Incus VM (D7): security.csm is seabios, else
    OVMF with an EFI disk whose keys are pre-enrolled where secure boot was on."""
    if spec.get('csm'):
        return {'bios': 'seabios', 'keys': None}
    return {'bios': 'ovmf', 'keys': '1' if spec.get('secureboot') else '0'}


def _pve_storages(mgr, node):
    """{storage: type} of a node, None when not read."""
    try:
        rows = mgr.get_storage_list(node, strict=True)
    except Exception:
        rows = None
    if rows is None or _unread(rows) or not isinstance(rows, list):
        return None
    return {r.get('storage'): r.get('type') for r in rows if isinstance(r, dict)}


def _pve_guest(raw, storages):
    """What a move to Incus takes of the PVE VM `raw`: name, cpus, memory, the root disk,
    the NICs, the firmware, warnings; or a refusal (D9 root disk only, D4 raw only)."""
    disks, cds = pve_disks(raw)
    if not disks:
        return _refusal('The VM has no disk to move', 400, NO_DISK)
    if len(disks) > 1:
        names = [f"{d['key']} ({d['volume']})" for d in disks[1:]]
        return _refusal(f"Only the root disk moves to Incus in this release, and the VM has more: "
                        f"{', '.join(names)}. Detach or move those first", 400, DISKS_REFUSED,
                        disks=[d['key'] for d in disks[1:]])
    root = disks[0]
    bad = xhm._pve_raw_refusal([{'key': root['key'], 'volume': root['volume'],
                                 'format': xhm._pve_image_format(root['volume']),
                                 'rbd': storages.get(root['volume'].split(':', 1)[0]) == 'rbd'}], 'Incus')
    if bad:
        return _refusal(bad, 400, DISK_FORMAT)
    ostype = str(raw.get('ostype') or 'l26')
    firmware = pve_firmware(raw)
    nics = pve_nics(raw)
    warnings = []
    if _windows(ostype):
        warnings.append('A Windows guest: Incus has no IDE or SATA bus, the disk is on virtio-scsi and the NICs '
                        'are virtio-net; it boots only with the virtio drivers installed')
    if root['bus'] != 'scsi':
        warnings.append(f"The disk is {root['key']} on Proxmox VE and on virtio-scsi on Incus: a boot loader or "
                        f"fstab that names it by device (/dev/vda, /dev/sda) may not find it, a UUID or label does")
    if not firmware['csm']:
        warnings.append('The EFI variables stay behind: the guest boots from the fallback path '
                        '/EFI/BOOT/BOOTX64.EFI, or is given its boot entry again')
    if raw.get('tpmstate0'):
        warnings.append('The TPM state stays behind: a disk encrypted against it does not unlock on Incus')
    if cds:
        warnings.append(f"The CD drives are not moved ({', '.join(cds)})")
    for key in sorted(k for k in raw if _UNUSED_RE.match(k) or _PASSTHROUGH_RE.match(k)):
        warnings.append(f'{key} is not moved' + (', and goes with the source when it is removed'
                                                 if key.startswith('unused') else ''))
    if raw.get('parent'):
        warnings.append('Snapshots are not moved, and go with the source when it is removed')
    for nic in nics:
        if nic['model'] != 'virtio':
            warnings.append(f"{nic['id']} is {nic['model'] or 'a NIC of no known model'} on Proxmox VE and "
                            f"virtio-net on Incus")
        if nic['tag']:
            warnings.append(f"{nic['id']} has VLAN tag {nic['tag']}, which is not carried over: map it to a "
                            f"network that is that VLAN")
    if len(nics) > NICS_MAX:
        return _refusal(f'The VM has {len(nics)} NICs, a move takes {NICS_MAX}')
    if nics:
        warnings.append('The MAC addresses are kept only when the source is removed, else the NICs get new ones')
    try:
        cores, sockets = int(raw.get('cores') or 1), int(raw.get('sockets') or 1)
        memory = int(raw.get('memory') or 512)
    except (TypeError, ValueError):
        return _refusal('The CPU or memory of the VM could not be read')
    return {'name': str(raw.get('name') or ''), 'cpus': max(1, cores * sockets), 'memory_mib': memory,
            'ostype': ostype, 'is_windows': _windows(ostype), 'bios': str(raw.get('bios') or 'seabios'),
            'firmware': firmware, 'root': root, 'cds': cds, 'nics': nics, 'warnings': warnings,
            'arch': {'aarch64': 'aarch64'}.get(str(raw.get('arch') or ''), 'x86_64'),
            'description': str(raw.get('description') or '')}


def _pve_bridges(mgr, node):
    """The bridges of a PVE node, None when not read."""
    try:
        r = mgr._api_get(_api(mgr, f'/nodes/{node}/network'))
        if r.status_code == 200:
            return [i['iface'] for i in r.json().get('data') or [] if i.get('type') in ('bridge', 'OVSBridge')
                    and i.get('active') and isinstance(i.get('iface'), str)]
    except Exception:
        pass
    return None


def _pve_login_ssh(mgr, node):
    """A connected SSH client to node of the PVE cluster `mgr` (xhm._connect_ssh, its pin and
    its lease), or raises."""
    host = xhm._resolve_pve_node_ip(mgr, node)
    if not host:
        raise RuntimeError(f'the address of node {node} could not be found')
    user, password, key, port = xhm._pve_login(mgr, host, node)
    return xhm._connect_ssh(host, user, password, key_path=key, port=port, cluster_id=getattr(mgr, 'id', None))


def _exec(ssh, cmd, timeout):
    """The one command of a move that streams: (stdin, stdout, stderr) of cmd on the node."""
    return ssh.exec_command(cmd, timeout=timeout)


def _said(stream, limit=300):
    try:
        return stream.read().decode('utf-8', errors='replace').strip()[:limit]
    except Exception:
        return ''


def _node_size(mgr, node, path):
    """The exact size in bytes of the disk at path on the node (blockdev for a device, stat
    for a file), or (None, why)."""
    cmd = (f'blockdev --getsize64 {shlex.quote(path)}' if path.startswith('/dev/')
           else f'stat -L -c %s {shlex.quote(path)}')
    try:
        rc, out, err = xhm._pve_node_exec(mgr, node, cmd, timeout=NODE_WAIT)
    except Exception as e:
        return None, f'{type(e).__name__}: {str(e)[:200]}'
    text = (out or '').strip()
    if rc != 0 or not text.isdigit() or int(text) <= 0:
        return None, (str(err or '').strip() or text or f'exit {rc}')[:200]
    return int(text), ''


class _NodeDisk:
    """The raw disk at `path` of a PVE node as the import reads it: dd over SSH, started at
    the first read, so nothing runs on the node while the target still refuses (a name in
    use, no room). why says what the node or the session said once a read came short."""

    def __init__(self, mgr, node, path, size):
        self.mgr, self.node, self.path, self.size = mgr, node, path, size
        self.got, self.why, self.started = 0, '', False
        self._ssh = self._out = self._err = None

    def read(self, n=-1):
        if not self.started:
            self.started = True
            try:
                self._ssh = _pve_login_ssh(self.mgr, self.node)
                _in, self._out, self._err = _exec(self._ssh, f"dd {shlex.quote('if=' + self.path)} bs=4M status=none",
                                                  DD_TIMEOUT)
            except Exception as e:
                self.why = f'the disk could not be read on node {self.node}: {type(e).__name__}: {str(e)[:200]}'
                raise
        if self._out is None:
            return b''
        try:
            piece = self._out.read(CHUNK if n is None or n < 0 else min(n, CHUNK))
        except Exception as e:
            self.why = f'the read of the disk on node {self.node} broke: {type(e).__name__}: {str(e)[:200]}'
            raise
        self.got += len(piece)
        if not piece and self.got < self.size:
            said = _said(self._err) if self._err is not None else ''
            self.why = f'dd on node {self.node} ended after {self.got} of {self.size} bytes' + (
                f': {said}' if said else '')
        if self.got >= self.size:
            self.close()
        return piece

    def close(self):
        ssh, self._ssh, self._out, self._err = self._ssh, None, None, None
        if ssh is not None:
            try:
                ssh.close()
            except Exception:
                pass


def _names_volume(raw, vol_id):
    """Whether a PVE config names vol_id anywhere (a disk, an unusedN, ...); a value that only
    looks like it counts too, so a doubt keeps the volume."""
    return any(vol_id in str(v) for k, v in raw.items() if k != 'digest')


def _volume_absent(said, vol_id):
    """Whether what pvesm said names vol_id as not there (not its storage, nor the node)."""
    low = said.lower()
    return 'no such volume' in low or f"volume '{vol_id.lower()}' does not exist" in low


def _vm_marker(task):
    return f'(migration {task.id})'


def _pve_take_back(mgr, task, node, vmid, vol_id=''):
    """Delete the PVE VM a failed or cancelled move made (vmid None: it has none), and its
    volume: '' once both are gone (read back), else what stayed. MK Dec 2026 - only the VM
    whose description names this move (_vm_marker): the VM ID was free when the move began
    and is held by nothing during the copy, so a VM made meanwhile may have it."""
    # kept: the config of a VM that stays at vmid, False for one that stays unread, None for none
    left, kept = [], None
    if vmid:
        url = _api(mgr, f'/nodes/{node}/qemu/{int(vmid)}')
        raw, _why = _pve_raw(mgr, node, vmid)
        if raw is None and _pve_exists(mgr, node, vmid) is not False:
            kept = False
            left.append(f'VM {vmid} (it could not be read: if this move made it, delete it there)')
        elif raw is not None and _vm_marker(task) not in str(raw.get('description') or ''):
            kept = raw
            logger.warning(f'[XHM:{task.id}] VM {vmid} on {node} is no VM of this move: left as it is')
        elif raw is not None:
            try:
                if _pve_status(mgr, node, vmid) == 'running':
                    _pve_task(mgr, node, mgr._api_post(url + '/status/stop', data={}))
                _pve_task(mgr, node, mgr._api_delete(url, params={'purge': 1, 'destroy-unreferenced-disks': 1}))
            except Exception as e:
                logger.warning(f'[XHM:{task.id}] the delete of VM {vmid} on {node}: {type(e).__name__}: {e}')
            if _pve_exists(mgr, node, vmid) is not False:
                raw, _why = _pve_raw(mgr, node, vmid)
                kept = raw if raw is not None else False
                left.append(f'VM {vmid}')
    if vol_id and kept is not None and (kept is False or _names_volume(kept, vol_id)):
        # MK Dec 2026 - a VM that stays at that ID, the move's or another (a rescan adds the volume as
        # unusedN, someone attached it), may have it as a disk: freed only when its config is read
        # and names it nowhere
        left.append(f"the volume {vol_id}, which stays with VM {vmid} (it may be a disk of it): look at both "
                    f"before you remove them")
    elif vol_id:
        try:
            rc, out, err = xhm._pve_node_exec(mgr, node, f'pvesm path {shlex.quote(vol_id)}', timeout=NODE_WAIT)
            said = str(err or '').strip()
            if rc != 0 and not _volume_absent(said, vol_id):
                # MK Dec 2026 - a lookup that failed is no volume that is gone
                left.append(f"the volume {vol_id} (pvesm path: {said[:160] or f'exit {rc}'}): remove it with "
                            f"'pvesm free {vol_id}'")
            elif rc == 0 and out.strip():
                ssh = _pve_login_ssh(mgr, node)
                try:
                    why = xhm._free_partial(ssh, vol_id)
                finally:
                    ssh.close()
                if why:
                    left.append(f"the volume {vol_id} ({why}): remove it with 'pvesm free {vol_id}'")
        except Exception as e:
            left.append(f"the volume {vol_id} ({type(e).__name__}): remove it with 'pvesm free {vol_id}'")
    if left:
        logger.warning(f"[XHM:{task.id}] left on {node}: {'; '.join(left)}")
    return '; '.join(left)


def _pve_task(mgr, node, resp, timeout=None):
    """Wait for the task a PVE call answered with: True once it ended well (or there was none
    to wait for), False otherwise."""
    if resp is None or resp.status_code not in (200, 201):
        return False
    try:
        upid = (resp.json() or {}).get('data')
    except (ValueError, AttributeError):
        upid = None
    if isinstance(upid, str) and upid.startswith('UPID:'):
        return bool(mgr._wait_for_task(node, upid, timeout=OP_WAIT if timeout is None else timeout))
    return True


def _copied_as(raw):
    """What tells the PVE source was not changed since its copy: the keys of its identity
    (xhm._pve_guest_identity) and its disks with their volumes, the unused ones too. MK Dec
    2026 - a disk attached during the copy went with the destroy of the source, and the
    copy has the root disk only."""
    disks, _cds = pve_disks(raw or {})
    unused = sorted((k, str(v)) for k, v in (raw or {}).items() if re.match(r'^unused\d+$', str(k)))
    return dict(xhm._pve_guest_identity(raw), disks=[(d['key'], d['volume']) for d in disks] + unused)


def _destroy_pve_source(task, src, identity):
    """Destroy the stopped PVE source once its identity is still the one copied: True when it
    is gone (read back), else False, the log says why it stays."""
    node, vmid = task.source_node, int(task.source_vmid)
    raw, _why = _pve_raw(src, node, vmid)
    if raw is None or _copied_as(raw) != identity:
        task.log(f'Source VM {vmid} is no longer the guest that was copied - left in place, remove it by hand if '
                 f'needed')
        return False
    if _pve_status(src, node, vmid) != 'stopped':
        task.log(f'Source VM {vmid} is not stopped any more - left in place, remove it by hand if needed')
        return False
    said, wait = '', 0
    try:
        resp = src._api_delete(_api(src, f'/nodes/{node}/qemu/{vmid}'),
                               params={'purge': 1, 'destroy-unreferenced-disks': 1})
        if not _pve_task(src, node, resp):
            said = xhm._pve_said(resp) or f'HTTP {resp.status_code}'
    except Exception as e:
        # no answer: the delete may be under way, never sent again
        said, wait = f'{type(e).__name__}: {str(e)[:200]}', OP_WAIT
    end = time.monotonic() + wait
    while _pve_exists(src, node, vmid) is not False:
        if time.monotonic() >= end:
            task.log(f"Source VM {vmid} stays on Proxmox VE ({said or 'it is still there'}): remove it there by hand")
            return False
        time.sleep(POLL)
    task.log('Source VM destroyed on Proxmox VE')
    return True


# -- the Incus side -------------------------------------------------------------------------

def incus_targets(mgr):
    """The targets of an Incus cluster for the dialog: [{cluster_id, cluster_name, type,
    projects, members [{name, status}], pools [{name, member, driver, avail, total,
    shared}], networks [{name, type}]}], or a refusal while its lists were not read."""
    members = mgr.get_nodes()
    pools = mgr.get_cluster_storages()
    if _unread(members) or _unread(pools):
        why = getattr(members, 'text', '') or getattr(pools, 'text', '') or 'not read yet'
        return _refusal(f'The members and pools of the target were not read: {why}', 503, UNREAD)
    networks = [{'name': n['name'], 'type': n['type']} for n in mgr.get_networks()
                if n.get('managed') and n.get('type') in _NIC_NETWORKS]
    return [{
        'cluster_id': mgr.id, 'cluster_name': getattr(mgr.config, 'name', '') or mgr.id, 'type': 'incus',
        'projects': list(mgr.get_projects()),
        'members': [{'name': r.get('node'), 'status': r.get('status')} for r in members],
        'pools': [{'name': r.get('storage'), 'member': r.get('node'), 'driver': r.get('type'),
                   'avail': r.get('avail'), 'total': r.get('total'), 'shared': bool(r.get('shared'))}
                  for r in pools if r.get('active') == 1],
        'networks': networks,
    }]


def _incus_wait(mgr, upid, member, timeout=None):
    """'OK' or the error of an Incus operation once it ended, None when it did not within
    timeout (OP_WAIT)."""
    if not upid:
        return 'OK'
    node = member if valid_member(member) else 'none'
    end = time.monotonic() + (OP_WAIT if timeout is None else timeout)
    while True:
        row = mgr.get_task_status(node, upid)
        if row is not None and row.get('status') == 'stopped':
            return row.get('exitstatus') or 'OK'
        if time.monotonic() >= end:
            return None
        time.sleep(POLL)


def _incus_guest(mgr, vmid, uuid):
    """The spec of the Incus VM vmid when it is still the guest of that uuid; None when it is
    gone, False when vmid holds another guest now or it was not read."""
    spec = mgr.xhm_guest_spec(int(vmid), 'qemu')
    if _unread(spec):
        return None if getattr(spec, 'status', 0) == 404 else False
    return spec if spec.get('uuid') == uuid else False


def _incus_runs(mgr, vmid, uuid, wait=None):
    """True once the Incus VM of that uuid reports running, False after wait seconds
    (RUN_WAIT)."""
    end = time.monotonic() + (RUN_WAIT if wait is None else wait)
    while True:
        spec = _incus_guest(mgr, vmid, uuid)
        if spec and spec.get('status') == 'running':
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(POLL)


def _incus_delete(mgr, vmid, uuid, caller, stop=False):
    """Delete the Incus VM vmid of that uuid: None once it is gone (read back), else what
    stays. stop: one that runs is stopped first (a guest the move made), else it stays."""
    spec = _incus_guest(mgr, vmid, uuid)
    if spec is None:
        return None
    if spec is False:
        return f'VM {vmid} is another guest now or could not be read'
    if spec.get('status') != 'stopped':
        if not stop:
            return f"VM {vmid} is {spec.get('status')}"
        r = mgr.vm_action(None, int(vmid), 'qemu', 'stop', force=True)
        if r.get('success'):
            _incus_wait(mgr, r.get('data'), spec.get('member'))
    r = mgr.delete_vm(None, int(vmid), 'qemu', caller=caller)
    wait = 0
    if r.get('success'):
        end = _incus_wait(mgr, r.get('task'), spec.get('member'))
        said = '' if end == 'OK' else str(end or 'the delete did not end in time')[:200]
    else:
        said = str(r.get('error') or 'the delete was refused')[:200]
        # no answer: the delete may be under way, the guest is read back until it went
        wait = OP_WAIT if r.get('http_status') in (502, 503, 504) else 0
    end = time.monotonic() + wait
    while _incus_guest(mgr, vmid, uuid) is not None:
        if time.monotonic() >= end:
            return said or 'it is still there'
        time.sleep(POLL)
    return None


def _pick_member(mgr, pool):
    """The member an import goes to when the task named none: the online member with the
    most room on pool (a pool all share: the first online one), None when no member takes
    it. Incus does not pick: an import lands on the member that gets the upload."""
    members = mgr.get_nodes()
    if _unread(members):
        return None
    online = sorted(r['node'] for r in members if r.get('status') == 'online' and valid_member(r.get('node')))
    rows = mgr.get_cluster_storages()
    rows = [] if _unread(rows) else [r for r in rows if r.get('storage') == pool and r.get('active') == 1]
    if any(r.get('shared') for r in rows):
        return online[0] if online else None
    room = sorted(((r.get('avail') or 0), r['node']) for r in rows if r.get('node') in online)
    return room[-1][1] if room else None


# -- PVE to Incus ---------------------------------------------------------------------------

def plan_pve_to_incus(source_cluster_id, source_node, source_vmid, target_cluster_id, *, vm_type='qemu',
                      caller=None, target_caller=None):
    """The plan of a PVE VM toward an Incus cluster (module docstring)."""
    src, tgt, bad = _pair(source_cluster_id, target_cluster_id, 'proxmox', 'incus')
    if bad:
        return bad
    bad = _caller_refusal(target_caller, tgt)
    if bad:
        return bad
    if vm_type != 'qemu':
        return _refusal('This plan is of a VM: a container moves with vm_type lxc')
    raw, why = _pve_raw(src, source_node, source_vmid)
    if raw is None:
        return _refusal(f'VM {source_vmid} on {source_node} could not be read: {why}', 404)
    if _pve_status(src, source_node, source_vmid) != 'stopped':
        return _refusal('VM must be stopped before cross-hypervisor migration', 409, SOURCE_RUNNING)
    storages = _pve_storages(src, source_node)
    if storages is None:
        return _refusal(f'The storages of node {source_node} could not be read to check the disk format', 502)
    guest = _pve_guest(raw, storages)
    if guest.get('success') is False:
        return guest
    targets = incus_targets(tgt)
    if isinstance(targets, dict):
        return targets
    arches = ((getattr(tgt, 'server', None) or {}).get('environment') or {}).get('architectures')
    if isinstance(arches, list) and arches and guest['arch'] not in arches:
        return _refusal(f"The VM is {guest['arch']}, the Incus cluster runs {', '.join(map(str, arches))}", 400,
                        ARCH_REFUSED)
    root = guest['root']
    return {
        'source': {'name': guest['name'], 'vcpus': guest['cpus'], 'memory_mb': guest['memory_mib'],
                   'memory': guest['memory_mib'] << 20,
                   'disks': [{'key': root['key'], 'volume': root['volume'], 'size': root['size'],
                              'size_gb': round(root['size'] / (1 << 30), 1), 'bus': root['bus']}],
                   'networks': [{'id': n['id'], 'model': n['model'], 'mac': n['mac'], 'bridge': n['bridge'],
                                 'target_model': 'virtio', 'target_device': f"eth{n['index']}"}
                                for n in guest['nics']],
                   'ostype': guest['ostype'], 'bios': guest['bios'], 'is_windows': guest['is_windows'],
                   'arch': guest['arch']},
        'firmware': {'security.csm': guest['firmware']['csm'], 'security.secureboot': guest['firmware']['secureboot'],
                     'bus': 'virtio-scsi'},
        'targets': targets,
        'warnings': guest['warnings'],
        'max_bytes': xhm_max_bytes(),
        'estimated_seconds': max(30, int(root['size'] / (100 << 20))),
        'direction': 'pve_to_incus', 'vm_type': 'qemu',
    }


def _incus_name(task, pve_name):
    """The name of the new Incus guest: the task's, else the PVE name as a host name."""
    if task.vm_name:
        return task.vm_name
    name = re.sub(r'-{2,}', '-', re.sub(r'[^A-Za-z0-9-]', '-', pve_name or '')).strip('-')[:63].strip('-')
    if not name or name.isdigit():
        name = f'vm-{task.source_vmid}'
    if not name[0].isalpha():
        name = f'vm-{name}'[:63].strip('-')
    if name != pve_name:
        task.log(f"VM name '{pve_name}' is '{name}' on Incus (it takes host names only)")
    return name


def _map_to_incus(task, nics, networks):
    """[(nic, network)] of the PVE NICs by the task's network map, or the refusal text."""
    out, missing, unknown = [], [], []
    for nic in nics:
        net = task.network_map.get(nic['bridge']) or task.network_map.get(str(nic['index']))
        if not net:
            missing.append(f"{nic['id']} (bridge {nic['bridge'] or '?'})")
        elif not valid_network_name(net) or net not in networks:
            unknown.append(f"{nic['id']} to {str(net)[:64]}")
        else:
            out.append((nic, net))
    if missing:
        return f"No Incus network is mapped for {', '.join(missing)}: map every NIC"
    if unknown:
        return f"The target has no such managed network: {', '.join(unknown)}"
    seen = {}
    for nic, net in out:
        if networks.get(net) == 'bridge' and net in seen:
            return (f"{seen[net]} and {nic['id']} both map to {net}: Incus starts no guest with two NICs on one "
                    f"bridge network of its own")
        seen[net] = nic['id']
    return out


def run_pve_to_incus(task):
    """The run of pve_to_incus (module docstring). Ends completed or failed, whatever happens."""
    try:
        _pve_to_incus(task)
    except Exception as e:
        logger.exception(f'[XHM:{task.id}] pve_to_incus failed')
        if task.status == 'running':
            _fail(task, f'The move failed: {type(e).__name__}: {str(e)[:300]}')
    finally:
        if task.status == 'running':
            _fail(task, 'The move stopped before it ended')
        why = tb.drop_scratch(task.scratch)
        if why:
            logger.warning(f'[XHM:{task.id}] {why}')


def _pve_to_incus(task):
    src, tgt, bad = _pair(task.source_cluster, task.target_cluster, 'proxmox', 'incus')
    if bad:
        return _fail(task, bad['error'])
    bad = _caller_refusal(task.target_caller, tgt)
    if bad:
        return _fail(task, bad['error'])
    if ssh_blocked_for(src) == 'SSH_DISABLED':
        return _fail(task, xhm._SSH_OFF.format(which='source'))
    node, vmid = task.source_node, int(task.source_vmid)

    # === PLANNING ===
    task.set_phase('planning')
    task.progress = 2
    raw, why = _pve_raw(src, node, vmid)
    if raw is None:
        return _fail(task, f'VM {vmid} on {node} could not be read: {why}')
    if _pve_status(src, node, vmid) != 'stopped':
        return _fail(task, 'VM must be stopped before cross-hypervisor migration')
    identity = _copied_as(raw)
    storages = _pve_storages(src, node)
    if storages is None:
        return _fail(task, f'The storages of node {node} could not be read to check the disk format')
    guest = _pve_guest(raw, storages)
    if guest.get('success') is False:
        return _fail(task, guest['error'])
    # pools and networks are read in one step: an unread list is none of them known
    if _unread(tgt.get_cluster_storages()):
        return _fail(task, 'The pools and networks of the target were not read yet')
    networks = {n['name']: n['type'] for n in tgt.get_networks() if n.get('managed') and n.get('type') in _NIC_NETWORKS}
    mapped = _map_to_incus(task, guest['nics'], networks)
    if isinstance(mapped, str):
        return _fail(task, mapped)
    name = _incus_name(task, guest['name'])
    task.vm_name = name
    root = guest['root']
    task.log(f"Source VM: {guest['name']} (VMID {vmid}), disk {root['key']} {root['volume']}")

    # the format again on what pvesm names now: the plan was read earlier
    rc, out, err = xhm._pve_node_exec(src, node, f"pvesm path {shlex.quote(root['volume'])}", timeout=NODE_WAIT)
    path = (out or '').strip()
    if rc != 0 or not path or '\n' in path:
        return _fail(task, f"pvesm path of {root['volume']} failed: {str(err or '').strip()[:200] or f'exit {rc}'}")
    bad = xhm._pve_raw_refusal([{'key': root['key'], 'volume': root['volume'], 'format': xhm._pve_image_format(path),
                                 'rbd': path.startswith(('rbd:', '/dev/rbd'))}], 'Incus')
    if bad:
        return _fail(task, bad)
    if storages.get(root['volume'].split(':', 1)[0]) in _LVM:
        # an LV of a stopped guest may be inactive, and then has no device to read
        xhm._pve_node_exec(src, node, f'lvchange -ay {shlex.quote(path)}', timeout=NODE_WAIT)
    size, why = _node_size(src, node, path)
    if size is None:
        return _fail(task, f'The size of {path} on node {node} could not be read: {why}')
    if root['size'] and root['size'] != size:
        task.log(f"  {root['key']} is {size} bytes on the node, its config says {root['size']}")
    member = task.target_member
    if not member:
        member = _pick_member(tgt, task.target_storage)
        if member is None:
            return _fail(task, f'No online member of the target has the pool {task.target_storage}')
        task.target_member = task.target_node = member
        task.log(f'Member {member} takes the guest (the most room on {task.target_storage})')
    spec = {'cpus': guest['cpus'], 'memory_mib': guest['memory_mib'], 'arch': guest['arch'],
            'secureboot': guest['firmware']['secureboot'], 'csm': guest['firmware']['csm'],
            'os': 'Windows' if guest['is_windows'] else '', 'description': guest['description'],
            'disks': [{'id': 'root', 'root': True, 'size_bytes': size}],
            'nics': [{'id': f"eth{nic['index']}", 'network': net,
                      **({'hwaddr': nic['mac'].lower()} if task.remove_source and nic['mac'] else {})}
                     for nic, net in mapped]}
    task.progress = 5
    if task.cancel_event.is_set():
        return _fail(task, 'Cancelled')

    # === TRANSFER ===
    task.set_phase('transfer')
    disk = _NodeDisk(src, node, path, size)
    spooled = [False]

    def progress(stage, done, total):
        # a spool reads the disk (counted in bytes of the disk, the spool counts its tar), its
        # upload is a step of its own; a raw upload is the read
        if stage == 'spool':
            spooled[0] = True
            task.update_progress('disk-0', disk.got, size)
        else:
            task.update_progress('upload' if spooled[0] else 'disk-0', done, total)
    try:
        made = tgt.xhm_import(VmDisk(size, disk, scratch=task.scratch), name=name, project=task.target_project,
                              member=member, pool=task.target_storage, vm_type='qemu', spec=spec,
                              caller=task.target_caller, xhm_id=task.id, cancel=task.cancel_event, progress=progress)
    finally:
        disk.close()
    if not made.get('success'):
        said = str(made.get('error') or 'the import failed')
        if disk.why:
            said += f' ({disk.why})'
        if made.get('code') == 'XHM_CANCELLED' or task.cancel_event.is_set():
            return _fail(task, f'Cancelled: {said}')
        return _fail(task, said)
    new_vmid, new_uuid = made['vmid'], made['uuid']
    task.target_vmid = new_vmid
    task.log(f"Imported as {made['project']}/{made['name']} (vmid {new_vmid}) on {made.get('node') or member}")
    task.progress = 80

    # === CREATING ===
    task.set_phase('creating')
    try:
        refused, remove = _incus_landed(task, tgt, made)
    except Exception:
        _incus_take_back(task, tgt, new_vmid, new_uuid)
        raise
    if refused:
        return _fail(task, refused)
    if remove:
        _destroy_pve_source(task, src, identity)
    task.set_phase('completed')
    task.log(f'Migration complete! {guest["name"]} -> Incus {made["project"]}/{name} (vmid {new_vmid})')


def _incus_take_back(task, tgt, vmid, uuid):
    """Delete the Incus guest a move made that does not go on: the text the failure adds."""
    left = _incus_delete(tgt, vmid, uuid, task.target_caller, stop=True)
    if left:
        logger.warning(f'[XHM:{task.id}] the new Incus VM {vmid} stays: {left}')
        return f' - the new VM {vmid} stays on Incus ({left}): delete it there'
    task.target_vmid = None
    return ' - the new VM was deleted again, the source stays'


def _incus_landed(task, tgt, made):
    """Start the new Incus VM when asked and read it back: (None, whether the source may go
    now), or (the text the run fails with, False) once the new guest was taken back."""
    vmid, uuid = made['vmid'], made['uuid']
    started = False
    if task.start_after:
        r = tgt.vm_action(None, int(vmid), 'qemu', 'start')
        if r.get('success'):
            _incus_wait(tgt, r.get('data'), made.get('node'))
        else:
            task.log(f"Start of the new VM: {str(r.get('error') or 'refused')[:200]}")
        # whatever the start answered, the guest says whether it runs
        started = _incus_runs(tgt, vmid, uuid)
        task.log(f'Started VM {vmid} on Incus' if started else f'VM {vmid} does not run on Incus')
    task.progress = 92
    if task.cancel_event.is_set():
        return 'Cancelled' + _incus_take_back(task, tgt, vmid, uuid), False
    if not task.remove_source:
        return None, False
    spec = _incus_guest(tgt, vmid, uuid)
    if not spec or (spec.get('name'), spec.get('project')) != (made['name'], made['project']):
        task.log(f'remove_source is set, but VM {vmid} could not be read back on Incus - the source VM stays')
        return None, False
    if task.start_after and not started:
        task.log(f'remove_source is set, but VM {vmid} does not run on Incus - the source VM stays on Proxmox VE, '
                 f'remove it there once the target runs')
        return None, False
    return None, True


# -- Incus to PVE ---------------------------------------------------------------------------

def _incus_vm(spec):
    """What a move to PVE takes of the Incus VM spec: the root disk, the NICs, firmware,
    warnings; or a refusal (D9 root disk only)."""
    if spec.get('type') != 'qemu':
        return _refusal('This plan is of a VM: a container moves with vm_type lxc')
    if spec.get('arch') not in ('x86_64', ''):
        return _refusal(f"The VM is {spec.get('arch')}: Proxmox VE runs x86_64 guests here", 400, ARCH_REFUSED)
    roots = [d for d in spec.get('disks') or [] if d.get('root')]
    more = [d for d in spec.get('disks') or [] if not d.get('root') and d.get('kind') != 'iso']
    if more:
        return _refusal(f"Only the root disk moves to Proxmox VE in this release, and the VM has more: "
                        f"{', '.join(d['id'] for d in more)}. Detach them first", 400, DISKS_REFUSED,
                        disks=[d['id'] for d in more])
    if len(roots) != 1:
        return _refusal('The VM has no root disk to move', 400, NO_DISK)
    nics = spec.get('nics') or []
    if len(nics) > NICS_MAX:
        return _refusal(f'The VM has {len(nics)} NICs, a move takes {NICS_MAX}')
    windows = 'windows' in str(spec.get('os') or '').lower()
    firmware = incus_firmware(spec)
    warnings = []
    if windows:
        warnings.append('A Windows guest: the disk is on virtio-scsi and the NICs are virtio on Proxmox VE, as on '
                        'Incus')
    if firmware['bios'] == 'ovmf':
        warnings.append('The EFI variables stay behind: the guest boots from the fallback path '
                        '/EFI/BOOT/BOOTX64.EFI, or is given its boot entry again')
    isos = [d['id'] for d in spec.get('disks') or [] if d.get('kind') == 'iso']
    if isos:
        warnings.append(f"The ISO disks are not moved ({', '.join(isos)})")
    warnings.append('Snapshots and backups of the guest are not moved')
    if nics:
        warnings.append('The MAC addresses are kept only when the source is removed, else the NICs get new ones')
    return {'root': roots[0], 'nics': nics, 'firmware': firmware, 'is_windows': windows, 'warnings': warnings,
            'ostype': 'win10' if windows else 'l26'}


def plan_incus_to_pve(source_cluster_id, source_node, source_vmid, target_cluster_id, *, vm_type='qemu',
                      caller=None, target_caller=None):
    """The plan of an Incus VM toward a Proxmox VE cluster (module docstring)."""
    src, tgt, bad = _pair(source_cluster_id, target_cluster_id, 'incus', 'proxmox')
    if bad:
        return bad
    bad = _caller_refusal(caller, src)
    if bad:
        return bad
    if vm_type != 'qemu':
        return _refusal('This plan is of a VM: a container moves with vm_type lxc')
    spec = src.xhm_guest_spec(int(source_vmid), 'qemu')
    if _unread(spec):
        return _refusal(f'VM {source_vmid} could not be read: {getattr(spec, "text", "") or "not read"}',
                        getattr(spec, 'status', 0) or 503, getattr(spec, 'code', None))
    if spec.get('status') != 'stopped':
        return _refusal('VM must be stopped before cross-hypervisor migration', 409, SOURCE_RUNNING)
    vm = _incus_vm(spec)
    if vm.get('success') is False:
        return vm
    # MK Dec 2026 - they go with the source: a move that removes it is refused while there are any (as of a CT)
    backups = _incus_backups(src, int(source_vmid))
    if backups:
        vm['warnings'].append(f"VM {source_vmid} has backups ({', '.join(backups[:20])}): a move that removes the "
                              f"source is refused until they are deleted")
    elif backups is None:
        vm['warnings'].append(f'The backups of VM {source_vmid} were not read: a move that removes the source is '
                              f'refused until they are')
    size = vm['root'].get('size_bytes')
    return {
        'source': {'name': spec['name'], 'project': spec['project'], 'member': spec['member'],
                   'vcpus': spec.get('cpus') or 1, 'memory_mb': spec.get('memory_mib') or 1024,
                   'memory': (spec.get('memory_mib') or 1024) << 20,
                   'disks': [{'id': vm['root']['id'], 'pool': vm['root'].get('pool'), 'size': size,
                              'size_gb': round(size / (1 << 30), 1) if size else None}],
                   'networks': [{'id': n['id'], 'network': n.get('network') or n.get('parent') or '',
                                 'mac': n.get('hwaddr') or '', 'target_model': 'virtio'} for n in vm['nics']],
                   'ostype': vm['ostype'], 'bios': vm['firmware']['bios'], 'secureboot': bool(spec.get('secureboot')),
                   'is_windows': vm['is_windows'], 'backups': backups},
        'firmware': {'bios': vm['firmware']['bios'], 'pre_enrolled_keys': vm['firmware']['keys'],
                     'scsihw': 'virtio-scsi-single'},
        'targets': xhm._get_pve_targets(tgt),
        'warnings': vm['warnings'],
        'max_bytes': xhm_max_bytes(),
        'estimated_seconds': max(30, int((size or 0) / (100 << 20))),
        'direction': 'incus_to_pve', 'vm_type': 'qemu',
    }


def _map_to_pve(task, nics, bridges):
    """[(nic, bridge)] of the Incus NICs by the task's network map (by the NIC's device name,
    else the network it is on or its place: pol.nic_targets), or the refusal text.
    MK Dec 2026 - the device name, as the dialog keys them: a NIC added after the plan is no
    other one's"""
    out, missing, unknown = [], [], []
    keys = [(nic.get('id'), nic.get('network') or nic.get('parent') or '') for nic in nics]
    for nic, (_dev, key), bridge in zip(nics, keys, pol.nic_targets(task.network_map, keys)):
        if not bridge:
            missing.append(f"{nic['id']} ({key or 'no network'})")
        elif not isinstance(bridge, str) or not _BRIDGE_RE.match(bridge) or bridge not in bridges:
            unknown.append(f"{nic['id']} to {str(bridge)[:64]}")
        else:
            out.append((nic, bridge))
    if missing:
        return f"No bridge of the target node is mapped for {', '.join(missing)}: map every NIC"
    if unknown:
        return f"Node {task.target_node} has no such bridge: {', '.join(unknown)}"
    return out


class _QuietTask:
    """The task as xhm._attach_pve_volumes uses it, whose failed phase is only noted in
    said: the run takes back what it made before it ends."""

    def __init__(self, task, said):
        self._task, self.said = task, said
        self.id, self.target_cluster = task.id, task.target_cluster
        self.target_node, self.target_storage = task.target_node, task.target_storage

    def log(self, msg):
        self._task.log(msg)

    def set_phase(self, phase, error=None):
        self.said.append(str(error or phase))


def run_incus_to_pve(task):
    """The run of incus_to_pve (module docstring). Ends completed or failed, whatever happens."""
    try:
        _incus_to_pve(task)
    except Exception as e:
        logger.exception(f'[XHM:{task.id}] incus_to_pve failed')
        if task.status == 'running':
            _fail(task, f'The move failed: {type(e).__name__}: {str(e)[:300]}')
    finally:
        if task.status == 'running':
            _fail(task, 'The move stopped before it ended')


def _incus_to_pve(task):
    src, tgt, bad = _pair(task.source_cluster, task.target_cluster, 'incus', 'proxmox')
    if bad:
        return _fail(task, bad['error'])
    bad = _caller_refusal(task.caller, src)
    if bad:
        return _fail(task, bad['error'])
    if ssh_blocked_for(tgt) == 'SSH_DISABLED':
        return _fail(task, xhm._SSH_OFF.format(which='target'))
    vmid, node = int(task.source_vmid), task.target_node

    # === PLANNING ===
    task.set_phase('planning')
    task.progress = 2
    spec = src.xhm_guest_spec(vmid, 'qemu')
    if _unread(spec):
        return _fail(task, f'VM {vmid} could not be read: {getattr(spec, "text", "") or "not read"}')
    if spec.get('status') != 'stopped':
        return _fail(task, 'VM must be stopped before cross-hypervisor migration')
    vm = _incus_vm(spec)
    if vm.get('success') is False:
        return _fail(task, vm['error'])
    bridges = _pve_bridges(tgt, node)
    if bridges is None:
        return _fail(task, f'The bridges of node {node} could not be read')
    mapped = _map_to_pve(task, vm['nics'], bridges)
    if isinstance(mapped, str):
        return _fail(task, mapped)
    own = f'xhm-{task.id}'
    if task.remove_source:
        left = _incus_backups(src, vmid, own)
        if left is None:
            return _fail(task, f'The backups of VM {vmid} were not read: a move that removes its source needs to '
                               f'know there are none')
        if left:
            return _fail(task, f"VM {vmid} has backups ({', '.join(left[:20])}), which go when the source is removed: "
                               f"delete them first, or move it without removing the source")
    task.vm_name = task.vm_name or spec['name']
    uuid = spec['uuid']
    task.log(f"Source VM: {spec['project']}/{spec['name']} (vmid {vmid}) on {spec['member']}")
    new_vmid = xhm._next_pve_vmid(tgt)
    if not new_vmid:
        return _fail(task, 'Cannot allocate VMID on the target cluster')
    task.target_vmid = new_vmid
    task.log(f'Target VMID: {new_vmid}')
    task.progress = 5
    if task.cancel_event.is_set():
        return _fail(task, 'Cancelled')

    # === CREATING ===
    # MK Jan 2027 - the VM first, then its disk: the VM ID was held by nothing during the copy,
    # and a guest made meanwhile got it with the copied volume listed as its own
    task.set_phase('creating')
    try:
        refused, pve_name = _create_on_pve(task, tgt, spec, vm, mapped, new_vmid)
    except Exception:
        left = _pve_take_back(tgt, task, node, new_vmid)
        task.log('The new VM was deleted again' if not left else f'Left on {node}: {left}')
        raise
    if refused:
        return _fail(task, refused)
    task.progress = 8

    # === TRANSFER ===
    task.set_phase('transfer')
    said = []
    exp = src.xhm_export(vmid, 'qemu', caller=task.caller, name=own, cancel=task.cancel_event)
    if isinstance(exp, dict):
        left = f" ({exp['left']})" if exp.get('left') else ''
        return _fail(task, f"{exp.get('error') or 'The export failed'}{left}" + _shell_back(task, tgt, new_vmid))
    try:
        vol_id = _copy_to_pve(task, tgt, exp, fail=lambda _t, text: said.append(text))
    except Exception:
        left = _pve_take_back(tgt, task, node, new_vmid)
        task.log('The new VM was deleted again' if not left else f'Left on {node}: {left}')
        raise
    finally:
        exp.close()
        if exp.left:
            task.log(exp.left)
    if not vol_id:
        return _fail(task, (said[-1] if said else 'The copy failed') + _shell_back(task, tgt, new_vmid))
    task.progress = 80

    # === ATTACHING ===
    try:
        refused, remove = _land_on_pve(task, tgt, new_vmid, vol_id, pve_name)
    except Exception:
        left = _pve_take_back(tgt, task, node, new_vmid, vol_id)
        task.log('The new VM was deleted again' if not left else f'Left on {node}: {left}')
        raise
    if refused:
        return _fail(task, refused)
    if remove:
        _delete_incus_source(task, src, vmid, uuid, own)
    task.set_phase('completed')
    task.log(f"Migration complete! {spec['project']}/{spec['name']} -> PVE VMID {new_vmid}")


def _incus_backups(mgr, vmid, own=None):
    """The names of the backups of the Incus guest vmid besides the move's own, None when not read."""
    got = mgr.get_backups(None, int(vmid), 'qemu')
    if _unread(got) or not isinstance(got, list):
        return None
    return [str(b.get('name'))[:64] for b in got if isinstance(b, dict) and b.get('name') != own]


def _delete_incus_source(task, src, vmid, uuid, own=None):
    """Delete the stopped Incus source once vmid still holds the guest of that uuid and it
    has no backups besides the move's own (they would go with it, read again now): True when
    it is gone (read back), else False, the log says why it stays."""
    if not _incus_guest(src, vmid, uuid):
        # gone, or the vmid holds another guest now (both read as not found): nothing is deleted
        task.log(f'Source VM {vmid} is no longer the guest that was copied, or could not be read - nothing '
                 f'deleted on Incus')
        return False
    left = _incus_backups(src, vmid, own)
    if left is None or left:
        task.log(f'Source VM {vmid} on Incus ' + (f"has backups now ({', '.join(left[:20])})" if left else
                                                  'has backups that were not read') +
                 ' - left in place, delete them and the VM by hand')
        return False
    left = _incus_delete(src, vmid, uuid, task.caller)
    task.log('Source VM deleted on Incus' if left is None else
             f'Source VM {vmid} stays on Incus ({left}): delete it there by hand')
    return left is None


def _copy_to_pve(task, tgt, exp, fail=_fail):
    """Write the root disk of the export onto a new raw volume of the target node: its volume
    id, or '' once it failed (the partial volume freed) and fail(task, why) was called."""
    node, new_vmid = task.target_node, task.target_vmid
    try:
        size, disk = exp.root_disk()
    except Exception as e:
        fail(task, f"The disk in the backup could not be read: {getattr(e, 'text', '') or type(e).__name__}")
        return ''
    if task.cancel_event.is_set():
        fail(task, 'Cancelled')
        return ''
    fill = xhm._ocfs2_fill_refusal(tgt, task, size)
    if fill:
        fail(task, fill)
        return ''
    task.log(f'Transferring the root disk ({size / (1 << 30):.1f} GB)')
    ssh = vol_id = None
    rbd_dev = ''
    try:
        ssh = _pve_login_ssh(tgt, node)
        vol_id, why = xhm._alloc_raw_volume(ssh, task.target_storage, new_vmid, size)
        if not vol_id:
            fail(task, f'pvesm alloc failed: {why}')
            return ''
        task.log(f'  Allocated {vol_id}')
        _in, p_out, p_err = _exec(ssh, f'pvesm path {shlex.quote(vol_id)}', NODE_WAIT)
        path = p_out.read().decode('utf-8', errors='replace').strip()
        if p_out.channel.recv_exit_status() != 0 or not path or '\n' in path:
            left = xhm._free_partial(ssh, vol_id)
            fail(task, f'pvesm path of {vol_id} failed: {_said(p_err) or "no path"}'
                        + xhm._left_behind(task, vol_id, left))
            return ''
        path, rbd_dev = xhm._rbd_block_device(ssh, tgt, task, vol_id, path)
        dd_in, dd_out, dd_err = _exec(ssh, f'dd of={shlex.quote(path)} bs=4M conv=notrunc,fdatasync status=none',
                                      DD_TIMEOUT)
        copied, broke = 0, ''
        try:
            while copied < size:
                if task.cancel_event.is_set():
                    broke = 'Cancelled'
                    break
                piece = disk.read(min(CHUNK, size - copied))
                if not piece:
                    broke = f'The disk ended after {copied} of {size} bytes'
                    break
                dd_in.write(piece)
                copied += len(piece)
                task.update_progress('disk-0', copied, size)
        except Exception as e:
            broke = f'The copy broke after {copied} of {size} bytes: {type(e).__name__}: {str(e)[:200]}'
        try:
            dd_in.channel.shutdown_write()
            said = _said(dd_err)
            rc = dd_out.channel.recv_exit_status()
        except Exception as e:
            rc, said = -1, f'{type(e).__name__}: {str(e)[:200]}'
        if not broke and rc != 0:
            broke = f'dd on {node} failed (exit {rc}): {said or "no reason said"}'
        if broke:
            left = xhm._free_partial(ssh, vol_id, rbd_dev)
            fail(task, broke + xhm._left_behind(task, vol_id, left))
            return ''
        task.log(f'  Written {copied / (1 << 30):.1f} GB to {vol_id}')
        xhm._rbd_unmap(ssh, rbd_dev, task)
        rbd_dev = ''
        return vol_id
    except Exception as e:
        left = ''
        if vol_id and ssh is not None:
            left = xhm._free_partial(ssh, vol_id, rbd_dev)
        fail(task, f'Transfer error: {type(e).__name__}: {str(e)[:200]}'
                    + (xhm._left_behind(task, vol_id, left) if vol_id else ''))
        return ''
    finally:
        if ssh is not None:
            try:
                ssh.close()
            except Exception:
                pass


def _shell_back(task, tgt, new_vmid):
    """What a run that failed between the create of its VM and the attach of the disk adds to
    its error once it took that VM back (_pve_take_back, the copy freed its volume)."""
    left = _pve_take_back(tgt, task, task.target_node, new_vmid)
    if left:
        return f' - the source VM stays; left on {task.target_node}: {left}'
    task.target_vmid = None
    return f' - the VM made for the move on {task.target_node} was deleted again, the source VM stays'


def _create_on_pve(task, tgt, spec, vm, mapped, new_vmid):
    """Make the PVE VM the copied volume goes to, before the copy (MK Jan 2027), and read it
    back: (None, its name), or (the text the run fails with, None) once what it made was
    taken back."""
    node = task.target_node
    pve_name = xhm._pve_vm_name(task, task.vm_name, new_vmid)
    create = {'vmid': new_vmid, 'name': pve_name, 'memory': max(16, int(spec.get('memory_mib') or 1024)),
              'cores': max(1, int(spec.get('cpus') or 1)), 'sockets': 1, 'ostype': vm['ostype'],
              'bios': vm['firmware']['bios'], 'scsihw': 'virtio-scsi-single', 'boot': 'order=scsi0',
              'description': f"Moved from Incus {spec['project']}/{spec['name']} by PegaProx {_vm_marker(task)}"}
    if vm['firmware']['bios'] == 'ovmf':
        create['efidisk0'] = f"{task.target_storage}:1,efitype=4m,pre-enrolled-keys={vm['firmware']['keys']}"
    for i, (nic, bridge) in enumerate(mapped):
        mac = str(nic.get('hwaddr') or '')
        model = f'virtio={mac.upper()}' if task.remove_source and _MAC_RE.match(mac) else 'virtio'
        create[f'net{i}'] = f'{model},bridge={bridge}'

    def back(text):
        left = _pve_take_back(tgt, task, node, new_vmid)
        if left:
            return f'{text} - the source VM stays; left on {node}: {left}', None
        task.target_vmid = None
        return f'{text} - what the move made on {node} was deleted again, the source VM stays', None

    try:
        resp = tgt._api_post(_api(tgt, f'/nodes/{node}/qemu'), data=create)
    except Exception as e:
        # a lost answer is read back below, the create is never sent again
        resp = None
        task.log(f'The create of VM {new_vmid} got no answer ({type(e).__name__}): reading it back')
    if resp is not None and resp.status_code not in (200, 201):
        return back(f'Failed to create VM {new_vmid}: HTTP {resp.status_code} - {xhm._pve_said(resp)}')
    if resp is not None and not _pve_task(tgt, node, resp):
        return back(f'Creating VM {new_vmid} did not finish')
    if resp is None:
        # MK Dec 2026 - a create under way holds its lock (and has no name yet): it is waited for
        end, raw, gone = time.monotonic() + OP_WAIT, None, False
        while time.monotonic() < end:
            raw, _why = _pve_raw(tgt, node, new_vmid)
            gone = raw is None and _pve_exists(tgt, node, new_vmid) is False
            if raw is not None and not raw.get('lock') or gone:
                break
            time.sleep(POLL)
        if raw is not None and raw.get('lock') or raw is None and not gone:
            # MK Dec 2026 - still under its create, or not read until the end of the wait: what it holds
            # is not known, nothing is taken back (a read after it saw the lock and no mark)
            why = f"it still holds the lock {str(raw.get('lock'))[:32]}" if raw is not None else \
                'its config could not be read'
            return (f"The create of VM {new_vmid} did not end within {OP_WAIT} s ({why}) - nothing was copied, "
                    f"the source VM stays; left on {node}: VM {new_vmid}: look at it once the create ended, "
                    f"then remove it"), None
    raw, _why = _pve_raw(tgt, node, new_vmid)
    if raw is None or raw.get('name') != pve_name or _vm_marker(task) not in str(raw.get('description') or ''):
        return back(f'VM {new_vmid} is not on {node} after its create')
    task.log(f'Created VM {new_vmid} on {node}, its disk follows')
    return None, pve_name


def _land_on_pve(task, tgt, new_vmid, vol_id, pve_name):
    """Attach the copied volume to the VM made for it, start it when asked and read it back:
    (None, whether the source may go now), or (the text the run fails with, False) once what
    it made was taken back."""
    node = task.target_node

    def back(text):
        left = _pve_take_back(tgt, task, node, new_vmid, vol_id)
        if left:
            return f'{text} - the source VM stays; left on {node}: {left}', False
        task.target_vmid = None
        return f'{text} - what the move made on {node} was deleted again, the source VM stays', False

    task.progress = 85

    # === ATTACHING ===
    task.set_phase('attaching')
    # MK Jan 2027 - still the VM of this move: one deleted during the copy freed the VM ID, and
    # a guest made then gets no disk of the move (the take back leaves it as it is)
    raw, _why = _pve_raw(tgt, node, new_vmid)
    if raw is not None and _vm_marker(task) not in str(raw.get('description') or ''):
        return back(f'VM {new_vmid} on {node} is no longer the VM this move made, it gets no disk')
    said = []
    if not xhm._attach_pve_volumes(tgt, _QuietTask(task, said), new_vmid, [{'vol_id': vol_id, 'index': 0}]):
        raw, _why = _pve_raw(tgt, node, new_vmid)
        if raw is not None and str(raw.get('scsi0') or '').split(',')[0] == vol_id:
            # attached, and the VM start guard of OCFS2 is missing: the VM stays for it, as the other legs keep it
            return (said[-1] if said else f'VM {new_vmid} could not be readied'), False
        why = (said[-1] if said else '').rsplit('left in place: ', 1)[-1]
        return back(f'The disk could not be attached to VM {new_vmid}: {why or "no reason said"}')
    task.progress = 90
    started = False
    if task.start_after:
        try:
            r = tgt._api_post(_api(tgt, f'/nodes/{node}/qemu/{new_vmid}/status/start'), data={})
            if r.status_code != 200:
                task.log(f'Auto-start failed: HTTP {r.status_code} - {xhm._pve_said(r)}')
            elif not _pve_task(tgt, node, r):
                task.log('Auto-start failed: the start task of the VM did not end well')
        except Exception as e:
            task.log(f'Auto-start failed: {type(e).__name__}: {str(e)[:200]}')
        # whatever the start answered, the VM says whether it runs
        started = xhm._pve_target_runs(tgt, node, new_vmid, wait=RUN_WAIT)
        task.log(f'Started VM {new_vmid}' if started else f'VM {new_vmid} does not run on {node}')
    task.progress = 95
    if task.cancel_event.is_set():
        return back('Cancelled')
    if not task.remove_source:
        return None, False
    raw, _why = _pve_raw(tgt, node, new_vmid)
    if raw is None or raw.get('name') != pve_name or str(raw.get('scsi0') or '').split(',')[0] != vol_id:
        task.log(f'remove_source is set, but VM {new_vmid} could not be read back with its disk - the source VM '
                 f'stays on Incus')
        return None, False
    if task.start_after and not started:
        task.log(f'remove_source is set, but VM {new_vmid} does not run - the source VM stays on Incus, remove it '
                 f'there once the target runs')
        return None, False
    return None, True
