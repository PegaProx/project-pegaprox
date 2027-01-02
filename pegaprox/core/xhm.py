# -*- coding: utf-8 -*-
"""
Cross-Hypervisor Migration engine - Proxmox <-> XCP-ng
NS: Mar 2026 - separate module because v2p.py is already 3800 lines
and this is bidirectional, not just one direction.
"""

import logging
import threading
import time
import uuid
import os
import re
import shlex
from datetime import datetime

from pegaprox.globals import cluster_managers, _xhm_migrations
from pegaprox.core import ha_transport
from pegaprox.models.tasks import ssh_port_of
from pegaprox.utils.ssh import _ssh_exec, _pve_node_exec, ssh_password_for, ssh_password_to, ssh_blocked_for, bare_host, is_ipv6_literal, node_login, mount_without_links_cmd
from pegaprox.utils.sanitization import validate_ssh_user, scrub_session_id
from pegaprox.utils.realtime import broadcast_sse
from pegaprox.utils.audit import log_audit

logger = logging.getLogger(__name__)

# MK Nov 2026 - the raw VDI urls carry the XAPI session in the query string, and a
# request that fails names its url in the exception text. That text went into the
# task error, the SSE log stream every migration viewer gets and the server log, and
# the session is the pool login itself until XCP-ng drops it. The log record sanitizer
# app.py installs blanks it on every logger now; this filter keeps the module logger
# clean where that is not installed.
class _ScrubSessionFilter(logging.Filter):
    # logger.exception appends the traceback, and its last line is the same exception text
    def filter(self, record):
        try:
            record.msg = scrub_session_id(record.getMessage())
            record.args = None
            if record.exc_info and not record.exc_text:
                record.exc_text = scrub_session_id(logging.Formatter().formatException(record.exc_info))
        except Exception:
            pass    # a log line that cannot render must not stop the migration
        return True


logger.addFilter(_ScrubSessionFilter())

# MK: Mar 2026 - hardware mapping tables for cross-hypervisor translation
# Proxmox ostype -> XCP-ng template name
_PVE_TO_XCP_OSTYPE = {
    'l26': 'Other install media',
    'l24': 'Other install media',
    'win10': 'Windows 10 (64-bit)',
    'win11': 'Windows 11 (64-bit)',
    'w2k19': 'Windows Server 2019 (64-bit)',
    'w2k22': 'Windows Server 2022',
    'w2k16': 'Windows Server 2016 (64-bit)',
    'w2k12': 'Windows Server 2012 (64-bit)',
    'w2k8': 'Windows Server 2008 (64-bit)',
    'other': 'Other install media',
    'solaris': 'Other install media',  # no solaris template in XCP-ng
}

# XCP-ng platform flags -> Proxmox ostype
# viridian=true means Windows, otherwise assume Linux
# NS: this is a heuristic, not perfect but good enough for 99% of cases
_XCP_VIRIDIAN_OSTYPE = 'win10'
_XCP_DEFAULT_OSTYPE = 'l26'

# NIC model mapping
_PVE_NIC_TO_XCP = {
    'virtio': 'e1000',  # no virtio on XCP-ng HVM
    'e1000': 'e1000',
    'vmxnet3': 'e1000',
    'rtl8139': 'rtl8139',
    'e1000e': 'e1000',
}

# NS: Mar 2026 - ESXi guest OS -> Proxmox ostype
# MK: Apr 2026 — comprehensive ESXi guestId → PVE ostype mapping (#222)
# verified against VMware GuestOsIdentifier enum + PVE ostype list
_ESXI_TO_PVE_OSTYPE = {
    # Linux — all modern kernels
    'ubuntu64Guest': 'l26', 'ubuntu32Guest': 'l26',
    'debian10_64Guest': 'l26', 'debian11_64Guest': 'l26', 'debian12_64Guest': 'l26', 'debian13_64Guest': 'l26',
    'centos7_64Guest': 'l26', 'centos8_64Guest': 'l26', 'centos9_64Guest': 'l26',
    'rhel7_64Guest': 'l26', 'rhel8_64Guest': 'l26', 'rhel9_64Guest': 'l26', 'rhel10_64Guest': 'l26',
    'fedora64Guest': 'l26', 'fedoraGuest': 'l26',
    'sles15_64Guest': 'l26', 'sles16_64Guest': 'l26', 'sles12_64Guest': 'l26',
    'oracleLinux64Guest': 'l26', 'oracleLinux7_64Guest': 'l26', 'oracleLinux8_64Guest': 'l26', 'oracleLinux9_64Guest': 'l26',
    'rockylinux_64Guest': 'l26', 'almalinux_64Guest': 'l26', 'amazonlinux2_64Guest': 'l26', 'amazonlinux3_64Guest': 'l26',
    'asianux8_64Guest': 'l26', 'coreos64Guest': 'l26', 'flatcar64Guest': 'l26',
    'otherLinux64Guest': 'l26', 'otherLinuxGuest': 'l26', 'otherLinux24xGuest': 'l24', 'otherLinux26xGuest': 'l26',
    # Windows
    'windows11_64Guest': 'win11',
    'windows2022srvNext_64Guest': 'win11', 'windows2022srv_64Guest': 'win11',  # Server 2022/2025 → win11
    'windows9_64Guest': 'win10', 'windows9Guest': 'win10',
    'windows2019srv_64Guest': 'win10', 'windows2019srvNext_64Guest': 'win10', 'windows2016srv_64Guest': 'win10',
    'windows8_64Guest': 'win8', 'windows8Guest': 'win8', 'windows8srv_64Guest': 'win8',
    'windows7_64Guest': 'win7', 'windows7Guest': 'win7', 'windows7srv_64Guest': 'win7',
    'winVista64Guest': 'wvista', 'winVistaGuest': 'wvista',
    'winLonghorn64Guest': 'w2k8', 'winLonghornGuest': 'w2k8',
    'winXPPro64Guest': 'wxp', 'winXPProGuest': 'wxp',
    'win2000ProGuest': 'w2k', 'win2000ServGuest': 'w2k', 'win2000AdvServGuest': 'w2k',
    'winNetStandard64Guest': 'w2k3', 'winNetEnterprise64Guest': 'w2k3',
    # Other
    'solaris11_64Guest': 'solaris', 'solaris10_64Guest': 'solaris',
    'freebsd64Guest': 'other', 'freebsd13_64Guest': 'other', 'freebsd14_64Guest': 'other',
    'otherGuest64': 'other', 'otherGuest': 'other',
}
_ESXI_TO_XCP_OSTYPE = {
    'ubuntu64Guest': 'Other install media', 'debian10_64Guest': 'Other install media',
    'centos7_64Guest': 'Other install media', 'rhel8_64Guest': 'Other install media',
    'windows9_64Guest': 'Windows 10 (64-bit)', 'windows11_64Guest': 'Windows 11 (64-bit)',
    'windows2019srv_64Guest': 'Windows Server 2019 (64-bit)',
    'windows2019srvNext_64Guest': 'Windows Server 2022',
    'windows2022srvNext_64Guest': 'Windows Server 2022',
}
# ESXi NIC model translation
_ESXI_NIC_TO_PVE = {'vmxnet3': 'virtio', 'e1000': 'e1000', 'e1000e': 'e1000e', 'pcnet32': 'e1000'}
_ESXI_NIC_TO_XCP = {'vmxnet3': 'e1000', 'e1000': 'e1000', 'e1000e': 'e1000', 'pcnet32': 'rtl8139'}

# chunk size for streaming disk data
_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB


class _StreamBody:
    """Wraps SSH stdout as file-like with known size so requests
    doesn't add Transfer-Encoding: chunked (XAPI can't handle it)."""
    def __init__(self, stream, size, progress_fn=None):
        self._stream = stream
        self._size = size
        self._read = 0
        self._progress_fn = progress_fn

    def read(self, n=-1):
        chunk = self._stream.read(n if n > 0 else _CHUNK_SIZE)
        if chunk and self._progress_fn:
            self._read += len(chunk)
            self._progress_fn(self._read)
        return chunk

    def __len__(self):
        return self._size


# rolling window per migration — deep enough to debug a failure, bounded for a long one
_MAX_LOG_LINES = 500

# MK Dec 2026 - phase 4a (#542): the directions with an Incus side, VM or container (vm_type)
INCUS_DIRECTIONS = ('pve_to_incus', 'incus_to_pve', 'incus_to_incus')


class XHMigrationTask:
    """Tracks a cross-hypervisor migration (Proxmox <-> XCP-ng).

    Phases: planning -> transfer -> creating -> attaching -> completed/failed

    A move with an Incus side carries more: vm_type ('qemu' or 'lxc'), target_project and
    target_member of an Incus target ('' lets the target pick the member; target_node says
    the same then), and the Callers of core/incus_policy its writes go out for, one per
    Incus cluster: caller for the source, target_caller for the target, None for a side
    that is no Incus cluster. user and ip are of the request that started it, every audit
    row of the task names them.
    """

    def __init__(self, mid, direction, source_cluster, source_node, source_vmid,
                 target_cluster, target_node, target_storage, vm_name='', config=None, *,
                 vm_type='qemu', user='', ip='', target_project='', target_member='',
                 caller=None, target_caller=None):
        self.id = mid
        # MK Sep 2026 - the scratch paths used to be /tmp/xhm-<id>-... , and `id` is eight
        # hex characters that the migrations API hands out. /tmp is world-writable on both
        # the PegaProx host and the PVE node, and the sticky bit does not stop anyone
        # creating a name nobody has taken yet - so a local account could point the disk
        # image we are about to write as root at something else. A private directory with
        # a full random name, created 0700, removes the guessing and the shared parent.
        self.scratch = f"/tmp/xhm-{mid}-{uuid.uuid4().hex}"
        self.direction = direction  # 'pve_to_xcpng' or 'xcpng_to_pve'
        self.source_cluster = source_cluster
        self.source_node = source_node
        self.source_vmid = source_vmid
        self.target_cluster = target_cluster
        self.target_node = target_node
        self.target_storage = target_storage
        self.vm_name = vm_name
        self.config = config or {}
        self.phase = 'planning'
        self.status = 'running'
        self.progress = 0
        self.started_at = datetime.now()
        self.completed_at = None
        self.error = None
        self.target_vmid = None
        self.disk_progress = {}
        self.phase_times = {}
        self.log_lines = []
        self.cancel_event = threading.Event()
        # options
        # MK Nov 2026 - every leg reads it as {source network or NIC index: target network}
        _nm = self.config.get('network_map')
        self.network_map = _nm if isinstance(_nm, dict) else {}
        self.start_after = self.config.get('start_after', True)
        self.remove_source = self.config.get('remove_source', False)
        self.vm_type = vm_type
        self.user = user
        self.ip = ip
        self.target_project = target_project
        self.target_member = target_member
        # never in to_dict, the log or the SSE frames
        self.caller = caller
        self.target_caller = target_caller
        self._last_sse_progress = 0
        self._last_sse_log = 0

    def log(self, msg):
        msg = scrub_session_id(msg)
        ts = datetime.now().strftime('%H:%M:%S')
        entry = f"[{ts}] {msg}"
        self.log_lines.append(entry)
        # to_dict renders the last 30; a long transfer used to keep thousands nobody reads
        if len(self.log_lines) > _MAX_LOG_LINES:
            del self.log_lines[:-_MAX_LOG_LINES]
        logger.info(f"[XHM:{self.id}] {msg}")
        try:
            now = time.time()
            if now - self._last_sse_log > 1:
                self._last_sse_log = now
                broadcast_sse('xhm_migration_log', {
                    'id': self.id, 'line': entry,
                    'progress': self.progress, 'phase': self.phase
                })
        except:
            pass

    def set_phase(self, phase, error=None):
        # close previous phase timing
        if self.phase in self.phase_times:
            start = datetime.fromisoformat(self.phase_times[self.phase]['start'])
            self.phase_times[self.phase]['end'] = datetime.now().isoformat()
            self.phase_times[self.phase]['duration'] = round((datetime.now() - start).total_seconds(), 1)
        self.phase = phase
        self.phase_times[phase] = {'start': datetime.now().isoformat(), 'end': None, 'duration': None}

        if error:
            error = scrub_session_id(error)
            self.error = error
            self.status = 'failed'
            self.log(f"FAILED: {error}")

        if phase == 'completed':
            self.status = 'completed'
            self.completed_at = datetime.now()
            self.progress = 100
        elif phase == 'failed':
            self.status = 'failed'
            self.completed_at = datetime.now()

        # MK May 2026 (audit completeness) — terminal-phase audit emit so the bundle's
        # audit_log captures the outcome of every cross-hypervisor migration, not just
        # the start. Same observability gap that surfaced via #438 on the v2p side.
        if phase in ('completed', 'failed'):
            try:
                detail = f"{self.direction}: VM '{self.vm_name or self.source_vmid}' " \
                         f"{self.source_cluster}/{self.source_node} → " \
                         f"{self.target_cluster}/{self.target_node}"
                if phase == 'failed':
                    detail += f" — {error or getattr(self, 'error', None) or 'no detail'}"
                # MK Dec 2026 - the user who started it, as the started row says; every
                # direction wrote 'system' here until phase 4a (#542)
                log_audit(self.user or 'system', f'xhm.migration.{phase}', detail,
                          ip_address=self.ip or None,
                          cluster=str(self.target_cluster) if self.target_cluster else None,
                          cluster_id=str(self.target_cluster) if self.target_cluster else None)
            except Exception:
                pass

        self.log(f"Phase: {phase}")
        self._broadcast_status()

    def update_progress(self, disk_key, copied, total):
        self.disk_progress[disk_key] = {
            'copied': copied, 'total': total,
            'pct': round(copied / total * 100, 1) if total > 0 else 0
        }
        # overall progress: transfer phase is 10-80%, rest is planning/creating/attaching
        tc = sum(d['copied'] for d in self.disk_progress.values())
        tt = sum(d['total'] for d in self.disk_progress.values())
        if tt > 0 and self.phase == 'transfer':
            self.progress = 10 + min(69, round((tc / tt) * 70))
        try:
            now = time.time()
            if now - self._last_sse_progress > 2:
                self._last_sse_progress = now
                self._broadcast_status()
        except:
            pass

    def _broadcast_status(self):
        try:
            broadcast_sse('xhm_migration', {
                'id': self.id, 'phase': self.phase, 'status': self.status,
                'progress': self.progress, 'vm_name': self.vm_name,
                'direction': self.direction,
                'error': self.error, 'disk_progress': self.disk_progress,
                'target_vmid': self.target_vmid,
            })
        except:
            pass

    def to_dict(self):
        return {
            'id': self.id,
            'direction': self.direction,
            'source_cluster': self.source_cluster,
            'source_vmid': self.source_vmid,
            'target_cluster': self.target_cluster,
            'target_node': self.target_node,
            'target_storage': self.target_storage,
            'vm_name': self.vm_name,
            'target_vmid': self.target_vmid,
            'phase': self.phase,
            'status': self.status,
            'progress': self.progress,
            'error': self.error,
            'started_at': self.started_at.isoformat(),
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'disk_progress': self.disk_progress,
            'phase_times': self.phase_times,
            'log': self.log_lines[-30:],
            'config': {
                'start_after': self.start_after,
                'remove_source': self.remove_source,
                'network_map': self.network_map,
            },
            **({'vm_type': self.vm_type, 'target_project': self.target_project,
                'target_member': self.target_member} if self.direction in INCUS_DIRECTIONS else {}),
        }


# ============================================================
# Planning functions
# ============================================================

def plan_xcpng_to_pve(source_cluster_id, source_vmid, target_cluster_id):
    """Build a migration plan for XCP-ng -> Proxmox."""
    src = cluster_managers.get(source_cluster_id)
    if not src or getattr(src, 'cluster_type', '') != 'xcpng':
        return {'error': 'Source XCP-ng cluster not found'}

    tgt = cluster_managers.get(target_cluster_id)
    # an ESXi host is not XCP-ng either, and it has no nodes to plan on
    if not tgt or getattr(tgt, 'cluster_type', 'proxmox') != 'proxmox':
        return {'error': 'Target must be a Proxmox cluster'}

    if not src.is_connected:
        return {'error': 'Source XCP-ng not connected'}
    if not tgt.is_connected:
        return {'error': 'Target Proxmox not connected'}

    vm_cfg = src.get_vm_config(None, source_vmid)
    if not vm_cfg.get('success'):
        return {'error': vm_cfg.get('error', 'Failed to get VM config')}

    cfg = vm_cfg['config']

    # must be halted
    if cfg.get('power_state', '').lower() not in ('halted', 'stopped'):
        return {'error': 'VM must be stopped before cross-hypervisor migration'}

    # check if HVM (PV VMs can't be migrated to KVM)
    platform = cfg.get('platform', {})
    # PV VMs have no HVM_boot_policy or have PV_bootloader set
    # we check boot_params which is set for PV
    if cfg.get('boot_params') and not platform.get('device_model', ''):
        return {'error': 'PV (paravirtualized) VMs cannot be migrated to KVM. Only HVM VMs are supported.'}

    # map hardware
    is_windows = platform.get('viridian', '').lower() == 'true'
    pve_ostype = _XCP_VIRIDIAN_OSTYPE if is_windows else _XCP_DEFAULT_OSTYPE

    # BIOS mode
    # MK Dec 2026 - each field read on its own: a boot parameter read that timed out threw
    # away a policy that already said UEFI, and the plan said seabios
    pve_bios = 'seabios'
    boot = {}
    try:
        api = src._api()
        ref = src._resolve_vm(source_vmid)
        for field, read in (('HVM_boot_policy', 'get_HVM_boot_policy'), ('HVM_boot_params', 'get_HVM_boot_params')):
            try:
                boot[field] = getattr(api.VM, read)(ref)
            except Exception:
                pass
    except Exception:
        pass
    if boot:
        pve_bios = _xcp_bios(boot)

    # disks (skip empty/CD)
    disks_info = []
    total_bytes = 0
    for d in cfg.get('disks', []):
        disks_info.append({
            'id': d.get('id', ''),
            'name': d.get('name', ''),
            'uuid': d.get('uuid', ''),
            'size': d.get('size', 0),
            'size_gb': round(d.get('size', 0) / (1024**3), 1),
            'bootable': d.get('bootable', False),
        })
        total_bytes += d.get('size', 0)

    # networks - a VIF record carries no NIC model, and the runner gives every NIC virtio
    nets_info = []
    for n in cfg.get('networks', []):
        nets_info.append({
            'id': n.get('id', ''),
            'mac': n.get('mac', ''),
            'network': n.get('network', ''),
            'bridge': n.get('bridge', ''),
            'target_model': 'virtio',
        })

    # available PVE targets
    pve_targets = _get_pve_targets(tgt)

    estimated_seconds = max(30, int(total_bytes / (100 * 1024 * 1024)))  # ~100MB/s estimate

    return {
        'source': {
            'name': cfg.get('name', ''),
            'vcpus': cfg.get('vcpus', 1),
            'memory_mb': round(cfg.get('memory', 0) / (1024 * 1024)),
            'memory': cfg.get('memory', 0),
            'disks': disks_info,
            'networks': nets_info,
            'ostype': pve_ostype,
            'bios': pve_bios,
            'is_windows': is_windows,
            'platform': platform,
        },
        'targets': pve_targets,
        'estimated_seconds': estimated_seconds,
        'direction': 'xcpng_to_pve',
    }


def plan_pve_to_xcpng(source_cluster_id, source_node, source_vmid, target_cluster_id):
    """Build a migration plan for Proxmox -> XCP-ng."""
    src = cluster_managers.get(source_cluster_id)
    # MK Dec 2026 - Proxmox VE only: an Incus source got this plan of a PVE guest (#542)
    if not src or getattr(src, 'cluster_type', 'proxmox') != 'proxmox':
        return {'error': 'Source must be a Proxmox cluster'}

    tgt = cluster_managers.get(target_cluster_id)
    if not tgt or getattr(tgt, 'cluster_type', '') != 'xcpng':
        return {'error': 'Target XCP-ng cluster not found'}

    if not src.is_connected:
        return {'error': 'Source Proxmox not connected'}
    if not tgt.is_connected:
        return {'error': 'Target XCP-ng not connected'}

    # get PVE VM config
    result = src.get_vm_config(source_node, int(source_vmid), 'qemu')
    if not result.get('success'):
        return {'error': result.get('error', 'Failed to get VM config')}

    cfg = result.get('config', {})
    raw = cfg.get('raw', cfg)

    # check stopped
    status_ok = False
    try:
        st_url = f"https://{src.host}:{src.api_port}/api2/json/nodes/{source_node}/qemu/{source_vmid}/status/current"
        st_resp = src._api_get(st_url)
        if st_resp.status_code == 200:
            st_data = st_resp.json().get('data', {})
            if st_data.get('status') == 'stopped':
                status_ok = True
    except:
        pass
    if not status_ok:
        return {'error': 'VM must be stopped before cross-hypervisor migration'}

    vm_name = raw.get('name', f'vm-{source_vmid}')
    memory_bytes = int(raw.get('memory', 1024)) * 1024 * 1024  # PVE stores MB
    vcpus = int(raw.get('cores', 1)) * int(raw.get('sockets', 1))
    ostype = raw.get('ostype', 'l26')

    # parse disks from PVE config
    disks = []
    total_bytes = 0
    disk_keys = []
    for key, val in raw.items():
        if not isinstance(val, str):
            continue
        # match scsi0, virtio0, sata0, ide0 etc.
        m = re.match(r'^(scsi|virtio|sata|ide)(\d+)$', key)
        if not m:
            continue
        # skip cdrom
        if 'media=cdrom' in val or 'none' in val.split(',')[0]:
            continue
        # parse volume id and size
        parts = val.split(',')
        vol_id = parts[0].strip()
        size_str = ''
        for p in parts[1:]:
            p = p.strip()
            if p.startswith('size='):
                size_str = p.split('=')[1]
        size_bytes = _parse_pve_size(size_str) if size_str else 0
        disks.append({
            'key': key,
            'volume': vol_id,
            'size': size_bytes,
            'size_gb': round(size_bytes / (1024**3), 1) if size_bytes else 0,
            'bus': m.group(1),
            'index': int(m.group(2)),
        })
        total_bytes += size_bytes
        disk_keys.append(key)

    # sort by bus priority: scsi first, then virtio, sata, ide
    bus_order = {'scsi': 0, 'virtio': 1, 'sata': 2, 'ide': 3}
    disks.sort(key=lambda d: (bus_order.get(d['bus'], 9), d['index']))

    # MK Dec 2026 - a disk the copy cannot stream is named here, before the dialog starts
    # anything. The run asks again, the disk can be moved or converted in between
    if disks:
        rows = src.get_storage_list(source_node, strict=True)
        if rows is None:
            return {'error': f'The storages of node {source_node} could not be read to check the disk formats'}
        rbd_stores = {r.get('storage') for r in rows if r.get('type') == 'rbd'}
        refused = _xcp_export_refusal([
            {'key': d['key'], 'volume': d['volume'], 'format': _pve_image_format(d['volume']),
             'rbd': d['volume'].split(':', 1)[0] in rbd_stores} for d in disks])
        if refused:
            return {'error': refused}

    # parse networks
    nets = []
    for key, val in raw.items():
        m = re.match(r'^net(\d+)$', key)
        if not m or not isinstance(val, str):
            continue
        # parse model and bridge from value like "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0"
        parts_dict = {}
        model = 'virtio'
        mac = ''
        for p in val.split(','):
            p = p.strip()
            if '=' in p:
                k, v = p.split('=', 1)
                parts_dict[k.strip()] = v.strip()
                # first key=val where key is a NIC model
                if k.strip() in ('virtio', 'e1000', 'e1000e', 'vmxnet3', 'rtl8139'):
                    model = k.strip()
                    mac = v.strip()
        xcp_model = _PVE_NIC_TO_XCP.get(model, 'e1000')
        nets.append({
            'id': key,
            'model': model,
            'mac': mac,
            'bridge': parts_dict.get('bridge', 'vmbr0'),
            'target_model': xcp_model,
        })

    # bios
    bios = raw.get('bios', 'seabios')
    xcp_template = _PVE_TO_XCP_OSTYPE.get(ostype, 'Other install media')

    # XCP-ng targets
    xcpng_targets = _get_xcpng_targets(tgt)
    estimated_seconds = max(30, int(total_bytes / (100 * 1024 * 1024)))

    return {
        'source': {
            'name': vm_name,
            'vcpus': vcpus,
            'memory_mb': int(raw.get('memory', 1024)),
            'memory': memory_bytes,
            'disks': disks,
            'networks': nets,
            'ostype': ostype,
            'bios': bios,
            'xcp_template': xcp_template,
        },
        'targets': xcpng_targets,
        'estimated_seconds': estimated_seconds,
        'direction': 'pve_to_xcpng',
    }


def _pve_image_format(name):
    """'qcow2' or 'vmdk' for a volume id or path with that suffix, 'raw' for anything else."""
    fmt = re.search(r'\.(qcow2|vmdk)$', name or '')
    return fmt.group(1) if fmt else 'raw'


def _xcp_export_refusal(disks):
    """Why these Proxmox VE disks cannot be copied to XCP-ng, None when every one can."""
    return _pve_raw_refusal(disks, 'XCP-ng')


def _pve_raw_refusal(disks, target_label):
    """Why these Proxmox VE disks cannot be copied to `target_label` ('XCP-ng', 'Incus'),
    None when every one can.

    Each disk is a dict of key, volume, format ('raw', 'qcow2' or 'vmdk') and rbd (a Ceph RBD
    image). MK Dec 2026 - the copy streams the disk off the node with dd. qemu-img does not
    stream to the SSH channel there: `convert ... -` writes a file named "-" the size of the
    disk into the session's working directory (root's home on the node, until its file system
    is full), and `dd ... of=/dev/stdout` stops at "Could not resize file". Those disks are
    turned away until the export streams them itself."""
    why, rbd = [], False
    for d in disks:
        if d.get('format', 'raw') != 'raw':
            why.append(f"disk {d['key']} ({d['volume']}) is a {d['format']} image")
        elif d.get('rbd'):
            why.append(f"disk {d['key']} ({d['volume']}) is an rbd image")
            rbd = True
    if not why:
        return None
    # Move Disk here sends no format, PVE picks raw on an LVM or ZFS storage
    one = len(why) == 1
    msg = (f"{', '.join(why)}, and the copy to {target_label} streams raw images only"
           f"{', none from Ceph RBD' if rbd else ''}: convert {'the disk' if one else 'the disks'} "
           f"to raw{' on a storage other than RBD' if rbd else ''} first (qm disk move with --format raw, "
           f"or Move Disk onto an LVM or ZFS storage), or move {'it' if one else 'them'} another way")
    return msg[0].upper() + msg[1:]


def _parse_pve_size(s):
    """Parse PVE size string like '32G', '500M', '1T' to bytes."""
    s = s.strip().upper()
    multipliers = {'K': 1024, 'M': 1024**2, 'G': 1024**3, 'T': 1024**4}
    for suffix, mult in multipliers.items():
        if s.endswith(suffix):
            try:
                return int(float(s[:-1]) * mult)
            except ValueError:
                return 0
    try:
        return int(s)
    except ValueError:
        return 0


def _get_pve_targets(pve_mgr):
    """List available Proxmox nodes + storages for migration target."""
    targets = []
    nodes = list(pve_mgr.nodes.keys()) if pve_mgr.nodes else []
    node_storages = {}
    node_bridges = {}
    for n in nodes:
        try:
            sr = pve_mgr._api_get(f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{n}/storage")
            if sr.status_code == 200:
                node_storages[n] = [s['storage'] for s in sr.json().get('data', [])
                                    if s.get('active') and 'images' in s.get('content', '')]
            else:
                node_storages[n] = []
        except:
            node_storages[n] = []
        # bridges
        try:
            nr = pve_mgr._api_get(f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/nodes/{n}/network")
            if nr.status_code == 200:
                node_bridges[n] = [iface['iface'] for iface in nr.json().get('data', [])
                                   if iface.get('type') == 'bridge' and iface.get('active')]
            else:
                node_bridges[n] = ['vmbr0']
        except:
            node_bridges[n] = ['vmbr0']

    targets.append({
        'cluster_id': pve_mgr.id,
        'cluster_name': pve_mgr.config.name,
        'type': 'proxmox',
        'nodes': nodes,
        'storages': node_storages,
        'bridges': node_bridges,
    })
    return targets


def _get_xcpng_targets(xcpng_mgr):
    """List available XCP-ng SRs + networks."""
    storages = xcpng_mgr.get_storages()
    networks = xcpng_mgr.get_networks()
    # filter to disk-capable SRs
    disk_srs = [s for s in storages if s.get('type') not in ('iso', 'udev', 'cd')]

    return [{
        'cluster_id': xcpng_mgr.id,
        'cluster_name': xcpng_mgr.config.name,
        'type': 'xcpng',
        'storages': [{'name': s['storage'], 'uuid': s.get('uuid', ''), 'type': s.get('type', ''),
                       'avail': s.get('avail', 0), 'total': s.get('total', 0)} for s in disk_srs],
        'networks': [{'name': n.get('name', ''), 'uuid': n.get('uuid', ''),
                       'bridge': n.get('iface', '')} for n in networks],
    }]


# ============================================================
# Migration engines
# ============================================================

# the disk goes over SSH to or from a node of the Proxmox cluster, with its stored key
# where it has one: the cluster's SSH switch stops that as it stops every other way in (#941)
_SSH_OFF = ('SSH is switched off for the {which} Proxmox cluster in its settings, and the '
            'disk transfer needs SSH to its node')


def _ocfs2_fill_refusal(tgt_mgr, task, total):
    """Why the copies (total bytes onto the target storage) may not start, None when they may.
    MK Dec 2026 - the route refuses an OCFS2 datastore that is at its limit already; the disks
    that come are counted here, right before the first allocation, with the level as it is now"""
    from pegaprox.core import ocfs2_fill
    storage = task.target_storage
    return ocfs2_fill.refusal(tgt_mgr, task.target_cluster, [storage], 'import', {storage: max(0, int(total or 0))})


def _run_xcpng_to_pve(task):
    """XCP-ng -> Proxmox: export raw VDI, stream via PegaProx, qm importdisk on target.

    NS: this is the "easy" direction because XCP-ng has a clean HTTP export_raw_vdi
    endpoint and Proxmox qm importdisk handles format conversion.
    """
    from pegaprox.core.xcpng import xapi_get, XapiRedirectRefused

    try:
        src_mgr = cluster_managers.get(task.source_cluster)
        tgt_mgr = cluster_managers.get(task.target_cluster)

        if not src_mgr or not src_mgr.is_connected:
            task.set_phase('failed', 'Source XCP-ng cluster not connected')
            return
        if not tgt_mgr or not tgt_mgr.is_connected:
            task.set_phase('failed', 'Target Proxmox cluster not connected')
            return
        if ssh_blocked_for(tgt_mgr) == 'SSH_DISABLED':
            task.set_phase('failed', _SSH_OFF.format(which='target'))
            return

        # === PLANNING ===
        task.set_phase('planning')
        task.progress = 2

        if not src_mgr._api():
            task.set_phase('failed', 'Cannot connect to XCP-ng XAPI')
            return
        # never the proxy of the session we start with: the manager replaces it during the copy
        api = _LiveXapi(task.source_cluster, src_mgr)

        vm_ref = src_mgr._resolve_vm(task.source_vmid)
        power = api.VM.get_power_state(vm_ref)
        if power != 'Halted':
            task.set_phase('failed', f'VM is {power}, must be Halted')
            return

        vm_rec = api.VM.get_record(vm_ref)
        task.vm_name = task.vm_name or vm_rec.get('name_label', '')
        task.log(f"Source VM: {task.vm_name} ({task.source_vmid})")

        # collect VDIs
        vdi_list = []
        for vbd_ref in vm_rec.get('VBDs', []):
            try:
                vbd = api.VBD.get_record(vbd_ref)
                if vbd.get('type') == 'CD':
                    continue
                vdi_ref = vbd.get('VDI', 'OpaqueRef:NULL')
                if vdi_ref == 'OpaqueRef:NULL':
                    continue
                vdi_rec = api.VDI.get_record(vdi_ref)
                vdi_list.append({
                    'ref': vdi_ref,
                    'uuid': vdi_rec.get('uuid', ''),
                    'size': int(vdi_rec.get('virtual_size', 0)),
                    'name': vdi_rec.get('name_label', ''),
                    'device': vbd.get('userdevice', '0'),
                    'bootable': vbd.get('bootable', False),
                })
            except Exception as exc:
                task.log(f"Skipping VBD: {exc}")

        if not vdi_list:
            task.set_phase('failed', 'No disks found on source VM')
            return

        vdi_list.sort(key=lambda v: int(v['device']))
        task.log(f"Found {len(vdi_list)} disk(s), total {sum(v['size'] for v in vdi_list) / (1024**3):.1f} GB")
        _fill = _ocfs2_fill_refusal(tgt_mgr, task, sum(v['size'] for v in vdi_list))
        if _fill:
            task.set_phase('failed', f'{_fill} Nothing was created on the target.')
            return

        # get next VMID on target
        new_vmid = _next_pve_vmid(tgt_mgr)
        if not new_vmid:
            task.set_phase('failed', 'Cannot allocate VMID on the target cluster')
            return
        task.log(f"Target VMID: {new_vmid}")
        task.target_vmid = new_vmid
        task.progress = 5

        if task.cancel_event.is_set():
            task.set_phase('failed', 'Cancelled by user')
            return

        # === CREATING ===
        # MK Jan 2027 - the VM first, from the record read above, then its disks: a VMID no
        # VM holds went to the next guest made during the copy, the disks with it
        # (_create_pve_shell)
        task.set_phase('creating')
        try:
            platform = vm_rec.get('platform') or {}
            is_win = str(platform.get('viridian', '')).lower() == 'true'
            pve_ostype = _XCP_VIRIDIAN_OSTYPE if is_win else _XCP_DEFAULT_OSTYPE
            memory_mb = int(vm_rec.get('memory_static_max', 1073741824)) // (1024 * 1024)
            vcpus = int(vm_rec.get('VCPUs_max', 1))
            bios = _xcp_bios(vm_rec)

            # empty VM shell
            create_data = {
                'vmid': new_vmid,
                'name': _pve_vm_name(task, task.vm_name, new_vmid),
                'memory': memory_mb,
                'cores': vcpus,
                'sockets': 1,
                'ostype': pve_ostype,
                'bios': bios,
                'scsihw': 'virtio-scsi-single',
                'boot': 'order=scsi0',
                'description': 'Moved from XCP-ng by PegaProx',
            }

            # network: by the name of the source network, else by NIC index. A NIC whose
            # network cannot be read keeps its place, it used to vanish past the first one
            net_map = task.network_map or {}
            vm_nets = vm_rec.get('VIFs') or []
            for i, vif_ref in enumerate(vm_nets[:4]):  # max 4 NICs
                src_net = ''
                try:
                    net_ref = api.VIF.get_record(vif_ref).get('network') or 'OpaqueRef:NULL'
                    if net_ref != 'OpaqueRef:NULL':
                        src_net = api.network.get_name_label(net_ref)
                except Exception as e:
                    task.log(f"NIC {i}: its XCP-ng network could not be read ({e}), mapped by index")
                bridge = (net_map.get(src_net) if src_net else None) or net_map.get(str(i))
                create_data[f'net{i}'] = f'virtio,bridge={bridge}' if bridge else 'virtio,bridge=vmbr0'
        except Exception as e:
            task.set_phase('failed', f'Reading the source VM for its new config failed: {e}')
            return
        new_vmid = _create_pve_shell(tgt_mgr, task, create_data)
        if not new_vmid:
            return
        task.progress = 8

        # === TRANSFER ===
        task.set_phase('transfer')

        host_url = f"https://{src_mgr.host}"
        ssl_verify = getattr(src_mgr.config, 'ssl_verification', False)

        imported_volumes = []

        for idx, vdi in enumerate(vdi_list):
            if task.cancel_event.is_set():
                task.set_phase('failed', 'Cancelled' + _volumes_left(task, imported_volumes))
                return

            disk_key = f"disk-{idx}"
            task.log(f"Transferring {vdi['name'] or f'disk {idx}'} ({vdi['size']/(1024**3):.1f} GB)")

            # stream from XCP-ng -> PVE node via SSH pipe, with retry + resume-by-range.
            # #546: a single transient break in the XCP-ng export_raw_vdi stream used to
            # kill the whole multi-GB transfer (BrokenPipe surfaced from iter_content on
            # the READ side). We now allocate the target volume ONCE and resume the export
            # from the last byte written, freeing the partial volume if all attempts fail.
            base_export_url = f"{host_url}/export_raw_vdi?vdi={vdi['uuid']}&format=raw"

            total = vdi['size']
            copied = 0
            vol_id = ''
            dev_path = ''
            rbd_dev = ''
            ssh = None
            _MAX_ATTEMPTS = 5
            pve_host = pve_user = pve_pass = pve_key = None
            pve_port = 22

            try:
                pve_host = _resolve_pve_node_ip(tgt_mgr, task.target_node)
                if not pve_host:
                    task.set_phase('failed', f'Cannot resolve IP for PVE node {task.target_node}'
                                   + _volumes_left(task, imported_volumes))
                    return

                pve_user, pve_pass, pve_key, pve_port = _pve_login(tgt_mgr, pve_host, task.target_node)

                ssh = _connect_ssh(pve_host, pve_user, pve_pass,
                                   key_path=pve_key, port=pve_port,
                                   cluster_id=getattr(tgt_mgr, 'id', None))

                # allocate the target volume ONCE (resume writes into it at an offset); a part
                # KiB at the end counts whole, so an exact seek_bytes write can't ENOSPC
                vol_id, why = _alloc_raw_volume(ssh, task.target_storage, new_vmid, total)
                if not vol_id:
                    ssh.close()
                    task.set_phase('failed', f'pvesm alloc failed: {why}' + _volumes_left(task, imported_volumes))
                    return
                task.log(f"  Allocated {vol_id}")

                # get device/file path
                _, p_out, _ = ssh.exec_command(f"pvesm path {shlex.quote(vol_id)}", timeout=10)
                p_out.channel.recv_exit_status()
                dev_path = p_out.read().decode('utf-8', errors='replace').strip()
                if not dev_path:
                    left = _free_partial(ssh, vol_id)
                    ssh.close()
                    task.set_phase('failed', f'pvesm path returned empty for {vol_id}'
                                   + _left_behind(task, vol_id, left) + _volumes_left(task, imported_volumes))
                    return
                # an RBD image is written through a kernel device (#272: dd opens no rbd: url),
                # so it seeks and resumes like any other block device
                dev_path, rbd_dev = _rbd_block_device(ssh, tgt_mgr, task, vol_id, dev_path)

                # === retry/resume the export -> dd write loop ===
                # #546: resume on transient breaks. The budget counts CONSECUTIVE
                # no-progress attempts (a big disk on a flaky link that keeps advancing is
                # never capped — "never downscale for scale"), with a size-scaled hard cap
                # so a pathologically slow link still can't loop forever.
                last_err = 'unknown'
                transfer_ok = False
                stalls = 0
                attempts = 0
                hard_cap = max(_MAX_ATTEMPTS, (total >> 30) + 10)  # ~1 resume per GB + margin
                while stalls < _MAX_ATTEMPTS and attempts < hard_cap:
                    attempts += 1
                    progress_before = copied
                    # the session the pool's manager has now, for each attempt: it logs in anew
                    # during a long copy and logs the old one out, and XCP-ng drops an export
                    # that runs under that one
                    try:
                        session_ref = _xcp_session_ref(task.source_cluster, src_mgr)
                    except Exception as e:
                        last_err = f'no XAPI session for the export: {e}'
                        task.log(f"  {last_err}")
                        stalls += 1
                        time.sleep(min(30, 2 ** stalls))
                        continue

                    headers = None
                    if copied > 0:
                        headers = {'Range': f'bytes={copied}-'}

                    export_url = f"{base_export_url}&session_id={session_ref}"
                    export_resp = None
                    try:
                        try:
                            # MK Jan 2027 - one hop to a host of the pool and no other redirect:
                            # requests followed any, and the answer of the place it named
                            # became the disk (xapi_get)
                            export_resp = xapi_get(src_mgr, export_url, stream=True, verify=ssl_verify,
                                                   timeout=(30, 300), headers=headers)
                            export_resp.raise_for_status()
                        except XapiRedirectRefused as e:
                            # what the pool answered, not a link that dropped: asking again
                            # changes nothing, the failure below frees the partial volume
                            last_err = str(e)
                            task.log(f"  export refused: {last_err}")
                            break
                        except Exception as e:
                            last_err = f'export request failed: {type(e).__name__}: {str(e)[:160]}'
                            task.log(f"  export request failed: {last_err}")
                            stalls += 1
                            time.sleep(min(30, 2 ** stalls))
                            continue

                        # if we asked to resume, verify the server honoured it; otherwise
                        # (HTTP 200, or a 206 starting elsewhere) restart the disk from 0.
                        if copied > 0:
                            if export_resp.status_code == 200:
                                task.log("  resume: server ignored Range (HTTP 200) -> restarting from 0")
                                copied = 0
                            else:
                                cr = export_resp.headers.get('Content-Range', '')
                                mcr = re.match(r'bytes\s+(\d+)-', cr)
                                if not mcr or int(mcr.group(1)) != copied:
                                    # MK Dec 2026 - this answer starts elsewhere: written at 0 it
                                    # was a wrong prefix a later range filled up to the full size.
                                    # It goes unread, the next request asks for the disk from 0
                                    task.log(f"  resume: Content-Range {cr!r} != offset {copied} -> a new export from 0")
                                    copied = 0
                                    try:
                                        export_resp.close()
                                    except Exception:
                                        pass
                                    continue

                        seek = copied
                        # status=none: stderr carries ONLY errors (ENOSPC/zvol-full), no summary noise
                        write_cmd = (f"dd of={shlex.quote(dev_path)} bs=4M seek={seek} oflag=seek_bytes "
                                     f"conv=notrunc,fdatasync status=none")
                        dd_in, dd_out, dd_err = ssh.exec_command(write_cmd, timeout=7200)

                        stream_ok = True
                        try:
                            for chunk in export_resp.iter_content(chunk_size=_CHUNK_SIZE):
                                if task.cancel_event.is_set():
                                    try: dd_in.close()
                                    except Exception: pass
                                    left = _free_partial(ssh, vol_id, rbd_dev)
                                    ssh.close()
                                    task.set_phase('failed', 'Cancelled' + _left_behind(task, vol_id, left)
                                                   + _volumes_left(task, imported_volumes))
                                    return
                                dd_in.write(chunk)
                                copied += len(chunk)
                                task.update_progress(disk_key, copied, total)
                        except Exception as e:
                            # transient break (BrokenPipe/ProtocolError/ConnectionError)
                            stream_ok = False
                            last_err = f'{type(e).__name__}: {str(e)[:160]}'
                            task.log(f"  export stream broke at {copied}/{total} bytes: {last_err}")

                        # EOF -> dd flushes + fdatasyncs everything it received; drain stderr
                        # BEFORE recv_exit_status so a full stderr buffer can't stall the reap.
                        try:
                            dd_in.channel.shutdown_write()
                            dd_errmsg = dd_err.read().decode('utf-8', errors='replace')[:300]
                            dd_exit = dd_out.channel.recv_exit_status()
                        except Exception as e:
                            dd_exit, dd_errmsg = -1, str(e)[:200]

                        if dd_exit != 0:
                            # dd did NOT drain cleanly -> `copied` bytes are not proven durable,
                            # so it is not a safe resume offset: restart this disk from 0 (Issue 1).
                            last_err = f'dd exit {dd_exit}: {dd_errmsg or "unknown"}'
                            task.log(f"  dd write failed (exit {dd_exit}): {dd_errmsg} -> restarting from 0")
                            copied = 0
                        elif stream_ok and copied >= total:
                            transfer_ok = True
                    finally:
                        if export_resp is not None:
                            try: export_resp.close()
                            except Exception: pass

                    if transfer_ok:
                        break
                    # budget: made forward progress -> break was transient, keep going (reset);
                    # otherwise count it as a stall.
                    if copied > progress_before:
                        stalls = 0
                    else:
                        stalls += 1
                    time.sleep(min(30, 2 ** stalls))

                if not transfer_ok:
                    # free the partial volume so failed attempts don't leave orphans (#546)
                    left = _free_partial(ssh, vol_id, rbd_dev)
                    ssh.close()
                    task.set_phase('failed', f'Transfer failed after {attempts} attempt(s): {last_err}'
                                   + _left_behind(task, vol_id, left) + _volumes_left(task, imported_volumes))
                    return

                task.log(f"  Written {copied/(1024**3):.1f} GB to {vol_id}")
                imported_volumes.append({
                    'vol_id': vol_id, 'bootable': vdi.get('bootable', False),
                    'index': idx,
                })
                # PVE maps the image again when the guest starts, this map was only for dd
                _rbd_unmap(ssh, rbd_dev, task)
                rbd_dev = ''
                ssh.close()

            except Exception as e:
                logger.error(f"[XHM:{task.id}] transfer error: {e}")
                try:
                    if ssh: ssh.close()  # #546: don't leak the original SSH connection
                except Exception:
                    pass
                # #546: don't leave the partial target volume behind on an unexpected error
                left = ''
                if vol_id and pve_host and all(v['vol_id'] != vol_id for v in imported_volumes):
                    try:
                        _s = _connect_ssh(pve_host, pve_user, pve_pass, key_path=pve_key, port=pve_port,
                                          cluster_id=getattr(tgt_mgr, 'id', None))
                        left = _free_partial(_s, vol_id, rbd_dev)
                        try: _s.close()
                        except Exception: pass
                    except Exception as e2:
                        left = str(e2)[:160] or type(e2).__name__
                task.set_phase('failed', f'Transfer error: {e}' + _left_behind(task, vol_id, left)
                               + _volumes_left(task, imported_volumes))
                return

        if not imported_volumes:
            task.set_phase('failed', 'No disks were imported' + _volumes_left(task, imported_volumes))
            return

        task.progress = 80

        if task.cancel_event.is_set():
            # every disk is copied: the VM and its volumes stay for the user to look at or remove
            task.set_phase('failed', 'Cancelled' + _volumes_left(task, imported_volumes))
            return

        task.progress = 85


        # === ATTACHING ===
        task.set_phase('attaching')

        if not _still_the_moves_vm(tgt_mgr, task, new_vmid, imported_volumes):
            return
        if not _attach_pve_volumes(tgt_mgr, task, new_vmid, imported_volumes):
            return

        # EFI disk for UEFI. The Microsoft keys go to a guest that had Secure Boot on and to every
        # Windows one, as in the V2P import: its boot manager is signed by Microsoft, and without
        # the keys OVMF PXE-looped it. XCP-ng reads a missing secureboot key as off.
        if bios == 'ovmf':
            try:
                sb = str(platform.get('secureboot', '')).lower() in ('true', 'auto')
                keys = '1' if (sb or is_win) else '0'
                efi_data = {'efidisk0': f'{task.target_storage}:1,efitype=4m,pre-enrolled-keys={keys}'}
                tgt_mgr._api_post(
                    f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/nodes/{task.target_node}/qemu/{new_vmid}/config",
                    data=efi_data
                )
                task.log("Added EFI disk")
            except:
                task.log("Warning: EFI disk creation failed (non-critical)")

        task.progress = 92

        # boot order
        try:
            tgt_mgr._api_post(
                f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/nodes/{task.target_node}/qemu/{new_vmid}/config",
                data={'boot': 'order=scsi0'}
            )
        except:
            pass

        # start if requested
        started = False
        if task.start_after:
            try:
                time.sleep(2)  # give PVE a moment
                resp = tgt_mgr._api_post(
                    f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/nodes/{task.target_node}/qemu/{new_vmid}/status/start",
                    data={}
                )
                if resp.status_code == 200:
                    task.log(f"Started VM {new_vmid}")
                    started = True
                else:
                    said = _pve_said(resp)
                    task.log(f"Auto-start failed: HTTP {resp.status_code}" + (f" - {said}" if said else ''))
            except Exception as e:
                task.log(f"Auto-start failed: {e}")

        # remove source if requested, and only for a target that runs: the copy that is known to
        # work goes last
        if task.remove_source:
            if not (started and _pve_target_runs(tgt_mgr, task.target_node, new_vmid)):
                task.log(f"remove_source is set, but VM {new_vmid} does not run - the source VM stays on XCP-ng, "
                         f"remove it there once the target runs")
            else:
                try:
                    api.VM.destroy(vm_ref)
                    task.log("Source VM destroyed on XCP-ng")
                except Exception as e:
                    task.log(f"Warning: couldn't remove source VM: {e}")

        task.set_phase('completed')
        task.log(f"Migration complete! VM {task.vm_name} -> PVE VMID {new_vmid}")

    except Exception as exc:
        logger.exception(f"[XHM:{task.id}] unhandled error")
        task.set_phase('failed', str(exc) + _volumes_left(task, []))


def _run_pve_to_xcpng(task):
    """Proxmox -> XCP-ng: export raw disk via SSH, import via XAPI HTTP endpoint.

    MK: the harder direction - PVE doesn't have a clean HTTP export,
    so we SSH in and dd the raw disk, then stream it
    to XCP-ng's import_raw_vdi endpoint.
    """
    import os

    try:
        src_mgr = cluster_managers.get(task.source_cluster)
        tgt_mgr = cluster_managers.get(task.target_cluster)

        if not src_mgr or not src_mgr.is_connected:
            task.set_phase('failed', 'Source Proxmox not connected')
            return
        if not tgt_mgr or not tgt_mgr.is_connected:
            task.set_phase('failed', 'Target XCP-ng not connected')
            return
        if ssh_blocked_for(src_mgr) == 'SSH_DISABLED':
            task.set_phase('failed', _SSH_OFF.format(which='source'))
            return

        # === PLANNING ===
        task.set_phase('planning')
        task.progress = 2

        # get VM config from PVE
        vm_cfg_result = src_mgr.get_vm_config(task.source_node, int(task.source_vmid), 'qemu')
        if not vm_cfg_result.get('success'):
            task.set_phase('failed', f"Failed to get VM config: {vm_cfg_result.get('error')}")
            return

        cfg = vm_cfg_result.get('config', {})
        raw = cfg.get('raw', cfg)

        task.vm_name = task.vm_name or raw.get('name', f'vm-{task.source_vmid}')
        task.log(f"Source VM: {task.vm_name} (VMID {task.source_vmid})")
        source_identity = _pve_guest_identity(raw)

        ostype = raw.get('ostype', 'l26')
        memory_mb = int(raw.get('memory', 1024))
        vcpus = int(raw.get('cores', 1)) * int(raw.get('sockets', 1))
        bios = raw.get('bios', 'seabios')

        # parse disks
        disks = []
        for key, val in raw.items():
            if not isinstance(val, str):
                continue
            m = re.match(r'^(scsi|virtio|sata|ide)(\d+)$', key)
            if not m:
                continue
            if 'media=cdrom' in val or 'none' in val.split(',')[0]:
                continue
            # skip EFI/TPM
            if key in ('efidisk0', 'tpmstate0'):
                continue
            parts = val.split(',')
            vol_id = parts[0].strip()
            size_str = ''
            for p in parts[1:]:
                p = p.strip()
                if p.startswith('size='):
                    size_str = p.split('=')[1]
            size_bytes = _parse_pve_size(size_str) if size_str else 0
            disks.append({
                'key': key, 'volume': vol_id, 'size': size_bytes,
                'bus': m.group(1), 'index': int(m.group(2)),
            })

        bus_order = {'scsi': 0, 'virtio': 1, 'sata': 2, 'ide': 3}
        disks.sort(key=lambda d: (bus_order.get(d['bus'], 9), d['index']))

        if not disks:
            task.set_phase('failed', 'No disks found')
            return

        task.log(f"Found {len(disks)} disk(s)")

        # resolve disk paths on PVE node
        pve_host = _resolve_pve_node_ip(src_mgr, task.source_node)
        if not pve_host:
            task.set_phase('failed', f"Can't resolve PVE node {task.source_node}")
            return

        for d in disks:
            # MK Dec 2026 - the volume id is the guest config's, and this runs in a root shell
            # on the node: quoted, as every other value of a command here
            rc, out, err = _pve_node_exec(src_mgr, task.source_node,
                                          f"pvesm path {shlex.quote(d['volume'])}", timeout=30)
            if rc == 0 and out.strip():
                d['path'] = out.strip()
                # detect format
                # MK May 2026 (#398 mihsu81): qcow2-on-LVM disks live at
                # /dev/vg_*/vm-*-disk-*.qcow2 which has no `/images/` segment
                # — the previous check missed them and labeled them raw, then
                # the export step tried `dd` instead of `qemu-img convert` on
                # an actual qcow2 stream and the imported VDI was unbootable.
                # PVE's volume-id convention is reliable: `.qcow2` suffix on
                # the volid → qcow2 inside. Filesystem-vs-block-device path
                # shape is irrelevant for format detection.
                # A dir/NFS/CIFS storage holds .vmdk images as well; read as raw
                # they went up as VMDK container bytes and the VDI did not boot.
                d['format'] = _pve_image_format(d['path'])
                # librbd gives an rbd: URI, krbd a /dev/rbd* device that is unmapped while
                # the guest is stopped
                d['rbd'] = d['path'].startswith(('rbd:', '/dev/rbd'))
            else:
                # fallback: try to figure out path from volume id
                d['path'] = None
                d['format'] = 'raw'
            task.log(f"  {d['key']}: {d['volume']} -> {d.get('path', 'unknown')} ({d['format']})")

        # MK Dec 2026 - asked again before the first VDI is made: the plan was read earlier,
        # and nothing may be left on the pool or the node by a disk that cannot go
        refused = _xcp_export_refusal([d for d in disks if d.get('path')])
        if refused:
            task.set_phase('failed', refused)
            return

        task.progress = 5

        if task.cancel_event.is_set():
            task.set_phase('failed', 'Cancelled')
            return

        # === TRANSFER ===
        task.set_phase('transfer')

        if not tgt_mgr._api():
            task.set_phase('failed', 'Cannot connect to XCP-ng XAPI')
            return

        try:
            _xcp_session_ref(task.target_cluster, tgt_mgr)
        except Exception:
            task.set_phase('failed', 'Cannot get XAPI session ref')
            return
        # each call and each upload takes the session the pool's manager has then, the
        # one of the start is logged out once the manager logs in anew
        xapi = _LiveXapi(task.target_cluster, tgt_mgr)

        xcp_host_url = f"https://{tgt_mgr.host}"
        ssl_verify = getattr(tgt_mgr.config, 'ssl_verification', False)

        # find target SR
        target_sr_ref = None
        try:
            sr_refs = xapi.SR.get_all()
            for sr_ref in sr_refs:
                sr_rec = xapi.SR.get_record(sr_ref)
                sr_name = sr_rec.get('name_label', '')
                sr_uuid = sr_rec.get('uuid', '')
                if sr_name == task.target_storage or sr_uuid == task.target_storage:
                    target_sr_ref = sr_ref
                    break
        except Exception as e:
            task.set_phase('failed', f'Failed to find target SR: {e}')
            return

        if not target_sr_ref:
            task.set_phase('failed', f'Storage repository "{task.target_storage}" not found on XCP-ng')
            return

        created_vdis = []  # keep track for attaching later

        for idx, disk in enumerate(disks):
            if task.cancel_event.is_set():
                task.set_phase('failed', 'Cancelled')
                return

            disk_key = f"disk-{idx}"
            total = disk['size']
            task.log(f"Transferring {disk['key']} ({total/(1024**3):.1f} GB)")

            if not disk.get('path'):
                task.log(f"  Skipping {disk['key']}: couldn't resolve path")
                continue

            # create VDI on target SR
            vdi_rec = {
                'name_label': f"{task.vm_name} disk {idx}",
                'name_description': f'Migrated from Proxmox (VMID {task.source_vmid})',
                'SR': target_sr_ref,
                'virtual_size': str(total),
                'type': 'user',
                'sharable': False,
                'read_only': False,
                'other_config': {},
            }
            try:
                new_vdi_ref = xapi.VDI.create(vdi_rec)
            except Exception as e:
                task.set_phase('failed', f'VDI creation failed: {e}' + _drop_vdis(task, xapi, created_vdis))
                return
            try:
                new_vdi_uuid = xapi.VDI.get_uuid(new_vdi_ref)
            except Exception as e:
                # MK Dec 2026 - the VDI is on the SR once create answered: it goes with the others
                task.set_phase('failed', f'VDI creation failed: {e}'
                               + _drop_vdis(task, xapi, [{'ref': new_vdi_ref}] + created_vdis))
                return
            # MK Dec 2026 - a disk that fails takes this VDI and those of the disks before it
            # along, as the copy from ESXi does; it left them on the SR
            mine = [{'ref': new_vdi_ref, 'uuid': new_vdi_uuid}] + created_vdis

            task.log(f"  Created VDI {new_vdi_uuid}")

            # SSH into PVE, stream disk -> PegaProx -> HTTP PUT to XCP-ng
            try:
                # read per disk, before the export starts: no session of an earlier disk
                session_ref = _xcp_session_ref(task.target_cluster, tgt_mgr)
                pve_user, pve_pass, pve_key, pve_port = _pve_login(src_mgr, pve_host, task.source_node)

                ssh = _connect_ssh(pve_host, pve_user, pve_pass,
                                   key_path=pve_key, port=pve_port,
                                   cluster_id=getattr(src_mgr, 'id', None))

                # NS: for LVM-thin (local-lvm), the LV might not be activated
                # when the VM is stopped. Activate before reading.
                if '/dev/' in disk['path']:
                    ssh.exec_command(f"lvchange -ay {shlex.quote(disk['path'])} 2>/dev/null", timeout=10)
                    time.sleep(0.5)  # give udev a moment

                # only raw images get here, qcow2, vmdk and rbd ones were turned away before the
                # first VDI (_xcp_export_refusal says why). The path is what pvesm path printed:
                # quoted whole, a ' in it closed the old quotes
                export_cmd = f"dd {shlex.quote('if=' + disk['path'])} bs=4M status=none"

                stdin_ch, stdout_ch, stderr_ch = ssh.exec_command(export_cmd, timeout=7200)
                stdout_stream = stdout_ch

                # quick sanity: wait a moment and check if cmd already died
                time.sleep(1)
                if stdout_ch.channel.exit_status_ready():
                    exit_code = stdout_ch.channel.recv_exit_status()
                    err_out = stderr_ch.read().decode('utf-8', errors='replace')[:500]
                    ssh.close()
                    task.log(f"  Export command failed (exit {exit_code}): {err_out}")
                    task.set_phase('failed', f'Disk export failed: {err_out[:200] or "no output"}'
                                   + _drop_vdis(task, xapi, mine))
                    return

                # upload to XCP-ng via import_raw_vdi
                import_url = (f"{xcp_host_url}/import_raw_vdi?"
                              f"session_id={session_ref}&vdi={new_vdi_uuid}&format=raw")

                # NS: must use file-like wrapper, not generator - requests adds
                # Transfer-Encoding: chunked for generators even with Content-Length
                # and XAPI chokes on the conflicting headers
                body = _StreamBody(stdout_stream, total,
                                   lambda n: task.update_progress(disk_key, n, total))

                # an upload into the pool: the guard of an automatic group asks first and
                # once its connection is up (#625)
                # MK Jan 2027 - no redirect: requests made a 302 a GET at whatever place the
                # pool named, and a 200 from there passed for a stored disk
                resp = ha_transport.http('PUT', import_url, data=body, verify=ssl_verify,
                                         headers={'Content-Type': 'application/octet-stream'},
                                         timeout=7200, allow_redirects=False)
                copied = body._read

                # read stderr in case dd had warnings
                try:
                    dd_err = stderr_ch.read().decode('utf-8', errors='replace')[:500]
                    if dd_err.strip():
                        task.log(f"  dd stderr: {dd_err.strip()}")
                except:
                    pass

                ssh.close()

                if resp.status_code not in (200, 204):
                    task.log(f"  import_raw_vdi failed: HTTP {resp.status_code}")
                    task.set_phase('failed', f'VDI import failed: HTTP {resp.status_code}' + _drop_vdis(task, xapi, mine))
                    return

                # catch empty transfers - dd might have failed silently
                if copied == 0:
                    task.log(f"  Transfer produced 0 bytes - disk may not exist or be inaccessible")
                    task.set_phase('failed', 'Disk transfer produced 0 bytes' + _drop_vdis(task, xapi, mine))
                    return

                task.log(f"  Imported {copied/(1024**3):.1f} GB to VDI {new_vdi_uuid}")
                created_vdis.append({
                    'ref': new_vdi_ref,
                    'uuid': new_vdi_uuid,
                    'index': idx,
                    'bootable': idx == 0,
                })

            except Exception as e:
                logger.error(f"[XHM:{task.id}] disk transfer error: {e}")
                task.set_phase('failed', f'Disk transfer error: {e}' + _drop_vdis(task, xapi, mine))
                return

        if not created_vdis:
            task.set_phase('failed', 'No disks transferred')
            return

        task.progress = 80

        # === CREATING ===
        task.set_phase('creating')

        xcp_template = _PVE_TO_XCP_OSTYPE.get(ostype, 'Other install media')
        task.log(f"Creating XCP-ng VM from template: {xcp_template}")

        # find template
        # NS Jan 2027 - not a snapshot: XAPI flags those as templates too, and their name is
        # whatever the guest's owner typed, so the new VM could have been a copy of that guest
        vm_template_ref = None
        try:
            all_vms = xapi.VM.get_all()
            for tpl_ref in all_vms:
                if xapi.VM.get_is_a_template(tpl_ref) and not xapi.VM.get_is_a_snapshot(tpl_ref):
                    label = xapi.VM.get_name_label(tpl_ref)
                    if label == xcp_template:
                        vm_template_ref = tpl_ref
                        break
            if not vm_template_ref:
                # fallback to 'Other install media'
                for tpl_ref in all_vms:
                    if xapi.VM.get_is_a_template(tpl_ref) and not xapi.VM.get_is_a_snapshot(tpl_ref):
                        label = xapi.VM.get_name_label(tpl_ref)
                        if label == 'Other install media':
                            vm_template_ref = tpl_ref
                            break
        except Exception as e:
            task.set_phase('failed', f'Template search failed: {e}')
            return

        if not vm_template_ref:
            task.set_phase('failed', 'No suitable XCP-ng template found')
            return

        # clone template
        try:
            new_vm_ref = xapi.VM.clone(vm_template_ref, task.vm_name)
            xapi.VM.set_is_a_template(new_vm_ref, False)
        except Exception as e:
            task.set_phase('failed', f'VM clone from template failed: {e}')
            return

        # configure VM
        try:
            # remove template VBDs first (they have empty disks)
            _xcp_drop_template_disks(xapi, new_vm_ref)

            # set properties
            xapi.VM.set_name_description(new_vm_ref,
                f'Migrated from Proxmox (VMID {task.source_vmid}) by PegaProx')
            xapi.VM.set_VCPUs_max(new_vm_ref, str(vcpus))
            xapi.VM.set_VCPUs_at_startup(new_vm_ref, str(vcpus))

            mem_bytes = str(memory_mb * 1024 * 1024)
            xapi.VM.set_memory_limits(new_vm_ref, mem_bytes, mem_bytes, mem_bytes, mem_bytes)

            # boot policy
            if bios == 'ovmf':
                xapi.VM.set_HVM_boot_policy(new_vm_ref, 'BIOS order')
                # UEFI: set firmware to uefi in platform
                platform = xapi.VM.get_platform(new_vm_ref)
                platform['device-model'] = 'qemu-upstream-uefi'
                xapi.VM.set_platform(new_vm_ref, platform)
            else:
                xapi.VM.set_HVM_boot_policy(new_vm_ref, 'BIOS order')
                xapi.VM.set_HVM_boot_params(new_vm_ref, {'order': 'cd'})

        except Exception as e:
            task.log(f"Warning: VM config failed: {e}")

        new_uuid = xapi.VM.get_uuid(new_vm_ref)
        task.log(f"Created VM {task.vm_name} (UUID: {new_uuid})")
        task.progress = 85

        # === ATTACHING ===
        task.set_phase('attaching')

        # attach VDIs
        attach_failed = []
        for vdi_info in created_vdis:
            try:
                xapi.VBD.create(_xcp_disk_vbd(new_vm_ref, vdi_info))
                task.log(f"Attached VDI {vdi_info['uuid']} as device {vdi_info['index']}")
            except Exception as e:
                attach_failed.append(f"device {vdi_info['index']}: {e}")
        if attach_failed:
            task.set_phase('failed', f"Disks could not be attached, the source VM stays; VM {task.vm_name} ({new_uuid}) "
                                     f"and its VDIs ({', '.join(v['uuid'] for v in created_vdis)}) are left on the pool: "
                                     f"{'; '.join(attach_failed)}")
            return

        # attach networks
        net_map = task.network_map or {}
        pve_nets = []
        for key, val in raw.items():
            nm = re.match(r'^net(\d+)$', key)
            if nm and isinstance(val, str):
                pve_nets.append((int(nm.group(1)), val))
        pve_nets.sort(key=lambda x: x[0])

        for net_idx, net_val in pve_nets[:4]:
            # parse bridge from PVE net config
            pve_bridge = 'vmbr0'
            for p in net_val.split(','):
                if p.strip().startswith('bridge='):
                    pve_bridge = p.strip().split('=')[1]
            target_net = net_map.get(pve_bridge, net_map.get(str(net_idx), ''))

            if target_net:
                try:
                    _xcp_attach_network(xapi, new_vm_ref, target_net, str(net_idx))
                    task.log(f"Attached network {target_net} as device {net_idx}")
                except Exception as e:
                    task.log(f"Warning: network attach failed: {e}")

        task.progress = 95

        # start if requested
        started = False
        if task.start_after:
            try:
                time.sleep(2)
                xapi.Async.VM.start(new_vm_ref, False, False)
                task.log(f"Started VM on XCP-ng")
                started = True
            except Exception as e:
                task.log(f"Auto-start failed: {e}")

        # cleanup source, once the target runs: the async start above can still fail
        if task.remove_source and not (started and _xcp_target_runs(xapi, new_vm_ref)):
            task.log(f"remove_source is set, but VM {task.vm_name} does not run on XCP-ng - the source VM "
                     f"{task.source_vmid} stays on Proxmox, remove it there once the target runs")
        elif task.remove_source:
            try:
                # NS Oct 2026 (#1079) - hours can pass since planning, and a VMID freed in
                # the meantime may already belong to somebody else's new guest. Destroy only
                # the guest that was copied.
                now = src_mgr.get_vm_config(task.source_node, int(task.source_vmid), 'qemu')
                now_cfg = now.get('config', {}) if now.get('success') else None
                now_raw = now_cfg.get('raw', now_cfg) if now_cfg is not None else None
                if now_raw is None or _pve_guest_identity(now_raw) != source_identity:
                    task.log(f"Source VM {task.source_vmid} is no longer the guest that was "
                             f"copied - left in place, remove it by hand if needed")
                else:
                    # MK Jan 2027 - a refused destroy was logged as done; the number is freed,
                    # and what is kept on it dropped as a delete drops it, only once it went
                    rc, _out, err = _pve_node_exec(src_mgr, task.source_node,
                                                   f"qm destroy {int(task.source_vmid)} --purge", timeout=120)
                    if rc != 0:
                        raise RuntimeError((err or '').strip()[:200] or f"qm destroy exited with {rc}")
                    task.log("Source VM destroyed on Proxmox")
                    from pegaprox.core.manager import guest_left
                    guest_left(src_mgr.id, 'qemu', int(task.source_vmid), getattr(src_mgr, 'logger', None))
            except Exception as e:
                task.log(f"Source cleanup failed: {e}")

        # register VMID in XCP-ng DB
        try:
            from pegaprox.core.db import get_db
            db = get_db()
            new_vmid = db.xcpng_get_vmid(tgt_mgr.id, new_uuid)
            task.target_vmid = new_vmid
        except:
            task.target_vmid = new_uuid

        task.set_phase('completed')
        task.log(f"Migration complete! {task.vm_name} -> XCP-ng ({new_uuid})")

    except Exception as exc:
        logger.exception(f"[XHM:{task.id}] unhandled error in pve_to_xcpng")
        task.set_phase('failed', str(exc))


# ============================================================
# helpers
# ============================================================

def _pve_said(resp):
    """The reason in a PVE error answer: its message, and the errors of a refused parameter."""
    try:
        body = resp.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return (getattr(resp, 'text', '') or '')[:200]
    said = [str(body.get('message') or '')]
    if isinstance(body.get('errors'), dict):
        said += [f'{k}: {v}' for k, v in body['errors'].items()]
    return ' '.join(' '.join(said).split())[:200]


_VMID_TRIES = 5          # creates under a new nextid after PVE refused one
_READ_BACK_WAIT = 60     # seconds a create without an answer is read back for


def _pve_marker(task):
    """What the description of the VM a move makes names: only that VM counts as the move's."""
    return f'(migration {task.id})'


def _pve_shell_is_ours(tgt_mgr, task, vmid):
    """Whether VM vmid on the target node is the one this move created, its create through:
    read back for a while after a create that got no answer."""
    url = f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/nodes/{task.target_node}/qemu/{vmid}/config"
    end = time.monotonic() + _READ_BACK_WAIT
    while True:
        try:
            r = tgt_mgr._api_get(url)
            raw = (r.json() or {}).get('data') if r.status_code == 200 else None
        except Exception:
            raw = None
        if isinstance(raw, dict) and _pve_marker(task) in str(raw.get('description') or '') \
                and not raw.get('lock'):
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(5)


def _still_the_moves_vm(tgt_mgr, task, vmid, volumes):
    """Whether VM vmid is still the one this move made, read right before its disks go to it.

    MK Jan 2027 - one deleted during the copy freed the number, and a guest made then would
    get the copied disks attached. A VM whose notes do not name the move gets none: the
    copied volumes are freed, no VM of the move holds them, and the run fails. A config
    that cannot be read, or holds nothing that tells, is left to the attach."""
    url = f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/nodes/{task.target_node}/qemu/{vmid}/config"
    try:
        r = tgt_mgr._api_get(url)
        raw = (r.json() or {}).get('data') if r.status_code == 200 else None
    except Exception:
        raw = None
    if not isinstance(raw, dict) or _pve_marker(task) in str(raw.get('description') or '') \
            or not any(raw.get(k) for k in ('smbios1', 'vmgenid', 'meta', 'name', 'description')):
        return True
    stays = []
    for v in volumes:
        try:
            rc, _out, _err = _pve_node_exec(tgt_mgr, task.target_node, f"pvesm free {shlex.quote(v['vol_id'])}",
                                            timeout=120)
        except Exception:
            rc = 1
        if rc != 0:
            stays.append(v['vol_id'])
    left = (f"; the copied volumes {', '.join(stays)} could not be freed: remove each with 'pvesm free <volume>'"
            if stays else '; the copied volumes were freed')
    task.set_phase('failed', f"VM {vmid} on {task.target_node} is no longer the VM this move made, it gets no disk - "
                             f"the source VM stays{left}")
    return False


def _create_pve_shell(tgt_mgr, task, create_data):
    """Create the VM the copied disks go to, without a disk: its VMID once the create has
    finished, None once the run failed (nothing of it is stored on the target then).

    MK Jan 2027 - both legs onto Proxmox VE read /cluster/nextid, which reserves nothing,
    stored every disk under that number, and created the VM last. For the hours of the copy
    the number was free: a guest created meanwhile got it, and the copied disks showed as
    its own volumes to whoever it belongs to; a run that failed left them there for the
    next guest. The VM holds the number first now, as the ESXi import in v2p does, and its
    description names the move. A create PVE refuses goes again under the next free number
    while nextid gives another one, a few times; one without an answer is never sent again
    (it may have gone through), the VM is read back instead."""
    import requests
    node = task.target_node
    url = f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/nodes/{node}/qemu"
    data = dict(create_data)
    data['description'] = f"{data.get('description') or 'Moved by PegaProx'} {_pve_marker(task)}"
    resp = None
    for attempt in range(_VMID_TRIES):
        vmid = data['vmid']
        try:
            resp = tgt_mgr._api_post(url, data=dict(data))
        except (requests.exceptions.RequestException, OSError) as e:
            task.log(f"The create of VM {vmid} got no answer ({type(e).__name__}): reading it back")
            if _pve_shell_is_ours(tgt_mgr, task, vmid):
                resp = None
                break
            task.set_phase('failed', f"VM creation failed: {e} - nothing was copied, the source VM stays; should "
                                     f"VM {vmid} show up on {node} with '{_pve_marker(task)}' in its notes, delete it")
            return None
        except Exception as e:
            task.set_phase('failed', f'VM creation failed: {e} - nothing was copied, the source VM stays')
            return None
        if resp.status_code in (200, 201):
            break
        said = _pve_said(resp)
        again = _next_pve_vmid(tgt_mgr) if attempt + 1 < _VMID_TRIES else None
        if again and str(again) != str(vmid):
            task.log(f"VM {vmid} could not be created ({said or f'HTTP {resp.status_code}'}), VM {again} is next")
            if data.get('name') == f'vm-{vmid}':
                data['name'] = f'vm-{again}'
            data['vmid'] = task.target_vmid = again
            continue
        task.set_phase('failed', f"Failed to create VM {vmid}: {said or f'HTTP {resp.status_code}'} - nothing was "
                                 f"copied, the source VM stays")
        return None
    vmid = data['vmid']
    # the create answers with its task, and the VM is locked until that is through
    try:
        upid = resp.json().get('data') if resp is not None else None
    except (ValueError, AttributeError):
        upid = None
    if isinstance(upid, str) and upid.startswith('UPID:') and not tgt_mgr._wait_for_task(node, upid, timeout=300):
        task.set_phase('failed', f"Creating VM {vmid} did not finish - nothing was copied, the source VM stays; once "
                                 f"its create ended, delete VM {vmid} on {node}")
        return None
    task._pve_shell = vmid
    task.target_vmid = vmid
    task.log(f"Created VM {vmid} on {node}, its disks follow")
    return vmid


def _pve_target_runs(tgt_mgr, node, vmid, wait=60, poll=2):
    """True once the migrated VM reports running on Proxmox, False after wait seconds."""
    deadline = time.monotonic() + wait
    while True:
        try:
            r = tgt_mgr._api_get(f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/nodes/{node}"
                                 f"/qemu/{vmid}/status/current")
            if r.status_code == 200 and (r.json().get('data') or {}).get('status') == 'running':
                return True
        except Exception:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll)


def _xcp_target_runs(xapi, vm_ref, wait=60, poll=2):
    """True once the migrated VM is Running on XCP-ng, False after wait seconds."""
    deadline = time.monotonic() + wait
    while True:
        try:
            if str(xapi.VM.get_power_state(vm_ref)) == 'Running':
                return True
        except Exception:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll)


def _attach_pve_volumes(tgt_mgr, task, new_vmid, volumes):
    # JB Nov 2026 - these were warnings, and the run went on to destroy the source and say completed with a
    # target that had no disk. A copy that is not attached is no copy yet
    # PUT, the synchronous call: a 200 means the disk is in the config. POST answers 200 with a task that can still fail.
    # PVE itself waits up to 10 s for the config lock, so more than the default timeout here
    # MK Nov 2026 - onto an OCFS2 datastore with aio=native: PVE's io_uring fails there once the disk grows.
    # The datastore's discard and error policy go along; the volume id is all the drive names otherwise
    from pegaprox.background import ocfs2_aio
    cid = getattr(task, 'target_cluster', None)
    failed = []
    for vol in volumes:
        try:
            resp = tgt_mgr._api_put(
                f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/nodes/{task.target_node}/qemu/{new_vmid}/config",
                data={f'scsi{vol["index"]}': vol['vol_id'] + ocfs2_aio.attach_suffix(cid, vol['vol_id'], options='')},
                timeout=60)
            if resp.status_code == 200:
                task.log(f"Attached {vol['vol_id']} as scsi{vol['index']}")
            else:
                said = _pve_said(resp)
                failed.append(f"scsi{vol['index']}: HTTP {resp.status_code}" + (f" - {said}" if said else ''))
        except Exception as e:
            failed.append(f"scsi{vol['index']}: {e}")
    if failed:
        task.set_phase('failed', f"Disks could not be attached, the source VM stays; VM {new_vmid} on {task.target_node} "
                                 f"and its volumes ({', '.join(v['vol_id'] for v in volumes)}) are left in place: "
                                 f"{'; '.join(failed)}")
        return False
    # MK Dec 2026 - on an OCFS2 datastore the VM gets the hookscript of the VM start guard, set
    # here and confirmed before anything starts the VM: queued (guard_soon), a slow config read
    # or SSH login left it unset when the start went out. 'skipped' is a VM the guard does not
    # cover (or a guard that is off); one it covers and could not get stays off
    try:
        from pegaprox.core import ocfs2_vmguard
        guarded = ocfs2_vmguard.guard_vm(tgt_mgr, cid, new_vmid, 'import')
    except Exception as e:
        logger.warning(f"VM start guard of VM {new_vmid}: {type(e).__name__}: {e}")
        guarded = 'failed'
    if guarded == 'failed':
        task.set_phase('failed', f"The VM start guard of the OCFS2 datastore could not be set on VM {new_vmid}, so "
                                 f"it is not started and the source VM stays; VM {new_vmid} on {task.target_node} "
                                 f"and its volumes are in place. Set the guard in the OCFS2 panel, then start the VM.")
        return False
    return True


def _pve_guest_identity(raw):
    """The config keys that tell a guest apart from a later one under the same VMID.

    PVE generates smbios1 (uuid), vmgenid and meta (ctime) for every new guest, so a guest
    created after the copy started differs in all three; name catches the rest."""
    raw = raw if isinstance(raw, dict) else {}
    return {k: raw.get(k) for k in ('smbios1', 'vmgenid', 'meta', 'name') if raw.get(k)}


def _pve_vm_name(task, name, vmid):
    """The name of the new guest as Proxmox VE takes it: a DNS name. XCP-ng and ESXi names
    carry spaces and underscores, and the create call refused them once every disk was
    copied. The ESXi import in v2p names its guests by the same rule."""
    raw = str(name or '')
    pve = re.sub(r'-{2,}', '-', re.sub(r'[^a-zA-Z0-9\-]', '-', raw)).strip('-')
    if not pve:
        pve = f'vm-{vmid}'
    elif not pve[0].isalpha():
        pve = f'vm-{pve}'
    pve = pve[:63].rstrip('-')
    if raw and pve != raw:
        task.log(f"VM name '{raw}' is '{pve}' on Proxmox VE (it takes DNS names only)")
    return pve


def _next_pve_vmid(pve_mgr):
    """Ask the target cluster for the next free VMID.

    MK Sep 2026 - the ESXi->PVE leg called this by name since 0.9.2 but nobody ever
    wrote it, so that migration died on a NameError before it transferred a byte. The
    XCP-ng->PVE leg had the same three lines inline; both use this now.
    """
    try:
        nxt = pve_mgr._api_get(
            f"https://{pve_mgr.host}:{pve_mgr.api_port}/api2/json/cluster/nextid")
        if nxt.status_code == 200:
            return int(nxt.json().get('data', 100))
    except Exception as e:
        logger.warning(f"nextid lookup on {pve_mgr.host} failed: {e}")
    return None


def _pve_login(pve_mgr, host, node):
    """(user, password, key, port) a migration leg logs in to the Proxmox VE node `node`
    at `host` with. One place for the three legs: the password and the port are picked
    for the same node at the same address, and behind one forward for several nodes the
    port is what names the node."""
    cfg = pve_mgr.config
    return (node_login(cfg), ssh_password_to(pve_mgr, host, node),
            getattr(cfg, 'ssh_key', ''), ssh_port_of(cfg, node, host))


def _resolve_pve_node_ip(pve_mgr, node_name):
    """Get the SSH-reachable IP of a Proxmox node: the manager's answer, then the cluster's.
    Always the plain address, never '[addr]': it goes to paramiko and the host-key pin."""
    # the node's own addresses go into the manager's address book, for its password (#1136)
    from pegaprox.core import node_creds
    # an address node_endpoints gives the node goes first, and into no address book: one
    # forward can stand for several nodes (manager.node_for_address). For a node of the
    # cluster only, the name comes with the request: the entry of a node that left
    # would get this cluster's login
    in_map = getattr(pve_mgr, 'configured_host', None)
    configured = in_map(node_name) if callable(in_map) else None
    if configured:
        return configured
    # MK Jan 2027 - the first bridge address of /nodes/<node>/network came first here. That
    # list holds what is saved in interfaces.new and never applied, which a node.network
    # holder can write: 10.66.0.66 staged on vmbr0 got the cluster's root login offered at
    # the next migration, and went into the address book with it. The manager places the
    # node by name (STEP 2 of its resolver reads the list without what is only staged), the
    # address the cluster gives it comes next, and the connected host stands in only on a
    # cluster of that one node. It used to stand in for every node, and in a cluster of
    # several the migration ran its commands on another node.
    try:
        resolve = getattr(pve_mgr, 'member_node_ip', None)
        ip = resolve(node_name) if callable(resolve) else None
        if ip:
            return bare_host(ip)
    except Exception:
        pass
    members = {}
    try:
        if hasattr(pve_mgr, 'nodes') and pve_mgr.nodes:
            members = pve_mgr.nodes
            node_info = members.get(node_name, {})
            if node_info.get('ip'):
                node_creds.note_address(getattr(pve_mgr, 'id', None), node_name, node_info['ip'])
                return bare_host(node_info['ip'])
    except:
        pass
    if len(members) == 1 and node_name in members:
        return bare_host(pve_mgr.host)
    return None


def _pkey_from_text(paramiko, text):
    """A private key given as its text, or None when it reads as none of the kinds."""
    import io
    for name in ('RSAKey', 'Ed25519Key', 'ECDSAKey', 'DSSKey'):
        klass = getattr(paramiko, name, None)
        if klass is None:
            continue
        try:
            return klass.from_private_key(io.StringIO(text))
        except Exception:
            continue
    return None


def _connect_ssh(host, user, password, key_path=None, port=22, cluster_id=None):
    """Connect to SSH with multiple auth methods (matches _ssh_exec behavior).
    Returns connected paramiko.SSHClient or raises Exception. `cluster_id`: the Proxmox
    VE cluster the host is a node of, whose federation lease its commands need."""
    import paramiko
    from pegaprox.utils.ssh_security import apply_host_key_policy, persist_host_keys, verify_transport_host_key

    # the same plain address for all three ways in and for the pin each one checks
    host = bare_host(host)
    client = paramiko.SSHClient()
    apply_host_key_policy(client, paramiko)

    # try key-based first: a key file, or the key text a cluster stores (config.ssh_key)
    key = None
    if key_path:
        if os.path.exists(key_path):
            key = {'key_filename': key_path}
        else:
            pkey = _pkey_from_text(paramiko, key_path)
            if pkey is not None:
                key = {'pkey': pkey, 'allow_agent': False, 'look_for_keys': False}
    if key:
        try:
            client.connect(host, port=port, username=user, timeout=30, **key)
            persist_host_keys(client)
            try: client.get_transport().set_keepalive(30)  # #546: keep the channel alive through long disk transfers
            except Exception: pass
            return ha_transport.guard_client(client, host, cluster_id=cluster_id)
        except Exception as e:
            logger.debug(f"[SSH] key auth failed for {user}@{host}: {e}")

    # '' from ssh_password_for (a token cluster, SSH off): offer sshd nothing at all
    if not password:
        raise Exception(f"no SSH password to offer {user}@{host} and no key that worked")

    # keyboard-interactive via Transport (some hosts require this)
    transport = None
    try:
        # MK Dec 2026 - our own socket with a connect timeout: Transport((host, port)) connects
        # without one, and a host that drops the packets held the migration for the kernel's
        # SYN retries (about 127 s) on top of the 30 s each of the other two ways in
        import socket as _socket
        transport = paramiko.Transport(_socket.create_connection((host, port), timeout=30))
        transport.connect()
        verify_transport_host_key(transport, host, paramiko, port=port)

        def _ki_handler(title, instructions, prompt_list):
            return [password] * len(prompt_list)

        transport.auth_interactive(user, _ki_handler)
        if transport.is_authenticated():
            client._transport = transport
            try: transport.set_keepalive(30)  # #546: keep the channel alive through long disk transfers
            except Exception: pass
            return ha_transport.guard_client(client, host, cluster_id=cluster_id)
        transport.close()
    except Exception as e:
        logger.debug(f"[SSH] keyboard-interactive failed for {user}@{host}: {e}")
        try:
            transport.close()
        except Exception:
            pass

    # standard password auth
    client2 = paramiko.SSHClient()
    apply_host_key_policy(client2, paramiko)
    client2.connect(host, port=port, username=user, password=password,
                    timeout=30, allow_agent=False, look_for_keys=False)
    persist_host_keys(client2)
    try: client2.get_transport().set_keepalive(30)  # #546: keep the channel alive through long disk transfers
    except Exception: pass
    return ha_transport.guard_client(client2, host, cluster_id=cluster_id)


def _scp_host(host):
    """The host part of user@host:path for scp and sshfs. An IPv6 literal goes in
    brackets there, or its colons read as the path separator (#1158)."""
    h = bare_host(host)
    return f'[{h}]' if is_ipv6_literal(h) else h


class _Left(str):
    """Why a partial volume stayed; `mapped` the kernel map of it that stayed as well"""
    mapped = ''


def _free_partial(ssh, vol_id, mapped=''):
    """Free the partial target volume of a failed transfer. '' when it went, else why not:
    pvesm's error, or what the call raised (a refused lease too). `mapped`: the kernel map
    of an RBD image this run made, undone first, as Ceph removes no image that is mapped.

    MK Dec 2026 - an unmap that failed was dropped and the operator was told pvesm free only,
    which Ceph refuses while the map is there: the device and its error come back now."""
    if mapped:
        unmapped = _rbd_unmap(ssh, mapped)
        if unmapped:
            left = _Left(f'{mapped} stays mapped ({unmapped})')
            left.mapped = mapped
            return left
    try:
        _, out, err = ssh.exec_command(f"pvesm free {shlex.quote(vol_id)}", timeout=15)
        why = err.read().decode('utf-8', errors='replace').strip()[:160]
        rc = out.channel.recv_exit_status()
        return '' if rc == 0 else (why or f'exit {rc}')
    except Exception as e:
        return str(e)[:160] or type(e).__name__


def _left_behind(task, vol_id, why):
    """What the failed phase adds when the partial volume could not be freed."""
    if not why:
        return ''
    logger.warning(f"[XHM:{task.id}] partial volume {vol_id} not freed: {why}")
    mapped = getattr(why, 'mapped', '')
    if mapped:
        return (f" - the partial volume {vol_id} stays on {task.target_storage}, mapped as {mapped} "
                f"({why}): run 'rbd unmap {mapped}' on {task.target_node}, then 'pvesm free {vol_id}'")
    return (f" - the partial volume {vol_id} stays on {task.target_storage}: remove it with "
            f"'pvesm free {vol_id}'")


def _volumes_left(task, volumes):
    """What a run that failed before its disks were attached adds about what it leaves: the
    VM it made for them (_create_pve_shell), which holds the volumes it copied."""
    vols = [v['vol_id'] for v in volumes or () if v.get('vol_id')]
    shell = getattr(task, '_pve_shell', None)
    if vols:
        logger.warning(f"[XHM:{task.id}] copied volumes left on {task.target_node}: {', '.join(vols)}")
    if shell:
        held = f"holds the copied volumes ({', '.join(vols)})" if vols else 'has no disk yet'
        return (f" - the source VM stays; VM {shell} on {task.target_node}, made for this move, {held}: "
                f"delete it with its disks to remove what the move made")
    if not vols:
        return ''
    return (f" - the source VM stays; the copied volumes ({', '.join(vols)}) are left on "
            f"{task.target_storage} of {task.target_node}: remove each with 'pvesm free <volume>'")


def _raw_alloc_cmd(storage, vmid, size_bytes):
    """The pvesm alloc of a target volume for size_bytes of raw data, in whole KiB (a part one
    at the end counts whole).

    MK Nov 2026 - every leg writes raw bytes into it (dd, qemu-img -O raw). Without --format
    the storage's default applies, and PVE 9 hands out qcow2 on an LVM with volume chains:
    the copy overwrote the qcow2 header and the disk read as 'Image is not in qcow2 format'
    (#1398). raw is valid on every storage for VM images, block storages take nothing else,
    and the volume gets no .qcow2 name, so the attach reads it as raw as well.
    Not v2p's _pvesm_alloc_disk: that one falls back to qcow2 on file storages, and a raw
    copy into a qcow2 file is the same broken disk again."""
    kb = max(1, (int(size_bytes or 0) + 1023) // 1024)
    return f"pvesm alloc {shlex.quote(str(storage))} {shlex.quote(str(vmid))} '' {kb} --format raw"


def _alloc_raw_volume(ssh, storage, vmid, size_bytes):
    """Allocate the raw target volume on the node behind ssh: (volume, '') or ('', why not).
    pvesm says why on stderr and exits non-zero, its stdout then holds nothing to read."""
    _, out, err = ssh.exec_command(_raw_alloc_cmd(storage, vmid, size_bytes), timeout=30)
    said = out.read().decode('utf-8', errors='replace').strip()
    why = err.read().decode('utf-8', errors='replace').strip()
    rc = out.channel.recv_exit_status()
    vol_id = _allocated_volid(said)
    if rc == 0 and vol_id:
        return vol_id, ''
    return '', (why or said or f'exit {rc}')[:300]


def _is_block_device(ssh, path, tries=1):
    """Whether the node has a block device at path; tries > 1 gives udev a second each."""
    for n in range(tries):
        if n:
            time.sleep(1)
        try:
            _, out, _ = ssh.exec_command(f"test -b {shlex.quote(path)}", timeout=15)
            if out.channel.recv_exit_status() == 0:
                return True
        except Exception:
            return False
    return False


def _rbd_unmap(ssh, dev, task=None):
    """Undo a kernel map of an RBD image this run made. '' when it went, else why not; with
    a task the log says so and names the command."""
    if not dev:
        return ''
    try:
        _, out, err = ssh.exec_command(f"rbd unmap {shlex.quote(dev)}", timeout=60)
        why = err.read().decode('utf-8', errors='replace').strip()[:160]
        rc = out.channel.recv_exit_status()
        why = '' if rc == 0 else (why or f'exit {rc}')
    except Exception as e:
        why = str(e)[:160] or type(e).__name__
    if why and task is not None:
        task.log(f"  {dev} stays mapped on {task.target_node} ({why}): run 'rbd unmap {dev}' there")
    return why


def _rbd_block_device(ssh, tgt_mgr, task, vol_id, dev_path):
    """Where a raw copy into vol_id writes: (path, map), map being the kernel map of an RBD
    image this run made and undoes after the copy ('' for none). Every storage but RBD
    gets the path pvesm named.

    MK Nov 2026 - for RBD pvesm path names a krbd image under /dev/rbd-pve, which is only
    there while the image is mapped, and a librbd one as an rbd: url. dd onto the unmapped
    krbd path made a plain file in /dev and left the image empty, qemu-img on the url tried
    to create the image the alloc had just made. The image is mapped as the V2P import maps
    it (_rbd_map_args, the storage's conf and keyring), and nothing goes out before the node
    has a block device for it. A krbd map PVE made itself stays PVE's."""
    path = str(dev_path or '').strip()
    if not path:
        raise RuntimeError(f'pvesm path named no path for {vol_id}')
    if not path.startswith(('rbd:', '/dev/rbd')):
        return path, ''
    if path.startswith('/dev/') and _is_block_device(ssh, path):
        return path, ''
    from pegaprox.core import v2p
    opts = {} if path.startswith('rbd:') else \
        v2p._ceph_storage_opts(tgt_mgr, task.target_node, task.target_storage)
    args = v2p._rbd_map_args(path, opts)
    if not args:
        raise RuntimeError(f'no Ceph pool and image in the path of {vol_id}: {path[:120]}')
    _, out, err = ssh.exec_command('rbd ' + ' '.join(shlex.quote(a) for a in args), timeout=90)
    said = out.read().decode('utf-8', errors='replace').strip()
    why = err.read().decode('utf-8', errors='replace').strip()
    rc = out.channel.recv_exit_status()
    dev = next((ln.strip() for ln in reversed(said.splitlines()) if ln.strip().startswith('/dev/rbd')), '')
    if rc != 0 or not dev:
        raise RuntimeError(f"rbd map of {vol_id} failed: {(why or said or f'exit {rc}')[:200]} - the copy "
                           f"needs the rbd tool (ceph-common) and the storage's keyring on {task.target_node}")
    if not _is_block_device(ssh, dev, tries=5):
        # MK Dec 2026 - the caller never got the device: an unmap that failed is said here
        unmapped = _rbd_unmap(ssh, dev, task)
        raise RuntimeError(f'{vol_id} was mapped as {dev}, but the node has no block device there'
                           + (f"; {dev} stays mapped ({unmapped}): run 'rbd unmap {dev}' before "
                              f"'pvesm free {vol_id}'" if unmapped else ''))
    task.log(f"  Mapped {vol_id} as {dev} for the copy")
    return dev, dev


def _allocated_volid(output):
    """The volume a pvesm alloc answer names, '' when it names none. LVM puts its warnings
    in front of that line, and an error line is no volume."""
    lines = [ln.strip() for ln in str(output or '').splitlines() if ln.strip()]
    for line in lines:
        m = re.search(r"successfully created '([^']+)'", line)
        if m:
            return m.group(1)
    for line in reversed(lines):
        if not line.startswith('WARNING'):
            return line if re.fullmatch(r"[\w.-]+:\S+", line) else ''
    return ''


def _ssh_cleanup(ssh, path):
    """Remove temp file via SSH, ignore errors."""
    try:
        ssh.exec_command(f"rm -f {shlex.quote(str(path))}", timeout=10)
    except:
        pass


def _xcp_pool(cluster_id, mgr):
    """The manager of the pool as it is now: a pool edited in the settings runs under a new one,
    and the old one hands out no session any more.

    MK Dec 2026 - the same pool only: a cluster id pointed at another host meanwhile has a
    manager whose session would go to the host the run started on (the raw VDI urls keep that
    one) and whose calls to another pool. ConnectionError before anything is sent."""
    live = cluster_managers.get(cluster_id)
    if live is None or live is mgr or not callable(getattr(live, '_api', None)):
        return mgr
    if _pool_endpoint(live) != _pool_endpoint(mgr):
        raise ConnectionError(f'XCP-ng cluster {cluster_id} points to another host now '
                              f'({getattr(live, "host", "?")}, the run started on {getattr(mgr, "host", "?")}): '
                              f'nothing more is sent, the run stops')
    return live


def _pool_endpoint(mgr):
    return str(getattr(mgr, 'host', '') or '').strip().lower()


def _xcp_session_ref(cluster_id, mgr):
    """The session ref the raw VDI urls carry, read when the request goes out. _api() logs in
    again first where the manager has to."""
    pool = _xcp_pool(cluster_id, mgr)
    ref = getattr(getattr(pool, '_session', None), '_session', None) if pool._api() else None
    if not ref:
        raise ConnectionError(f'XCP-ng pool {cluster_id} has no XAPI session')
    return ref


def _xapi_unset(value, where):
    """Where a call's argument holds None, '' when nowhere. XAPI has no null: XenAPI sends
    None as nil, and the pool answers INTERNAL_ERROR "Expected string, got 'N'"."""
    if value is None:
        return where
    if isinstance(value, dict):
        parts = ((f"{where}, field '{k}'", v) for k, v in value.items())
    elif isinstance(value, (list, tuple)):
        parts = ((f'{where}, item {i}', v) for i, v in enumerate(value))
    else:
        return ''
    for at, v in parts:
        hit = _xapi_unset(v, at)
        if hit:
            return hit
    return ''


class _LiveXapi:
    """The XAPI of a pool for a run that takes hours: every call asks the pool's manager for
    the session it has at that moment.

    MK Nov 2026 - the runs kept the proxy _api() gave them at the start. While a disk copies
    the manager logs in anew (a keepalive that timed out on the busy link, the pool edited in
    the settings) and logs the old session out. XenAPI then sends each call of the old proxy
    with session None, and the first call after the copy failed with INTERNAL_ERROR
    "Expected string, got 'N'", the disks copied and no VM made (#1398). A None among the
    arguments gets the same answer from the pool, so it stops here and names the field."""

    def __init__(self, cluster_id, mgr, path=''):
        self._cluster_id = cluster_id
        self._mgr = mgr
        self._path = path

    def __getattr__(self, name):
        if name.startswith('_'):
            raise AttributeError(name)
        return _LiveXapi(self._cluster_id, self._mgr, f'{self._path}.{name}' if self._path else name)

    def __call__(self, *args):
        for n, arg in enumerate(args, 1):
            hit = _xapi_unset(arg, f'argument {n}')
            if hit:
                raise ValueError(f'XAPI {self._path}: {hit} has no value (None), the pool takes none')
        call = _xcp_pool(self._cluster_id, self._mgr)._api()
        if not call:
            raise ConnectionError(f'XCP-ng pool {self._cluster_id} is not connected')
        for part in self._path.split('.'):
            call = getattr(call, part)
        return call(*args)

    def __repr__(self):
        return f'<XAPI of {self._cluster_id}: {self._path or "-"}>'


def _drop_vdis(task, xapi, vdis):
    """Destroy the VDIs a failed run made on XCP-ng before its VM existed; what the failed
    phase adds about the ones that stayed ('' when all went). MK Dec 2026"""
    stayed = []
    for v in vdis or ():
        try:
            xapi.VDI.destroy(v['ref'])
        except Exception as e:
            logger.warning(f"[XHM:{task.id}] VDI {v.get('uuid') or v['ref']} not destroyed: {e}")
            stayed.append(str(v.get('uuid') or v['ref']))
    if not stayed:
        return ''
    return f" - the VDI(s) {', '.join(stayed)} stay on the target SR: destroy them in XCP-ng"


def _xcp_bios(vm_rec):
    """ovmf for a VM that boots UEFI on XCP-ng, seabios otherwise. XCP-ng 8 keeps the
    firmware in HVM_boot_params (firmware=uefi) under the policy 'BIOS order', so the
    policy alone named every UEFI guest BIOS."""
    params = vm_rec.get('HVM_boot_params')
    firmware = str(params.get('firmware') or '') if isinstance(params, dict) else ''
    policy = str(vm_rec.get('HVM_boot_policy') or '')
    return 'ovmf' if firmware.lower() == 'uefi' or 'uefi' in policy.lower() else 'seabios'


def _xcp_drop_template_disks(api, vm_ref):
    """Destroy the Disk VBDs (and their VDIs) a VM cloned from a template brought along.
    Best effort, as each step was: a template that cannot be read has nothing to drop."""
    try:
        old_vbds = api.VM.get_VBDs(vm_ref)
    except Exception:
        return
    for old_vbd in old_vbds:
        try:
            old_vbd_rec = api.VBD.get_record(old_vbd)
            if old_vbd_rec.get('type') == 'Disk':
                old_vdi = old_vbd_rec.get('VDI', 'OpaqueRef:NULL')
                api.VBD.destroy(old_vbd)
                if old_vdi != 'OpaqueRef:NULL':
                    try:
                        api.VDI.destroy(old_vdi)
                    except:
                        pass
        except:
            pass


def _xcp_disk_vbd(vm_ref, vdi_info):
    """The VBD record that attaches a migrated VDI as disk `index` of the VM. MK Nov 2026 -
    one record for both legs into XCP-ng, which had drifted apart once."""
    return {
        'VM': vm_ref,
        'VDI': vdi_info['ref'],
        'userdevice': str(vdi_info['index']),
        'bootable': vdi_info['bootable'],
        'mode': 'RW',
        'type': 'Disk',
        'empty': False,
        'other_config': {},
        'qos_algorithm_type': '',
        'qos_algorithm_params': {},
    }


def _xcp_attach_network(api, vm_ref, net_ident, device='0'):
    """Attach a VIF to an XCP-ng VM. net_ident can be UUID or name."""
    net_ref = None
    # try UUID
    try:
        net_ref = api.network.get_by_uuid(net_ident)
    except:
        pass
    # try name/bridge
    if not net_ref:
        for ref in api.network.get_all():
            rec = api.network.get_record(ref)
            if rec.get('name_label') == net_ident or rec.get('bridge') == net_ident:
                net_ref = ref
                break
    if not net_ref:
        raise ValueError(f"Network '{net_ident}' not found")

    # find free device
    existing = api.VM.get_VIFs(vm_ref)
    used = set()
    for vif_ref in existing:
        try:
            used.add(api.VIF.get_device(vif_ref))
        except:
            pass
    while device in used:
        device = str(int(device) + 1)

    vif_record = {
        'VM': vm_ref,
        'network': net_ref,
        'device': device,
        'MTU': '1500',
        'MAC': '',
        'other_config': {},
        'qos_algorithm_type': '',
        'qos_algorithm_params': {},
    }
    api.VIF.create(vif_record)


# ═══════════════════════════════════════════════════════════════
# ESXi Migration Support - NS Mar 2026
# ═══════════════════════════════════════════════════════════════

def plan_esxi_to_pve(source_cluster_id, source_vmid, target_cluster_id):
    """Build migration plan for ESXi -> Proxmox."""
    src = cluster_managers.get(source_cluster_id)
    if not src or getattr(src, 'cluster_type', '') != 'esxi':
        return {'error': 'Source ESXi cluster not found'}

    tgt = cluster_managers.get(target_cluster_id)
    if not tgt or getattr(tgt, 'cluster_type', 'proxmox') != 'proxmox':
        return {'error': 'Target must be a Proxmox cluster'}

    if not src.is_connected:
        return {'error': 'Source ESXi not connected'}
    if not tgt.is_connected:
        return {'error': 'Target Proxmox not connected'}

    export_info = src.get_vm_disks_for_export(source_vmid)
    if 'error' in export_info:
        return export_info
    data = export_info.get('data', {})

    if data.get('power_state', '').upper() == 'POWERED_ON':
        return {'error': 'VM must be powered off before migration'}

    guest_os = data.get('guest_os', '')
    pve_ostype = _ESXI_TO_PVE_OSTYPE.get(guest_os, 'l26')
    is_windows = 'win' in guest_os.lower()

    disks_info = []
    total_bytes = 0
    for d in data.get('disks', []):
        cap = d.get('capacity_bytes', 0)
        disks_info.append({
            'key': d.get('key', ''),
            'label': d.get('label', ''),
            'vmdk_file': d.get('vmdk_file', ''),
            'size': cap,
            'size_gb': round(cap / (1024**3), 1) if cap else 0,
            'thin': d.get('thin', False),
        })
        total_bytes += cap

    pve_targets = _get_pve_targets(tgt)

    return {
        'source': {
            'name': data.get('name', ''),
            'vcpus': data.get('cpu_count', 1),
            'memory_mb': data.get('memory_mb', 1024),
            'disks': disks_info,
            'networks': [],  # TODO: parse ESXi NICs
            'ostype': pve_ostype,
            'bios': 'seabios',
            'is_windows': is_windows,
            'guest_os': guest_os,
        },
        'targets': pve_targets,
        'estimated_seconds': max(60, int(total_bytes / (80 * 1024 * 1024))),
        'direction': 'esxi_to_pve',
    }


def plan_esxi_to_xcpng(source_cluster_id, source_vmid, target_cluster_id):
    """Build migration plan for ESXi -> XCP-ng."""
    src = cluster_managers.get(source_cluster_id)
    if not src or getattr(src, 'cluster_type', '') != 'esxi':
        return {'error': 'Source ESXi cluster not found'}

    tgt = cluster_managers.get(target_cluster_id)
    if not tgt or getattr(tgt, 'cluster_type', '') != 'xcpng':
        return {'error': 'Target must be an XCP-ng cluster'}

    if not src.is_connected:
        return {'error': 'Source ESXi not connected'}
    if not tgt.is_connected:
        return {'error': 'Target XCP-ng not connected'}

    export_info = src.get_vm_disks_for_export(source_vmid)
    if 'error' in export_info:
        return export_info
    data = export_info.get('data', {})

    if data.get('power_state', '').upper() == 'POWERED_ON':
        return {'error': 'VM must be powered off before migration'}

    guest_os = data.get('guest_os', '')
    xcp_template = _ESXI_TO_XCP_OSTYPE.get(guest_os, 'Other install media')

    disks_info = []
    total_bytes = 0
    for d in data.get('disks', []):
        cap = d.get('capacity_bytes', 0)
        disks_info.append({
            'key': d.get('key', ''),
            'label': d.get('label', ''),
            'vmdk_file': d.get('vmdk_file', ''),
            'size': cap,
            'size_gb': round(cap / (1024**3), 1) if cap else 0,
        })
        total_bytes += cap

    xcp_targets = _get_xcpng_targets(tgt)

    return {
        'source': {
            'name': data.get('name', ''),
            'vcpus': data.get('cpu_count', 1),
            'memory_mb': data.get('memory_mb', 1024),
            'disks': disks_info,
            # MK Nov 2026 - each adapter with its port group; no 'bridge', so the dialog keys
            # the map by the NIC's index, which is what the runner sorts by
            'networks': [{'network': n.get('network') or n.get('label') or f'NIC {i}',
                          'label': n.get('label', ''), 'mac': n.get('mac_address', '')}
                         for i, n in enumerate(data.get('nics') or [])],
            'template': xcp_template,
            'guest_os': guest_os,
        },
        'targets': xcp_targets,
        'estimated_seconds': max(60, int(total_bytes / (80 * 1024 * 1024))),
        'direction': 'esxi_to_xcpng',
    }


def _run_esxi_to_pve(task):
    """ESXi -> Proxmox: SSHFS mount ESXi datastore, qemu-img convert VMDK to target storage.

    NS: same approach as V2P but integrated into XHM framework.
    Requires: qemu-img and sshfs on the target PVE node.
    """
    import requests as _req

    try:
        src_mgr = cluster_managers.get(task.source_cluster)
        tgt_mgr = cluster_managers.get(task.target_cluster)

        if not src_mgr or not src_mgr.is_connected:
            task.set_phase('failed', 'Source ESXi not connected')
            return
        if not tgt_mgr or not tgt_mgr.is_connected:
            task.set_phase('failed', 'Target Proxmox not connected')
            return
        if ssh_blocked_for(tgt_mgr) == 'SSH_DISABLED':
            task.set_phase('failed', _SSH_OFF.format(which='target'))
            return

        # === PLANNING ===
        task.set_phase('planning')
        task.progress = 2

        export_info = src_mgr.get_vm_disks_for_export(task.source_vmid)
        if 'error' in export_info:
            task.set_phase('failed', f"Can't read ESXi VM: {export_info['error']}")
            return

        data = export_info.get('data', {})
        disks = data.get('disks', [])
        guest_os = data.get('guest_os', '')
        pve_ostype = _ESXI_TO_PVE_OSTYPE.get(guest_os, 'l26')
        is_windows = 'win' in guest_os.lower()
        memory_mb = data.get('memory_mb', 1024)
        cpu_count = data.get('cpu_count', 1)

        task.log(f"Source VM: {data.get('name', task.vm_name)} ({len(disks)} disk(s))")

        if not disks:
            task.set_phase('failed', 'No disks found on ESXi VM')
            return
        _fill = _ocfs2_fill_refusal(tgt_mgr, task, sum(int(d.get('capacity_bytes') or 0) for d in disks
                                                       if isinstance(d, dict) and d.get('vmdk_file')))
        if _fill:
            task.set_phase('failed', f'{_fill} Nothing was created on the target.')
            return

        # resolve PVE node IP
        pve_host = _resolve_pve_node_ip(tgt_mgr, task.target_node)
        if not pve_host:
            task.set_phase('failed', f"Can't resolve PVE node {task.target_node}")
            return

        # allocate VMID
        new_vmid = task.target_vmid or _next_pve_vmid(tgt_mgr)
        if not new_vmid:
            task.set_phase('failed', 'Cannot allocate VMID')
            return
        task.target_vmid = new_vmid
        task.log(f"Target VMID: {new_vmid}")

        task.progress = 5

        esxi_host = src_mgr.host
        esxi_user = getattr(src_mgr.config, 'ssh_user', 'root')
        esxi_pass = getattr(src_mgr.config, 'pass_', '')
        # goes into the sshfs and scp command lines on the PVE node
        if not validate_ssh_user(esxi_user):
            task.set_phase('failed', 'The SSH user of the ESXi source is not a valid user name')
            return
        pve_user, pve_pass, pve_key, pve_port = _pve_login(tgt_mgr, pve_host, task.target_node)

        # === CREATING ===
        # MK Jan 2027 - the VM first, then its disks, as the XCP-ng leg (_create_pve_shell)
        task.set_phase('creating')
        new_vmid = _create_pve_shell(tgt_mgr, task, {
            'vmid': new_vmid,
            'name': _pve_vm_name(task, task.vm_name or data.get('name'), new_vmid),
            'memory': memory_mb,
            'cores': cpu_count,
            'sockets': 1,
            'ostype': pve_ostype,
            'bios': 'seabios',
            'scsihw': 'virtio-scsi-single',
            'boot': 'order=scsi0',
            'net0': 'virtio,bridge=vmbr0',
            'description': 'Moved from ESXi by PegaProx',
        })
        if not new_vmid:
            return

        # === TRANSFER ===
        task.set_phase('transfer')

        imported_volumes = []
        mount_base = f"{task.scratch}/mnt"

        for idx, disk in enumerate(disks):
            if task.cancel_event.is_set():
                task.set_phase('failed', 'Cancelled' + _volumes_left(task, imported_volumes))
                return

            vmdk = disk.get('vmdk_file', '')
            cap = disk.get('capacity_bytes', 0)
            disk_key = f"disk-{idx}"

            if not vmdk:
                task.log(f"  Skipping disk {idx}: no VMDK path")
                continue

            task.log(f"Transferring {disk.get('label', f'disk {idx}')} ({disk.get('capacity_gb', 0)} GB)")

            # parse datastore from VMDK path: [datastore1] vm/vm.vmdk
            ds_match = re.match(r'\[(.+?)\]\s*(.+)', vmdk)
            if not ds_match:
                task.set_phase('failed', f'Cannot parse VMDK path: {vmdk}' + _volumes_left(task, imported_volumes))
                return
            datastore_name = ds_match.group(1)
            vmdk_rel_path = ds_match.group(2)

            # NS Jul 2026 (CodeAnt RCE) — datastore_name + every path component below flow into
            # ROOT SSH shell commands on the PVE node (sshfs mount, ls, qemu-img convert). The
            # sshfs-direct branch single-quotes them naively (line ~1883), so a VMware datastore/
            # folder/VMDK name containing a single quote (these are attacker/tenant-influenced
            # ESXi-inventory values) breaks out of the quotes → root RCE on the target node.
            # Validate every component the same way v2p.py does and fail closed; a legitimate
            # VMware name is [A-Za-z0-9 ._()+-] with no '/'.
            from pegaprox.utils.sanitization import validate_esxi_path_component
            _pcs = [datastore_name] + [c for c in vmdk_rel_path.split('/') if c]
            if not all(validate_esxi_path_component(c) for c in _pcs):
                task.set_phase('failed', f'Unsafe ESXi path component in VMDK path: {vmdk!r}'
                               + _volumes_left(task, imported_volumes))
                return

            # find flat vmdk (actual data file)
            flat_path = vmdk_rel_path
            if flat_path.endswith('.vmdk') and '-flat.vmdk' not in flat_path:
                flat_path = flat_path.replace('.vmdk', '-flat.vmdk')

            ssh_pve, mount_dir, tmp_path, vol_id, rbd_dev = None, '', '', '', ''
            try:
                ssh_pve = _connect_ssh(pve_host, pve_user, pve_pass,
                                       key_path=pve_key, port=pve_port,
                                       cluster_id=getattr(tgt_mgr, 'id', None))

                # MK Apr 2026 (#359) — VMware datastore folders / VM-name folders can
                # legitimately contain spaces (and parens). Every shell interpolation
                # below has to be `shlex.quote`'d both for the LOCAL command (run on
                # the PVE node) and ALSO single-quoted for the REMOTE SCP/SSH side
                # because scp passes the remote arg through a remote shell.
                import shlex as _shlex
                def _q_local(s): return _shlex.quote(str(s))
                def _q_remote(s):
                    # safest cross-shell quoting for the remote side: single-quote
                    # and escape any embedded apostrophes by closing+reopening.
                    return "'" + str(s).replace("'", "'\"'\"'") + "'"

                vm_folder = vmdk_rel_path.split('/')[0]

                # create SSHFS mount on PVE node to ESXi datastore
                mount_dir = f"{mount_base}-{idx}"
                # MK Sep 2026 - these two commands run on the PVE NODE and reach the ESXi
                # host from there, so the host-key policy the operator configured here has
                # to travel with them. They were hardcoded to accept-new, which is
                # trust-on-first-use: with strict host keys switched on, every other SSH
                # path in the product refuses an unknown host and these two did not. The
                # known_hosts file cannot come along (it is ours, not the node's), so the
                # node uses its own and the operator seeds it the way they seed any other.
                from pegaprox.utils.ssh_security import strict_host_keys_enabled
                _hk = 'yes' if strict_host_keys_enabled() else 'accept-new'
                mount_cmds = [
                    # 0700 on the scratch root, not just the leaf: `mkdir -p` would create
                    # the parent with the default mode and that is the directory whose
                    # contents we care about. Two steps because -m only applies to the last
                    # component.
                    (f"mkdir -m 700 -p {_q_local(task.scratch)}", None),
                    (f"mkdir -m 700 -p {_q_local(mount_dir)}", None),
                    # the password goes to sshfs on stdin like the scp fallback's below; as a
                    # here-string it sat on the node shell's command line while the mount ran.
                    # MK Jan 2027 - what lies on the datastore is up to the ESXi host and root
                    # reads it here: the mount counts only once no link below it is followed
                    (f"sshfs -o StrictHostKeyChecking={_hk},password_stdin "
                     f"{_q_local(esxi_user + '@' + _scp_host(esxi_host) + ':/vmfs/volumes/' + datastore_name)} "
                     f"{_q_local(mount_dir)} && {mount_without_links_cmd(mount_dir)}", (esxi_pass or '') + "\n"),
                ]
                mount_rc = 0
                for cmd, feed in mount_cmds:
                    m_in, out, err = ssh_pve.exec_command(cmd, timeout=30)
                    if feed is not None:
                        try:
                            m_in.write(feed)
                            m_in.flush()
                            m_in.channel.shutdown_write()
                        except Exception:
                            pass
                    # and a mount that failed, or was taken away again, goes to scp below
                    mount_rc = out.channel.recv_exit_status() or mount_rc

                # check mount worked
                _, chk_out, _ = ssh_pve.exec_command(
                    f"ls {_q_local(mount_dir + '/' + vm_folder + '/')} 2>/dev/null | head -3",
                    timeout=10,
                )
                chk_out.channel.recv_exit_status()
                if mount_rc != 0 or not chk_out.read().decode().strip():
                    # sshfs might not work, try NFS or direct copy fallback
                    task.log(f"  SSHFS mount failed, trying scp fallback")
                    # cleanup failed mount, waited for, so the fallback's copy does not
                    # race it; the line's status is the last check's: is the mount gone
                    _, c_out, _ = ssh_pve.exec_command(
                        f"fusermount -u {_q_local(mount_dir)} 2>/dev/null; "
                        f"rmdir {_q_local(mount_dir)} 2>/dev/null; "
                        # and the scratch root once its last child is gone - rmdir
                        # refuses a non-empty directory, which is exactly right here
                        f"rmdir {_q_local(task.scratch)} 2>/dev/null; "
                        f"! mountpoint -q {_q_local(mount_dir)}",
                        timeout=10,
                    )
                    if c_out.channel.recv_exit_status() != 0:
                        task.log(f"  The ESXi datastore stays mounted at {mount_dir} on node "
                                 f"{pve_host}: run 'fusermount -u {mount_dir}' there")
                    mount_dir = ''

                    # fallback: scp the flat vmdk to temp, then import
                    # remote source path needs single-quoting on top of local
                    # quoting because scp invokes a remote shell.
                    tmp_path = f"{task.scratch}/disk{idx}.vmdk"
                    # the scratch root has to exist on the node before scp writes into it
                    _si, _so, _se = ssh_pve.exec_command(
                        f"mkdir -m 700 -p {_q_local(task.scratch)}", timeout=30)
                    _so.channel.recv_exit_status()
                    remote_src = f"{esxi_user}@{_scp_host(esxi_host)}:" + _q_remote('/vmfs/volumes/' + datastore_name + '/' + flat_path)
                    # MK Jul 2026 — this scp runs on the PVE node, so `sshpass -p <pw>`
                    # would leak the ESXi password in that node's `ps`/proc for up to
                    # 2h. Feed it over stdin into SSHPASS and use `sshpass -e` instead
                    # (same idiom as the HA-sync/smbios fixes).
                    scp_cmd = (
                        f"IFS= read -r SSHPASS; export SSHPASS; sshpass -e "
                        f"scp -o StrictHostKeyChecking={_hk} "
                        f"{_q_local(remote_src)} {_q_local(tmp_path)}"
                    )
                    scp_in, scp_out, scp_err = ssh_pve.exec_command(scp_cmd, timeout=7200)
                    try:
                        scp_in.write((esxi_pass or '') + "\n")   # consumed by `read -r SSHPASS`, never on argv
                        scp_in.flush()
                        scp_in.channel.shutdown_write()
                    except Exception:
                        pass
                    scp_exit = scp_out.channel.recv_exit_status()
                    if scp_exit != 0:
                        # MK Dec 2026 - through the handler below: it removes what scp wrote
                        # of the copy and the scratch folder, and names what stays
                        raise RuntimeError(f'SCP failed: {scp_err.read().decode()[:200]}')

                    # allocate volume and convert
                    vol_id, why = _alloc_raw_volume(ssh_pve, task.target_storage, new_vmid, cap)
                    if not vol_id:
                        # the handler below removes the scp copy and closes the client
                        raise RuntimeError(f'pvesm alloc failed: {why}')

                    # get device path
                    _, p_out, _ = ssh_pve.exec_command(f"pvesm path {shlex.quote(vol_id)}", timeout=10)
                    p_out.channel.recv_exit_status()
                    dev_path, rbd_dev = _rbd_block_device(ssh_pve, tgt_mgr, task, vol_id,
                                                          p_out.read().decode().strip())

                    # qemu-img convert -> raw directly to storage. The file is the -flat
                    # extent, raw data: read as raw. NS Oct 2026 (#1106) - with -f vmdk a
                    # descriptor dropped on the datastore under that name was parsed as
                    # root here and its extent paths followed
                    conv_cmd = f"qemu-img convert -f raw -O raw {_q_local(tmp_path)} {_q_local(dev_path)}"
                    task.log(f"  Converting VMDK to raw...")
                    _, conv_out, conv_err = ssh_pve.exec_command(conv_cmd, timeout=7200)
                    conv_exit = conv_out.channel.recv_exit_status()
                    if conv_exit != 0:
                        err_msg = conv_err.read().decode()[:200]
                        ssh_pve.exec_command(f"rm -f {_q_local(tmp_path)}", timeout=10)
                        left = _free_partial(ssh_pve, vol_id, rbd_dev)
                        task.set_phase('failed', f'qemu-img convert failed: {err_msg}'
                                       + _left_behind(task, vol_id, left) + _volumes_left(task, imported_volumes))
                        ssh_pve.close()
                        return

                    # cleanup temp
                    ssh_pve.exec_command(f"rm -f {_q_local(tmp_path)}", timeout=10)
                    task.log(f"  Imported as {vol_id}")
                    imported_volumes.append({'vol_id': vol_id, 'bootable': idx == 0, 'index': idx})
                    _rbd_unmap(ssh_pve, rbd_dev, task)
                    rbd_dev = ''
                    ssh_pve.close()
                    continue

                # SSHFS worked - convert directly from mount
                sshfs_vmdk = f"{mount_dir}/{flat_path}"

                vol_id, why = _alloc_raw_volume(ssh_pve, task.target_storage, new_vmid, cap)
                if not vol_id:
                    # an error line is no volume to convert into; the handler below unmounts
                    raise RuntimeError(f'pvesm alloc failed: {why}')

                _, p_out, _ = ssh_pve.exec_command(f"pvesm path {shlex.quote(vol_id)}", timeout=10)
                p_out.channel.recv_exit_status()
                dev_path, rbd_dev = _rbd_block_device(ssh_pve, tgt_mgr, task, vol_id,
                                                      p_out.read().decode().strip())

                # convert from SSHFS mount directly to storage volume
                # NS Jul 2026 (CodeAnt RCE) — shlex.quote both paths (defense-in-depth on top of
                # the component validation above) instead of the naive single-quoting.
                conv_cmd = f"qemu-img convert -p -f raw -O raw {_q_local(sshfs_vmdk)} {_q_local(dev_path)}"  # #1106
                task.log(f"  Converting via SSHFS → {vol_id}")
                _, conv_out, conv_err = ssh_pve.exec_command(conv_cmd, timeout=7200)
                conv_exit = conv_out.channel.recv_exit_status()

                # unmount SSHFS
                ssh_pve.exec_command(
                    f"fusermount -u {_q_local(mount_dir)} 2>/dev/null; rmdir {_q_local(mount_dir)} 2>/dev/null; "
                    f"rmdir {_q_local(task.scratch)} 2>/dev/null", timeout=10)

                if conv_exit != 0:
                    err_msg = conv_err.read().decode()[:200]
                    left = _free_partial(ssh_pve, vol_id, rbd_dev) if vol_id else ''
                    task.set_phase('failed', f'qemu-img convert failed: {err_msg}'
                                   + _left_behind(task, vol_id, left) + _volumes_left(task, imported_volumes))
                    ssh_pve.close()
                    return

                task.log(f"  Imported as {vol_id}")
                imported_volumes.append({'vol_id': vol_id, 'bootable': idx == 0, 'index': idx})
                _rbd_unmap(ssh_pve, rbd_dev, task)
                rbd_dev = ''
                ssh_pve.close()
                task.update_progress(disk_key, cap, cap)

            except Exception as e:
                logger.error(f"[XHM:{task.id}] ESXi disk transfer error: {e}")
                # undo what this disk left on the node: the volume it allocated, the datastore
                # mount (made with the ESXi login), the scp copy, and the client
                left = ''
                if ssh_pve is not None:
                    if vol_id and all(v['vol_id'] != vol_id for v in imported_volumes):
                        left = _left_behind(task, vol_id, _free_partial(ssh_pve, vol_id, rbd_dev))
                    if mount_dir or tmp_path:
                        undo = []
                        if tmp_path:
                            undo.append(f"rm -f {shlex.quote(tmp_path)}")
                        if mount_dir:
                            undo += [f"fusermount -u {shlex.quote(mount_dir)} 2>/dev/null",
                                     f"rmdir {shlex.quote(mount_dir)} 2>/dev/null"]
                        undo.append(f"rmdir {shlex.quote(task.scratch)} 2>/dev/null")
                        # last, so the status of the line says whether the mount is gone, or
                        # (MK Dec 2026, the scp copy has no mount) whether the copy is
                        if mount_dir:
                            undo.append(f"! mountpoint -q {shlex.quote(mount_dir)}")
                        else:
                            undo.append(f"test ! -e {shlex.quote(tmp_path)}")
                        try:
                            _, u_out, _ = ssh_pve.exec_command('; '.join(undo), timeout=10)
                            stays = u_out.channel.recv_exit_status() != 0
                        except Exception:
                            stays = True
                        if stays and mount_dir:
                            left += (f" - the ESXi datastore stays mounted at {mount_dir} on node "
                                     f"{pve_host}: run 'fusermount -u {mount_dir}' there")
                        elif stays:
                            left += f" - the partial copy {tmp_path} stays on node {pve_host}: remove it there"
                    try: ssh_pve.close()
                    except Exception: pass
                task.set_phase('failed', f'Transfer error: {e}{left}' + _volumes_left(task, imported_volumes))
                return

        if not imported_volumes:
            task.set_phase('failed', 'No disks imported' + _volumes_left(task, imported_volumes))
            return

        task.progress = 85

        # === ATTACHING ===
        task.set_phase('attaching')
        if not _still_the_moves_vm(tgt_mgr, task, new_vmid, imported_volumes):
            return
        if not _attach_pve_volumes(tgt_mgr, task, new_vmid, imported_volumes):
            return

        task.progress = 95
        task.set_phase('completed')
        task.log(f"Migration complete: ESXi VM -> PVE {new_vmid}")

    except Exception as e:
        logger.error(f"[XHM:{task.id}] ESXi->PVE failed: {e}")
        task.set_phase('failed', f'Migration error: {e}' + _volumes_left(task, []))


def _run_esxi_to_xcpng(task):
    """ESXi -> XCP-ng: SSHFS mount on PegaProx host, qemu-img convert VMDK to raw,
    stream to XCP-ng import_raw_vdi.

    MK: needs qemu-img on the machine running PegaProx (or on the XCP-ng host).
    Uses PegaProx server as relay since ESXi can't do qemu-img and XCP-ng
    can't mount ESXi datastores directly.
    """
    import subprocess

    try:
        src_mgr = cluster_managers.get(task.source_cluster)
        tgt_mgr = cluster_managers.get(task.target_cluster)

        if not src_mgr or not src_mgr.is_connected:
            task.set_phase('failed', 'Source ESXi not connected')
            return
        if not tgt_mgr or not tgt_mgr.is_connected:
            task.set_phase('failed', 'Target XCP-ng not connected')
            return

        task.set_phase('planning')
        task.progress = 2

        export_info = src_mgr.get_vm_disks_for_export(task.source_vmid)
        if 'error' in export_info:
            task.set_phase('failed', f"Can't read ESXi VM: {export_info['error']}")
            return

        data = export_info.get('data', {})
        disks = data.get('disks', [])
        guest_os = data.get('guest_os', '')
        xcp_template = _ESXI_TO_XCP_OSTYPE.get(guest_os, 'Other install media')
        memory_mb = data.get('memory_mb', 1024)
        cpu_count = data.get('cpu_count', 1)

        task.log(f"Source VM: {data.get('name', task.vm_name)} ({len(disks)} disk(s))")

        if not disks:
            task.set_phase('failed', 'No disks found')
            return

        # XCP-ng XAPI connection
        if not tgt_mgr._api():
            task.set_phase('failed', 'Cannot connect to XCP-ng XAPI')
            return

        try:
            _xcp_session_ref(task.target_cluster, tgt_mgr)
        except Exception:
            task.set_phase('failed', 'Cannot get XAPI session ref')
            return
        # as in the leg from Proxmox: never the session the run started with
        xapi = _LiveXapi(task.target_cluster, tgt_mgr)
        # XAPI takes no None for the name of the clone below
        task.vm_name = task.vm_name or data.get('name') or f'esxi-{task.source_vmid}'

        xcp_host_url = f"https://{tgt_mgr.host}"
        ssl_verify = getattr(tgt_mgr.config, 'ssl_verification', False)

        # find target SR
        target_sr_ref = None
        try:
            sr_refs = xapi.SR.get_all()
            for sr_ref in sr_refs:
                sr_rec = xapi.SR.get_record(sr_ref)
                if sr_rec.get('name_label') == task.target_storage or sr_rec.get('uuid') == task.target_storage:
                    target_sr_ref = sr_ref
                    break
        except Exception as e:
            task.set_phase('failed', f'Failed to find SR: {e}')
            return
        if not target_sr_ref:
            task.set_phase('failed', f'Storage "{task.target_storage}" not found')
            return

        task.progress = 5
        task.set_phase('transfer')

        esxi_host = src_mgr.host
        esxi_user = getattr(src_mgr.config, 'ssh_user', 'root')
        esxi_pass = getattr(src_mgr.config, 'pass_', '')
        if not validate_ssh_user(esxi_user):
            task.set_phase('failed', 'The SSH user of the ESXi source is not a valid user name')
            return
        created_vdis = []

        for idx, disk in enumerate(disks):
            if task.cancel_event.is_set():
                task.set_phase('failed', 'Cancelled')
                return

            vmdk = disk.get('vmdk_file', '')
            cap = disk.get('capacity_bytes', 0)
            disk_key = f"disk-{idx}"

            if not vmdk:
                continue

            task.log(f"Transferring {disk.get('label', f'disk {idx}')} ({disk.get('capacity_gb', 0)} GB)")

            ds_match = re.match(r'\[(.+?)\]\s*(.+)', vmdk)
            if not ds_match:
                task.set_phase('failed', f'Cannot parse VMDK path: {vmdk}')
                return
            datastore_name = ds_match.group(1)
            vmdk_rel_path = ds_match.group(2)
            # NS Oct 2026 - same component check as the ESXi-to-PVE branch, before the VDI
            # exists: no '..' or other non-name part reaches the scp path
            from pegaprox.utils.sanitization import validate_esxi_path_component
            _pcs = [datastore_name] + [c for c in vmdk_rel_path.split('/') if c]
            if not all(validate_esxi_path_component(c) for c in _pcs):
                task.set_phase('failed', f'Unsafe ESXi path component in VMDK path: {vmdk!r}'
                               + _drop_vdis(task, xapi, created_vdis))
                return
            flat_path = vmdk_rel_path
            if flat_path.endswith('.vmdk') and '-flat.vmdk' not in flat_path:
                flat_path = flat_path.replace('.vmdk', '-flat.vmdk')

            # create VDI on XCP-ng
            vdi_rec = {
                'name_label': f"{task.vm_name} disk {idx}",
                'name_description': f'Migrated from ESXi',
                'SR': target_sr_ref,
                'virtual_size': str(cap),
                'type': 'user',
                'sharable': False,
                'read_only': False,
                'other_config': {},
            }
            try:
                new_vdi_ref = xapi.VDI.create(vdi_rec)
            except Exception as e:
                task.set_phase('failed', f'VDI creation failed: {e}' + _drop_vdis(task, xapi, created_vdis))
                return
            try:
                new_vdi_uuid = xapi.VDI.get_uuid(new_vdi_ref)
            except Exception as e:
                # MK Dec 2026 - the VDI is on the SR once create answered: it goes with the others
                task.set_phase('failed', f'VDI creation failed: {e}'
                               + _drop_vdis(task, xapi, [{'ref': new_vdi_ref}] + created_vdis))
                return
            task.log(f"  Created VDI {new_vdi_uuid}")

            # strategy: SCP flat vmdk to /tmp on PegaProx, then qemu-img convert | HTTP PUT
            # this uses local temp space but avoids SSHFS complexity
            os.makedirs(task.scratch, mode=0o700, exist_ok=True)
            tmp_vmdk = f"{task.scratch}/{idx}-flat.vmdk"
            tmp_raw = f"{task.scratch}/{idx}.raw"

            try:
                # SCP from ESXi
                task.log(f"  Downloading VMDK from ESXi...")
                # MK Apr 2026 (#359) — VMware datastore / VM-name folders can have
                # spaces. Even though we use argv-list invocation here (no LOCAL
                # shell to escape), scp passes the remote path through the REMOTE
                # ssh shell, so the path itself must be single-quoted inside the
                # argv string.
                _remote_path = '/vmfs/volumes/' + datastore_name + '/' + flat_path
                _q_remote_path = "'" + _remote_path.replace("'", "'\"'\"'") + "'"
                from pegaprox.utils.ssh_security import cli_hostkey_opts
                # MK Dec 2026 - `yes` where the ESXi host has a pin in that file; scp dials
                # the address without its brackets, on 22 (no -P)
                _hkc, _kh = cli_hostkey_opts(bare_host(esxi_host), 22)
                # MK Jul 2026 — SSHPASS env (`-e`), not `-p <pw>` on argv: the
                # ESXi password would otherwise sit in /proc/<pid>/cmdline for
                # any local user to read during the (up to 2h) transfer.
                scp_cmd = [
                    'sshpass', '-e',
                    'scp', '-o', f'StrictHostKeyChecking={_hkc}', '-o', f'UserKnownHostsFile={_kh}', '-o', 'HashKnownHosts=no',
                    '--', f'{esxi_user}@{_scp_host(esxi_host)}:{_q_remote_path}',
                    tmp_vmdk
                ]
                proc = subprocess.run(scp_cmd, capture_output=True, timeout=7200,
                                      env={**os.environ, 'SSHPASS': esxi_pass or ''})
                # MK Dec 2026 - a non-zero exit takes the one way out the exceptions take below:
                # the VDIs of this run and the scratch files go there, what stays is named
                if proc.returncode != 0:
                    raise RuntimeError(f'SCP failed: {proc.stderr.decode()[:200]}')

                # the -flat extent is raw already; read it as raw so qemu-img on this
                # host never treats a datastore file as a descriptor (#1106)
                task.log(f"  Converting VMDK to raw...")
                conv = subprocess.run(
                    ['qemu-img', 'convert', '-f', 'raw', '-O', 'raw', tmp_vmdk, tmp_raw],
                    capture_output=True, timeout=7200
                )
                os.remove(tmp_vmdk)  # free space
                if conv.returncode != 0:
                    raise RuntimeError(f'qemu-img failed: {conv.stderr.decode()[:200]}')

                # stream raw to XCP-ng import_raw_vdi
                session_ref = _xcp_session_ref(task.target_cluster, tgt_mgr)
                import_url = (f"{xcp_host_url}/import_raw_vdi?"
                              f"session_id={session_ref}&vdi={new_vdi_uuid}&format=raw")

                task.log(f"  Uploading to XCP-ng...")
                with open(tmp_raw, 'rb') as f:
                    body = _StreamBody(f, cap,
                                       lambda n: task.update_progress(disk_key, n, cap))
                    # no redirect, as the import of the PVE leg (MK Jan 2027)
                    resp = ha_transport.http('PUT', import_url, data=body, verify=ssl_verify,
                                             headers={'Content-Type': 'application/octet-stream'},
                                             timeout=7200, allow_redirects=False)
                os.remove(tmp_raw)
                try:
                    os.rmdir(task.scratch)      # only when the last disk is done
                except OSError:
                    pass

                if resp.status_code not in (200, 204):
                    raise RuntimeError(f'VDI import failed: HTTP {resp.status_code}')

                task.log(f"  Imported to VDI {new_vdi_uuid}")
                created_vdis.append({
                    'ref': new_vdi_ref, 'uuid': new_vdi_uuid,
                    'index': idx, 'bootable': idx == 0,
                })

            except Exception as e:
                logger.error(f"[XHM:{task.id}] ESXi->XCP disk error: {e}")
                left = ''
                for f in (tmp_vmdk, tmp_raw):
                    try:
                        os.remove(f)
                    except FileNotFoundError:
                        pass
                    except OSError as oe:
                        left += f" - {f} stays on the PegaProx host ({oe.strerror or oe}): remove it there"
                try:
                    os.rmdir(task.scratch)
                except OSError:
                    pass
                mine = [{'ref': new_vdi_ref, 'uuid': new_vdi_uuid}] + created_vdis
                task.set_phase('failed', f'Transfer error: {e}{left}' + _drop_vdis(task, xapi, mine))
                return

        if not created_vdis:
            task.set_phase('failed', 'No disks transferred')
            return

        task.progress = 80
        task.set_phase('creating')

        # create XCP-ng VM
        is_win = 'win' in guest_os.lower()
        memory_bytes = memory_mb * 1024 * 1024

        # snapshots passed over as in _run_pve_to_xcpng
        vm_template_ref = None
        try:
            for tpl_ref in xapi.VM.get_all():
                if xapi.VM.get_is_a_template(tpl_ref) and not xapi.VM.get_is_a_snapshot(tpl_ref):
                    label = xapi.VM.get_name_label(tpl_ref)
                    if label == xcp_template:
                        vm_template_ref = tpl_ref
                        break
            if not vm_template_ref:
                for tpl_ref in xapi.VM.get_all():
                    if xapi.VM.get_is_a_template(tpl_ref) and not xapi.VM.get_is_a_snapshot(tpl_ref):
                        if xapi.VM.get_name_label(tpl_ref) == 'Other install media':
                            vm_template_ref = tpl_ref
                            break
        except Exception as e:
            task.set_phase('failed', f'Template lookup failed: {e}')
            return

        if not vm_template_ref:
            task.set_phase('failed', 'No suitable XCP-ng template found')
            return

        try:
            new_vm_ref = xapi.VM.clone(vm_template_ref, task.vm_name)
            xapi.VM.set_is_a_template(new_vm_ref, False)
            xapi.VM.set_memory_limits(new_vm_ref, str(memory_bytes), str(memory_bytes),
                                      str(memory_bytes), str(memory_bytes))
            xapi.VM.set_VCPUs_at_startup(new_vm_ref, str(cpu_count))
            xapi.VM.set_VCPUs_max(new_vm_ref, str(cpu_count))
            if is_win:
                platform = xapi.VM.get_platform(new_vm_ref)
                platform['viridian'] = 'true'
                xapi.VM.set_platform(new_vm_ref, platform)
        except Exception as e:
            task.set_phase('failed', f'VM creation failed: {e}')
            return

        task.log(f"Created XCP-ng VM from template: {xcp_template}")
        # MK Nov 2026 - as the PVE leg: a template that carries a disk at device 0 would refuse
        # the boot disk below
        _xcp_drop_template_disks(xapi, new_vm_ref)
        task.progress = 90

        # attach VDIs
        # JB Nov 2026 - this leg called _xcpng_attach_vdi / _xcpng_attach_network, which never
        # existed: the NameErrors were logged as warnings and the VM ended up without disks.
        # Attach the way the PVE -> XCP-ng leg above does.
        task.set_phase('attaching')
        attached, unattached = [], []
        for vdi_info in created_vdis:
            try:
                xapi.VBD.create(_xcp_disk_vbd(new_vm_ref, vdi_info))
                task.log(f"Attached VDI {vdi_info['uuid']} as device {vdi_info['index']}")
                attached.append(vdi_info)
            except Exception as e:
                unattached.append(vdi_info)
                task.log(f"Warning: attaching disk {vdi_info['index']} (VDI {vdi_info['uuid']}) failed: {e}")
        # MK Nov 2026 - a VM without its boot disk did not migrate: failed, with what is left on
        # the pool, instead of "completed" with a guest that cannot start
        if created_vdis and (not attached or any(v['bootable'] for v in unattached)):
            task.set_phase('failed', f"{len(unattached)} of {len(created_vdis)} disk(s) could not be attached, "
                                     f"the boot disk among them; VM {task.vm_name} and its VDIs "
                                     f"({', '.join(v['uuid'] for v in unattached)}) are left on the pool")
            return

        # only a network the user mapped: the first one the pool lists can be its management
        # or storage network, and the plan has no source NICs to map from. NIC indexes in
        # their numeric order ('10' after '2'), names after them
        mapped = sorted(task.network_map.items(),
                        key=lambda kv: (0, int(kv[0]), '') if str(kv[0]).isdigit() else (1, 0, str(kv[0])))
        target_nets = [v for _, v in mapped if v]
        if len(target_nets) > 4:
            task.log(f"{len(target_nets)} networks mapped, the first 4 are attached")
        for net_idx, target_net in enumerate(target_nets[:4]):
            try:
                _xcp_attach_network(xapi, new_vm_ref, target_net, str(net_idx))
                task.log(f"Attached network {target_net} as device {net_idx}")
            except Exception as e:
                task.log(f"Warning: network attach failed: {e}")
        if not target_nets:
            task.log("No target network mapped: the VM has no network interface, add one on XCP-ng")

        task.progress = 100
        task.set_phase('completed')
        if unattached:
            task.log(f"Migration complete: ESXi -> XCP-ng, {len(unattached)} data disk(s) not attached")
        else:
            task.log(f"Migration complete: ESXi -> XCP-ng")

    except Exception as e:
        logger.error(f"[XHM:{task.id}] ESXi->XCP failed: {e}")
        task.set_phase('failed', f'Migration error: {e}')


