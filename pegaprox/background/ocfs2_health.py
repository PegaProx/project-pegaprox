# -*- coding: utf-8 -*-
"""The status of the OCFS2 domains, read in the background - MK Nov 2026

Every INTERVAL the active instance looks at each domain once: those of the database, and
those a discovery (GET .../ocfs2/discover) found on the nodes without PegaProx managing
them, the latter only for clusters where a node showed ocfs2-tools or o2cb at all. A
cluster nobody ran a discovery on is never probed to find out whether it has OCFS2.

One look at a domain is one probe per node (core/ocfs2_probe.py: one SSH call each,
nodejobs.FANOUT at a time, within a deadline from the size of the domain), what the PVE
API says of the storages and of the guests with disks on them, and the evaluation of all
of it (core/ocfs2_eval.py health). The result goes into a cache of this process. The
status route and the ocfs2_health alert rule read the cache and nothing else: a browser
poll never opens an SSH login.

The looks of a cycle start staggered over the first STAGGER of the interval, the clusters
taking turns. The domains of one cluster are looked at one after the other, so a cluster
never sees more than FANOUT logins of this loop at once, and a node is probed at most once
per cycle. A cycle that is still running when the next one is due is not overlapped.

A node that did not answer, a part of a probe that could not be read, a cluster that is
not connected, a guest list that could not be read, an entry older than STALE_AFTER: all
unknown, never ok.
"""

import logging
import posixpath
import threading
import time
from urllib.parse import quote

from pegaprox.globals import cluster_managers
from pegaprox.core import ha, ocfs2_eval, ocfs2_probe, ocfs2_state

try:
    from gevent import sleep as _nap
except ImportError:  # pragma: no cover - gevent ships with PegaProx
    _nap = time.sleep

log = logging.getLogger(__name__)

INTERVAL = 300
STAGGER = 0.5            # the looks of a cycle start within this share of the interval
STEP_MAX = 10            # seconds between two starts at most: a few domains need not wait long
API_TIMEOUT = 10
API_BUDGET = 60          # seconds for the PVE API reads of one look, on top of the probes
GUEST_FANOUT = 8
GUESTS_MAX = 2000        # guest configs one look reads; the rest is unknown
STALE_AFTER = 3 * INTERVAL
DISCOVERED_MAX = 32      # domains kept per cluster from a discovery
CLUSTERS_AT_ONCE = 16
PRUNE_EVERY = 6 * 3600
TICK = 5

# the clocks and the opener of the node logins; the tests set them
_now = time.time
_mono = time.monotonic
_opener = None

_lock = threading.Lock()          # the cache, the discoveries, the clusters in flight
_run_lock = threading.Lock()      # one cycle at a time
_cache = {}                       # (cluster id, domain) -> what the last look found
_discovered = {}                  # cluster id -> {'at', 'domains': {name: record}}
_inflight = set()                 # clusters a look of this loop is under way on
_due = {}                         # (cluster id, domain) -> when an OCFS2 job on it ended
_followed = {}                    # cluster id -> when the status loop last started a mount after a check
_cycle = {'running': False, 'started': None, 'finished': None, 'duration_s': None, 'domains': 0,
          'skipped': 0}
_active_since = [None]
_domain_clusters = [None]         # the clusters with a managed domain at the cycle's last read
_last_prune = [0.0]
_stop = threading.Event()
_thread = None


# ---------------------------------------------------------------------------
# what callers without cluster.admin and the alert texts get to read
# ---------------------------------------------------------------------------

# No WWID, path, address or kernel line in any of these: the alert goes to everybody who
# sees the cluster's alerts, and the status of a caller without cluster.admin carries no
# SAN topology. Every critical or warning code of ocfs2_eval.health is here.
TITLES = {
    'cluster_conf_missing': 'cluster.conf is missing',
    'cluster_conf_differs': 'cluster.conf differs between the nodes',
    'cluster_conf_drift': 'cluster.conf is not the one PegaProx wrote',
    'o2cb_other_cluster': 'a node runs another o2cb cluster',
    'o2cb_not_running': 'o2cb is not running',
    'heartbeat_mode': 'the heartbeat is not in global mode',
    'node_identity_changed': 'a node runs under another o2cb number or address',
    'configfs_nodes_differ': 'the nodes run with different o2cb node lists',
    'threshold_drift': 'the heartbeat threshold drifted',
    'heartbeat_region_failed': 'a heartbeat region failed',
    'heartbeat_failed_bit_stale': 'a node counts a removed heartbeat region as failed',
    'heartbeat_region_missing': 'a node heartbeats on fewer regions than configured',
    'heartbeat_quorum_lost': 'a node is short of heartbeat quorum regions',
    'heartbeat_node_missing': 'a node does not see another one heartbeat',
    'datastore_not_mounted': 'a datastore is not mounted',
    'datastore_wrong_device': 'a datastore mountpoint holds another filesystem',
    'datastore_read_only': 'a datastore is mounted read-only',
    'datastore_hanging': 'a datastore does not answer',
    'fill_level': 'a datastore is filling up',
    'recovery_running': 'a datastore is recovering a node',
    'lun_missing': 'a LUN of the domain is no multipath map on a node',
    'paths_failed': 'a LUN has no active path',
    'paths_degraded': 'a LUN runs on fewer than two paths or misses a portal',
    'kmsg_direct_io_failed': "the kernel logged 'Direct IO failed'",
    'kmsg_beyond_end': 'the kernel logged accesses beyond the end of a device',
    'kmsg_no_free_slots': "the kernel logged 'no free slots'",
    'kmsg_ocfs2_error': 'the kernel logged OCFS2 errors',
    'kmsg_dm_io_error': 'the kernel logged I/O errors on multipath maps',
    'kmsg_journal_aborted': 'a node aborted its journal of a datastore',
    'journal_fence_fenced': 'a node fenced itself because its journal of a datastore aborted',
    'journal_fence_not_running': 'the journal fence of a node does not run',
    'journal_fence_differs': 'the journal fence of a node is not switched as in PegaProx',
    'kmsg_dlm_slab_leak': "the kernel's ocfs2_dlm leaked lock resources when o2cb stopped",
    'ocfs2_service_not_masked': 'ocfs2.service is not masked',
    'dropin_missing': 'a PegaProx drop-in is missing',
    'panic_sysctl': 'the kernel panic settings do not fence',
    'newest_kernel_module_missing': 'the newest kernel has no OCFS2 modules',
    'mixed_pve_versions': 'the nodes run different Proxmox VE versions',
    'threshold_budget_unknown': 'the heartbeat threshold budget cannot be worked out',
    'threshold_budget_exceeded': 'the path timeouts need more than the highest threshold',
    'firewall_unknown': 'the cluster firewall could not be read',
    'firewall_rule_missing': 'no firewall rule lets o2net in',
    'firewall_ipset_incomplete': 'the o2net IPSet lacks a node',
    'storage_path_unclear': 'a storage path walks up with ..',
    'storage_not_mountpoint': 'a storage has no is_mountpoint',
    'storage_mountpoint_wrong_path': 'a storage waits for the wrong mountpoint',
    'storage_falloc_chain': 'a storage preallocates and keeps snapshots as volume chains',
    'preallocation_exposes_writes': 'a storage makes new disks that grow, which can lose writes',
    'storage_not_shared': 'a storage is not marked shared',
    'storage_content_unsupported': 'a storage takes more than images',
    'storage_nodes_outside_domain': 'a storage is offered outside the domain',
    'volume_chain_needs_pve9': 'volume chain snapshots need Proxmox VE 9 on every node',
    'container_on_ocfs2': 'a container lives on OCFS2',
    'disk_io_uring': 'a guest disk runs with io_uring',
    'disk_cache_unsafe': 'a guest disk uses cache=unsafe',
    'localalloc_below_recommendation': 'a local alloc window is below the recommendation',
    'localalloc_throttled': 'the kernel shrank or switched off a local alloc window',
    'localalloc_window_moves': 'a local alloc window keeps moving',
    'trim_not_scheduled': 'freed space is not returned to the array',
    'scripts_outdated': 'a node runs other node scripts than this PegaProx ships',
    'domain_change_pending': 'a node or region change of the domain is not finished',
    'datastore_offline': 'a datastore is held offline',
    'fsck_errors_left': 'fsck left errors on a datastore',
    'ha_timing_invariant': 'HA may restart a guest before its locks are recovered',
}
# only shown, never alerted on
INFO_TITLES = {
    'storage_disabled': 'a storage is disabled',
    'storage_preallocation_mode': 'how a storage allocates new disks',
    'snapshots_volume_chain': 'snapshots are volume chains',
    'snapshots_internal': 'snapshots live inside the qcow2',
    'storages_share_mount': 'several storages share one mount',
    'disk_no_aio_option': 'a drive that takes no aio option',
    'volumes_without_guest': 'volumes on the datastore belong to no guest',
    'threshold_planned': 'the planned heartbeat threshold',
    'domain_unmanaged': 'the domain is not managed by PegaProx',
    'fsck_running': 'fsck runs on a datastore',
    # a note, however often it comes
    'kmsg_orphan_inode': 'the kernel refuses a deleted inode the orphan scan reads',
}


def _merged(attr):
    """TITLES or INFO_TITLES with those of the item modules (ocfs2_eval._ITEM_MODULES), read
    when asked: a module that names a code twice keeps the first text and is logged."""
    out = dict(TITLES if attr == 'TITLES' else INFO_TITLES)
    for key, mod in ocfs2_eval.item_modules():
        for code, text in (getattr(mod, attr, None) or {}).items():
            if code in TITLES or code in INFO_TITLES or code in out:
                log.error(f"[OCFS2] the status part {key} names the code {code} a second time; its text is not used")
                continue
            out[code] = text
    return out


def titles():
    return _merged('TITLES')


def info_titles():
    return _merged('INFO_TITLES')


def __getattr__(name):
    # the alert rule reads ALERT_CODES: the codes of the item modules count as soon as one is listed
    if name == 'ALERT_CODES':
        return tuple(sorted(titles()))
    raise AttributeError(name)


def title(code):
    return titles().get(code) or info_titles().get(code) or 'see the domain status as a cluster administrator'


def public_item(it, vmid_ok=None):
    """An item as a caller without cluster.admin sees it: the code, where (node, storage)
    and a fixed text. A guest only when vmid_ok(vmid) says the caller may see it."""
    out = {'code': it.get('code'), 'severity': it.get('severity'), 'node': it.get('node'),
           'storage': it.get('storage')}
    msg = title(out['code'])
    msg = msg[:1].upper() + msg[1:]
    vmid = it.get('vmid')
    if vmid is not None and vmid_ok is not None and vmid_ok(vmid):
        out['vmid'], out['disk'] = vmid, it.get('disk')
        msg += f" (VM {vmid}{' ' + str(out['disk']) if out['disk'] else ''})"
    where = ', '.join(f'{k} {out[k]}' for k in ('storage', 'node') if out[k])
    out['message'] = f'{msg}{": " + where if where else ""}.'
    return out


def public_view(view, vmid_ok=None):
    """A domain view without WWIDs, UUIDs, paths, addresses, errors or kernel lines; what an
    item module adds goes through its own public()."""
    mods = dict(ocfs2_eval.item_modules())
    views = {}
    for key, v in (view.get('views') or {}).items():
        if key in mods:
            try:
                views[key] = mods[key].public(v)
            except Exception as e:
                log.warning(f"[OCFS2] the public view of {key} failed: {type(e).__name__}")
    return {
        'domain': view['domain'], 'managed': view['managed'], 'display_name': view.get('display_name') or '',
        'state': view['state'], 'checked_at': view.get('checked_at'), 'age_s': view.get('age_s'),
        'items': [public_item(i, vmid_ok) for i in view.get('items') or []],
        'unknown': [{'node': u.get('node'), 'what': u.get('what')} for u in view.get('unknown') or []],
        'nodes': {n: {'readable': bool(v.get('readable'))} for n, v in (view.get('nodes') or {}).items()},
        'datastores': [{'storeid': d.get('storeid'), 'storages': list(d.get('storages') or []),
                        'mounted_on': d.get('mounted_on'), 'mounts_unread': list(d.get('mounts_unread') or []),
                        'size_bytes': d.get('size_bytes'), 'used_bytes': d.get('used_bytes'),
                        'offline': _public_offline(d.get('offline'))}
                       for d in view.get('datastores') or []],
        'scripts': dict(view.get('scripts') or {}),
        'refreshing': bool(view.get('refreshing')),
        'views': views,
    }


def _public_offline(off):
    return None if not off else {'reason': off.get('reason'), 'running': bool(off.get('running')), 'rc': off.get('rc')}


# ---------------------------------------------------------------------------
# reads of the PVE API
# ---------------------------------------------------------------------------

def pve_read(mgr, path, timeout=API_TIMEOUT):
    """(status, data) of a GET on the cluster API; (0, None) when nothing came back."""
    try:
        resp = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json{path}", timeout=timeout)
    except Exception as e:
        log.debug(f"[OCFS2] GET {path} failed: {type(e).__name__}")
        return 0, None
    if resp.status_code != 200:
        return resp.status_code, None
    try:
        return 200, resp.json().get('data')
    except Exception:
        return 0, None


def pve_list(mgr, path, timeout=API_TIMEOUT):
    """The list a GET answers, None for anything else: a failed read is never an empty list."""
    status, data = pve_read(mgr, path, timeout)
    if status != 200 or not isinstance(data, list):
        return None
    return [e for e in data if isinstance(e, dict)]


def online_nodes(listed):
    """{node: online} of a /nodes answer, the names checked as the database checks them."""
    out = {}
    for e in listed or ():
        n = e.get('node')
        if isinstance(n, str) and ocfs2_state.NODE_RE.fullmatch(n):
            out[n] = e.get('status') == 'online'
    return out


def readable_nodes(listed):
    """{node: whether to read it} of a /nodes answer, for what only reads: online, and also
    unknown, which Proxmox VE says of a node in the cluster whose stats stopped coming. Its
    pvestatd stands still there, as it does on a datastore that hangs, which is just when the
    status and a support bundle need that node most. Offline stays unread."""
    out = {}
    for e in listed or ():
        n = e.get('node')
        if isinstance(n, str) and ocfs2_state.NODE_RE.fullmatch(n):
            out[n] = e.get('status') in ('online', 'unknown')
    return out


def _vmid(value):
    try:
        n = int(str(value))
    except (TypeError, ValueError):
        return None
    return n if 1 <= n <= 999999999 else None


class _Seen:
    """What one cycle read of one cluster: each API path once, each node probed once."""

    def __init__(self, cid, mgr):
        self.cid, self.mgr = cid, mgr
        # what this cycle read of the cluster was read from here on: the age of a look's facts
        self.since = _now()
        self.probes = {}
        self._lists = {}
        self._once = {}

    def list(self, path):
        if path not in self._lists:
            self._lists[path] = pve_list(self.mgr, path)
        return self._lists[path]

    def online(self):
        listed = self.list('/nodes')
        return None if listed is None else online_nodes(listed)

    def to_read(self):
        listed = self.list('/nodes')
        return None if listed is None else readable_nodes(listed)

    def jobs(self):
        """{id: the end of its lease} of the jobs running on the cluster, None when the
        database did not say."""
        if 'jobs' not in self._once:
            try:
                self._once['jobs'] = {r['id']: r.get('lease_until') for r in ocfs2_state.running_jobs(self.cid)}
            except Exception as e:
                log.debug(f"[OCFS2] running jobs of {self.cid} unreadable: {e}")
                self._once['jobs'] = None
        return self._once['jobs']

    def kernels(self):
        if 'kernels' not in self._once:
            try:
                self._once['kernels'] = ocfs2_state.kernel_entries(self.cid)
            except Exception as e:
                log.debug(f"[OCFS2] kernel list unreadable: {e}")
                self._once['kernels'] = None
        return self._once['kernels']


def _contents(seen, nodes, on_mounts, end):
    """{vmid} with a volume on the storages of on_mounts, or (None, why). The storages are
    shared: one list each, through the first domain node that answers, the nodes a storage
    is offered on first. A disabled storage lists nothing in Proxmox VE at all; storage_items
    tells that its disks wait until it is enabled again. The lists stay with the cycle: the
    provisioned space of the same look (core/ocfs2_provision.py) adds them up from there."""
    vmids = set()
    for sid in sorted(on_mounts):
        entry = on_mounts[sid].get('entry') or {}
        if ocfs2_eval.storage_disabled(entry):
            continue
        offered = ocfs2_eval.storage_nodes(entry)
        order = [n for n in nodes if n in offered] + [n for n in nodes if n not in offered]
        got = None
        for n in order[:3]:
            if _mono() >= end:
                return None, 'no time left for the storage contents'
            got = seen.list(f"/nodes/{quote(n, safe='')}/storage/{quote(str(sid), safe='')}/content")
            if got is not None:
                break
        if got is None:
            return None, f'the content of the storage {sid} could not be read'
        for v in got:
            if v.get('content') in ('images', 'rootdir'):
                vmid = _vmid(v.get('vmid'))
                if vmid:
                    vmids.add(vmid)
    return vmids, None


def _guest(seen, where, vmid):
    node, kind = where
    rows = pve_list(seen.mgr, f"/nodes/{quote(node, safe='')}/{kind}/{vmid}/pending")
    if rows is None:
        return None
    cfg, pending = {}, {}
    for r in rows:
        key = r.get('key')
        if not isinstance(key, str) or len(key) > 64:
            continue
        if isinstance(r.get('value'), str):
            cfg[key] = r['value'][:4096]
        if isinstance(r.get('pending'), str):
            pending[key] = r['pending'][:4096]
    return {'node': node, 'vmid': vmid, 'type': kind, 'config': cfg, 'pending': pending}


def guests_on(seen, nodes, on_mounts, end):
    """(guests, unknown, notes, held) for the disk scan: the guests with a volume on these
    storages, each with its config and pending changes, and the 'status' (None where the
    guest list says none) and 'template' the guest list gives it. guests is None when the
    list itself could not be read; unknown names what was left out, notes are info items
    (volumes no guest owns). held the ids of every guest with a volume there, read or not;
    None when the contents could not be listed."""
    if not on_mounts:
        return [], [], [], set()
    vmids, why = _contents(seen, nodes, on_mounts, end)
    if vmids is None:
        return None, [{'node': None, 'what': 'guest disks', 'why': why}], [], None
    if not vmids:
        return [], [], [], set()
    res = seen.list('/cluster/resources?type=vm')
    if res is None:
        # every owner of a volume counts, gone or not
        return None, [{'node': None, 'what': 'guest disks', 'why': 'the guest list could not be read'}], [], vmids
    where, listed, state = {}, set(), {}
    for r in res:
        v = _vmid(r.get('vmid'))
        listed.add(v)
        if v in vmids and r.get('type') in ('qemu', 'lxc') and isinstance(r.get('node'), str) \
                and ocfs2_state.NODE_RE.fullmatch(r['node']):
            where[v] = (r['node'], r['type'])
            # whether HA has to restart it and whether it is a template: the HA coverage
            # of the datastores counts what runs, never a template
            st = r.get('status')
            state[v] = {'status': st if isinstance(st, str) and len(st) <= 16 else None,
                        'template': str(r.get('template') or '0') in ('1', 'True', 'true')}
    unknown, notes = [], []
    # the guest list holds every guest config of the cluster: an owner it does not hold is
    # gone, and its volume (left by a destroy, a failed restore, a copy) is no guest's disk
    orphans = sorted(vmids - listed)
    if orphans:
        notes.append(ocfs2_eval.item(
            'volumes_without_guest', 'info',
            f"Volumes of {len(orphans)} guest id(s) on the OCFS2 storages belong to no guest: "
            f"{', '.join(map(str, orphans[:8]))}{' ...' if len(orphans) > 8 else ''}.", vmids=orphans[:64]))
    unplaced = sorted((vmids & listed) - set(where))
    if unplaced:
        unknown.append({'node': None, 'what': 'guest disks',
                        'why': f'{len(unplaced)} guest(s) with a volume here are listed without a node'})
    todo = sorted(where)
    if len(todo) > GUESTS_MAX:
        unknown.append({'node': None, 'what': 'guest disks',
                        'why': f'{len(todo) - GUESTS_MAX} of {len(todo)} guests not read in this look'})
        todo = todo[:GUESTS_MAX]
    left = end - _mono()
    if todo and left <= 0:
        unknown.append({'node': None, 'what': 'guest disks',
                        'why': f'no time left for the configs of {len(todo)} guest(s)'})
        return [], unknown, notes, vmids & listed
    got = {}
    if todo:
        from pegaprox.utils.concurrent import run_per_node
        got = run_per_node({v: (lambda vv: _guest(seen, where[vv], vv)) for v in todo},
                           max_concurrent=GUEST_FANOUT, timeout=left, whole=True)
    guests = [dict(got[v], **state[v]) for v in todo if isinstance(got.get(v), dict)]
    if len(guests) < len(todo):
        unknown.append({'node': None, 'what': 'guest disks',
                        'why': f'the configs of {len(todo) - len(guests)} guest(s) could not be read'})
    return guests, unknown, notes, vmids & listed


# ---------------------------------------------------------------------------
# the domains to look at
# ---------------------------------------------------------------------------

def pending_of(d, running=None):
    """The unfinished change of a domain row for the health check, or None: the row's
    pending, whether its job still runs (running: the ids of the running jobs, None when they
    could not be read) and the o2cb node lists of the state before and after it."""
    pend = d.get('pending')
    if not pend:
        return None
    old = [(n['node'], n['number'], n['ip']) for n in d['nodes']]
    new = old
    if pend.get('kind') == 'add':
        new = old + [(pend.get('node'), pend.get('number'), pend.get('ip'))]
    elif pend.get('kind') in ('remove', 'dead'):
        new = [r for r in old if r[0] != pend.get('node')]
    return dict(pend, job_running=None if running is None else pend.get('job_id') in running,
                old_set=tuple(sorted(old)), new_set=tuple(sorted(set(new))))


def _former_regions(d):
    """{UUID: LUN} of the regions the domain had and has no more: the heartbeat regions it
    removed (known_regions) and the datastore LUNs without a place."""
    live = {r['uuid'] for r in d.get('regions') or ()}
    out = {k['uuid']: k['wwid'] for k in d.get('known_regions') or () if k['uuid'] not in live}
    out.update((lun['uuid'], lun['wwid']) for lun in d.get('luns') or ()
               if lun.get('position') is None and lun['uuid'] not in live)
    return out


def region_labels(domain, probes):
    """{region UUID: label} of the heartbeat regions of a managed domain (the domain of its
    target) as a look read them from their devices: the one label every node that read it
    gives."""
    want = {lun['uuid'] for lun in domain.get('luns') or ()
            if lun.get('role') == 'heartbeat' and lun.get('position') is not None}
    seen = {}
    for p in probes.values():
        hl = (p or {}).get('hb_labels') or {}
        if not (p or {}).get('readable') or hl.get('state') != 'ok':
            continue
        for u, r in hl['regions'].items():
            if u in want and r['read']:
                seen.setdefault(u, set()).add(r['label'])
    return {u: got.pop() for u, got in seen.items() if len(got) == 1 and None not in got}


def _keep_labels(t, probes):
    """The label numbers of what this look read into known_regions, so a domain made before
    they were kept has them before its first region job, and a region whose LUN goes away
    later keeps the number of its label."""
    labels = region_labels(t['domain'], probes)
    if not labels:
        return
    try:
        ocfs2_state.note_labels(t['name'], t['cluster_id'], labels)
    except Exception as e:
        log.warning(f"[OCFS2] label numbers of {t['name']} on {t['cluster_id']} not kept: {e}")


def _nodes_switch(read):
    try:
        return read()
    except ocfs2_state.Ocfs2StateError as e:
        log.warning(f"[OCFS2] {e}")
        return None


def _journal_fence():
    """The journal fence switch for the look, None when it cannot be read: the look then
    leaves the items that compare the nodes with it out."""
    return _nodes_switch(ocfs2_state.journal_fence_on)


def _vm_start_guard():
    """The VM start guard switch for the look, None when it cannot be read, as _journal_fence()."""
    return _nodes_switch(ocfs2_state.vm_start_guard_on)


_ASK = object()


def _managed_target(d, running=None, fence=_ASK, guard=_ASK):
    nodes = sorted(n['node'] for n in d['nodes'])
    if fence is _ASK:
        fence = _journal_fence()
    if guard is _ASK:
        guard = _vm_start_guard()
    return {
        'cluster_id': d['cluster_id'], 'name': d['name'], 'managed': True,
        'display_name': d.get('display_name') or '', 'nodes': nodes,
        'domain': {
            'cluster_name': d['name'], 'threshold': d['threshold'], 'generation': d.get('generation') or None,
            'managed': True, 'cluster_id': d['cluster_id'],
            'nodes': {n['node']: {'number': n['number'], 'ip': n['ip']} for n in d['nodes']},
            # the region LUNs in o2cb's order, a datastore's among them where it is one
            'hb_wwids': [r['wwid'] for r in d.get('regions') or []],
            'regions': [dict(r) for r in d.get('regions') or []],
            'luns': [dict(lun) for lun in d.get('luns') or []],
            # target@portal, each logged in by the SAN unit: the path items name one without a session
            'targets': list(d.get('targets') or []),
            # what the rows still know of a region the domain no longer runs: its LUN
            'former_regions': _former_regions(d),
            'region_target': d.get('region_target'), 'primary_array': d.get('primary_array') or '',
            'placement_ack': d.get('placement_ack') or '',
            'pending': pending_of(d, running),
            'ha_expected': d.get('ha_expected', True), 'pause_on_error': d.get('pause_on_error', False),
            'dead_time': d.get('dead_time') or 'standard', 'dead_time_basis': d.get('dead_time_basis') or '',
            'plan_nodes': d.get('plan_nodes') or 0,
            'kernel_pin_guard': d.get('kernel_pin_guard', False), 'kernel_check': d.get('kernel_check') or 'later',
            'kernel_check_node': d.get('kernel_check_node') or '',
            'kernel_check_kernel': d.get('kernel_check_kernel') or '',
            'kernel_check_why': d.get('kernel_check_why') or '', 'created_at': d.get('created_at') or '',
            # the switch is the installation's; the nodes hold what their node scripts were written with
            'journal_fence': fence, 'vm_start_guard': guard,
            'datastores': [{'storeid': s['storeid'], 'wwid': s['wwid'], 'uuid': s['fs_uuid'],
                            'size_bytes': s['size_bytes'], 'slots': s['slots'],
                            'localalloc_mb': s['localalloc_mb'], 'fill_limit_pct': s['fill_limit'],
                            'preallocation': s.get('preallocation', ocfs2_state.PREALLOC_DEFAULT),
                            'guest_trim': s.get('guest_trim', False),
                            'space_reclaim': s.get('space_reclaim', 'daily'), 'fs_features': s.get('fs_features', ''),
                            'subclusters': s.get('subclusters', False), 'overcommit_warn': s.get('overcommit_warn'),
                            'write_barrier': s.get('write_barrier', ocfs2_state.WRITE_BARRIER_DEFAULT),
                            'barrier_ack': s.get('barrier_ack', False), 'created_at': s.get('created_at')}
                           for s in d['datastores']],
        },
    }


def _discovered_target(cid, name, rec):
    return {
        'cluster_id': cid, 'name': name, 'managed': False, 'display_name': '',
        'nodes': sorted(rec['nodes']),
        'domain': {
            'cluster_name': name, 'threshold': rec.get('dead_threshold'), 'generation': None,
            'nodes': {n: {'number': rec['numbers'].get(n), 'ip': None} for n in rec['nodes']},
            'hb_wwids': list(rec.get('hb_wwids') or []),
            'datastores': [dict(ds) for ds in rec.get('datastores') or []],
        },
    }


def targets(managed):
    """Every domain a cycle looks at: the managed ones, then what discoveries found that the
    database does not hold."""
    fence = _journal_fence() if managed else None
    guard = _vm_start_guard() if managed else None
    out = [_managed_target(d, fence=fence, guard=guard) for d in managed]
    names = {d['name'].lower() for d in managed}
    with _lock:
        for cid in sorted(_discovered):
            for name, rec in sorted(_discovered[cid]['domains'].items()):
                if name.lower() not in names:
                    out.append(_discovered_target(cid, name, rec))
        # found once, managed now: the database has it, the discovery need not keep it
        for cid in list(_discovered):
            for name in [n for n in _discovered[cid]['domains'] if n.lower() in names]:
                _forget_discovered(cid, name)
    return out


def plan(items):
    """{cluster id: [(seconds after the start, target)]}: the clusters take turns, the starts
    STEP apart, all within STAGGER of the interval."""
    by = {}
    for t in sorted(items, key=lambda x: (x['cluster_id'], x['name'])):
        by.setdefault(t['cluster_id'], []).append(t)
    order, queues = [], [list(v) for _k, v in sorted(by.items())]
    while any(queues):
        for q in queues:
            if q:
                order.append(q.pop(0))
    step = min(STEP_MAX, INTERVAL * STAGGER / max(1, len(order)))
    out = {}
    for i, t in enumerate(order):
        out.setdefault(t['cluster_id'], []).append((i * step, t))
    return out


def look_deadline(count):
    return ocfs2_probe.domain_deadline(max(1, count)) + API_BUDGET


# ---------------------------------------------------------------------------
# discovery
# ---------------------------------------------------------------------------

def has_ocfs2(probe):
    """Whether a node shows OCFS2 at all: ocfs2-tools installed, an o2cb cluster in configfs,
    or a cluster.conf."""
    if not probe or not probe.get('readable'):
        return False
    pkg = probe.get('packages') or {}
    if pkg.get('state') == 'ok' and (pkg['packages'].get('ocfs2-tools') or {}).get('installed'):
        return True
    cf = probe.get('configfs') or {}
    if cf.get('state') == 'ok' and cf.get('clusters'):
        return True
    cc = probe.get('cluster_conf') or {}
    return cc.get('state') == 'ok' and bool(cc.get('present'))


def _storeid(name):
    return isinstance(name, str) and bool(ocfs2_state.STOREID_RE.fullmatch(name))


def _hb_wwids(probes, name):
    """The WWIDs of the maps the heartbeat regions of `name` sit on, from configfs (dev dm-N)
    and the maps of the same node."""
    out = set()
    for p in probes.values():
        if not (p and p.get('readable')) or (p.get('configfs') or {}).get('state') != 'ok' \
                or (p.get('blockdev') or {}).get('state') != 'ok':
            continue
        c = p['configfs']['clusters'].get(name) or {}
        by_dm = {m['dm']: w for w, m in p['blockdev']['maps'].items()}
        for r in (c.get('regions') or {}).values():
            if r.get('dev') in by_dm:
                out.add(by_dm[r['dev']])
    return sorted(out)


def _record(d, probes, cluster_nodes=None):
    """What a cycle needs of a discovered domain to look at it again."""
    nodes = set(d['nodes'])
    if cluster_nodes:
        # a node that joined the domain since shows up in the member list of the others
        nodes |= set(d.get('members') or ()) & set(cluster_nodes)
    sizes = {}
    for p in probes.values():
        if p and p.get('readable') and (p.get('blockdev') or {}).get('state') == 'ok':
            for w, m in p['blockdev']['maps'].items():
                if m.get('size_bytes'):
                    sizes.setdefault(w, m['size_bytes'])
    stores, unnamed = [], 0
    for ds in d.get('datastores') or ():
        if not ds.get('mountpoint'):
            continue
        # /mnt/pve/<storeid> is how PVE names a mount; a storage below it is a second view of it.
        # Without a storage the label or the mountpoint names it, if either passes for a
        # storage id: the name ends up in the status, the alert texts and the log
        base = posixpath.basename(ds['mountpoint'].rstrip('/'))
        listed = [s for s in ds.get('storages') or [] if _storeid(s)]
        sid = next((s for s in (base, ds.get('label')) if s in listed), None) or \
            (listed[0] if listed else None) or \
            next((s for s in (ds.get('label'), base) if _storeid(s)), None)
        if sid is None:
            # never the UUID: the name reaches callers without cluster.admin and every
            # recipient of the alert. A space keeps it apart from any real storage id
            unnamed += 1
            sid = f'(unnamed {unnamed})'
        stores.append({'storeid': sid, 'wwid': ds.get('wwid'), 'uuid': ds.get('uuid'),
                       'size_bytes': sizes.get(ds.get('wwid')), 'mountpoint': ds['mountpoint'],
                       'storages': listed})
    return {'nodes': sorted(nodes), 'numbers': {n: v.get('local_number') for n, v in d['nodes'].items()},
            'dead_threshold': d.get('dead_threshold'), 'hb_wwids': _hb_wwids(probes, d['cluster_name']),
            'datastores': stores}


def note_discovery(cid, probes, storages=None, cluster_nodes=None, now=None):
    """From the discovery route: the domains on these nodes that the database does not
    hold (ocfs2_eval.discover), kept for the cycles while a node of the cluster shows OCFS2.
    Raises when the database cannot say which domains are managed. Returns the found list."""
    names = ocfs2_state.managed_names()
    found = ocfs2_eval.discover(probes, managed=names, storages=storages or ())
    relevant = any(has_ocfs2(p) for p in probes.values())
    all_read = bool(probes) and all(p and p.get('readable') for p in probes.values())
    with _lock:
        if relevant:
            fresh = {d['cluster_name']: _record(d, probes, cluster_nodes) for d in found[:DISCOVERED_MAX]}
            for name, rec in ((_discovered.get(cid) or {}).get('domains') or {}).items():
                if name in fresh or name.lower() in names:
                    continue
                if not all_read and len(fresh) < DISCOVERED_MAX:
                    # found before, and it may run on a node that did not answer now: it stays,
                    # with its open alert, until every node has answered without it
                    fresh[name] = rec
                    continue
                e = _cache.get((cid, name))
                if e is not None and not e['managed']:
                    _cache.pop((cid, name), None)
            _discovered[cid] = {'at': now or _now(), 'domains': fresh}
        elif all_read:
            # every node answered and none has OCFS2: nothing to look at in this cluster any more
            _forget_discovered(cid)
    return found


def _forget_discovered(cid, name=None):
    """Under _lock: a discovered domain (or all of a cluster) and its cache entries."""
    rec = _discovered.get(cid)
    if rec is None:
        return
    gone = [name] if name else list(rec['domains'])
    for n in gone:
        rec['domains'].pop(n, None)
        e = _cache.get((cid, n))
        if e is not None and not e['managed']:
            _cache.pop((cid, n), None)
    if not rec['domains']:
        _discovered.pop(cid, None)


def _refresh_discovered(t, probes, storages, cluster_nodes):
    """After a look at a discovered domain: its nodes and datastores as they are now, or
    gone once every node answered without it."""
    try:
        names = ocfs2_state.managed_names()
    except Exception:
        return
    found = ocfs2_eval.discover(probes, managed=names, storages=storages or ())
    mine = next((d for d in found if d['cluster_name'] == t['name']), None)
    cid = t['cluster_id']
    with _lock:
        rec = (_discovered.get(cid) or {}).get('domains', {})
        if t['name'] not in rec:
            return
        if t['name'] in names:
            _forget_discovered(cid, t['name'])
            return
        if mine is None:
            if probes and all(p and p.get('readable') for p in probes.values()):
                _forget_discovered(cid, t['name'])
            return
        new = _record(mine, probes, cluster_nodes)
        # a node that did not answer stays in, it may still be one of them
        new['nodes'] = sorted(set(new['nodes']) | {n for n, p in probes.items() if not (p and p.get('readable'))})
        rec[t['name']] = new


# ---------------------------------------------------------------------------
# one look at one domain
# ---------------------------------------------------------------------------

def _entry(t, state, items, unknown, nodes, started, deadline, moves=None, storages_on=None, mounts=None,
           scripts=None, guests_read=(), guests_whole=False, guests_unread=None, views=None, carry=None,
           offline=None, read_from=None):
    """guests_read the guests whose config the look read, guests_whole whether that is every
    guest with a volume on the datastores. guests_unread the guests with a volume there whose
    config it did not read, None when not every storage was listed: a guest in neither list
    has no volume there. views and carry {module key: ...} of the item modules, offline
    {storeid: ocfs2_eval.offline_view()}."""
    ds = []
    storages_on = dict(storages_on or {})
    for d in t['domain'].get('datastores') or []:
        mp = d.get('mountpoint') or f"/mnt/pve/{d.get('storeid')}"
        m = (mounts or {}).get(d.get('storeid')) or {}
        ds.append({'storeid': d.get('storeid'), 'wwid': d.get('wwid'), 'uuid': d.get('uuid'), 'mountpoint': mp,
                   'storages': list(d.get('storages') or sorted(s for s, at in storages_on.items() if at == mp)),
                   'mounted_on': m.get('mounted_on'), 'mounts_unread': list(m.get('mounts_unread') or []),
                   'size_bytes': m.get('size_bytes'), 'used_bytes': m.get('used_bytes'),
                   'offline': (offline or {}).get(d.get('storeid'))})
    return {'cluster_id': t['cluster_id'], 'domain': t['name'], 'managed': t['managed'],
            'display_name': t.get('display_name') or '', 'state': state, 'items': items, 'unknown': unknown,
            'nodes': nodes, 'datastores': ds, 'checked_at': _now(),
            # when the oldest fact of the look was read (a probe of the cycle may come from before
            # it started): a refresh a job asked for is only done by a look read after the job
            'read_from': read_from,
            'duration_s': round(_mono() - started, 2), 'deadline_s': deadline, 'lawinmoves': moves or {},
            'storages_on': storages_on, 'scripts': dict(scripts or {}),
            'guests_read': sorted(guests_read), 'guests_whole': bool(guests_whole),
            'guests_unread': None if guests_unread is None else sorted(guests_unread),
            'views': dict(views or {}), 'carry': dict(carry or {})}


_shipped_lock = threading.Lock()
_shipped_cache = []


def shipped():
    """(version, sha256) of the node scripts this PegaProx ships, None when they cannot be
    read; read once per process, an update restarts it."""
    with _shipped_lock:
        if not _shipped_cache:
            try:
                from pegaprox.core import ocfs2_files
                b = ocfs2_files.bundle()
                _shipped_cache.append((b['version'], b['sha256']))
            except Exception as e:
                log.warning(f"[OCFS2] the shipped node scripts cannot be read: {e}")
                return None
        return _shipped_cache[0]


def _stamps(probes):
    """{node: (version, sha256)} of the node scripts each readable node says it has; None
    where nothing is installed, left out where the node could not be read."""
    out = {}
    for n, p in probes.items():
        pp = p.get('pp_conf') or {}
        if not p.get('readable') or pp.get('state') != 'ok':
            continue
        f = (pp.get('files') or {}).get('bundle.conf') or {}
        v = f.get('VERSION')
        out[n] = (int(v), f.get('SHA256')) if isinstance(v, str) and v.isdigit() and len(v) <= 6 else None
    return out


def _mounts(t, probes):
    """{storeid: {'mounted_on', 'mounts_unread', 'size_bytes', 'used_bytes'}}: the nodes
    that read it mounted (None when no node told either way), the nodes whose mounts tell
    nothing about it (not read, or a cut list without it), and its size from the first df
    that answered. A mount that debugfs shows holding another OCFS2 (the
    datastore_wrong_device item) is not this datastore: neither the node nor its df counts."""
    out = {}
    for d in t['domain'].get('datastores') or []:
        mp = d.get('mountpoint') or f"/mnt/pve/{d.get('storeid')}"
        want = str(d.get('uuid') or '').replace('-', '').upper()
        on, unread, size, used, read = [], [], None, None, False
        for n, p in sorted(probes.items()):
            mt = p.get('mounts') or {}
            if not p.get('readable') or mt.get('state') != 'ok':
                unread.append(n)
                continue
            m = next((x for x in mt['mounts'] if x['target'] == mp), None)
            if m is None:
                # the list stopped early: the mount may come after where it stopped, so
                # this node tells nothing either way
                if mt.get('more'):
                    unread.append(n)
                else:
                    read = True
                continue
            read = True
            fs = p.get('fs_state') or {}
            vols = (fs.get('volumes') or {}) if fs.get('state') == 'ok' else {}
            held = next((u for u, v in vols.items() if v.get('device') == m.get('maj_min')), None)
            if want and held and held != want:
                continue
            on.append(n)
            if size is None and m.get('check') == 'ok' and m.get('size_bytes'):
                size, used = m['size_bytes'], m['used_bytes']
        out[d.get('storeid')] = {'mounted_on': on if read else None, 'mounts_unread': unread,
                                 'size_bytes': size, 'used_bytes': used}
    return out


def _script_items(t, stamps):
    ship = shipped() if t['managed'] else None
    if ship is None:
        return []
    out = []
    for n, st in sorted(stamps.items()):
        if ocfs2_eval.stamp_current(st, ship):
            continue
        if st and st[0] > ship[0]:
            # an older PegaProx would write scripts that cannot read the files the newer ones left
            text = (f'{n} runs node scripts version {st[0]}, newer than the version {ship[0]} this PegaProx ships: '
                    f'update PegaProx; it does not write older node scripts over them.')
        elif st and st[0] == ship[0]:
            # the stamp compares the content: a number alone is no reason
            text = (f'{n} runs another build of node scripts version {st[0]} than this PegaProx ships (sha256 '
                    f'{str(st[1] or "?")[:12]}, shipped {ship[1][:12]}): "Update node scripts" brings them in line.')
        else:
            have = f'version {st[0]}' if st else 'none'
            text = f'{n} runs node scripts {have}, this PegaProx ships version {ship[0]}: "Update node scripts" brings ' \
                   f'them in line.'
        out.append(ocfs2_eval.item('scripts_outdated', 'warning', text, node=n))
    return out


def _store(entry):
    with _lock:
        _cache[(entry['cluster_id'], entry['domain'])] = entry


def _look_nodes(t):
    """(nodes, watched) a look at the target reads: its nodes, and the nodes taken out as dead
    that it looks at again while Proxmox VE lists them online (one that runs the domain again
    with its old files is no member, yet it writes on the regions). Worked out once per target:
    the budget of a cycle and the deadline of the look count the same nodes."""
    if '_watch' not in t:
        from pegaprox.core import ocfs2_members       # it imports this module
        t['_watch'] = [n for n in ocfs2_members.watch_nodes(t) if n not in t['nodes']]
    return list(t['nodes']), list(t['_watch'])


def _look_count(t):
    nodes, watch = _look_nodes(t)
    return len(nodes) + len(watch)


def _look(t, seen):
    from pegaprox.core import ocfs2_members       # it imports this module
    started = _mono()
    nodes, watch = _look_nodes(t)
    deadline = look_deadline(len(nodes) + len(watch))
    end = started + deadline
    mgr = seen.mgr
    if not nodes:
        # a domain without a node would otherwise read as one with nothing wrong
        _store(_entry(t, 'unknown', [], [{'node': None, 'what': 'nodes', 'why': 'the domain has no nodes'}],
                      {}, started, deadline, read_from=seen.since))
        return
    if mgr is None or getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox' or not getattr(mgr, 'is_connected', False):
        _store(_entry(t, 'unknown', [], [{'node': None, 'what': 'cluster', 'why': 'the cluster is not connected'}],
                      {n: {'readable': False, 'error': 'the cluster is not connected'} for n in nodes},
                      started, deadline, read_from=seen.since))
        return
    online, to_read = seen.online(), seen.to_read()
    for n in nodes:
        if n not in seen.probes and to_read is not None and not to_read.get(n):
            seen.probes[n] = ocfs2_probe.unreadable(f'{n} is not online in Proxmox VE', node=n)
    watch = [n for n in watch if online and online.get(n)]
    todo = [n for n in nodes + watch if n not in seen.probes]
    if todo:
        # the probe reads and writes nothing; in an automatic group a plain thread's SSH
        # command is refused unless it says so
        with ha.reading():
            got = ocfs2_probe.probe_nodes(mgr, todo, full=False, opener=_opener)
        for n in todo:
            seen.probes[n] = got.get(n) or ocfs2_probe.unreadable(f'node {n}: no answer', node=n)
    probes = {n: seen.probes[n] for n in nodes}

    extra, notes = [], []
    storages = seen.list('/storage')
    cluster_nodes = seen.list('/cluster/config/nodes')
    if storages is None:
        extra.append({'node': None, 'what': 'storages', 'why': 'the storage list could not be read'})
    guests, on, guests_whole, held = None, {}, False, None
    if storages is not None:
        mps = [d.get('mountpoint') or f"/mnt/pve/{d.get('storeid')}" for d in t['domain'].get('datastores') or []]
        on = ocfs2_eval.storages_on_mounts(storages, mps)
        readable_first = [n for n in nodes if probes[n].get('readable')] + \
                         [n for n in nodes if not probes[n].get('readable')]
        guests, why, notes, held = guests_on(seen, readable_first, on, end)
        extra.extend(why)
        # a disabled storage lists no volume, so its guests are not known to be read
        hidden = any(ocfs2_eval.storage_disabled(o.get('entry') or {}) for o in on.values())
        guests_whole = guests is not None and not why and not hidden
        if hidden:
            held = None
    unread = None if held is None else set(held) - {g['vmid'] for g in guests or ()}
    with _lock:
        before = _cache.get((t['cluster_id'], t['name'])) or {}
    domain = t['domain']
    if domain.get('pending'):
        running = seen.jobs()
        job = domain['pending'].get('job_id')
        # until when its claim runs: the item says it, as the plan of a node change does
        domain = dict(domain, pending=dict(domain['pending'], job_running=None if running is None else job in running,
                                           lease_until=(running or {}).get(job)))
    in_maint = getattr(mgr, 'nodes_in_maintenance', None)
    res = ocfs2_eval.health(domain, probes, storages=storages, guests=guests, previous=before.get('lawinmoves'),
                            cluster_nodes=cluster_nodes, carry=before.get('carry'), since=before.get('checked_at'),
                            lists=seen.list, maintenance=sorted(in_maint) if isinstance(in_maint, dict) else (),
                            kernels=seen.kernels() if t['managed'] else None)
    if t['managed']:
        _keep_labels(t, probes)
    stamps = _stamps(probes)
    unknown = res['unknown'] + extra
    items = res['items'] + notes + _script_items(t, stamps) + \
        ocfs2_members.back_items(t['name'], {n: seen.probes[n] for n in watch})
    state = ocfs2_eval.summarize(items, unknown)
    node_view = {n: {'readable': bool(p.get('readable')), 'error': p.get('error'),
                     'online': None if online is None else bool(online.get(n))} for n, p in probes.items()}
    _store(_entry(t, state, items, unknown, node_view, started, deadline, res['lawinmoves'],
                  {sid: o['mountpoint'] for sid, o in on.items()}, _mounts(t, probes),
                  {n: (st[0] if st else None) for n, st in stamps.items()},
                  guests_read=[g['vmid'] for g in guests or ()], guests_whole=guests_whole,
                  guests_unread=unread, views=res['views'], carry=res['carry'], offline=res['offline'],
                  read_from=seen.since))
    if not t['managed']:
        names = [e.get('node') or e.get('name') for e in cluster_nodes or ()]
        _refresh_discovered(t, probes, storages, [n for n in names if isinstance(n, str)])


def _cluster_run(cid, items, t0):
    """The looks of one cluster, one after the other, each not before its start."""
    with _lock:
        if cid in _inflight:
            log.warning(f"[OCFS2] the last look at cluster {cid} still runs, skipped this time")
            _cycle['skipped'] += len(items)
            return False
        _inflight.add(cid)
    try:
        seen = _Seen(cid, cluster_managers.get(cid))
        for offset, t in items:
            while not _stop.is_set() and t0 + offset - _mono() > 0:
                _nap(min(TICK, t0 + offset - _mono()))
            if _stop.is_set() or not ha.is_active():
                break
            started = _mono()
            try:
                _look(t, seen)
            except Exception as e:
                log.warning(f"[OCFS2] look at {t['name']} on {cid} failed: {e}")
                # what the look before found is no answer for now
                _store(_entry(t, 'unknown', [], [{'node': None, 'what': 'look',
                                                  'why': f'the look failed ({type(e).__name__})'}],
                              {}, started, look_deadline(_look_count(t)), read_from=seen.since))
        return True
    finally:
        with _lock:
            _inflight.discard(cid)


def run_cycle():
    """One look at every domain, staggered. False when the last cycle still runs or the
    domains could not be read; the caller checks ha.is_active() first."""
    if not _run_lock.acquire(blocking=False):
        log.warning("[OCFS2] the last status cycle still runs, this one is skipped")
        return False
    try:
        t0 = _mono()
        _cycle.update(running=True, started=_now(), skipped=0)
        try:
            managed = ocfs2_state.list_domains()
        except Exception as e:
            log.warning(f"[OCFS2] domains unreadable, no status cycle: {e}")
            return False
        with _lock:
            _domain_clusters[0] = frozenset(d['cluster_id'] for d in managed)
        _forget_gone(managed)
        todo = plan(targets(managed))
        if todo:
            # each cluster's looks are sequential: its budget is its last start plus the
            # deadline of every look in it
            # MK Dec 2026 - with the watched nodes, as each look counts them for its deadline
            budget = max(items[-1][0] + sum(look_deadline(_look_count(t)) for _o, t in items)
                         for items in todo.values()) + 30
            from pegaprox.utils.concurrent import run_per_node
            run_per_node({cid: (lambda c, its=items: _cluster_run(c, its, t0)) for cid, items in todo.items()},
                         max_concurrent=CLUSTERS_AT_ONCE, timeout=budget, whole=True)
        _cycle.update(finished=_now(), duration_s=round(_mono() - t0, 2),
                      domains=sum(len(v) for v in todo.values()))
        return True
    finally:
        _cycle['running'] = False
        _run_lock.release()


def _forget_gone(managed):
    """Drop what the looks kept of a managed domain the database no longer holds (torn down,
    or its cluster removed): its storages would still read as on OCFS2."""
    keep = {(d['cluster_id'], d['name']) for d in managed}
    with _lock:
        for key in [k for k, e in _cache.items() if e.get('managed') and k not in keep]:
            _cache.pop(key, None)


def _prune():
    if _now() - _last_prune[0] < PRUNE_EVERY:
        return
    _last_prune[0] = _now()
    try:
        n = ocfs2_state.prune_jobs()
        if n:
            log.info(f"[OCFS2] {n} job log(s) older than {ocfs2_state.JOB_KEEP_DAYS} days removed")
    except Exception as e:
        log.warning(f"[OCFS2] job logs not pruned: {e}")


# ---------------------------------------------------------------------------
# what the routes and the alert rule read
# ---------------------------------------------------------------------------

def look_soon(cluster_id, domain):
    """An OCFS2 job on the domain ended: the loop looks at it at its next tick rather than its
    next cycle, and until that look is stored the status says it is refreshing. What the look
    before the job found is not what the nodes run after it."""
    with _lock:
        _due[(cluster_id, domain)] = _now()


def _look_due():
    """The looks look_soon() asked for, each managed domain once; one whose cluster a cycle
    looks at right now stays due for the next tick. True when it looked at one."""
    with _lock:
        for key in [k for k, at in _due.items() if _read_after(_cache.get(k), at)]:
            _due.pop(key, None)
        due = dict(_due)
    if not due:
        return False
    try:
        managed = ocfs2_state.list_domains()
    except Exception as e:
        log.warning(f"[OCFS2] domains unreadable, the look after a job waits: {e}")
        return False
    with _lock:
        for key in [k for k in due if k not in {(d['cluster_id'], d['name']) for d in managed}]:
            _due.pop(key, None)
    by = {}
    for d in managed:
        if (d['cluster_id'], d['name']) in due:
            by.setdefault(d['cluster_id'], []).append((0, _managed_target(d)))
    for cid, items in sorted(by.items()):
        if _stop.is_set():
            return bool(by)
        _cluster_run(cid, items, _mono())
    return bool(by)


def _read_after(e, at):
    """Whether the look `e` read what it shows after `at`: its oldest fact, not when it was
    stored. MK Dec 2026 - a look that read the nodes before a job ended and was stored after
    the job asked for a refresh took the refresh for done, and the status showed the state from
    before the job."""
    if not e:
        return False
    since = e.get('read_from')
    if not isinstance(since, (int, float)):
        since = e.get('checked_at') or 0
    return since >= at


def _view(e, now):
    v = dict(e)
    at = _due.get((e['cluster_id'], e['domain']))
    # a cycle looks within the interval anyway: a look that never came says nothing after that
    if at is not None and not _read_after(e, at) and now - at < INTERVAL:
        v['refreshing'] = True
    v.pop('read_from', None)
    # the status route adds its own fields to each datastore; they stay out of the cache
    v['datastores'] = [dict(ds) for ds in e.get('datastores') or []]
    for k in ('lawinmoves', 'storages_on', 'guests_read', 'guests_whole', 'guests_unread', 'carry'):
        v.pop(k, None)
    age = max(0, int(now - e['checked_at']))
    v['age_s'] = age
    if age > STALE_AFTER:
        v['state'] = 'unknown'
        v['stale'] = True
        v['unknown'] = list(e['unknown']) + [{'node': None, 'what': 'status',
                                              'why': f'the last check is {age // 60} min old'}]
    return v


def _pending(cid, d):
    return {'cluster_id': cid, 'domain': d['name'], 'managed': True, 'display_name': d.get('display_name') or '',
            'state': 'pending', 'items': [], 'nodes': {n['node']: {'readable': False, 'error': None} for n in d['nodes']},
            'unknown': [{'node': None, 'what': 'status', 'why': 'not checked yet by this instance'}],
            'datastores': [{'storeid': s['storeid'], 'wwid': s['wwid'], 'uuid': s['fs_uuid'],
                            'mountpoint': f"/mnt/pve/{s['storeid']}", 'storages': []} for s in d['datastores']],
            'checked_at': None, 'age_s': None}


def _found_pending(cid, name, rec):
    t = _discovered_target(cid, name, rec)
    return {'cluster_id': cid, 'domain': name, 'managed': False, 'display_name': '', 'state': 'pending',
            'items': [], 'nodes': {n: {'readable': False, 'error': None} for n in t['nodes']},
            'unknown': [{'node': None, 'what': 'status', 'why': 'found, not checked yet'}],
            'datastores': _entry(t, 'pending', [], [], {}, _mono(), 0)['datastores'],
            'checked_at': None, 'age_s': None}


def status(cid, now=None):
    """Every domain of a cluster as the cache has it: the managed ones (pending until the
    first look), then the discovered ones. Raises when the database cannot be read."""
    now = _now() if now is None else now
    managed = ocfs2_state.list_domains(cid)
    names = {d['name'] for d in managed}
    out = []
    with _lock:
        for d in managed:
            e = _cache.get((cid, d['name']))
            out.append(_view(e, now) if e is not None and e['managed'] else _pending(cid, d))
        for name, rec in sorted((_discovered.get(cid) or {}).get('domains', {}).items()):
            if name in names:
                continue
            e = _cache.get((cid, name))
            out.append(_view(e, now) if e is not None and not e['managed'] else _found_pending(cid, name, rec))
        found = (_discovered.get(cid) or {}).get('at')
        # the loop's own totals span every cluster of the installation; a caller of one
        # cluster gets its timing and the count of its own domains only
        cycle = {k: _cycle.get(k) for k in ('running', 'started', 'finished')}
    cycle['domains'] = len(out)
    return {'domains': out, 'interval_s': INTERVAL, 'discovered_at': found, 'cycle': cycle}


def cached(cid, name):
    """A copy of what the last look at one domain found, None before the first. For the aio
    fix (background/ocfs2_aio.py), which works from the items and never looks itself."""
    with _lock:
        e = _cache.get((cid, name))
        return None if e is None else dict(e, items=list(e.get('items') or []))


def without_ocfs2(cid):
    """True when this process can tell without the database that a cluster has no OCFS2
    domain: the last domain list of a status cycle held none of it, and no look and no
    discovery holds one. False when it cannot tell, before the first cycle and on a standby.
    A domain made since that read is not seen; the disks PegaProx puts on it get their aio
    on their own."""
    with _lock:
        held = _domain_clusters[0]
        if held is None or cid in held or cid in _inflight:
            return False
        if (_discovered.get(cid) or {}).get('domains'):
            return False
        return not any(c == cid for c, _name in _cache)


def storages_seen(cid):
    """{storage: {'mountpoint', 'domain'}} of every PVE storage of a cluster that the last
    looks found on an OCFS2 mount, managed or discovered, and of the storages a discovery
    named. From the cache; the database only says which managed domains still exist, so
    a look at a domain torn down since names no storage. Unread, every entry counts: a
    storage on OCFS2 must not be missed."""
    try:
        held = ocfs2_state.managed_names()
    except Exception as exc:
        log.debug(f"[OCFS2] managed domains unreadable: {exc}")
        held = None
    out = {}
    with _lock:
        for (c, name), e in sorted(_cache.items()):
            if c != cid or (e.get('managed') and held is not None and name not in held):
                continue
            for sid, mp in (e.get('storages_on') or {}).items():
                out.setdefault(sid, {'mountpoint': mp, 'domain': name})
        for name, rec in sorted(((_discovered.get(cid) or {}).get('domains') or {}).items()):
            for ds in rec.get('datastores') or ():
                for sid in ds.get('storages') or ():
                    out.setdefault(sid, {'mountpoint': ds.get('mountpoint'), 'domain': name})
    return out


def alert_view(cid, now=None):
    """What the ocfs2_health rule of a cluster looks at, from the cache only: one row per
    domain with its state ('pending' before this instance looked, 'unknown' when not every
    part could be read or the look is too old), the critical and warning items as
    public_item has them and what could not be read. None when the database cannot say
    which domains there are."""
    now = _now() if now is None else now
    try:
        managed = ocfs2_state.list_domains(cid)
    except Exception as e:
        log.debug(f"[OCFS2] domains of {cid} unreadable: {e}")
        return None
    warm = _active_since[0] is None or now - _active_since[0] < STALE_AFTER
    rows = []
    with _lock:
        entries = []
        for d in managed:
            e = _cache.get((cid, d['name']))
            entries.append((d['name'], d.get('display_name') or '', e if e is not None and e['managed'] else None))
        names = {d['name'] for d in managed}
        for (c, name), e in sorted(_cache.items()):
            if c == cid and not e['managed'] and name not in names and \
                    name in (_discovered.get(cid) or {}).get('domains', {}):
                entries.append((name, '', e))
    for name, label, e in entries:
        row = {'domain': name, 'display_name': label, 'items': [], 'unknown': [], 'checked_at': None}
        if e is None:
            row['state'] = 'pending' if warm else 'stale'
            if not warm:
                row['unknown'] = [{'node': None, 'what': 'status'}]
        else:
            v = _view(e, now)
            row.update(state='stale' if v.get('stale') else v['state'], checked_at=e['checked_at'],
                       items=[public_item(i) for i in e['items'] if i.get('severity') in ('critical', 'warning')],
                       unknown=[{'node': u.get('node'), 'what': u.get('what')} for u in v['unknown']])
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# the loop
# ---------------------------------------------------------------------------

def _follow(soon=False):
    """After a cycle: the mount of each datastore whose check went on past its job and has
    ended clean since (core/ocfs2_offline.py follow), at most one start per cluster. Only
    with OCFS2 changes switched on; what breaks is logged and the next cycle tries again.
    soon: after the look a job's end asked for, where a cluster whose last such mount started
    less than an interval ago waits for the cycle (a mount that fails does not start again
    every few seconds)."""
    if not ocfs2_state.datastores_enabled():
        return
    from pegaprox.core import ocfs2_offline
    with _lock:
        entries = sorted(((cid, dict(e)) for (cid, _n), e in _cache.items() if e.get('managed')),
                         key=lambda x: (x[0], x[1]['domain']))
    asked = set()
    now = _now()
    for cid, e in entries:
        if cid in asked or _stop.is_set() or not ha.is_active():
            continue
        if soon and now - _followed.get(cid, float('-inf')) < INTERVAL:
            continue
        try:
            due, started = ocfs2_offline.follow(cid, e, now=_now())
        except Exception as exc:
            log.error(f"[OCFS2] mount after a check on {cid} failed: {type(exc).__name__}: {exc}")
            continue
        if due:
            asked.add(cid)
            if started:
                _followed[cid] = now
                log.info(f"[OCFS2] mount job {started.get('id')} started on {cid} after a clean check")


def _kernels():
    """After a cycle: what the kernel part of each look asks for (core/ocfs2_kq.py), the
    guard's pin or the check chosen at setup, at most one start per cluster. Only with OCFS2
    changes switched on; the notes of pins someone lifted by hand go either way."""
    from pegaprox.core import ocfs2_kq
    with _lock:
        entries = sorted(((cid, dict(e)) for (cid, _n), e in _cache.items() if e.get('managed')),
                         key=lambda x: (x[0], x[1]['domain']))
    for cid, e in entries:
        ocfs2_kq.forget_stale(cid, e)
    if not ocfs2_state.datastores_enabled():
        return
    asked = set()
    for cid, e in entries:
        if cid in asked or _stop.is_set() or not ha.is_active():
            continue
        mgr = cluster_managers.get(cid)
        if mgr is None or not getattr(mgr, 'is_connected', False) or ocfs2_kq.due(e) is None:
            continue
        asked.add(cid)
        try:
            started = ocfs2_kq.start_due(cid, mgr, e)
        except Exception as exc:
            log.error(f"[OCFS2] kernel guard on {cid} failed: {type(exc).__name__}: {exc}")
            continue
        if started:
            log.info(f"[OCFS2] job {started.get('id')} ({started.get('kind')}) started on {cid} for the kernels")


def _loop():
    while not _stop.is_set():
        began = _mono()
        try:
            # the active's alone: a standby keeps no status and probes nothing
            if ha.is_active():
                if _active_since[0] is None:
                    _active_since[0] = _now()
                # a job whose holder is gone lets go of its claim before anything else
                # looks (core/ocfs2_jobs.py); the first pass of the loop is right after a start
                from pegaprox.core import ocfs2_jobs
                ocfs2_jobs.sweep()
                run_cycle()
                _follow()
                _kernels()
                _prune()
            else:
                _active_since[0] = None
                # the active one may add a domain meanwhile
                _domain_clusters[0] = None
        except Exception as e:
            log.error(f"[OCFS2] status cycle failed: {e}")
        # support bundles live in this process: on a standby, or after a restart, the files
        # of the directory belong to no bundle any more and go
        try:
            from pegaprox.core import ocfs2_bundle
            ocfs2_bundle.sweep()
        except Exception as e:
            log.error(f"[OCFS2] support bundles not swept: {e}")
        while not _stop.is_set() and _mono() - began < INTERVAL:
            _stop.wait(min(TICK, max(0.0, INTERVAL - (_mono() - began))))
            try:
                if ha.is_active():
                    from pegaprox.core import ocfs2_jobs
                    if ocfs2_jobs.orphan_due():
                        ocfs2_jobs.sweep()
                    # a job that ended asks for a look: the mount a clean check waits for
                    # follows right after it, not a cycle later
                    if _look_due():
                        _follow(soon=True)
            except Exception as e:
                log.error(f"[OCFS2] the look after a job failed: {e}")


def start_ocfs2_health_thread():
    global _thread
    if _thread is None or not _thread.is_alive():
        _stop.clear()
        _thread = threading.Thread(target=_loop, daemon=True, name='ocfs2-health')
        _thread.start()
        logging.info("OCFS2 status thread started")


def stop_ocfs2_health_thread():
    _stop.set()
