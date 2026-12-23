# -*- coding: utf-8 -*-
"""OCFS2 domains and datastores: the plans an admin agrees to and the jobs that carry them
out - MK Nov 2026

Every change goes the same way:

  plan      read only: the probe of the nodes (core/ocfs2_probe.py) and what core/ocfs2_eval.py
            makes of it, the deep check of every LUN that gets formatted, the database, the
            switch, the shipped node scripts. It lists steps, refusals, warnings and facts,
            and a digest over everything the decision rests on (never over message texts:
            those say more or less depending on who asks). A refusal has no override.
  POST      the route takes the claim (core/ocfs2_jobs.py), reads the plan again under it
            and starts the job only when the digest is the one the admin agreed to.
  job       the steps of the plan, each with its own deadline, each logged. Before the first
            write and before each further one: the lease, the role, the switch; and before
            each command to a node the lease is pushed out over its deadline. Right before
            any mkfs the LUN checks run again on every node of the domain and have to come
            out exactly as in the plan; the mkfs step itself checks the device once more in
            the same script on the node (core/ocfs2_steps.py). confirm_step() before every
            mkfs and every step that cannot be taken back. A job that fails takes back what
            it did, in reverse order, as far as it can, and says what stays: a filesystem
            PegaProx made stays on its LUN, named by WWID.

The node files come from core/ocfs2_files.py and reach the nodes through the shipped
installer; the steps on the nodes are core/ocfs2_steps.py. Nothing parsed from a node or
read from a request is ever put into a command line. What a node had before PegaProx
touched it is kept on the node and put back by a teardown: its own copies of the files
PegaProx writes, the panic settings, and whether o2cb.service was enabled and
ocfs2.service masked; the packages stay. The PegaProx lines of /etc/fstab go with their
datastores, and the copy of the file taken with the first of them goes where the file
matches it again. The PVE storage is created last and
removed first, through the PVE API like the storage routes; the firewall IPSet and rule
for o2net through the PVE API as well, whether the firewall is on or not.

This version keeps one managed domain per cluster: the routes address /domain, not one of
several.

Other modules bring ops of their own (_OP_MODULES): each lists OPS, PLANS {op: fn(p,
reaches)}, RUNNERS {op: fn(run, plan)}, PARAMS {op: fn(args) -> params, raising ParamError},
BLOCKERS (health codes that refuse every plan on the domain) and NO_PASSWORD. ops(),
domain_blockers(), no_password_ops() and runners() read them when called; these modules
import this one, so it never imports them at load.
"""

import logging
import re
import threading
import time
from urllib.parse import quote

from pegaprox.globals import cluster_managers
from pegaprox.core import ha, nodejobs, ocfs2_eval, ocfs2_files, ocfs2_jobs, ocfs2_probe, ocfs2_state, ocfs2_steps
from pegaprox.background import ocfs2_health

log = logging.getLogger(__name__)

OPS_CORE = ('domain-create', 'domain-delete', 'datastore-create', 'datastore-import', 'datastore-delete',
            'datastore-mount', 'scripts-update')
# formats, removes and takes over nothing: no password. A mount that releases a datastore
# fsck did not pass asks for it all the same (Plan.public)
NO_PASSWORD_OPS = ('datastore-mount', 'scripts-update')
# one line per module that brings ops; see the module text
_OP_MODULES = (
    'pegaprox.core.ocfs2_regions',
    'pegaprox.core.ocfs2_members',
    'pegaprox.core.ocfs2_grow',
    'pegaprox.core.ocfs2_maint',
    'pegaprox.core.ocfs2_datapath',
    'pegaprox.core.ocfs2_offline',
    'pegaprox.core.ocfs2_deadtime',
    'pegaprox.core.ocfs2_kq',
    'pegaprox.core.ocfs2_vmguard',
)
_OP_MODULE_NAMES = ('OPS', 'PLANS', 'RUNNERS', 'PARAMS', 'BLOCKERS', 'NO_PASSWORD')
# heartbeat LUNs a new domain may bring besides its first datastore LUN
HB_MIN, HB_MAX = 0, 5
LABEL_MAX = 64
NAME_MAX = 64
# a journal of -J block64 takes up to 128 MiB per slot; together they may fill 5 % of the
# volume, and the allocator wants room of its own on top
JOURNAL_BYTES = 128 * 1024 * 1024
JOURNAL_SHARE = 20                 # 1 / 0.05
# a new filesystem gets a slot for each node the domain is planned to grow to and this many
# more, so growing needs no offline slot change; never fewer than twice the nodes it has
SLOTS_SPARE = 8
ALLOC_RESERVE = 1024 ** 3
DATA_CLUSTER = 1024 * 1024         # -C 1M
DATA_BLOCK = 4096
TYPE_LAST = 8                      # WWID characters the admin types for each LUN formatted
NAME_KEEP = 3600                   # a planned cluster name holds this long
VERIFY_WAIT = 150                  # seconds the heartbeat of a fresh domain gets to settle
VERIFY_EVERY = 10
API_TIMEOUT = 30
GUESTS_MAX = 20000
GUEST_FANOUT = 8
REFS_BUDGET = 300
IPSET_COMMENT = 'PegaProx OCFS2 domain {name}: o2net of its nodes'
FW_TRIES = 5                       # refused rule deletes before the step gives up
FW_ROUNDS = 32
_DIGEST_RE = re.compile(r'[0-9a-f]{40,64}')
RULE_COMMENT = 'PegaProx OCFS2 domain {name}: o2net (TCP 7777)'
HOLD_ALWAYS = 'ocfs2-tools'
PVE_CHAIN_MIN = (9, 0, 0)
VOLUME_CHAIN_TEXT = (
    'Snapshots as volume chains: a technology preview on Directory storages in Proxmox VE 9.3 that '
    'needs Proxmox VE 9 on every node. Measured: the VM stops about 0.3 s on a snapshot create, '
    'whatever its size, and not at all on a delete. Proxmox VE makes each snapshot overlay with the '
    'preallocation of the storage, so with metadata the overlay has its full length from the start and '
    'stays clear of the kernel issue of growing images (read in the Proxmox VE source, not run in the '
    'lab). Fixed once the storage exists.')
INTERNAL_TEXT = (
    'Internal qcow2 snapshots (the Proxmox VE default): measured at 200 GiB fully allocated, the VM '
    'stops 2.0 s on a snapshot create and the disk IO of every disk stops 1.75 s on a delete, both '
    'growing with the allocated size. While a snapshot exists, writes take new clusters at the end of '
    'the image again, also with metadata preallocation, and meet the kernel issue of growing images; '
    'so does a backup tool that snapshots the VM first. Fixed once the storage exists.')
AIO_TEXT = ('Disks on OCFS2 over multipath fail with io_uring once their qcow2 grows: PegaProx gives the '
            'disks it creates there aio=native, and the status lists every other disk that still runs '
            'io_uring until it is switched and the VM stopped and started.')
PLAN_CHANGED = 'The state changed since the plan was made: make a new plan'
TYPED_WRONG = 'typed: what the plan asks you to type, in its order'
# what Proxmox VE itself makes qcow2 disks with on a directory: each image has its full length
# from the start, which keeps the guests clear of the kernel issue of growing images
DEFAULT_PREALLOCATION = ocfs2_state.PREALLOC_DEFAULT
DEFAULT_SNAPSHOT_MODE = 'internal'
DEFAULT_RECLAIM = 'daily'
# MK Dec 2026 - a datastore PegaProx makes or takes over gets barrier=1 on its fstab line: a
# flush of a guest and the order of the journal then outlast a power loss of the array
DEFAULT_WRITE_BARRIER = True
# the Proxmox VE every domain node needs before volume chains may become the default of a new
# datastore; unused while internal snapshots are the default
CHAIN_DEFAULT_MIN_PVE = (9, 3, 0)
# what mkfs -T vmstore gives every filesystem PegaProx formats (ocfs2-tools 1.8.8)
MKFS_FEATURES = frozenset(('unwritten', 'refcount'))
PREALLOC_TEXT = {
    'metadata': 'Metadata (recommended, what Proxmox VE does on a directory): the qcow2 tables are written when a '
                'disk is made, so each image has its full length while its data stays thin. That keeps the guests '
                'clear of a kernel issue of growing images. A first write into empty space costs a little more that '
                'way: measured on the lab on 06.12.2026, 16384 small writes took 17.8 to 19.0 s against 13.6 to 14.8 s '
                'thin, and 128 KiB clusters with subclusters (the datastore option Subclusters) did not make them '
                'faster. After a node crash, writes that allocate wait the whole dead time, and until a kernel '
                'carries its fix a write into empty space that the guest flushed can be lost on the node that '
                'crashed: put guests that must not lose one, databases above all, on Written (full).',
    'off': 'Thin: a disk takes space as its guest writes and grows at the end of the image, the quickest way to new '
           'space on OCFS2. After a node crash, writes that allocate wait the whole dead time.',
    'falloc': 'Reserved (falloc): the datastore sets the whole size of a disk aside at once while the array stays '
              'thin, so the datastore cannot run full under a guest, and the image has its full length. On OCFS2 a '
              'first write into the reserved space costs about as much as with metadata: 18.3 s against 14.1 s thin '
              'for 16384 small writes (06.12.2026). It still waits the whole dead time after a node crash, and '
              'until a kernel carries its fix a write into the reserved space that the guest flushed can be lost on '
              'the node that crashed.',
    'full': 'Written (full): zeros are written when a disk is made, so the guest only overwrites and sees the short '
            'recovery pause after a node crash. Making a disk takes about 1.4 s per GiB on the test SAN, and the '
            'array allocates the whole size unless it detects zeros.',
}
# what write barriers keep and what they cost, as the lab measured it on 18.12.2026 (ZFS
# volumes with sync=standard and no separate log device, every map and path "write back").
# The plans of a new datastore and the datastore options say it; ratios, not promises
BARRIER_TEXT = (
    'Write barriers on (barrier=1 on the fstab line): every flush a guest sends and every journal commit '
    'reach the array as a cache flush, so writes the guests flushed and the order of the journal outlast a '
    'power loss of the array (not on a guest disk with cache=unsafe, which ignores the flushes of its guest). '
    'That costs what a cache flush costs the array. Measured on the lab SAN on 18.12.2026, an array with a '
    'volatile write cache: a 4 KiB write with a flush after each took three times as long (about 3460 against '
    '1180 a second), 4 KiB writes into new space with an fdatasync after each came about 70 % fewer a second '
    '(356 against 107), and a sequential writer that flushes every 64 MiB got a third of its speed (148 against '
    '48 MB/s). A writer that never flushes pays nothing in speed, ext4 on the same LUN flushes the same by '
    'default, and on an array that reports write through barriers cost nothing. Other arrays give other figures.')
# what running without them risks where the array caches: the status, the refusal and the panel say it
BARRIER_RISK = (
    'Without write barriers (barrier=0, what OCFS2 mounts with by default) neither the flush of a guest nor a '
    'journal commit reaches the array as a cache flush: on an array with a volatile write cache a write the '
    'guest was told is stable, and the order of the journal, can be lost with a power loss of the array.')
# what a thin disk risks on the kernels the lab ran: the plan says it, and sets thin only on the
# admin's word (thin_ack)
THIN_RISK = ('Thin disks grow at their end as their guests write. On the current kernels a growing image with '
             'cache=none or directsync can lose writes the guest was told are done, and show old data of deleted '
             'files, also of other guests. Metadata avoids it at a cost on first writes into empty space.')

# what blocks a change on a domain that is not sound: anything that keeps the nodes from
# agreeing on the cluster or from heartbeating, a node or region change left half way, and a
# node the DLM keeps as a member without its being there (it came back inside the dead time)
DOMAIN_BLOCKERS = frozenset((
    'cluster_conf_missing', 'cluster_conf_differs', 'cluster_conf_drift', 'o2cb_other_cluster',
    'o2cb_not_running', 'heartbeat_mode', 'node_identity_changed', 'configfs_nodes_differ',
    'heartbeat_region_failed', 'heartbeat_region_missing', 'heartbeat_quorum_lost', 'heartbeat_node_missing',
    'domain_change_pending', 'dlm_node_not_evicted'))
# what keeps a datastore from coming back after a hold on top of those: a datastore of the
# domain that hangs, or a lock that waits past LOCK_WAIT_CRIT_MS. A mount into such a domain
# would hang with it
BRING_BACK_BLOCKERS = frozenset(('datastore_hanging', 'lock_wait_long'))
# what a mount waits for when the last look of the status loop shows it: that loop reads every
# node, also those Proxmox VE shows unknown while their datastores hang (pvestatd hangs with
# them), which a plan leaves out and so cannot judge itself
STATUS_MOUNT_BLOCKERS = frozenset(('dlm_node_not_evicted', 'datastore_hanging', 'lock_wait_long'))
# what an import accepts of the LUN refusals: it holds an OCFS2, maybe mounted on the domain
IMPORT_ACCEPTS = frozenset(('lun_has_ocfs2', 'lun_mounted'))

# the node logins and the clock; the tests set them
_opener = None
_mono = time.monotonic
_sleep = time.sleep

_names_lock = threading.Lock()
_planned_names = {}                # (cluster id, nodes, heartbeat LUNs, data LUN) -> (name, when)


class PlanError(Exception):
    """A plan that cannot be made at all (a cluster that is not there); the route's answer."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.message, self.status = message, status


class ParamError(ValueError):
    """A value the PARAMS function of an op module does not take; its text is the 400."""


def _registry():
    """What the op modules add to the core, read now. A module that lacks one of its names,
    plans or runs an op it does not list, or brings an op that is there already, raises: two
    modules must never answer for one op."""
    import importlib
    reg = {'ops': list(OPS_CORE), 'plans': {}, 'runners': {}, 'params': {}, 'blockers': set(),
           'no_password': list(NO_PASSWORD_OPS)}
    for name in _OP_MODULES:
        mod = importlib.import_module(name)
        missing = [k for k in _OP_MODULE_NAMES if not hasattr(mod, k)]
        if missing:
            raise RuntimeError(f"the OCFS2 op module {name} lacks {', '.join(missing)}")
        mine = tuple(mod.OPS)
        for op in mine:
            if op in reg['ops']:
                raise RuntimeError(f'the OCFS2 op {op} of {name} is there already')
            if op not in mod.PLANS or op not in mod.RUNNERS:
                raise RuntimeError(f'{name} brings the op {op} without its plan or its job')
            reg['ops'].append(op)
        stray = (set(mod.PLANS) | set(mod.RUNNERS) | set(mod.PARAMS) | set(mod.NO_PASSWORD)) - set(mine)
        if stray:
            raise RuntimeError(f"{name} names ops it does not bring: {', '.join(sorted(stray))}")
        reg['plans'].update(mod.PLANS)
        reg['runners'].update(mod.RUNNERS)
        reg['params'].update(mod.PARAMS)
        reg['blockers'] |= set(mod.BLOCKERS)
        reg['no_password'].extend(mod.NO_PASSWORD)
    return reg


def ops():
    """Every OCFS2 op: the core ones, then those of the op modules in their order."""
    return tuple(_registry()['ops'])


def domain_blockers():
    return DOMAIN_BLOCKERS | frozenset(_registry()['blockers'])


def no_password_ops():
    return tuple(_registry()['no_password'])


def runners():
    """{op: fn(run, plan)} of every op."""
    return dict(RUNNERS, **_registry()['runners'])


def params_of(op):
    """The PARAMS function an op module brings for `op`: fn(args) -> params, args the query
    string of the plan; None for a core op, whose routes read their own."""
    return _registry()['params'].get(op)


# ---------------------------------------------------------------------------
# small pieces
# ---------------------------------------------------------------------------

def _item(code, severity, message, node=None):
    return {'code': code, 'severity': severity, 'message': message, 'node': node}


def _public(it):
    sev = it.get('severity')
    return {'code': it.get('code'), 'severity': sev, 'message': it.get('message') or '', 'node': it.get('node')}


def _gib(n):
    return f'{n / 1024 ** 3:.1f} GiB' if isinstance(n, int) else '?'


def _label(mgr, cid):
    name = getattr(getattr(mgr, 'config', None), 'name', None)
    return name if isinstance(name, str) and name else cid


def never_named(_cid):
    return False


def _pve_url(mgr, path):
    return f"https://{mgr.host}:{mgr.api_port}/api2/json{path}"


def _pve_write(mgr, method, path, data=None, timeout=API_TIMEOUT, params=None):
    """(ok, why) of a write to the cluster API."""
    fn = {'POST': mgr._api_post, 'PUT': mgr._api_put, 'DELETE': mgr._api_delete}[method]
    kw = {'timeout': timeout}
    if data is not None:
        kw['data'] = data
    if params is not None:
        kw['params'] = params
    try:
        resp = fn(_pve_url(mgr, path), **kw)
    except Exception as e:
        return False, f'no answer ({type(e).__name__})'
    if resp.status_code == 200:
        return True, None
    try:
        from pegaprox.api.helpers import pve_refusal
        text, _errs = pve_refusal(resp.text, f'HTTP {resp.status_code}')
    except Exception:
        text = f'HTTP {resp.status_code}'
    return False, nodejobs.short(text, 300)


class _Reads:
    """The PVE lists one plan reads, each once."""

    def __init__(self, mgr):
        self.mgr = mgr
        self._got = {}

    def list(self, path):
        if path not in self._got:
            self._got[path] = ocfs2_health.pve_list(self.mgr, path)
        return self._got[path]

    def online(self):
        return ocfs2_health.online_nodes(self.list('/nodes') or [])


def _managed(cid):
    """(domain, refusal item) of the one managed domain of a cluster."""
    found = ocfs2_state.list_domains(cid)
    if not found:
        return None, _item('no_domain', 'refusal', 'PegaProx manages no OCFS2 domain in this cluster.')
    if len(found) > 1:
        return None, _item('several_domains', 'refusal',
                           f"This cluster has {len(found)} OCFS2 domains in the database; this version "
                           f"changes clusters with one only.")
    return found[0], None


def _domain_target(d):
    running = None
    if d.get('pending'):
        try:
            running = {r['id'] for r in ocfs2_state.running_jobs(d['cluster_id'])}
        except Exception as e:
            log.warning(f"[OCFS2] running jobs of {d['cluster_id']} unreadable: {e}")
    return ocfs2_health._managed_target(d, running)['domain']


def _expected(d):
    """(cluster.conf sha, /etc/default/o2cb sha, configfs sha) a domain row makes."""
    regions = [u for _w, u in ocfs2_files.regions_of(d)]
    conf = ocfs2_files.cluster_conf(d['name'], d['nodes'], regions)
    return (ocfs2_files.sha256(conf), ocfs2_files.sha256(ocfs2_files.o2cb_defaults(d['name'], d['threshold'])),
            ocfs2_files.sha256(ocfs2_files.configfs_text(d['name'], d['threshold'], d['nodes'], regions)))


def _bundle():
    """(bundle, refusal item)."""
    try:
        return ocfs2_files.bundle(), None
    except ocfs2_files.Ocfs2FilesError as e:
        return None, _item('bundle_unusable', 'refusal', f'The node scripts this PegaProx ships cannot be used: {e}')


def _snapshot(d):
    """What of a domain row a plan rests on."""
    if d is None:
        return None
    return {'name': d['name'], 'threshold': d['threshold'], 'generation': d.get('generation') or '',
            'regions': [[r['wwid'], r['uuid'], r['position']] for r in d.get('regions') or []],
            'luns': [[lun['wwid'], lun['uuid'], lun['role'], lun['position'], lun['array_key'], lun['array_source'],
                      lun['region_pref']] for lun in d.get('luns') or []],
            'region_policy': [d.get('region_target'), d.get('primary_array'), d.get('placement_ack')],
            'pending': d.get('pending'), 'retired': d.get('retired') or [],
            'nodes': [[n['node'], n['number'], n['ip']] for n in d['nodes']],
            'datastores': [[s['storeid'], s['wwid'], s['fs_uuid'], s['snapshot_mode']] for s in d['datastores']],
            'targets': list(d.get('targets') or []), 'held': list(d.get('held') or []),
            'ha_maintenance': bool(d.get('ha_maintenance', True))}


# ---------------------------------------------------------------------------
# where else a LUN is in use (also the LUN list's: api/ocfs2.py)
# ---------------------------------------------------------------------------

OTHER_CLUSTERS_BUDGET = 30


def _storage_text(entry):
    return ' '.join(str(v) for k, v in entry.items() if k != 'digest').lower()


def foreign_luns(cluster_id, wwids, reaches):
    """({wwid: where else it is used}, [clusters whose storages could not be read], how many
    more of those the caller does not reach): the LUNs of every OCFS2 domain in the
    database, and the storage.cfg of every other Proxmox VE cluster of this PegaProx. A LUN
    in use elsewhere is refused whoever asks, but another cluster, its storages and domains
    are named only where reaches(cluster id) says so. Raises when the database cannot be
    read."""
    out = {}
    elsewhere = 'another cluster PegaProx manages'
    for w, u in ocfs2_state.wwids_in_use().items():
        if u.get('role') != 'heartbeat':
            role = f"datastore {u.get('storeid')}" + (' (a heartbeat region)' if u.get('region') else '')
        elif u.get('former_storeid'):
            role = f"heartbeat LUN, formerly datastore {u['former_storeid']}"
        else:
            role = 'heartbeat LUN'
        if u.get('cluster_id') == cluster_id:
            out[w] = f"{role} of the OCFS2 domain {u.get('domain')}"
        elif reaches(u.get('cluster_id')):
            out[w] = f"{role} of the OCFS2 domain {u.get('domain')} of another cluster"
        else:
            out[w] = f'a LUN of an OCFS2 domain of {elsewhere}'
    others = {cid: m for cid, m in list(cluster_managers.items())
              if cid != cluster_id and getattr(m, 'cluster_type', 'proxmox') == 'proxmox'}
    if not others:
        return out, [], 0
    from pegaprox.utils.concurrent import run_per_node

    def read(cid):
        m = others[cid]
        return ocfs2_health.pve_list(m, '/storage') if getattr(m, 'is_connected', False) else None
    got = run_per_node({cid: read for cid in others}, max_concurrent=8, timeout=OTHER_CLUSTERS_BUDGET, whole=True)
    unread, hidden = [], 0
    for cid in sorted(others):
        listed = got.get(cid)
        named = reaches(cid)
        name = getattr(getattr(others[cid], 'config', None), 'name', None)
        name = name if isinstance(name, str) and name else cid
        if not isinstance(listed, list):
            if named:
                unread.append(name)
            else:
                hidden += 1
            continue
        for e in listed:
            if not isinstance(e, dict):
                continue
            text = _storage_text(e)
            for w in wwids:
                if w.lower() in text and w not in out:
                    out[w] = (f"named in the storage {e.get('storage')} of the cluster {name}" if named
                              else f'named in the storage configuration of {elsewhere}')
    return out, unread, hidden


# ---------------------------------------------------------------------------
# what the nodes say of a LUN
# ---------------------------------------------------------------------------

def _probe(mgr, nodes, online, full):
    out = {n: ocfs2_probe.unreadable(f'{n} is not online in Proxmox VE', full, n) for n in nodes if not online.get(n)}
    todo = [n for n in nodes if online.get(n)]
    if todo:
        out.update(ocfs2_probe.probe_nodes(mgr, todo, full=full, opener=_opener))
    return out


def _sig_types(deep):
    s = deep.get('signatures') or {}
    if s.get('state') != 'ok':
        return None
    b = s.get('blkid') or {}
    return sorted({r['type'] for r in s.get('rows') or []} | ({b.get('TYPE')} - {None}) | ({b.get('PTTYPE')} - {None}))


def _fingerprint(lun, deep):
    """What the checks of one LUN found, in a form two runs compare whole: the LUN list's
    view per node and every deep check, without what differs between nodes by nature (the
    dm numbers)."""
    nodes = {n: [e['present'], e['size_bytes'], e['active_paths'], e['total_paths']]
             for n, e in sorted((lun or {}).get('nodes', {}).items())}
    checks = {}
    for n, r in sorted(deep.items()):
        pr = r.get('pr') or {}
        checks[n] = [bool(r.get('readable')), r.get('size_bytes'), sorted(r.get('holders') or []),
                     (r.get('head') or {}).get('nonzero'), (r.get('tail') or {}).get('nonzero'),
                     (r.get('samples') or {}).get('read'), len((r.get('samples') or {}).get('nonzero') or []),
                     pr.get('state'), len(pr.get('keys') or []), bool(pr.get('reservation')), _sig_types(r)]
    lun = lun or {}
    return {'size': lun.get('size_bytes'), 'id': [lun.get('vendor'), lun.get('model'), lun.get('serial')],
            'nodes': nodes, 'refused': sorted({f"{i['code']}@{i.get('node') or ''}" for i in lun.get('refusals') or []}),
            'deep': checks}


def lun_evidence(mgr, cid, nodes, wwids, storages, online, reaches=never_named, deep=True, accept=(), probes=None,
                 foreign=None):
    """({wwid: {'lun', 'items', 'fingerprint', 'size_bytes'}}, probes): the LUN list's
    checks of `wwids` on every one of `nodes` (a full probe each) and, with deep, the deep
    check of each LUN on each node. items are refusals unless their code is in accept.
    probes and foreign: full probes and what foreign_luns() said, where the caller has them."""
    probes = probes if probes is not None else _probe(mgr, nodes, online, full=True)
    foreign, unread, hidden = foreign if foreign is not None else foreign_luns(cid, list(wwids), reaches)
    cands = {c['wwid']: c for c in ocfs2_eval.lun_candidates(nodes, probes, storages=storages, foreign=foreign)}
    out = {}
    for w in wwids:
        lun = cands.get(w)
        items = []
        if lun is None:
            items.append(_item('lun_missing', 'refusal', f'{w} is no multipath map on any of the nodes.'))
        else:
            items.extend(i for i in lun['refusals'] if i['code'] not in accept)
        if unread or hidden:
            which = ', '.join(unread + ([f'{hidden} other cluster(s)'] if hidden else []))
            items.append(_item('lun_other_cluster_unreadable', 'refusal',
                               f'The storages of {which} could not be read: whether another PegaProx cluster uses '
                               f'{w} is not known.'))
        checks = {}
        if deep:
            todo = [n for n in nodes if online.get(n)]
            checks = {n: ocfs2_probe.deep_unreadable(f'{n} is not online in Proxmox VE', w)
                      for n in nodes if not online.get(n)}
            if todo:
                checks.update(ocfs2_probe.deep_check_nodes(mgr, todo, w, opener=_opener))
            size = (lun or {}).get('size_bytes')
            for n in nodes:
                items.extend(i for i in ocfs2_eval.deep_check_items(n, checks[n], size_bytes=size)
                             if i['severity'] != 'info')
        out[w] = {'lun': lun, 'items': items, 'fingerprint': _fingerprint(lun, checks),
                  'size_bytes': (lun or {}).get('size_bytes')}
    return out, probes


def lun_targets(probes, wwids):
    """['iqn@portal'] of the iSCSI sessions that carry a path of any of `wwids` on any node,
    sorted; (targets, bad) where bad names a session whose portal cannot be told."""
    found, bad = set(), []
    for n, p in sorted(probes.items()):
        if not (p and p.get('readable')):
            continue
        sys_, sess, bd = p.get('iscsi_sys') or {}, p.get('iscsi') or {}, p.get('blockdev') or {}
        if sys_.get('state') != 'ok' or sess.get('state') != 'ok' or bd.get('state') != 'ok':
            continue
        paths = set()
        for w in wwids:
            m = bd['maps'].get(w)
            if m:
                paths.update(s['name'] for s in m['slaves'])
        by_sid = {s['sid']: s for s in sess['sessions']}
        for sid, s in sys_['sessions'].items():
            if not paths & set(s.get('devices') or []):
                continue
            num = int(sid[len('session'):]) if sid[len('session'):].isdigit() else None
            row = by_sid.get(num)
            portal = (row or {}).get('portal') or ''
            portal = portal.rsplit(',', 1)[0] if ',' in portal else portal
            entry = f"{(row or {}).get('target') or s.get('target')}@{portal}"
            if row is None or not ocfs2_state.valid_target(entry):
                bad.append(f'{n} {sid}')
                continue
            found.add(entry)
    return sorted(found), bad


# ---------------------------------------------------------------------------
# the plan
# ---------------------------------------------------------------------------

class Plan:
    def __init__(self, op, cid, params):
        self.op, self.cid, self.params = op, cid, params
        self.items, self.steps, self.facts = [], [], {}
        self.type_text = []
        self.basis = {}
        self.ctx = {}

    def add(self, items):
        self.items.extend(items if isinstance(items, list) else [items])

    def step(self, sid, text):
        self.steps.append({'id': sid, 'text': text})

    @property
    def refusals(self):
        return [i for i in self.items if i.get('severity') == 'refusal']

    @property
    def ok(self):
        return not self.refusals

    def digest(self):
        body = {'op': self.op, 'cluster': self.cid, 'params': self.params, 'facts': self.facts,
                'steps': [s['id'] for s in self.steps], 'type': self.type_text,
                'items': sorted({f"{i.get('code')}|{i.get('severity')}|{i.get('node') or ''}" for i in self.items}),
                'basis': self.basis}
        return nodejobs.digest(body)

    def public(self):
        return {'op': self.op, 'ok': self.ok, 'digest': self.digest(),
                'refusals': [_public(i) for i in self.items if i.get('severity') == 'refusal'],
                'warnings': [_public(i) for i in self.items if i.get('severity') in ('critical', 'warning')],
                'infos': [_public(i) for i in self.items if i.get('severity') == 'info'],
                'steps': list(self.steps), 'facts': self.facts,
                # what the admin types comes from here and nowhere else: the route and the job
                # compare against this list
                'confirm': {'password': self.op not in no_password_ops() or bool(self.params.get('release')),
                            'type_text': list(self.type_text)}}


def make_plan(op, cid, mgr, params, reaches=never_named, job_id=None):
    """The plan of `op` with the checked `params` (see the routes for each op's keys). job_id:
    the job the plan is read again for, under its claim; a plan that looks for running jobs
    leaves that one out."""
    reg = _registry()
    if op not in reg['ops']:
        raise PlanError(f'{op!r} is no OCFS2 operation')
    p = Plan(op, cid, params)
    p.basis['switch'] = ocfs2_state.datastores_enabled()
    if not p.basis['switch']:
        p.add(_item('switched_off', 'refusal', ocfs2_jobs.SWITCHED_OFF))
    b, bad = _bundle()
    p.basis['bundle'] = [b['version'], b['sha256']] if b else None
    if bad:
        p.add(bad)
    p.ctx.update(bundle=b, mgr=mgr, reads=_Reads(mgr), job_id=job_id)
    core = {'domain-create': _plan_domain_create, 'domain-delete': _plan_domain_delete,
            'datastore-create': _plan_datastore_create, 'datastore-import': _plan_datastore_import,
            'datastore-delete': _plan_datastore_delete, 'datastore-mount': _plan_datastore_mount,
            'scripts-update': _plan_scripts}
    (core.get(op) or reg['plans'][op])(p, reaches)
    return p


def _cluster_lists(p):
    """(online, storages, corosync nodes) or refusals for what Proxmox VE did not list."""
    reads = p.ctx['reads']
    online = reads.online()
    storages = reads.list('/storage')
    cnodes = reads.list('/cluster/config/nodes')
    for what, got in (('nodes', online), ('storages', storages), ('corosync nodes', cnodes)):
        if not got:
            p.add(_item('pve_unreadable', 'refusal', f'Proxmox VE did not list the {what} of this cluster.'))
    return online or {}, storages, cnodes


def _reserve_name(cid, nodes, hb, taken, data=''):
    key = (cid, tuple(nodes), tuple(hb), data)
    now = _mono()
    with _names_lock:
        for k in [k for k, (_n, at) in _planned_names.items() if now - at > NAME_KEEP]:
            _planned_names.pop(k, None)
        held = _planned_names.get(key)
        mine = {n for k, (n, _at) in _planned_names.items() if k != key}
    if held and held[0] not in ocfs2_state.managed_names() and held[0] not in taken:
        return held[0]
    name = ocfs2_state.new_domain_name(taken=set(taken) | mine)
    with _names_lock:
        _planned_names[key] = (name, now)
    return name


def _found_names(probes):
    out = set()
    for p in probes.values():
        if not (p and p.get('readable')):
            continue
        if (p.get('configfs') or {}).get('state') == 'ok':
            out.update(p['configfs']['clusters'])
        cc = p.get('cluster_conf') or {}
        if cc.get('state') == 'ok' and cc.get('parsed'):
            out.update(c.get('name') for c in cc['parsed'].get('clusters', []) if c.get('name'))
    return out


def _plan_domain_create(p, reaches):
    from pegaprox.core import ocfs2_regions
    nodes, hb, arrays = p.params['nodes'], p.params['hb'], p.params['arrays']
    data, sid, mode = p.params['wwid'], p.params['storeid'], p.params['snapshot_mode']
    try:
        here = ocfs2_state.list_domains(p.cid)
        # a create holds the claim of the cluster, a teardown that of its domain: one whose
        # row is gone already still sets the unit states back on the nodes
        busy = [j for j in ocfs2_state.running_jobs(p.cid) if j['claim'] != ocfs2_jobs.claim_of(p.cid)]
    except Exception as e:
        raise PlanError(f'The OCFS2 domains could not be read: {type(e).__name__}', 500)
    if here:
        p.add(_item('domain_exists', 'refusal',
                    f"This cluster has the OCFS2 domain {here[0]['display_name'] or here[0]['name']} already; "
                    f"this version manages one domain per cluster."))
    if busy:
        p.add(_item('job_running', 'refusal',
                    f"The job {busy[0]['kind']} is still running on this cluster and may still change its nodes; "
                    f"prepare the domain once it has ended."))
    if not HB_MIN <= len(hb) <= HB_MAX:
        p.add(_item('hb_count', 'refusal', f'A domain gets {HB_MIN} to {HB_MAX} heartbeat LUNs besides its datastore, '
                                           f'{len(hb)} chosen.'))
    if data in hb:
        p.add(_item('lun_twice', 'refusal', f'{data} is the datastore LUN and a heartbeat LUN at once.'))
    if not ocfs2_eval.MIN_NODES <= len(nodes) <= ocfs2_eval.MAX_NODES:
        small = len(nodes) < ocfs2_eval.MIN_NODES
        p.add(_item('domain_too_small' if small else 'domain_too_large', 'refusal',
                    f'A domain has {ocfs2_eval.MIN_NODES} to {ocfs2_eval.MAX_NODES} nodes, {len(nodes)} chosen.'
                    + (f' With two, a split fences both sides. {ocfs2_eval.TWO_NODES_WHY}' if small else '')))
    if {'hb_count', 'lun_twice', 'domain_too_small', 'domain_too_large'} & {i['code'] for i in p.refusals}:
        # every LUN gets a deep check on every node below, hundreds of MiB each: not for a
        # plan that is refused whatever they find
        return
    online, storages, cnodes = _cluster_lists(p)
    if not online or storages is None or cnodes is None:
        return
    wwids = [data] + list(hb)
    evidence, probes = lun_evidence(p.ctx['mgr'], p.cid, nodes, wwids, storages, online, reaches)
    pre = ocfs2_eval.preflight(nodes, probes, cnodes, wwids=wwids, storages=storages)
    p.add(pre['items'])
    for w in wwids:
        p.add(evidence[w]['items'])
    p.ctx.update(probes=probes, evidence=evidence, storages=storages)

    # the first datastore, formatted by this job: what a datastore plan checks of it
    _storeid_items(p, None, sid, storages)
    _mountpoint_free(p, nodes, probes, sid)
    plan_nodes = _plan_nodes(p, len(nodes))
    slots = slots_for(len(nodes), plan_nodes, p.params['slots'])
    size = evidence[data]['size_bytes']
    need = min_size(slots)
    if isinstance(size, int) and size < need:
        p.add(_item('lun_too_small', 'refusal',
                    f'{data} has {_gib(size)}; {slots} slots need at least {_gib(need)}. Grow the LUN on the array, '
                    f'take a larger one, or plan the domain for fewer nodes.'))
    _slots_planned(p, slots, plan_nodes, len(nodes))
    la = ocfs2_eval.recommended_localalloc_mb(size or 0, len(nodes), slots) if size else None
    cost = ocfs2_eval.localalloc_reserved_bytes(la, len(nodes)) if la else None
    _versions_items(p, probes, nodes, mode)
    pre_mode, trim, reclaim = _store_options(p, mode, MKFS_FEATURES)

    need_pk = {i['node']: i.get('packages') or [] for i in pre['items'] if i['code'] == 'package_install_needed'}
    if need_pk and not p.params['packages']:
        p.add(_item('packages_consent', 'refusal',
                    'Packages are missing (' + '; '.join(f"{n}: {', '.join(v)}" for n, v in sorted(need_pk.items()))
                    + '): agree to installing them, or install them yourself first.'))
    budget = pre.get('budget') or {}
    threshold = budget.get('threshold') if budget.get('known') else None
    if threshold is not None and threshold > ocfs2_state.THRESHOLD_MAX:
        threshold = None
    numbers = {}
    ids = {}
    ips = {}
    for e in cnodes:
        n = e.get('node') or e.get('name')
        if n in nodes:
            ids[n] = e.get('nodeid')
            ips[n] = ocfs2_eval._ipv4(e.get('ring0_addr') or e.get('link0') or '')
    try:
        numbers = ocfs2_state.assign_numbers({n: ids.get(n) for n in nodes})
    except ocfs2_state.Ocfs2StateError as e:
        p.add(_item('o2cb_numbers', 'refusal', str(e)))
    targets, odd = lun_targets(probes, wwids)
    for o in odd:
        p.add(_item('target_unreadable', 'refusal', f'Which iSCSI target carries a LUN of the domain on {o} cannot be '
                                                    f'told.', node=o.split(' ')[0]))
    if len(targets) > ocfs2_state.TARGETS_MAX:
        p.add(_item('targets_too_many', 'refusal',
                    f'The LUNs come over {len(targets)} iSCSI target portals; domain.conf takes '
                    f'{ocfs2_state.TARGETS_MAX}.'))
    name = _reserve_name(p.cid, nodes, hb, _found_names(probes), data)
    labels = {w: a for w, a in zip(hb, arrays) if a}
    if p.params.get('array'):
        labels[data] = p.params['array']
    # the regions are picked with the standard threshold: a LUN's own paths fit the fast one
    # whenever they fit the standard one, since fast covers the budget of every LUN
    chosen, rp = ocfs2_regions.plan_domain_create(p, nodes, probes, threshold, data, hb, labels)
    # the preflight's count takes the default region target and every LUN as able: the plan
    # names what it chose, with the target asked for, in its place
    planned = [ocfs2_eval.regions_planned(rp['count'], len(set(wwids)))] if rp['count'] else []
    p.items = [x for i in p.items for x in (planned if i.get('code') == 'regions_planned' else [i])]
    dead = p.params.get('dead_time') or ocfs2_eval.DEAD_TIME_DEFAULT
    fast = ocfs2_eval.fast_dead_time(budget, counts=rp['per_array'], total=rp['count'], nodes=nodes,
                                     probes=probes)
    if dead == 'fast' and threshold is not None:
        if fast['allowed']:
            threshold = fast['threshold']
            p.items = [i for i in p.items if i.get('code') != 'threshold_planned']
            p.add(ocfs2_eval.fast_planned(budget, fast))
        else:
            p.add(ocfs2_eval.fast_refusal(fast))
    elif fast['allowed']:
        p.add(_item('dead_time_fast_possible', 'info',
                    f"A fast dead time of {fast['seconds']} s instead of {fast['standard_seconds']} s is possible: "
                    f"{ocfs2_eval.FAST_WHY[fast['why']]}. It is set when the domain is created; a later change "
                    f"takes the domain down on every node."))
    p.add(ocfs2_eval.ha_timing_items(threshold))
    for i, w in enumerate(hb, 1):
        p.add(_item('hb_lun_planned', 'info', f'Heartbeat LUN {i}: {w}, formatted as {name}-hb{i}.'))
    p.add(_item('aio_option', 'info', AIO_TEXT))
    p.facts.update(cluster_name=name, threshold=threshold, dead_time_s=ocfs2_eval.dead_time(threshold) if threshold else None,
                   budget_s=budget.get('budget_s'), numbers=numbers, placement=rp['per_array'],
                   packages={n: v for n, v in sorted(need_pk.items())}, targets=targets,
                   aio_autofix=p.params['aio_autofix'], ha_maintenance=p.params['ha_maintenance'],
                   storeid=sid, wwid=data, hb=list(hb), slots=slots, min_size_bytes=need, size_bytes=size,
                   localalloc_mb=la, localalloc_cost_bytes=cost, snapshot_mode=mode,
                   journal_bytes=slots * JOURNAL_BYTES, preallocation=pre_mode, guest_trim=trim, space_reclaim=reclaim,
                   region_order=chosen, plan_nodes=plan_nodes,
                   dead_time=ocfs2_eval.dead_time_view(dead, threshold, budget, fast))
    from pegaprox.core import ocfs2_kq
    ocfs2_kq.create_facts(p, nodes, probes)
    p.ctx.update(ips=ips, need=need_pk, region_arrays=ocfs2_regions.lun_arrays(
        {n: pr for n, pr in probes.items() if pr.get('readable')}, wwids, labels))
    p.basis.update(evidence={w: evidence[w]['fingerprint'] for w in wwids}, ips=ips,
                   domains=sorted(ocfs2_state.managed_names()))
    p.type_text = [w[-TYPE_LAST:] for w in wwids]
    if dead == 'fast' and fast['allowed'] and fast['ack']:
        # the regions alone do not keep a stalled array from fencing: the admin vouches for
        # the path timeouts every node told
        p.type_text.append(ocfs2_eval.FAST_ACK.format(seconds=fast['seconds']))
    p.step('unit-states', f'Note on every node whether o2cb.service is enabled and ocfs2.service masked '
                          f'({ocfs2_steps.UNITS_KEPT}, the first time only), so a teardown sets them back')
    p.step('firewall', f'Add the IPSet {ocfs2_eval.ipset_name(name)} with the o2net addresses and a cluster rule '
                       f'for TCP {ocfs2_eval.O2NET_PORT} from it (also while the firewall is off)')
    if need_pk:
        p.step('packages', 'Install ' + '; '.join(f"{', '.join(v)} on {n}" for n, v in sorted(need_pk.items()))
               + ' after a dry run that removes and upgrades nothing else')
    p.step('hold', 'Hold ocfs2-tools with apt and guard it with the apt hook while anything is mounted')
    p.step('files', 'Write the node scripts, units, drop-ins, sysctl, apt hook, cluster.conf and domain.conf '
                    'on every node (originals kept as .pegaprox-orig)')
    p.step('units', 'Mask ocfs2.service, reload systemd, enable the SAN and gate units')
    p.step('mkfs', f'Check {data} again on every node, then format it as {sid}: -b 4K -C 1M -T vmstore -J block64 '
                   f'-N {slots}')
    for i, w in enumerate(hb, 1):
        p.step(f'mkfs_hb{i}', f'Check {w} again on every node, then format it as heartbeat region {name}-hb{i}')
    p.step('superblock', 'Read the new filesystems back on every node')
    p.step('regions', f"o2cb add-heartbeat for {', '.join(chosen) or 'no LUN'} in this order, heartbeat mode global, "
                      f"on every node")
    p.step('san', 'Run the SAN unit on every node (again where an earlier run left it active, o2cb being '
                  'stopped): log in the iSCSI targets, find every region LUN')
    p.step('o2cb', 'Write /etc/default/o2cb and domain.conf, systemctl enable --now o2cb on every node')
    p.step('verify', 'Check both file hashes and configfs on every node and every node heartbeating on every region')
    p.step('datastore', f'Write {ocfs2_files.datastore_conf_path(sid)} and the fstab entry (with barrier=1), mount '
                        f'{sid} on every node and probe it with O_DIRECT and io_uring')
    _reclaim_plan(p, None, sid, reclaim)
    p.step('storage', f'Create the Proxmox VE directory storage {sid} ({mode} snapshots, preallocation {pre_mode})')
    p.step('retry', 'Enable the retry and trim timers, start the heartbeat watch')
    p.step('database', 'Keep the domain and its datastore in the database')


def _plan_on_domain(p, full, pending_ok=False):
    """(domain, online, storages, cnodes, nodes) of a plan on the managed domain, or None.
    A node or region change the database holds as unfinished refuses every plan but the one
    that finishes it (pending_ok): the nodes may stand between two states."""
    d, bad = _managed(p.cid)
    if bad:
        p.add(bad)
        return None
    p.basis['domain'] = _snapshot(d)
    p.ctx['domain'] = d
    pend = d.get('pending')
    if pend and not pending_ok:
        what = ocfs2_eval.PENDING_WHAT.get(pend.get('kind'), 'A change of the domain').format(node=pend.get('node'))
        p.add(_item('domain_change_pending', 'refusal',
                    f"{what} (job {pend.get('job_id')}) has not finished: run that change again to finish it "
                    f"before anything else changes the domain."))
        return None
    online, storages, cnodes = _cluster_lists(p)
    if not online or storages is None or cnodes is None:
        return None
    nodes = [n['node'] for n in d['nodes']]
    return d, online, storages, cnodes, nodes


def _domain_sound(p, d, probes, storages, cnodes, allow=()):
    """Refusals for every item of domain_blockers() the nodes show; allow names those a plan
    expects (the change it finishes)."""
    res = ocfs2_eval.health(_domain_target(d), probes, storages=storages, cluster_nodes=cnodes)
    blockers = domain_blockers() - set(allow)
    for it in res['items']:
        if it['code'] in blockers and it['severity'] in ('critical', 'warning'):
            p.add(_item(it['code'], 'refusal', it['message'], it.get('node')))
    for u in res['unknown']:
        if u.get('what') in ('probe',) or (u.get('node') and u.get('what') in ('configfs', 'cluster.conf', 'o2cb',
                                                                                  'heartbeat')):
            p.add(_item('node_unreadable', 'refusal',
                        f"{u.get('node') or 'a node'}: {u.get('what')} could not be read ({u.get('why')}).",
                        u.get('node')))
    return res


def _storeid_items(p, d, sid, storages, adopt=False):
    """Refusals for a storage id; adopt=True accepts an existing dir storage on its mountpoint
    (an import after the database was lost). Returns the entry adopted, if any."""
    try:
        ocfs2_files.check_storeid(sid)
    except ocfs2_files.Ocfs2FilesError as e:
        p.add(_item('storeid_invalid', 'refusal', str(e)))
        return None
    mp = ocfs2_files.mountpoint(sid)
    for dom in ocfs2_state.list_domains(p.cid):
        if any(s['storeid'] == sid for s in dom['datastores']):
            p.add(_item('storeid_taken', 'refusal', f'{sid} is a datastore of the OCFS2 domain {dom["name"]} already.'))
    found = None
    for e in storages or ():
        if e.get('storage') == sid:
            found = e
        path = ocfs2_eval._norm(e.get('path'))
        if e.get('storage') != sid and path and ocfs2_eval._under(path, mp):
            p.add(_item('mountpoint_taken', 'refusal', f"The storage {e.get('storage')} uses {path}, inside {mp}."))
    if found is None:
        return None
    if not adopt:
        p.add(_item('storeid_taken', 'refusal', f'Proxmox VE has a storage {sid} already.'))
        return None
    ism = str(found.get('is_mountpoint') or '').strip().lower()
    if found.get('type') != 'dir' or ocfs2_eval._norm(found.get('path')) != mp or \
            not (ism in ocfs2_eval.TRUE or ocfs2_eval._norm(found.get('is_mountpoint')) == mp):
        p.add(_item('storage_not_adoptable', 'refusal',
                    f'The storage {sid} is not a directory storage on {mp} that waits for its mount; PegaProx does '
                    f'not take it over.'))
        return None
    return found


def _versions_items(p, probes, nodes, mode):
    vers = ocfs2_eval.pve_versions({n: probes[n] for n in nodes if probes.get(n, {}).get('readable')})
    if mode == 'volume-chain':
        p.add(_item('snapshot_mode_chain', 'info', VOLUME_CHAIN_TEXT))
        old = sorted(n for n in nodes if vers.get(n) is None or vers[n] < PVE_CHAIN_MIN)
        if old:
            p.add(_item('volume_chain_needs_pve9', 'refusal',
                        f"Snapshots as volume chains need Proxmox VE 9 on every node; {', '.join(old)} "
                        f"run{'s' if len(old) == 1 else ''} an older or unknown version."))
    else:
        p.add(_item('snapshot_mode_internal', 'info', INTERNAL_TEXT))


def _mountpoint_free(p, nodes, probes, sid, wwid=None):
    """Refusals for an OCFS2 mounted at the mountpoint of `sid` that is not the one on
    `wwid` (any, without one): the mount step would read it as this datastore mounted
    already, and the probe and the storage would land on it."""
    mp = ocfs2_files.mountpoint(sid)
    for n in nodes:
        pr = probes.get(n) or {}
        mt, bd = pr.get('mounts') or {}, pr.get('blockdev') or {}
        if not pr.get('readable') or mt.get('state') != 'ok' or bd.get('state') != 'ok':
            p.add(_item('mountpoint_unreadable', 'refusal', f'Whether {mp} is free on {n} cannot be told.', n))
            continue
        mine = (bd['maps'].get(wwid) or {}).get('maj_min') if wwid else None
        for m in mt['mounts']:
            if m['target'] == mp and (mine is None or m['maj_min'] != mine):
                p.add(_item('mountpoint_in_use', 'refusal', f'Another OCFS2 is mounted at {mp} on {n}.', n))


def min_size(slots):
    return slots * JOURNAL_BYTES * JOURNAL_SHARE + ALLOC_RESERVE


def slots_for(nodes, plan_nodes, asked=0):
    """The journal slots mkfs gives a new filesystem of a domain with `nodes` nodes that is
    planned for `plan_nodes`: room for the plan and SLOTS_SPARE more, twice the nodes at
    least, more where the admin asked for more; SLOTS_MAX at most."""
    return min(ocfs2_state.SLOTS_MAX, max(2 * nodes, plan_nodes + SLOTS_SPARE, asked or 0))


def _plan_nodes(p, count, stored=0):
    """The plan_nodes of a plan: what it asks, else what the domain row says, else the node
    count. Fewer than the nodes there are is refused."""
    asked = p.params.get('plan_nodes')
    want = asked if asked is not None else max(stored or 0, count)
    if want < count:
        p.add(_item('plan_nodes_below_nodes', 'refusal',
                    f'The domain has {count} nodes; plan it for {count} or more, not {want}.'))
        return count
    return want


def _slots_planned(p, slots, plan_nodes, count):
    p.add(_item('slots_planned', 'info',
                f'{slots} journal slots ({_gib(slots * JOURNAL_BYTES)} of journal) for a domain of {count} nodes '
                f'planned for {plan_nodes}: growing past {slots} nodes needs more slots first, which takes the '
                f'datastore offline on every node.'))


def _targets_plan(p, d, probes, wwid):
    have = list(d.get('targets') or [])
    found, odd = lun_targets(probes, [wwid])
    for o in odd:
        p.add(_item('target_unreadable', 'refusal', f'Which iSCSI target carries {wwid} on {o} cannot be told.',
                    node=o.split(' ')[0]))
    merged = sorted(set(have) | set(found))
    if len(merged) > ocfs2_state.TARGETS_MAX:
        p.add(_item('targets_too_many', 'refusal', f'The domain would log in {len(merged)} iSCSI target portals; '
                                                   f'domain.conf takes {ocfs2_state.TARGETS_MAX}.'))
    p.ctx['targets'] = merged
    # the portals the job writes to domain.conf, whatever the steps and items say of them
    p.basis['targets'] = merged
    if merged != sorted(have):
        p.step('targets', 'Add the iSCSI targets of the LUN to domain.conf, so the SAN unit logs them in at boot')
    return merged


def _plan_datastore_create(p, reaches):
    got = _plan_on_domain(p, True)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    wwid, sid, mode = p.params['wwid'], p.params['storeid'], p.params['snapshot_mode']
    _storeid_items(p, d, sid, storages)
    evidence, probes = lun_evidence(p.ctx['mgr'], p.cid, nodes, [wwid], storages, online, reaches)
    p.add(evidence[wwid]['items'])
    _domain_sound(p, d, probes, storages, cnodes)
    _mountpoint_free(p, nodes, probes, sid)
    plan_nodes = _plan_nodes(p, len(nodes), d.get('plan_nodes'))
    slots = slots_for(len(nodes), plan_nodes, p.params['slots'])
    size = evidence[wwid]['size_bytes']
    need = min_size(slots)
    if isinstance(size, int) and size < need:
        p.add(_item('lun_too_small', 'refusal',
                    f'{wwid} has {_gib(size)}; {slots} slots need at least {_gib(need)} (their journals take '
                    f'{_gib(slots * JOURNAL_BYTES)}, at most 5 % of the volume, plus room for the allocator). '
                    f'Grow the LUN on the array, take a larger one, or plan the domain for fewer nodes.'))
    _slots_planned(p, slots, plan_nodes, len(nodes))
    la = ocfs2_eval.recommended_localalloc_mb(size or 0, len(nodes), slots) if size else None
    cost = ocfs2_eval.localalloc_reserved_bytes(la, len(nodes)) if la else None
    if la:
        p.add(_item('localalloc_planned', 'info',
                    f'Local alloc window {la} MB per node: each mounted node keeps {la} MB of the volume for itself '
                    f'({_gib(cost)} with {len(nodes)} nodes), so a writer does not wait for a dead node.'))
    _versions_items(p, probes, nodes, mode)
    p.add(_item('aio_option', 'info', AIO_TEXT))
    _targets_plan(p, d, probes, wwid)
    # the filesystem is formatted by this job: it gets what mkfs -T vmstore sets
    pre, trim, reclaim = _store_options(p, mode, MKFS_FEATURES)
    p.ctx.update(probes=probes, evidence=evidence, storages=storages, nodes=nodes)
    p.facts.update(slots=slots, min_size_bytes=need, size_bytes=size, localalloc_mb=la, localalloc_cost_bytes=cost,
                   snapshot_mode=mode, journal_bytes=slots * JOURNAL_BYTES, storeid=sid, wwid=wwid,
                   nodes=nodes, preallocation=pre, guest_trim=trim, space_reclaim=reclaim, plan_nodes=plan_nodes)
    p.basis.update(evidence={wwid: evidence[wwid]['fingerprint']})
    p.type_text = [wwid[-TYPE_LAST:]]
    p.step('recheck', f'Check {wwid} again on every node of the domain, right before formatting')
    p.step('mkfs', f'Format {wwid} as {sid}: -b 4K -C 1M -T vmstore -J block64 -N {slots} for the domain {d["name"]}')
    p.step('superblock', 'Read the new filesystem back on every node')
    p.step('files', f'Write {ocfs2_files.datastore_conf_path(sid)} and the fstab entry (with barrier=1) on every '
                    f'node (the first PegaProx entry keeps /etc/fstab as {ocfs2_files.FSTAB_ORIG})')
    p.step('mount', f'Enable and start pegaprox-ocfs2@{sid} on every node')
    p.step('probe', 'O_DIRECT and io_uring probe on every node')
    _reclaim_plan(p, d, sid, reclaim)
    p.step('storage', f'Create the Proxmox VE directory storage {sid} ({mode} snapshots, preallocation {pre})')
    p.step('database', 'Keep the datastore in the database')
    _store_regions(p, d, nodes, probes, online, wwid)


def _store_regions(p, d, nodes, probes, online, wwid):
    """The heartbeat regions a new datastore may bring, after its database step: a region
    change that cannot run leaves the datastore usable and says so."""
    from pegaprox.core import ocfs2_regions
    if p.refusals:
        return
    ocfs2_regions.plan_datastore_add(p, d, nodes, probes, online, wwid)
    ocfs2_regions.change_steps(p, p.ctx.get('region_change'))


def _plan_datastore_import(p, reaches):
    got = _plan_on_domain(p, True)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    wwid, sid, mode = p.params['wwid'], p.params['storeid'], p.params['snapshot_mode']
    adopted = _storeid_items(p, d, sid, storages, adopt=True)
    if adopted is not None and ocfs2_eval.snapshot_mode(adopted) != mode:
        p.add(_item('snapshot_mode_fixed', 'refusal',
                    f'The storage {sid} was created with {ocfs2_eval.snapshot_mode(adopted)} snapshots, which '
                    f'cannot be changed.'))
    # a heartbeat LUN of this domain that once was a datastore becomes one again where it is:
    # o2cb keeps heartbeating on it, nothing on the nodes changes for the region
    kept = next((x for x in d['luns'] if x['wwid'] == wwid and x['role'] == 'heartbeat' and x['origin'] == 'kept'),
                None)
    accept = IMPORT_ACCEPTS | ({'lun_used_elsewhere', 'lun_is_region'} if kept else set())
    evidence, probes = lun_evidence(p.ctx['mgr'], p.cid, nodes, [wwid], storages, online, reaches, deep=False,
                                    accept=accept)
    p.add(evidence[wwid]['items'])
    _domain_sound(p, d, probes, storages, cnodes)
    sbs = _superblocks(p.ctx['mgr'], [n for n in nodes if online.get(n)], wwid)
    sb = _import_items(p, d, nodes, sbs, evidence[wwid]['size_bytes'], kept=kept)
    live = _import_where(p, nodes, probes, wwid, sid, (sb or {}).get('uuid'))
    barrier = _import_barrier(p, probes, live, sid)
    _mountpoint_free(p, nodes, probes, sid, wwid)
    size = (sb or {}).get('fs_size_bytes')
    slots = (sb or {}).get('slots')
    plan_nodes = _plan_nodes(p, len(nodes), d.get('plan_nodes'))
    if isinstance(slots, int) and len(nodes) <= slots < plan_nodes:
        p.add(_item('slots_short_of_plan', 'warning',
                    f'The OCFS2 has {slots} journal slots and the domain is planned for {plan_nodes} nodes: growing '
                    f'past {slots} nodes needs more slots first, which takes this datastore offline on every node.'))
    la = ocfs2_eval.recommended_localalloc_mb(size, len(nodes), slots) if size and slots else None
    cost = ocfs2_eval.localalloc_reserved_bytes(la, len(nodes)) if la else None
    _versions_items(p, probes, nodes, mode)
    _targets_plan(p, d, probes, wwid)
    feats = _features_of(sbs, nodes)
    # an adopted storage keeps its mode unless the plan names another; PVE's own default for
    # qcow2 on a directory is metadata
    had = (str((adopted or {}).get('preallocation') or '').strip() or 'metadata') if adopted is not None else None
    pre, trim, reclaim = _store_options(p, mode, feats, default=had, barrier=barrier)
    p.ctx.update(probes=probes, evidence=evidence, storages=storages, nodes=nodes, sb=sb, adopted=adopted, live=live,
                 features=feats, adopted_preallocation=had,
                 adopted_preallocation_set=bool(str((adopted or {}).get('preallocation') or '').strip()))
    p.facts.update(slots=slots, min_size_bytes=size, size_bytes=evidence[wwid]['size_bytes'], localalloc_mb=la,
                   localalloc_cost_bytes=cost, snapshot_mode=mode, journal_bytes=slots * JOURNAL_BYTES if slots else None,
                   storeid=sid, wwid=wwid, fs_uuid=(sb or {}).get('uuid'), nodes=nodes,
                   storage='adopt' if adopted is not None else 'create', preallocation=pre, guest_trim=trim,
                   space_reclaim=reclaim, fs_features=feats, plan_nodes=plan_nodes)
    p.basis.update(evidence={wwid: evidence[wwid]['fingerprint']},
                   superblocks={n: _sb_print(r) for n, r in sorted(sbs.items())}, live=live)
    p.step('superblock', f'Read the OCFS2 on {wwid} again on every node')
    p.step('files', f"Write {ocfs2_files.datastore_conf_path(sid)} and the fstab entry "
                    f"({'with' if barrier else 'without'} barrier=1) on every node (the first PegaProx entry keeps "
                    f"/etc/fstab as {ocfs2_files.FSTAB_ORIG}); a node that has it mounted gets its entry once the "
                    f"datastore is kept")
    p.step('mount', f'Enable and start pegaprox-ocfs2@{sid} on every node (a mounted node stays mounted)')
    p.step('probe', 'O_DIRECT probe on every node')
    _reclaim_plan(p, d, sid, reclaim)
    p.step('storage', f'Take over the storage {sid}' if adopted is not None
           else f'Create the Proxmox VE directory storage {sid} ({mode} snapshots, preallocation {pre})')
    if adopted is not None and pre != had:
        p.step('preallocation', f'Set the preallocation of the storage {sid} from {had} to {pre}; new disks only')
    p.step('database', 'Keep the datastore in the database' + (', in the place of its heartbeat region' if kept else ''))
    p.ctx['adopt_region'] = bool(kept)
    p.facts['region_outcome'] = 'kept_place' if kept else 'none'
    if not kept:
        _store_regions(p, d, nodes, probes, online, wwid)


def _features_of(sbs, nodes):
    """The feature names the superblock steps read, the first node that told them; None when
    none did."""
    for n in nodes:
        r = sbs.get(n) or {}
        if r.get('ok') and r.get('features'):
            return r['features']
    return None


def _store_options(p, snapshot_mode, features, default=None, barrier=DEFAULT_WRITE_BARRIER):
    """(preallocation, guest_trim, space_reclaim) of a datastore plan, its refusals and the
    trade-off of the mode chosen. default: the mode when the plan names none (an adopted
    storage keeps its own). barrier: its write barriers, what an import finds where it is
    mounted (_import_barrier), else on."""
    pre = p.params.get('preallocation') or default or DEFAULT_PREALLOCATION
    trim = p.params.get('guest_trim')
    trim = ocfs2_eval.GUEST_TRIM_DEFAULT if trim is None else trim
    reclaim = p.params.get('space_reclaim') or DEFAULT_RECLAIM
    p.add(ocfs2_eval.prealloc_refusals(pre, snapshot_mode, features))
    if reclaim not in ocfs2_state.RECLAIM_MODES:
        p.add(_item('space_reclaim_bad', 'refusal', "The daily trim is 'daily' or 'off'."))
    if pre in PREALLOC_TEXT:
        p.add(_item('preallocation_mode', 'info', PREALLOC_TEXT[pre]))
    # a plan that sets thin needs the admin's word; an import that keeps a thin storage says it
    if pre == 'off' and p.params.get('preallocation') == 'off' and not p.params.get('thin_ack'):
        p.add(_item('preallocation_off_needs_ack', 'refusal',
                    f'{THIN_RISK} Choose metadata, or acknowledge thin disks with that risk.'))
    elif pre == 'off':
        p.add(_item('preallocation_exposes_writes', 'warning', THIN_RISK))
    if trim and pre == 'full':
        p.add(_item('guest_trim_full', 'warning',
                    'Guest discard on a datastore that writes its disks in full gives back what the guests free: '
                    'those disks become thin again, and the next writes there allocate.'))
    if reclaim == 'off':
        p.add(_item('space_reclaim_off', 'info', 'No daily trim: what the guests free stays allocated on the array '
                                                 'until the trim is switched on again.'))
    # a new datastore gets them; the datastore options turn them off, with the admin's word
    p.facts['write_barrier'] = barrier
    if barrier:
        p.add(_item('write_barrier_planned', 'info', BARRIER_TEXT))
    return pre, trim, reclaim


def _import_barrier(p, probes, live, sid):
    """The write barriers an import gives the datastore: on, as every new one, unless it is in
    use. Then it takes them over as its mounts run them, as it takes over a storage's
    preallocation: an import changes no mount, and a failed one leaves the fstab line of a
    datastore in use as it was. With barrier=1 on one of the mounts they are on, and the
    mounts without keep running that way until a remount; the plan says either."""
    if not live:
        return DEFAULT_WRITE_BARRIER
    mp = ocfs2_files.mountpoint(sid)
    runs = {}
    for n in live:
        mt = (probes.get(n) or {}).get('mounts') or {}
        m = next((x for x in mt.get('mounts') or () if x.get('target') == mp), None)
        runs[n] = bool(m and (m.get('options') or {}).get('barrier'))
    without = [n for n in live if not runs[n]]
    if not any(runs.values()):
        p.add(_item('write_barrier_kept_off', 'info',
                    f"Mounted on {', '.join(live)} without write barriers: the import takes it over as it runs, "
                    f"with an fstab line without barrier=1, and changes no mount. The status warns where the array "
                    f"caches writes; Write barriers on in the datastore options then remounts it with barrier=1 "
                    f"and leaves it mounted."))
        return False
    if without:
        p.add(_item('write_barrier_after_import', 'info',
                    f"Mounted on {', '.join(without)} without write barriers, which keep that mount: the fstab line "
                    f"with barrier=1 takes effect there at the next mount, or at once with Write barriers on in the "
                    f"datastore options, a remount that leaves it mounted. The status names a node that runs it "
                    f"without them."))
    return True


def _reclaim_plan(p, d, sid, reclaim):
    """The step that writes the reclaim file, when the new datastore changes what it lists."""
    if reclaim == 'off':
        p.step('reclaim', f'Write {ocfs2_files.RECLAIM_CONF} on every node: {sid} gets no daily trim')


def _import_where(p, nodes, probes, wwid, sid, uuid):
    """The nodes that have the OCFS2 on `wwid` mounted at the mountpoint of `sid` already;
    refusals where it is mounted anywhere else or set up under another datastore id. Two
    storages on one filesystem list every image twice, and freeing the 'unused' copy
    deletes the disk of a running guest."""
    mp = ocfs2_files.mountpoint(sid)
    live = []
    for n in nodes:
        pr = probes.get(n) or {}
        bd, mt, pc = pr.get('blockdev') or {}, pr.get('mounts') or {}, pr.get('pp_conf') or {}
        if not pr.get('readable') or any(x.get('state') != 'ok' for x in (bd, mt, pc)):
            p.add(_item('import_mounts_unreadable', 'refusal', f'Where {wwid} is mounted on {n} cannot be told.', n))
            continue
        m = bd['maps'].get(wwid)
        if m:
            devs = {m['dm'], wwid} | {sl['name'] for sl in m['slaves']}
            if any(sw.rsplit('/', 1)[-1] in devs for sw in bd['swaps']):
                p.add(_item('import_lun_is_swap', 'refusal', f'{wwid} is swap on {n}.', n))
            at = sorted({x['target'] for x in mt['mounts'] if m['maj_min'] and x['maj_min'] == m['maj_min']})
            for t in at:
                if t != mp:
                    p.add(_item('import_mounted_elsewhere', 'refusal',
                                f'{wwid} is mounted at {t} on {n}: it is taken over under that name or not at all.',
                                n))
            if not at and m['maj_min'] in bd['mounted']:
                p.add(_item('import_mounted_elsewhere', 'refusal',
                            f'{wwid} is mounted on {n}, but not where the OCFS2 mounts of the node show it.', n))
            elif mt.get('more') and m['maj_min'] in bd['mounted']:
                p.add(_item('import_mounts_unreadable', 'refusal',
                            f'{n} has more OCFS2 mounts than the probe lists: where else {wwid} is mounted cannot be '
                            f'told.', n))
            if at == [mp]:
                live.append(n)
        for name, kv in sorted((pc.get('files') or {}).items()):
            other = name[:-len('.conf')] if name.endswith('.conf') else ''
            if other in ('', 'domain', 'bundle', sid):
                continue
            if kv.get('WWID') == wwid or (uuid and ocfs2_state.canonical_uuid(kv.get('UUID')) == uuid):
                p.add(_item('import_set_up_elsewhere', 'refusal',
                            f'{n} has this filesystem set up as the datastore {other} '
                            f'({ocfs2_files.CONF_DIR}/{name}).', n))
    return live


def _superblocks(mgr, nodes, wwid):
    """{node: superblock step result} of `wwid`, one login per node; reads only."""
    call = ocfs2_steps.superblock(wwid)
    shells, errors = nodejobs.open_shells(mgr, nodes, opener=_opener)
    try:
        out = _on(shells, sorted(shells), call)
    finally:
        nodejobs.close_all(shells)
    for n, why in errors.items():
        out[n] = {'step': 'superblock', 'ok': False, 'error': why}
    return out


def _sb_print(r):
    fs = r.get('fs') or {}
    on = r.get('mounted_on')
    # an unread slot map stays None: [] would say nobody has it mounted
    return [bool(r.get('ok')), fs.get('uuid'), fs.get('cluster'), fs.get('stack'), fs.get('global'), r.get('slots'),
            r.get('cluster_size'), r.get('fs_size_bytes'), r.get('size_bytes'),
            sorted(on) if isinstance(on, list) else None]


def _import_items(p, d, nodes, sbs, size, kept=None):
    """The checks of an OCFS2 to take over; the superblock it agrees on, or None. kept: the
    heartbeat LUN row of this domain the OCFS2 sits on, which it may carry."""
    seen = []
    for n in nodes:
        r = sbs.get(n)
        if r is None or not r.get('ok'):
            p.add(_item('superblock_unreadable', 'refusal',
                        f"What is on the LUN could not be read on {n}: {(r or {}).get('error') or 'no answer'}.", n))
            continue
        if not r.get('present') or not r.get('fs'):
            p.add(_item('import_no_ocfs2', 'refusal', f'The LUN holds no OCFS2 on {n}.', n))
            continue
        seen.append((n, r))
    if not seen or len(seen) != len(nodes):
        return None
    first = seen[0][1]
    fs = first['fs']
    if any(_sb_print(r)[1:8] != _sb_print(first)[1:8] for _n, r in seen):
        p.add(_item('import_superblock_differs', 'refusal', 'The nodes read different filesystems on the LUN.'))
        return None
    if fs['stack'] != 'o2cb' or fs['cluster'] != d['name']:
        p.add(_item('import_foreign_cluster', 'refusal',
                    f"The OCFS2 belongs to the cluster {fs['cluster']} ({fs['stack']}), not to {d['name']}; PegaProx "
                    f"takes over only a filesystem of this domain."))
    if not fs['global']:
        p.add(_item('import_not_global', 'refusal', 'The OCFS2 was formatted for local heartbeat, not global.'))
    # the direct I/O of the guests needs unwritten extents; one whose features were not told is
    # left to the status after the import, which reads them from the mount
    feats = first.get('features')
    if isinstance(feats, str) and feats.strip() and 'unwritten' not in feats.split():
        p.add(_item('import_needs_unwritten', 'refusal',
                    'The OCFS2 was formatted without unwritten extents, which the direct I/O of the guests needs '
                    '(mkfs.ocfs2 sets them by default). Add them with tunefs.ocfs2 --fs-features=unwritten while '
                    'it is unmounted on every node, then import it.'))
    # heartbeat regions count: a region volume taken over as a datastore twice is the same disaster
    in_db = ocfs2_state.uuids_in_use()
    if fs['uuid'] in in_db and not (kept and kept['uuid'] == fs['uuid']):
        u = in_db[fs['uuid']]
        what = f"datastore {u['storeid']}" if u.get('role') == 'datastore' else 'heartbeat LUN'
        p.add(_item('import_uuid_known', 'refusal', f"The OCFS2 {fs['uuid']} is the {what} of a domain already."))
    outside = sorted({m for _n, r in seen for m in (r.get('mounted_on') or [])} - set(nodes))
    if outside:
        p.add(_item('import_mounted_outside', 'refusal',
                    f"The OCFS2 is mounted on {', '.join(outside)}, outside the domain."))
    # only the slot map sees a host outside the domain; the probes look at domain nodes
    for n, r in seen:
        if not isinstance(r.get('mounted_on'), list):
            p.add(_item('import_mounts_unreadable', 'refusal',
                        f'Which hosts have the OCFS2 mounted could not be read from its slot map on {n}; one outside '
                        f'the domain may hold it.', n))
    if not isinstance(first.get('slots'), int) or first['slots'] < len(nodes):
        p.add(_item('import_slots', 'refusal', f"The OCFS2 has {first.get('slots')} slots for {len(nodes)} nodes."))
    if first.get('cluster_size') not in ocfs2_state.CLUSTER_SIZES:
        p.add(_item('import_cluster_size', 'refusal', f"A cluster size of {first.get('cluster_size')} is none PegaProx "
                                                      f"keeps."))
    if not isinstance(first.get('fs_size_bytes'), int) or not isinstance(size, int) or first['fs_size_bytes'] > size:
        p.add(_item('import_size', 'refusal', 'The filesystem is larger than the LUN, or its size cannot be read.'))
    return {'uuid': fs['uuid'], 'slots': first.get('slots'), 'cluster_size': first.get('cluster_size'),
            'fs_size_bytes': first.get('fs_size_bytes'), 'label': fs.get('label')}


def _plan_datastore_delete(p, reaches):
    got = _plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    sid = p.params['storeid']
    ds = next((s for s in d['datastores'] if s['storeid'] == sid), None)
    if ds is None:
        p.add(_item('no_datastore', 'refusal', f'{sid} is no datastore of the domain.'))
        return
    mp = ocfs2_files.mountpoint(sid)
    on = ocfs2_eval.storages_on_mounts(storages, [mp])
    inside = sorted(s for s in on if s != sid)
    for s in inside:
        p.add(_item('storage_inside', 'refusal', f'The storage {s} lies inside {mp}; remove it first.'))
    # the job disables and deletes the storage of this id: only while it is the directory
    # storage on the mountpoint. None at all is fine, a removal that ended after the delete
    entry = next((e for e in storages or () if e.get('storage') == sid), None)
    if entry is not None and (entry.get('type') != 'dir' or ocfs2_eval._norm(entry.get('path')) != mp):
        p.add(_item('storage_not_datastore', 'refusal',
                    f'The storage {sid} is not the directory storage on {mp} any more; PegaProx does not disable '
                    f'or delete it.'))
    probes = _probe(p.ctx['mgr'], nodes, online, full=False)
    mounted = []
    for n in nodes:
        pr = probes[n]
        if not pr.get('readable') or (pr.get('mounts') or {}).get('state') != 'ok':
            p.add(_item('node_unreadable', 'refusal', f"Whether {sid} is mounted on {n} cannot be told: "
                                                      f"{pr.get('error') or 'the mounts could not be read'}.", n))
            continue
        if any(m['target'] == mp for m in pr['mounts']['mounts']):
            mounted.append(n)
    refs = _references(p.ctx['mgr'], p.ctx['reads'], nodes, sorted(on) or [sid], storages)
    p.add(refs['items'])
    # fsck or a slot change holds it offline: nothing else touches it until that is over
    p.add(ocfs2_eval.datastore_held(d, {n: pr for n, pr in probes.items() if pr.get('readable')}, sid))
    # a storage the admin had disabled stays disabled when the job takes its disable back
    was_disabled = entry is not None and ocfs2_eval.storage_disabled(entry)
    p.ctx.update(datastore=ds, nodes=nodes, mounted=mounted, has_storage=entry is not None,
                 was_disabled=was_disabled)
    p.facts.update(storeid=sid, wwid=ds['wwid'], mounted_on=mounted, nodes=nodes)
    p.basis.update(mounted=mounted, refs=refs['found'], storage=[entry is not None, was_disabled])
    from pegaprox.core import ocfs2_regions
    if not p.refusals:
        ocfs2_regions.plan_datastore_delete(p, d, nodes, probes, online, ds, mounted)
    else:
        p.facts.setdefault('region_outcome', 'none')
    outcome = p.facts.get('region_outcome')
    free = {'none': 'wiping it is up to the array',
            'removed': 'its heartbeat region is removed on every node first, so the LUN is free afterwards',
            'moved': 'its heartbeat region moves to another LUN first, so the LUN is free afterwards',
            'kept': 'it stays a heartbeat LUN of the domain and is not free'}.get(outcome, 'wiping it is up to the array')
    p.add(_item('lun_keeps_filesystem', 'info', f"{ds['wwid']} keeps its filesystem; {free}."))
    p.step('disable', f'Disable the storage {sid} in Proxmox VE')
    p.step('unmount', f"Disable pegaprox-ocfs2@{sid} and unmount it on {', '.join(mounted) or 'no node'} "
                      f"(a busy mount stops the job, nothing is killed)")
    p.step('files', f'Remove {ocfs2_files.datastore_conf_path(sid)} and the fstab entry on every node; with the '
                    f'last PegaProx entry gone, {ocfs2_files.FSTAB_ORIG} goes where it still matches /etc/fstab')
    ocfs2_regions.change_steps(p, p.ctx.get('region_change'))
    p.step('storage', f'Delete the storage {sid}')
    p.step('database', 'Forget the datastore' + ('; its LUN stays a heartbeat LUN of the domain'
                                                 if p.ctx.get('keep_region') else ''))


def _references(mgr, reads, nodes, sids, storages):
    """What still uses the storages `sids`: volumes on them, guest configs (unused disks and
    snapshots included), backup jobs, HA resources. {'items', 'found'}; anything that could
    not be read is a refusal too."""
    items, found = [], {'volumes': [], 'guests': [], 'backups': [], 'ha': []}
    sset = set(sids)
    for sid in sids:
        entry = next((e for e in storages or () if e.get('storage') == sid), None)
        if entry is None:
            continue
        got = None
        for n in nodes[:3]:
            got = reads.list(f"/nodes/{quote(n, safe='')}/storage/{quote(sid, safe='')}/content")
            if got is not None:
                break
        if got is None and ocfs2_eval.storage_disabled(entry):
            # MK Dec 2026 - Proxmox VE lists nothing of a disabled storage: that is no proof
            # that nothing is left on it (unattached disks, templates, backups)
            items.append(_item('refs_unreadable', 'refusal',
                               f'The storage {sid} is disabled in Proxmox VE, which lists no content of a disabled '
                               f'storage, so whether volumes are left on it cannot be told: enable it and plan '
                               f'again.'))
        elif got is None:
            items.append(_item('refs_unreadable', 'refusal', f'The content of the storage {sid} could not be read.'))
        for v in got or ():
            if v.get('content') in ('images', 'rootdir', 'iso', 'vztmpl', 'backup', 'snippets', 'import'):
                found['volumes'].append(str(v.get('volid'))[:200])
    if found['volumes']:
        items.append(_item('storage_has_volumes', 'refusal',
                           f"{len(found['volumes'])} volume(s) are still on it, the first: {found['volumes'][0]}."))
    guests = reads.list('/cluster/resources?type=vm')
    if guests is None:
        items.append(_item('refs_unreadable', 'refusal', 'The guests of the cluster could not be listed.'))
        guests = []
    if len(guests) > GUESTS_MAX:
        items.append(_item('refs_unreadable', 'refusal', f'The cluster has more than {GUESTS_MAX} guests to check.'))
        guests = []
    hits, unread = _guest_refs(mgr, guests, sset)
    found['guests'] = sorted(hits)
    for vmid, (key, where) in sorted(hits.items()):
        items.append(_item('guest_uses_storage', 'refusal', f'Guest {vmid} uses it ({where}, {key}).'))
    if unread:
        items.append(_item('refs_unreadable', 'refusal',
                           f"The configs of {len(unread)} guest(s) could not be read, the first: {unread[0]}."))
    backups = reads.list('/cluster/backup')
    if backups is None:
        items.append(_item('refs_unreadable', 'refusal', 'The backup jobs could not be read.'))
    for b in backups or ():
        if b.get('storage') in sset:
            found['backups'].append(str(b.get('id'))[:64])
            items.append(_item('backup_job_uses_storage', 'refusal', f"The backup job {b.get('id')} writes to it."))
    ha_res = reads.list('/cluster/ha/resources')
    if ha_res is None:
        items.append(_item('refs_unreadable', 'refusal', 'The HA resources could not be read.'))
    for r in ha_res or ():
        m = re.match(r'^(?:vm|ct):([0-9]{1,9})$', str(r.get('sid') or ''))
        if m and int(m.group(1)) in hits:
            found['ha'].append(int(m.group(1)))
            items.append(_item('ha_resource_uses_storage', 'refusal',
                               f'The HA resource {r.get("sid")} has a disk on it.'))
    return {'items': items, 'found': found}


def _guest_refs(mgr, guests, sids):
    """({vmid: (key, where)} of the guests whose config or a snapshot config names one of
    `sids`, [guests not read])."""
    from pegaprox.utils.concurrent import run_per_node
    todo = {}
    for g in guests:
        vmid = ocfs2_health._vmid(g.get('vmid'))
        node, kind = g.get('node'), g.get('type')
        if vmid and isinstance(node, str) and ocfs2_state.NODE_RE.fullmatch(node) and kind in ('qemu', 'lxc'):
            todo[vmid] = (node, kind)

    def names(cfg):
        for k, v in (cfg or {}).items():
            if isinstance(v, str):
                vol = ocfs2_eval.drive_options(v)[0]
                if ':' in vol and vol.split(':', 1)[0] in sids:
                    return k
        return None

    def one(vmid):
        node, kind = todo[vmid]
        base = f"/nodes/{quote(node, safe='')}/{kind}/{vmid}"
        st, cfg = ocfs2_health.pve_read(mgr, f'{base}/config')
        if st != 200 or not isinstance(cfg, dict):
            return 'unread'
        k = names(cfg)
        if k:
            return (k, 'config')
        st, snaps = ocfs2_health.pve_read(mgr, f'{base}/snapshot')
        if st != 200 or not isinstance(snaps, list):
            return 'unread'
        for s in snaps:
            sname = s.get('name') if isinstance(s, dict) else None
            if not isinstance(sname, str) or sname == 'current':
                continue
            st, scfg = ocfs2_health.pve_read(mgr, f"{base}/config?snapshot={quote(sname, safe='')}")
            if st != 200 or not isinstance(scfg, dict):
                return 'unread'
            k = names(scfg)
            if k:
                return (k, f'snapshot {sname[:40]}')
        return None
    if not todo:
        return {}, []
    got = run_per_node({v: (lambda v: one(v)) for v in todo}, max_concurrent=GUEST_FANOUT, timeout=REFS_BUDGET,
                       whole=True)
    hits, unread = {}, []
    for v in sorted(todo):
        r = got.get(v, 'unread')
        if isinstance(r, tuple):
            hits[v] = r
        elif r is not None:
            unread.append(v)
    return hits, unread


def _plan_datastore_mount(p, reaches):
    got = _plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    sid = p.params['storeid']
    ds = next((s for s in d['datastores'] if s['storeid'] == sid), None)
    if ds is None:
        p.add(_item('no_datastore', 'refusal', f'{sid} is no datastore of the domain.'))
        return
    mp = ocfs2_files.mountpoint(sid)
    probes = _probe(p.ctx['mgr'], nodes, online, full=False)
    off = ocfs2_eval.offline_of(ds, {n: pr for n, pr in probes.items() if pr.get('readable')})
    want = p.params.get('expect_hold')
    if want is not None:
        # MK Dec 2026 - the mount PegaProx starts on its own after a clean check: only for the hold
        # whose check asked for it, while it still asks for the mount
        p.basis['expect_hold'] = want
        if not off or not off['held'] or off['id'] != want or off['remount'] is not True:
            p.add(_item('hold_changed', 'refusal',
                        f"{sid} is no longer held offline by the check that asked to mount it again (hold {want}): "
                        f"nothing is mounted on its own; mount it by hand if it should be."))
            return
    if off is not None and (off['held'] or off['running']):
        _plan_bring_back(p, d, ds, nodes, probes, storages, off, cnodes)
        return
    from pegaprox.core import ocfs2_regions
    gen, _o2, _cfs = _expected(d)
    todo, untold, rewrite = [], [], []
    for n in nodes:
        pr = probes[n]
        if not pr.get('readable') or (pr.get('mounts') or {}).get('state') != 'ok':
            p.add(_item('node_unreadable', 'warning', f"{n} could not be read and is left alone: "
                                                      f"{pr.get('error') or 'the mounts could not be read'}.", n))
            continue
        at = [m for m in pr['mounts']['mounts'] if m['target'] == mp]
        if at:
            # mounted only when it is this datastore's LUN; another OCFS2 there is no reason
            # to call it done, nor to mount over it
            bd = pr.get('blockdev') or {}
            mine = (bd.get('maps', {}).get(ds['wwid']) or {}).get('maj_min') if bd.get('state') == 'ok' else None
            if mine and all(m['maj_min'] == mine for m in at):
                continue
            untold.append(n)
            if bd.get('state') != 'ok':
                p.add(_item('node_unreadable', 'warning', f'Which filesystem is mounted at {mp} on {n} cannot be '
                                                          f'told; {n} is left alone.', n))
            else:
                p.add(_item('mountpoint_in_use', 'refusal', f'Another filesystem than {sid} is mounted at {mp} on '
                                                            f'{n}.', n))
            continue
        cc = pr.get('cluster_conf') or {}
        stale = ocfs2_regions.stale_conf(d, pr)
        if stale == 'rewrite':
            # o2cb is stopped there and its cluster.conf names other regions: it would not
            # rejoin, so it gets the domain's files before the SAN unit and o2cb start
            rewrite.append(n)
        elif stale == 'refuse':
            p.add(_item('heartbeat_region_set_differs', 'refusal',
                        f'{n} runs other heartbeat regions than the domain has: run Repair regions first.', n))
        elif cc.get('state') != 'ok' or not cc.get('present') or cc.get('sha256') != gen:
            p.add(_item('cluster_conf_differs', 'refusal',
                        f'/etc/ocfs2/cluster.conf on {n} is not the one of the domain: it is not mounted there before '
                        f'that is put right.', n))
        todo.append(n)
    if todo:
        _status_blockers(p, d, sid)
    if not todo and not untold:
        p.add(_item('all_mounted', 'info', f'{sid} is mounted on every node that answered.'))
    b = p.ctx.get('bundle')
    fmt = conf_format([_stamp_of(probes[n]) for n in nodes if probes[n].get('readable')],
                      (b['version'], b['sha256']) if b else None)
    p.ctx.update(datastore=ds, nodes=nodes, todo=todo, untold=untold, rewrite=rewrite, rewrite_fmt=fmt)
    p.facts.update(storeid=sid, nodes=todo, rewrite=rewrite)
    p.basis.update(todo=todo, rewrite=rewrite)
    if rewrite:
        p.step('conf', f"Write cluster.conf and domain.conf of the domain on {', '.join(rewrite)}, where o2cb is "
                       f"stopped with another region list")
    if todo:
        p.step('start', f"Run the SAN unit where o2cb is stopped, then start o2cb, on {', '.join(todo)}")
        p.step('verify', 'Check cluster.conf and configfs against the domain on those nodes')
        p.step('mount', f'Start pegaprox-ocfs2@{sid} on those nodes; nothing is formatted or written')


def _plan_bring_back(p, d, ds, nodes, probes, storages, off, cnodes=None):
    """The mount of a datastore an fsck or slot job holds offline: back on every node at once,
    without a password once fsck ended clean for this hold; otherwise only as a release, with
    the password and a warning. Only into a sound domain, as every other change of it: the
    mount after a long check comes unattended (core/ocfs2_offline.py follow), and a mount into
    a domain whose DLM keeps a node that is not there hangs on every node."""
    sid = ds['storeid']
    if off['running']:
        p.add(_item('fsck_running', 'refusal', f"fsck runs on {', '.join(off['running'])} for {sid}; it is mounted "
                                               f"again once it has ended."))
        return
    _sound_for_mount(p, d, probes, storages, cnodes, sid)
    blind = sorted(set(n for n in nodes if not probes[n].get('readable')) | set(off['unread']))
    for n in blind:
        p.add(_item('node_unreadable', 'refusal', f"Whether {n} holds {sid} offline cannot be told: the hold goes "
                                                  f"on every node at once or not at all.", n))
    if off['differs']:
        said = (f"{', '.join(off['on'])} with a hold" + (f", {', '.join(off['without'])} without" if off['without']
                                                          else ''))
        if off['clean'] and not off['mixed']:
            # what a bring-back that stopped half way leaves (a node it could not reach): the
            # same hold where it is left, and fsck ended clean for it
            p.add(_item('offline_state_differs', 'info',
                        f"The nodes hold {sid} offline differently ({said}), the same hold where one is left, and "
                        f"fsck ended clean for it: this mount lifts it there and brings {sid} back on every node."))
        elif p.params.get('release'):
            p.add(_item('offline_state_differs', 'warning',
                        f"The nodes hold {sid} offline differently ({said}): the release writes "
                        f"{ocfs2_files.datastore_conf_path(sid)} without a hold on every node, whichever hold it had."))
        else:
            p.add(_item('offline_state_differs', 'refusal',
                        f"The nodes hold {sid} offline differently ({said})"
                        + (', with different holds' if off['mixed'] else '')
                        + f": no fsck runs on it, so Mount with release lifts what is left on every node."))
    if not off['clean']:
        res = off['result'] or {}
        cut = res.get('STATE') in ('stopped', 'running')
        why = ('fsck was stopped before it ended' if res.get('STATE') == 'stopped' else
               'fsck ended without writing its result (killed, or its node went down)'
               if res.get('STATE') == 'running' else
               f"fsck {ocfs2_eval.fsck_said(off['rc'], off['problems'], off['fixed'], off['mode'])}"
               if off['rc'] is not None and off.get('problems') else
               f"fsck ended with exit {off['rc']}" if off['rc'] is not None else
               'fsck refused to run' if res.get('STATE') == 'refused' else 'fsck did not end')
        own = off.get('own_errors') if res.get('STATE') == 'done' else None
        unread_own = bool(off.get('own_unread')) and res.get('STATE') == 'done'
        if own:
            why += f", but {ocfs2_eval.own_said(own)}"
        elif unread_own:
            why += ', but its log could not be read for errors fsck.ocfs2 printed of its own'
        # a run cut short is run again as it was; problems a check found want a repair, and a
        # repair that printed errors of its own a check that tells
        again = ('run the check again' if cut and off['mode'] == 'check' else
                 'run the repair again' if cut else
                 'run a check' if (own or unread_own) and off['mode'] == 'repair' else
                 'run the check again' if unread_own else 'run a repair')
        if p.params.get('release'):
            p.add(_item('fsck_not_clean', 'warning',
                        f'{why} on {off["node"]}: mounting a damaged filesystem can damage it further, and '
                        f'errors=remount-ro may trip on every node.'))
        else:
            p.add(_item('datastore_offline', 'refusal',
                        f"{sid} is held offline for {off['reason']} and {why}: {again} (Check filesystem), or "
                        f"release it as it is."))
    reenable = [s for s in off['reenable'] if s in {e.get('storage') for e in storages or ()}]
    p.ctx.update(datastore=ds, nodes=nodes, offline=off, reenable=reenable)
    p.facts.update(storeid=sid, nodes=nodes, offline={'reason': off['reason'], 'mode': off['mode'],
                                                      'node': off['node'], 'clean': off['clean'], 'rc': off['rc']},
                   reenable=reenable)
    p.basis.update(offline=[off['on'], off['id'], off['clean'], off['rc'], off['running'], off['reenable']],
                   reenable=reenable)
    p.step('online', f'Write {ocfs2_files.datastore_conf_path(sid)} without the offline hold on every node')
    p.step('enable', f'Enable pegaprox-ocfs2@{sid} on every node')
    p.step('start', 'Run the SAN unit where o2cb is stopped, then start o2cb where it does not run')
    p.step('verify', 'Check cluster.conf and configfs against the domain on every node')
    p.step('mount', f'Start pegaprox-ocfs2@{sid} on every node')
    p.step('probe', 'O_DIRECT probe on every node')
    if reenable:
        p.step('storage-on', f"Enable the storages the hold switched off: {', '.join(reenable)}")


def _status_blockers(p, d, sid):
    """Refusals for the critical STATUS_MOUNT_BLOCKERS of the last look at the domain."""
    from pegaprox.background import ocfs2_health
    try:
        entry = ocfs2_health.cached(p.cid, d['name'])
    except Exception:
        entry = None
    seen = {(i.get('code'), i.get('node')) for i in p.items}
    for it in (entry or {}).get('items') or ():
        if it.get('code') not in STATUS_MOUNT_BLOCKERS or it.get('severity') != 'critical':
            continue
        if (it['code'], it.get('node')) in seen:
            continue
        seen.add((it['code'], it.get('node')))
        p.add(_item(it['code'], 'refusal', f"{it.get('message')} (the last look of the status): {sid} is not mounted "
                                           f"while it shows, the mount would hang with it.", it.get('node')))


def _sound_for_mount(p, d, probes, storages, cnodes, sid):
    """The refusals of _domain_sound() and of BRING_BACK_BLOCKERS (critical only) for the mount
    of `sid` after a hold, each saying that the mount waits for it."""
    first = len(p.items)
    res = _domain_sound(p, d, probes, storages, cnodes)
    for it in res['items']:
        if it['code'] in BRING_BACK_BLOCKERS and it['severity'] == 'critical':
            p.add(_item(it['code'], 'refusal', it['message'], it.get('node')))
    _status_blockers(p, d, sid)
    # a node that gave no answer at all gets the bring-back's own refusal, which says more
    blind = {n for n, pr in probes.items() if not pr.get('readable')}
    p.items[first:] = [it for it in p.items[first:]
                       if not (it['code'] == 'node_unreadable' and it.get('node') in blind)]
    for it in p.items[first:]:
        if it.get('severity') == 'refusal':
            it['message'] = f"{it['message']} {sid} is mounted again once the domain is sound."


def _stamp_of(probe):
    pp = probe.get('pp_conf') or {}
    if pp.get('state') != 'ok':
        return None
    f = pp.get('files', {}).get('bundle.conf') or {}
    v = f.get('VERSION')
    return {'version': int(v) if isinstance(v, str) and v.isdigit() else None, 'sha256': f.get('SHA256')}


def _plan_scripts(p, reaches):
    # the node scripts may be what finishes an open change on a node, so they stay allowed
    got = _plan_on_domain(p, False, pending_ok=True)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    b = p.ctx['bundle']
    probes = _probe(p.ctx['mgr'], nodes, online, full=False)
    todo, have = [], {}
    for n in nodes:
        pr = probes[n]
        if not pr.get('readable'):
            p.add(_item('node_unreadable', 'warning',
                        f"{n} could not be read: it keeps its node scripts and stays listed with them "
                        f"({pr.get('error') or 'no answer'}).", n))
            continue
        st = _stamp_of(pr)
        have[n] = st
        todo.append(n)
    if b:
        old = sorted(n for n, st in have.items() if not st or st.get('sha256') != b['sha256'])
        if not old:
            p.add(_item('scripts_current', 'info', f"Every node that answered runs node scripts {b['version']}."))
        # older scripts cannot read what newer ones may have left on the node (a domain.conf
        # of format 2): the next boot would not mount
        for n, st in sorted(have.items()):
            if st and isinstance(st.get('version'), int) and st['version'] > b['version']:
                p.add(_item('scripts_newer_on_node', 'refusal',
                            f"{n} runs node scripts {st['version']}, newer than the version {b['version']} this "
                            f"PegaProx ships: update PegaProx instead.", n))
        p.facts.update(shipped=b['version'], nodes={n: (st or {}).get('version') for n, st in sorted(have.items())})
    p.ctx.update(nodes=nodes, todo=todo)
    p.basis.update(todo=todo, stamps={n: [(st or {}).get('version'), (st or {}).get('sha256')]
                                      for n, st in sorted(have.items())})
    if todo:
        p.step('files', f"Write node scripts {b['version'] if b else '?'}, the fstab line of every datastore, "
                        f"{ocfs2_files.RECLAIM_CONF}, {ocfs2_files.JFENCE_CONF} and {ocfs2_files.VMLOCK_CONF} on "
                        f"{', '.join(todo)}; nothing is remounted")
        p.step('reload', 'Reload systemd on those nodes')
        p.step('units', 'Enable ' + ', '.join(u for u, _m in ocfs2_files.NODE_UNITS) + ' there; restart '
               + ', '.join(u for u, m in ocfs2_files.NODE_UNITS if m == 'restart-on-update') + ' to run the new script')


def _plan_domain_delete(p, reaches):
    got = _plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    if d['datastores']:
        p.add(_item('domain_has_datastores', 'refusal',
                    f"The domain still has the datastore(s) {', '.join(s['storeid'] for s in d['datastores'])}: "
                    f"remove them first."))
    probes = _probe(p.ctx['mgr'], nodes, online, full=False)
    for n in nodes:
        pr = probes[n]
        mt = pr.get('mounts') or {}
        if not pr.get('readable') or mt.get('state') != 'ok':
            p.add(_item('node_unreadable', 'refusal',
                        f"Whether anything OCFS2 is mounted on {n} cannot be told: {pr.get('error') or 'unreadable'}.",
                        n))
            continue
        for m in mt['mounts']:
            p.add(_item('ocfs2_mounted', 'refusal', f"{m['target']} is an OCFS2 mounted on {n}.", n))
    p.ctx.update(nodes=nodes, probes=probes)
    hb = [lun for lun in d['luns'] if lun['role'] == 'heartbeat']
    p.facts.update(cluster_name=d['name'], hb_wwids=[w for w, _u in ocfs2_files.regions_of(d)], nodes=nodes,
                   heartbeat_luns=[lun['wwid'] for lun in hb])
    for lun in hb:
        p.add(_item('hb_luns_keep_filesystem', 'info', f"{lun['wwid']} keeps its filesystem"
                    + (f"; formerly the datastore {lun['former_storeid']}: its files are still on it."
                       if lun.get('former_storeid') else '.')))
    p.step('timers', 'Stop and disable the timers and the heartbeat watch, disable the gate and SAN units')
    p.step('o2cb', 'Stop o2cb with its drop-in taken aside, then the gate and SAN units, on every node')
    p.step('files', f'Remove what PegaProx wrote (originals it kept come back) and what its node scripts kept, '
                    f'unmask ocfs2.service, lift HA maintenance their gate set; {ocfs2_files.FSTAB_ORIG} goes where '
                    f'it still matches /etc/fstab')
    p.step('hold', 'Release the apt hold')
    p.step('firewall', f"Delete the firewall rule and the IPSet {ocfs2_eval.ipset_name(d['name'])}")
    p.step('database', 'Forget the domain')
    p.step('unit-states', 'Enable o2cb.service again and mask ocfs2.service again where they were before the '
                          'domain, without starting or stopping either')


# ---------------------------------------------------------------------------
# running steps on the nodes
# ---------------------------------------------------------------------------

# A fan-out waits for a node 30 s over the command's deadline and leaves a late worker be.
# Pushing the lease out may wait on the database: a command that would leave later than
# this could still run on the node after the job went on without its answer
COVER_LATE = 10
_monotonic = time.monotonic


class _Leased:
    """A node login of a job. A command goes out only after the job's lease was pushed out
    over the command's deadline (Run.cover): if the keeper stops while it runs, the claim
    stays with this job until the command is over on the node."""

    def __init__(self, job, shell):
        self._job, self._shell = job, shell
        self.node = getattr(shell, 'node', None)
        # why the last command was held back; None once one went out or was on its way
        self.held = None

    def run(self, script, data=None, timeout=nodejobs.NODE_TIMEOUT, limit=nodejobs.NODE_OUT_MAX):
        self.held = None
        began = _monotonic()
        why = self._job.cover(timeout)
        spent = _monotonic() - began
        if not why and spent > COVER_LATE:
            why = (f"Pushing the job's lease out took {int(spent)} s; the command would leave too late "
                   f"for the job to wait for its answer, so it is not sent")
        if why:
            # exit 1 and no output: the step and the installer read it as never started
            self.held = why
            return 1, '', why
        take = getattr(self._job, 'take_cover', None)
        token = take() if callable(take) else None
        got = None
        try:
            got = self._shell.run(script, data=data, timeout=timeout, limit=limit)
            return got
        finally:
            if token is not None:
                # MK Dec 2026 - past the deadline (124) or with the login gone (255) the command
                # may run on there: its cover stays until its deadline
                keep = getattr(self._job, 'keep_cover', None)
                if (not isinstance(got, (tuple, list)) or not got or got[0] in (124, 255)) and callable(keep):
                    keep(token)
                else:
                    self._job.uncover(token)

    def close(self):
        self._shell.close()


def _leased(run, shells):
    return {n: _Leased(run, s) for n, s in shells.items()}


def _on(shells, nodes, call):
    """{node: result of `call`} on every one of `nodes`, FANOUT at a time. No answer is a
    failed result, never a missing one."""
    nodes = [n for n in nodes if n in shells]
    if not nodes:
        return {}
    got = nodejobs.per_node({n: shells[n] for n in nodes}, lambda s: ocfs2_steps.run(s, call), call.timeout + 30)
    return {n: got.get(n) if isinstance(got.get(n), dict) else
            {'step': call.step, 'ok': False, 'status': None, 'error': 'no answer in time', 'log': []} for n in nodes}


def _mkfs_on(shells, node, call):
    """The mkfs `call` on `node`, read. A step without an answer may have formatted, but one
    the lease held back never reached the node: that one formatted nothing and says so."""
    shell = shells.get(node)
    leased = isinstance(shell, _Leased)
    if leased:
        shell.held = None
    r = _on(shells, [node], call)[node]
    held = shell.held if leased else None
    # the step's own answer names the hold: one that a command an earlier fan-out gave up on
    # left on this login meanwhile says nothing about this mkfs
    if held and held in (r.get('error') or '') and not r.get('ok') and r.get('status') is None:
        r = dict(r, started=False, formatted=False, error=f'not sent, nothing formatted: {held}')
    return r


def _good(results):
    return sorted(n for n, r in results.items() if r.get('ok'))


def _install_said(run, name, results):
    """Logs what the installer said beside its answer (what node bundles before 13 left in
    /var/lib/pegaprox: moved over, or left where another user than root can change it), each
    note once with the nodes that said it. _install calls it for every install."""
    by = {}
    for n, r in sorted(results.items()):
        for said in (r or {}).get('notes') or ():
            by.setdefault(said, []).append(n)
    for said, ns in by.items():
        run.log(name, 'ok', f"{', '.join(ns)}: {said}")


def _require(run, name, results, what):
    bad = [f"{n}: {r.get('error') or 'failed'}" for n, r in sorted(results.items()) if not r.get('ok')]
    if not results:
        raise nodejobs.StepFailed(name, f'{what}: no node to run it on')
    if bad:
        raise nodejobs.StepFailed(name, f'{what} failed on ' + '; '.join(bad))
    run.log(name, 'ok', f"{what}: {', '.join(sorted(results))}")


def _san_said(run, name, results):
    """Logs what san-start did on the nodes of a units call where it did more or less than
    start the SAN unit: run again (active from an earlier run), left as it was where o2cb runs
    on that run, o2cb with no cluster online stopped first. A plain start says nothing beyond
    the step's own line."""
    by = {}
    for n, r in sorted(results.items()):
        for a in (r or {}).get('actions') or ():
            if a.get('action') == 'san-start' and a.get('result') == 'done' and a.get('detail') != 'started':
                by.setdefault(a.get('detail') or 'done', []).append(n)
    if by:
        run.log(name, 'ok', 'SAN unit ' + '; '.join(f"on {', '.join(ns)}: {said}" for said, ns in by.items()))


def _require_san(run, name, results, what):
    """_require for a units call that sends san-start, then _san_said: also when the call
    failed on a node, as the SAN unit of the others ran all the same."""
    try:
        _require(run, name, results, what)
    except nodejobs.StepFailed:
        _san_said(run, name, results)
        raise
    _san_said(run, name, results)


def _install(run, step, shells, nodes, **kw):
    """The installer with the manifest of `kw` on `nodes`: {node: its answer}. What it said
    beside the answer goes into the job log under `step`, on every path that installs (a
    rollback's too), so the caller never has to."""
    text, keys = ocfs2_files.manifest(**kw)
    nodes = [n for n in nodes if n in shells]
    if not nodes:
        return {}
    got = nodejobs.per_node({n: shells[n] for n in nodes}, lambda s: ocfs2_files.run_install(s, text, keys),
                            ocfs2_files.INSTALL_TIMEOUT + 30)
    res = {n: got.get(n) if isinstance(got.get(n), dict) else
           {'ok': False, 'status': None, 'changed': None, 'error': 'no answer in time', 'entries': []} for n in nodes}
    _install_said(run, step, res)
    return res


class _Trail:
    """What a job did, to take back in reverse order when a later step fails."""

    def __init__(self, run):
        self.run = run
        self.undo = []
        self.formatted = []
        # where mkfs ran without a clean end: it may have written part of a filesystem
        self.maybe = []
        # what a failure says instead of "nothing changed" once the job emptied its undo list
        self.settled = None
        # what a job that ends done adds to its summary
        self.notes = []

    def add(self, what, fn):
        self.undo.append((what, fn))

    def roll_back(self):
        if self.run.lost:
            self.run.log('rollback', 'failed', ocfs2_jobs.LEASE_LOST + ': nothing taken back')
            return False
        if not ha.is_active():
            self.run.log('rollback', 'failed', ocfs2_jobs.STANDBY + ': nothing taken back')
            return False
        ok = True
        for what, fn in reversed(self.undo):
            try:
                fn()
                self.run.log('rollback', 'ok', what)
            except nodejobs.StepFailed as e:
                ok = False
                self.run.log('rollback', 'failed', f'{what}: {e.message}')
            except Exception as e:
                ok = False
                log.error(f"[OCFS2] rollback step of job {self.run.id} broke off: {type(e).__name__}: {e}",
                          exc_info=True)
                self.run.log('rollback', 'failed', f'{what}: {type(e).__name__}')
        return ok


def _undo_units(shells, nodes, actions, what, run=None):
    """run: the job, for what san-start did among `actions` (_san_said)."""
    def fn():
        res = _on(shells, nodes, ocfs2_steps.units(actions))
        if run is not None:
            _san_said(run, 'rollback', res)
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', f"{what}: {'; '.join(bad)}")
    return fn


def _undo_install(run, shells, nodes, what, **kw):
    def fn():
        res = _install(run, 'rollback', shells, nodes, **kw)
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', f"{what}: {'; '.join(bad)}")
    return fn


def _undo_removal(run, shells, nodes, paths):
    """The removal of `paths` as they are when the undo runs (the list may grow)."""
    def fn():
        res = _install(run, 'rollback', shells, nodes, removals=sorted(set(paths)))
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', 'node files: ' + '; '.join(bad))
    return fn


def _confirm(step, what):
    if not ha.confirm_step(what):
        raise nodejobs.StepFailed(step, 'The lease of this instance could not be confirmed; nothing was started')


def _audit(run, action, text):
    try:
        from pegaprox.utils.audit import log_audit
        mgr = cluster_managers.get(run.cluster_id)
        log_audit(run.user or 'system', action, text, ip_address=run.ip, cluster=_label(mgr, run.cluster_id),
                  cluster_id=run.cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] audit of job {run.id} not written: {e}")


def _recheck(run, plan, mgr, nodes, wwid, keep=list):
    """The LUN checks of the plan again, under the claim, right before mkfs: every refusal
    and every difference to what the plan found stops the job. keep: what the plan let pass
    of the items, the same way."""
    run.log('recheck', 'running', f'Checking {wwid} again on {len(nodes)} node(s)')
    reads = _Reads(mgr)
    online, storages = reads.online(), reads.list('/storage')
    if not online or storages is None:
        raise nodejobs.StepFailed('recheck', 'Proxmox VE did not list the nodes and storages of the cluster')
    evidence, _probes = lun_evidence(mgr, run.cluster_id, nodes, [wwid], storages, online)
    ev = evidence[wwid]
    refused = [i for i in keep(ev['items']) if i.get('severity') == 'refusal']
    if refused:
        raise nodejobs.StepFailed('recheck', f"{wwid} is refused now: " + '; '.join(i['message'] for i in refused[:4]))
    if ev['fingerprint'] != plan.basis['evidence'][wwid]:
        raise nodejobs.StepFailed('recheck', f'{wwid} reads otherwise than in the plan ({_what_moved(plan.basis["evidence"][wwid], ev["fingerprint"])}): '
                                             f'nothing was formatted. Make a new plan')
    run.log('recheck', 'ok', f'{wwid} reads on every node exactly as in the plan')


def _what_moved(a, b):
    for key in ('size', 'id', 'refused', 'nodes', 'deep'):
        if a.get(key) != b.get(key):
            if isinstance(a.get(key), dict):
                moved = sorted(n for n in set(a[key]) | set(b.get(key) or {}) if a[key].get(n) != (b.get(key) or {}).get(n))
                return f"{key} on {', '.join(moved)}"
            return key
    return 'something'


def _open(run, mgr, nodes):
    shells, errors = nodejobs.open_shells(mgr, nodes, opener=_opener)
    if errors:
        nodejobs.close_all(shells)
        raise nodejobs.StepFailed('login', '; '.join(errors[n] for n in sorted(errors)))
    run.log('login', 'ok', f"Logged in to {', '.join(sorted(shells))}")
    return _leased(run, shells)


def _end(run, trail, step, message, action, what, extra='', before_finish=None):
    """A job that failed at `step`: log it, take back what it did, audit, end the row.
    before_finish(): what still has to happen under the job's claim after the rollback."""
    run.log(step, 'failed', message)
    rolled = trail.roll_back() if trail and trail.undo else None
    if before_finish is not None:
        try:
            before_finish()
        except Exception as e:
            log.error(f"[OCFS2] job {run.id}: the step after its rollback broke off: {type(e).__name__}: {e}",
                      exc_info=True)
    kept = ''
    if trail and trail.formatted:
        kept = f" {', '.join(trail.formatted)} now carr{'ies' if len(trail.formatted) == 1 else 'y'} an OCFS2 " \
               f"filesystem PegaProx made; it stays on the LUN."
    if trail and trail.maybe:
        kept += f" {', '.join(trail.maybe)} may carry part of an OCFS2 filesystem: mkfs ran on it without a " \
                f"clean end. Check the LUN before it is used for anything else."
    if kept:
        run.log('result', 'failed', kept.strip())
    if rolled is not None:
        outcome = 'rolled back' if rolled else 'rollback incomplete'
    else:
        outcome = (trail.settled if trail else None) or 'nothing changed'
    _audit(run, action, f'{what} failed at {step} ({outcome}): {nodejobs.short(message, 200)}.{kept}{extra}')
    run.finish('failed', nodejobs.short(f'{message} ({outcome}).{kept}', ocfs2_state.MESSAGE_MAX))


# ---------------------------------------------------------------------------
# firewall (PVE API)
# ---------------------------------------------------------------------------

def _ipset_entries(mgr, name):
    st, data = ocfs2_health.pve_read(mgr, f"/cluster/firewall/ipset/{quote(name, safe='')}")
    if st != 200 or not isinstance(data, list):
        return None
    return {str(e.get('cidr')) for e in data if isinstance(e, dict)}


def _our_rules(rules, name):
    srcs = (f'+{name}', f'+dc/{name}')
    return [r for r in rules if isinstance(r, dict) and str(r.get('source') or '').lower() in srcs
            and str(r.get('type') or '').lower() == 'in' and str(r.get('action') or '').upper() == 'ACCEPT'
            and str(r.get('proto') or '').lower() == 'tcp' and ocfs2_eval._dport_has(r.get('dport'), ocfs2_eval.O2NET_PORT)]


def firewall_state(mgr, cluster_name, ips):
    """('ok' | 'missing' | 'unknown', why) of the IPSet and rule of a domain in the PVE firewall."""
    name = ocfs2_eval.ipset_name(cluster_name)
    sets = ocfs2_health.pve_list(mgr, '/cluster/firewall/ipset')
    rules = ocfs2_health.pve_list(mgr, '/cluster/firewall/rules')
    if sets is None or rules is None:
        return 'unknown', 'the firewall configuration of the cluster could not be read'
    if not any(str(s.get('name') or '').lower() == name for s in sets):
        return 'missing', f'the IPSet {name} is missing'
    have = _ipset_entries(mgr, name)
    if have is None:
        return 'unknown', f'the IPSet {name} could not be read'
    lacking = sorted(ip for ip in ips if ip not in have and f'{ip}/32' not in have)
    if lacking:
        return 'missing', f"the IPSet {name} lacks {', '.join(lacking)}"
    if not any(str(r.get('enable', 1)) not in ('0', 'False', 'false') for r in _our_rules(rules, name)):
        return 'missing', f'no enabled rule lets TCP {ocfs2_eval.O2NET_PORT} in from +{name}'
    return 'ok', None


def firewall_refusal(cluster_id):
    """The text of a refusal to switch the cluster firewall on, or None: while a domain of the
    cluster lacks its IPSet or rule, switching on cuts o2net and every node fences itself."""
    try:
        domains = ocfs2_state.list_domains(cluster_id)
    except Exception:
        return 'Whether an OCFS2 domain needs a firewall rule first could not be read from the database'
    if not domains:
        return None
    mgr = cluster_managers.get(cluster_id)
    for d in domains:
        state, why = firewall_state(mgr, d['name'], [n['ip'] for n in d['nodes']])
        if state != 'ok':
            label = d['display_name'] or d['name']
            return (f"The OCFS2 domain {label} ({d['name']}) needs its firewall rule before the firewall goes on: "
                    f"{why}. Switching it on now would cut o2net and fence every node of the domain.")
    return None


def _ensure_firewall(run, trail, mgr, cluster_name, ips):
    name = ocfs2_eval.ipset_name(cluster_name)
    sets = ocfs2_health.pve_list(mgr, '/cluster/firewall/ipset')
    rules = ocfs2_health.pve_list(mgr, '/cluster/firewall/rules')
    if sets is None or rules is None:
        raise nodejobs.StepFailed('firewall', 'The firewall configuration of the cluster could not be read')
    if any(str(s.get('name') or '').lower() == name for s in sets) or _our_rules(rules, name):
        # a fresh random name: one that is there already is nobody's to change
        raise nodejobs.StepFailed('firewall', f'The IPSet {name} or a rule for it is there already')
    ok, why = _pve_write(mgr, 'POST', '/cluster/firewall/ipset',
                         {'name': name, 'comment': IPSET_COMMENT.format(name=cluster_name)})
    if not ok:
        raise nodejobs.StepFailed('firewall', f'The IPSet {name} could not be created: {why}')
    trail.add(f'IPSet {name} deleted', lambda: _drop_firewall(mgr, cluster_name, 'rollback'))
    for ip in sorted(ips):
        ok, why = _pve_write(mgr, 'POST', f"/cluster/firewall/ipset/{quote(name, safe='')}",
                             {'cidr': ip, 'comment': 'o2net'})
        if not ok:
            raise nodejobs.StepFailed('firewall', f'{ip} could not be added to {name}: {why}')
    ok, why = _pve_write(mgr, 'POST', '/cluster/firewall/rules',
                         {'type': 'in', 'action': 'ACCEPT', 'source': f'+{name}', 'proto': 'tcp',
                          'dport': str(ocfs2_eval.O2NET_PORT), 'enable': 1, 'pos': 0,
                          'comment': RULE_COMMENT.format(name=cluster_name)})
    if not ok:
        raise nodejobs.StepFailed('firewall', f'The rule for TCP {ocfs2_eval.O2NET_PORT} could not be created: {why}')
    state, why = firewall_state(mgr, cluster_name, ips)
    if state != 'ok':
        raise nodejobs.StepFailed('firewall', f'The firewall reads otherwise than written: {why}')
    run.log('firewall', 'ok', f"IPSet {name} with {', '.join(sorted(ips))} and a rule for TCP {ocfs2_eval.O2NET_PORT}")


def _drop_firewall(mgr, cluster_name, step):
    """Delete the rule(s) and the IPSet of a domain, as far as they are there."""
    name = ocfs2_eval.ipset_name(cluster_name)
    # a rule is deleted by its position, which any other edit of the list moves: one rule
    # at a time, read fresh, with the digest of the list it was read from, so Proxmox VE
    # refuses the delete rather than take out whatever rule took our place
    misses = 0
    for _ in range(FW_ROUNDS):
        rules = ocfs2_health.pve_list(mgr, '/cluster/firewall/rules')
        if rules is None:
            raise nodejobs.StepFailed(step, 'The firewall rules of the cluster could not be read')
        ours = _our_rules(rules, name)
        if not ours:
            break
        r = max(ours, key=lambda x: x.get('pos') if type(x.get('pos')) is int else -1)
        pos, digest = r.get('pos'), r.get('digest')
        if type(pos) is not int or pos < 0 or not (isinstance(digest, str) and _DIGEST_RE.fullmatch(digest)):
            raise nodejobs.StepFailed(step, f'Proxmox VE listed the rule for {name} without its position or digest; '
                                            f'it is not deleted blind')
        ok, why = _pve_write(mgr, 'DELETE', f'/cluster/firewall/rules/{pos}', params={'digest': digest})
        if not ok:
            misses += 1
            if misses >= FW_TRIES:
                raise nodejobs.StepFailed(step, f'The rule for {name} could not be deleted: {why}')
    else:
        raise nodejobs.StepFailed(step, f'The rules for {name} did not go after {FW_ROUNDS} deletes')
    sets = ocfs2_health.pve_list(mgr, '/cluster/firewall/ipset')
    if sets is None:
        raise nodejobs.StepFailed(step, 'The IPSets of the cluster could not be read')
    if not any(str(s.get('name') or '').lower() == name for s in sets):
        return
    for cidr in sorted(_ipset_entries(mgr, name) or ()):
        ok, why = _pve_write(mgr, 'DELETE', f"/cluster/firewall/ipset/{quote(name, safe='')}/{quote(cidr, safe='')}")
        if not ok:
            raise nodejobs.StepFailed(step, f'{cidr} could not be taken out of {name}: {why}')
    ok, why = _pve_write(mgr, 'DELETE', f"/cluster/firewall/ipset/{quote(name, safe='')}")
    if not ok:
        raise nodejobs.StepFailed(step, f'The IPSet {name} could not be deleted: {why}')


# ---------------------------------------------------------------------------
# domain create
# ---------------------------------------------------------------------------

def held_packages(depends):
    """What the apt hold and the hook guard: ocfs2-tools and those of its runtime
    dependencies that belong to it. Shared system libraries (libc6, glib) stay out: held,
    no security update of them would reach any domain node for as long as anything is
    mounted, which is always."""
    out = {HOLD_ALWAYS}
    for d in depends or ():
        name = d.get('name') if isinstance(d, dict) else None
        if isinstance(name, str) and ocfs2_state.PACKAGE_RE.fullmatch(name) and d.get('state') == 'installed' \
                and (name.startswith('ocfs2') or name.startswith('libocfs2') or name.startswith('libo2')):
            out.add(name)
    return sorted(out)


def _verified(res, d, gen, o2sha, cfs, numbers, own=None):
    """Why a verify result does not show a domain node in shape, or None. own: the node's
    o2cb number; with it, o2net has to be connected to every other node where the kernel
    tells its peers."""
    if not res.get('ok'):
        return res.get('error') or 'no answer'
    if res['cluster_conf'] != gen:
        return 'cluster.conf differs from the one of the domain'
    if res['o2cb_defaults'] != o2sha:
        return '/etc/default/o2cb differs from the one of the domain'
    if res['o2cb'] != 'active':
        return f"o2cb is {res['o2cb']}"
    if res['configfs'] != cfs:
        return 'the cluster in configfs differs from the domain'
    hb = res.get('heartbeat')
    if not hb:
        return 'the heartbeat cannot be read'
    # the failed bit a removed region left has no region here: it is no failure of this node
    nums = {u: (res.get('hbinfo') or {}).get(u, {}).get('num') for u in set(res.get('hbregions') or {})
            | set(res.get('hbinfo') or {})}
    failed, _stale = ocfs2_eval.failed_bits(hb['failed_regions'], nums.values())
    if failed:
        named = [u[:8] for u, k in sorted(nums.items()) if k in failed]
        return f"heartbeat region {', '.join(named)} failed" if len(named) == len(failed) else \
            f"heartbeat region(s) failed (o2hb number(s) {' '.join(map(str, failed))})"
    regions = ocfs2_files.regions_of(d)
    if len(hb['live_regions']) != len(regions) or len(hb['quorum_regions']) != len(regions):
        return f"{len(hb['live_regions'])} of {len(regions)} heartbeat regions live"
    want = set(numbers)
    if set(hb['livenodes']) != want:
        return f"the heartbeat sees nodes {' '.join(map(str, hb['livenodes'])) or 'none'}"
    for _w, region in regions:
        if set(res['hbregions'].get(region, [])) != want:
            return f"not every node heartbeats on {region}"
    if own is not None and res.get('connected') is not None:
        lacking = sorted(want - {own} - set(res['connected']))
        if lacking:
            return f"o2net is not connected to node(s) {' '.join(map(str, lacking))}"
    # a region on a single path device instead of its map dies with that one path
    for region, dev in sorted((res.get('hbdevs') or {}).items()):
        if not (dev and re.fullmatch(r'dm-[0-9]{1,6}', dev)):
            return f"heartbeat region {region} runs on {dev or 'no device'}, not on a multipath map"
    return None


def _verify_domain(run, shells, nodes, d):
    gen, o2sha, cfs = _expected(d)
    numbers = [n['number'] for n in d['nodes']]
    own = {n['node']: n['number'] for n in d['nodes']}
    end = _mono() + VERIFY_WAIT
    while True:
        res = _on(shells, nodes, ocfs2_steps.verify(d['name']))
        bad = {n: _verified(r, d, gen, o2sha, cfs, numbers, own.get(n)) for n, r in res.items()}
        bad = {n: why for n, why in bad.items() if why}
        if not bad:
            run.log('verify', 'ok', f"Both hashes and configfs agree on {', '.join(sorted(res))}, every node "
                                    f"heartbeats on all {len(ocfs2_files.regions_of(d))} regions")
            return
        if _mono() >= end:
            raise nodejobs.StepFailed('verify', '; '.join(f'{n}: {w}' for n, w in sorted(bad.items())))
        _sleep(VERIFY_EVERY)


def run_domain_create(run, plan):
    from pegaprox.core import ocfs2_regions
    mgr = plan.ctx['mgr']
    p = plan.params
    f = plan.facts
    data, sid, chosen = p['wwid'], p['storeid'], list(f['region_order'])
    nodes = list(p['nodes'])
    name = plan.facts['cluster_name']
    threshold = plan.facts['threshold']
    ips = plan.ctx['ips']
    numbers = plan.facts['numbers']
    rows = [{'node': n, 'number': numbers[n], 'ip': ips[n]} for n in nodes]
    trail = _Trail(run)
    step = 'login'
    shells = {}
    what = f'OCFS2 domain {name} ({p["name"] or "no display name"}) on {", ".join(nodes)}'
    try:
        shells = _open(run, mgr, nodes)
        # before anything changes a node, packages included: a node that gets ocfs2-tools
        # from this job has no o2cb to note and ends a teardown with it disabled
        step = 'unit-states'
        run.check(step)
        res = _on(shells, nodes, ocfs2_steps.units(['units-keep']))
        # first in, so last out: whatever a rollback undid before, the units end as noted.
        # Only where the note is there, or a node with none would get ocfs2.service unmasked
        noted = _good(res)
        if noted:
            trail.add('o2cb.service and ocfs2.service as they were before', _undo_units(
                shells, noted, ['units-restore'], 'unit states'))
        _require(run, step, res, 'o2cb.service and ocfs2.service noted as they are')

        step = 'firewall'
        run.check(step)
        _ensure_firewall(run, trail, mgr, name, [ips[n] for n in nodes])

        need = plan.ctx['need']
        if need:
            step = 'packages'
            run.check(step)
            pk = sorted({x for v in need.values() for x in v})
            for n in sorted(need):
                sim = _on(shells, [n], ocfs2_steps.apt('simulate', need[n]))[n]
                if not sim.get('ok') or sim.get('remove') or [u for u in sim.get('upgrade') or []
                                                             if u['package'] not in need[n]]:
                    raise nodejobs.StepFailed(step, f"{n}: the dry run of apt would remove or upgrade other "
                                                    f"packages, or failed: {sim.get('error') or 'see the node'}")
                res = _on(shells, [n], ocfs2_steps.apt('install', need[n]))
                _require(run, step, res, f"Installed {', '.join(need[n])}")
            run.log(step, 'ok', f"Packages {', '.join(pk)} are installed; they stay if a later step fails")

        step = 'hold'
        run.check(step)
        dep = _on(shells, [nodes[0]], ocfs2_steps.apt('depends', [HOLD_ALWAYS]))[nodes[0]]
        if not dep.get('ok'):
            raise nodejobs.StepFailed(step, f"apt-cache depends of {HOLD_ALWAYS} failed: {dep.get('error')}")
        held = held_packages(dep.get('depends'))
        res = _on(shells, nodes, ocfs2_steps.apt('hold', held))
        trail.add('apt hold released', _undo_apt_hold(shells, _good(res), held))
        _require(run, step, res, f"apt-mark hold {', '.join(held)}")

        step = 'files'
        run.check(step)
        b = plan.ctx['bundle']
        files = ocfs2_files.bundle_files(b)
        files.update(jfence_file())
        files.update(vmlock_file())
        base = ocfs2_files.cluster_conf(name, rows, [])
        files[ocfs2_files.CLUSTER_CONF] = base
        # no region UUID before the mkfs below: format 1 until o2cb gets the real one
        files[ocfs2_files.DOMAIN_CONF] = ocfs2_files.domain_conf(
            name, list(chosen), plan.facts['targets'], ha_maintenance=p['ha_maintenance'],
            conf_sha256=ocfs2_files.sha256(base),
            configfs_sha256=ocfs2_files.sha256(ocfs2_files.configfs_text(name, threshold, rows, [])), held=held)
        # what the removal takes back grows with the second write below; a file the
        # installer never wrote is not its to remove (the package's /etc/default/o2cb)
        written = sorted(files)
        res = _install(run, step, shells, nodes, files=files)
        trail.add('node files removed, originals back', _undo_removal(run, shells, nodes, written))
        _require(run, step, res, f'{len(files)} node files written')

        step = 'units'
        run.check(step)
        acts = ['daemon-reload', 'mask:ocfs2.service', 'sysctl'] + units_up(('enable',))
        res = _on(shells, nodes, ocfs2_steps.units(acts))
        # the kernel values first: a unit that does not stop must not keep panic_on_oops on
        trail.add('panic settings back, units disabled, ocfs2.service unmasked', _undo_units(
            shells, nodes, ['sysctl-restore'] + units_down(('enable',)) + units_after_o2cb()
            + ['unmask:ocfs2.service', 'daemon-reload'], 'units'))
        _require(run, step, res, 'ocfs2.service masked, SAN and gate units enabled')

        uuids = {}
        step = 'mkfs'
        run.check(step)
        _recheck(run, plan, mgr, nodes, data)
        run.check(step)
        _confirm(step, f'OCFS2 mkfs of {data}')
        r = _mkfs_on(shells, nodes[0], ocfs2_steps.mkfs_data(data, name, sid, f['slots'], f['size_bytes']))
        if r.get('formatted') is True:
            trail.formatted.append(data)
        elif r.get('formatted') is None:
            trail.maybe.append(data)
        if not r.get('ok'):
            raise nodejobs.StepFailed(step, f"{nodes[0]}: {r.get('error') or 'mkfs failed'}"
                                      + (f" (found: {', '.join(r.get('hits') or [])})" if r.get('hits') else ''))
        uuids[data] = r['sb']['uuid']
        run.log(step, 'ok', f"{data} formatted as {sid} ({uuids[data]}), {f['slots']} slots, on {nodes[0]}")
        for i, w in enumerate(p['hb'], 1):
            step = f'mkfs_hb{i}'
            run.check(step)
            _recheck(run, plan, mgr, nodes, w)
            # the check above may take minutes: the switch and the lease once more before mkfs
            run.check(step)
            _confirm(step, f'OCFS2 mkfs of heartbeat LUN {w}')
            size = plan.ctx['evidence'][w]['size_bytes']
            r = _mkfs_on(shells, nodes[0], ocfs2_steps.mkfs_heartbeat(w, name, i, size))
            if r.get('formatted') is True:
                trail.formatted.append(w)
            elif r.get('formatted') is None:
                trail.maybe.append(w)
            if not r.get('ok'):
                raise nodejobs.StepFailed(step, f"{nodes[0]}: {r.get('error') or 'mkfs failed'}"
                                          + (f" (found: {', '.join(r.get('hits') or [])})" if r.get('hits') else ''))
            uuids[w] = r['sb']['uuid']
            run.log(step, 'ok', f'{w} formatted as {name}-hb{i} (region {uuids[w]}) on {nodes[0]}')

        step = 'superblock'
        sbs = _on(shells, nodes, ocfs2_steps.superblock(data))
        bad = sorted(n for n, x in sbs.items() if not x.get('ok') or (x.get('fs') or {}).get('uuid') != uuids[data]
                     or x['fs']['cluster'] != name or x['fs']['stack'] != 'o2cb' or not x['fs']['global']
                     or x.get('slots') != f['slots'] or x.get('cluster_size') != DATA_CLUSTER
                     or not isinstance(x.get('fs_size_bytes'), int))
        if bad:
            raise nodejobs.StepFailed(step, f"The new filesystem reads otherwise on {', '.join(bad)}")
        fs_size = sbs[nodes[0]]['fs_size_bytes']
        feats = sbs[nodes[0]].get('features') or ''
        pre = f.get('preallocation', DEFAULT_PREALLOCATION)
        if pre == 'falloc' and 'unwritten' not in feats.split():
            raise nodejobs.StepFailed(step, f'The new filesystem has no unwritten extents (features: {feats or "unknown"}), '
                                            f'which preallocation falloc needs')
        run.log(step, 'ok', f'Every node reads {uuids[data]} of {name} ({_gib(fs_size)})')

        step = 'regions'
        run.check(step)
        order = [uuids[w] for w in chosen]
        conf = ocfs2_files.cluster_conf(name, rows, order)
        res = _on(shells, nodes, ocfs2_steps.region_add(name, chosen, online=False, mode_global=True))
        _require(run, step, res, 'Regions added, heartbeat mode global')
        moved = sorted(n for n, r in res.items() if r['conf_sha256'] != ocfs2_files.sha256(conf)
                       or r['confregions'] != order)
        if moved:
            raise nodejobs.StepFailed(step, f"cluster.conf on {', '.join(moved)} reads otherwise than PegaProx "
                                            f"computed it after o2cb added the regions")

        # not before the regions exist: the unit refuses a region LUN that carries no
        # global heartbeat of this cluster, and an empty one carries none
        step = 'san'
        run.check(step)
        # a start runs nothing where an earlier domain's run is still active: the node runs it
        # again then, while o2cb is down
        res = _on(shells, nodes, ocfs2_steps.units(['san-start']))
        _require_san(run, step, res, 'SAN unit run, every region LUN there')

        step = 'o2cb'
        run.check(step)
        luns = ocfs2_regions.create_entries(plan.ctx['region_plan'], data, uuids, plan.ctx['region_arrays'])
        drow = {'name': name, 'threshold': threshold, 'nodes': rows,
                'regions': [dict(lun, position=i) for i, lun in enumerate(luns, 1)]}
        written.append(ocfs2_files.O2CB_DEFAULTS)
        # every node runs the shipped scripts since the files step: format 2
        res = _install(run, step, shells, nodes,
                       files=ocfs2_files.domain_files(drow, plan.facts['targets'], ha_maintenance=p['ha_maintenance'],
                                                      held=held, fmt=2))
        _require(run, step, res, '/etc/default/o2cb and domain.conf written')
        # MK Dec 2026 - o2cb starts only on the pair the SAN unit checked last (node bundle 13),
        # and domain.conf has just been written anew with the regions: the unit runs again on it
        res = _on(shells, nodes, ocfs2_steps.units(['san-start', 'enable-now:o2cb.service']))
        # every node: one that did not answer may have come online all the same
        trail.add('o2cb stopped and disabled', _undo_units(
            shells, nodes, ['o2cb-stop', 'o2cb-dropin-discard', 'disable:o2cb.service'], 'o2cb'))
        _require_san(run, step, res, 'o2cb enabled and online')

        step = 'verify'
        _verify_domain(run, shells, nodes, drow)

        # the first datastore: its files and mount after o2cb, its storage last
        row = {'storeid': sid, 'wwid': data, 'fs_uuid': uuids[data], 'size_bytes': fs_size,
               'localalloc_mb': f['localalloc_mb'], 'space_reclaim': f.get('space_reclaim', DEFAULT_RECLAIM),
               'write_barrier': f.get('write_barrier', DEFAULT_WRITE_BARRIER)}
        step = 'datastore'
        run.check(step)
        _mount_all(run, trail, shells, nodes, sid, row, name)
        step = 'probe'
        _probe_step(run, shells, nodes, sid, True)
        step = 'reclaim'
        _reclaim_step(run, trail, shells, nodes, {'datastores': []}, row)
        step = 'storage'
        run.check(step)
        _storage_create(run, trail, mgr, sid, nodes, f['snapshot_mode'], pre)

        step = 'retry'
        run.check(step)
        later = ('enable-now', 'restart-on-update')
        res = _on(shells, nodes, ocfs2_steps.units(units_up(later)))
        trail.add('timers and heartbeat watch stopped', _undo_units(shells, _good(res), units_down(later), 'retry'))
        _require(run, step, res, 'Retry and trim timers enabled, heartbeat watch started')

        step = 'database'
        run.check(step)
        rp = plan.ctx['region_plan']
        store = {'storeid': sid, 'wwid': data, 'fs_uuid': uuids[data], 'slots': f['slots'],
                 'cluster_size': DATA_CLUSTER, 'size_bytes': fs_size, 'localalloc_mb': f['localalloc_mb'],
                 'snapshot_mode': f['snapshot_mode'], 'preallocation': pre,
                 'guest_trim': bool(f.get('guest_trim', ocfs2_eval.GUEST_TRIM_DEFAULT)),
                 'space_reclaim': row['space_reclaim'], 'fs_features': feats, 'write_barrier': row['write_barrier']}
        a = plan.ctx['region_arrays'].get(data) or {}
        if a.get('key'):
            store.update(array_key=a['key'], array_source='admin' if p.get('array') else 'probe')
        from pegaprox.core import ocfs2_kq
        # the generation comes out of the rows: the regions in the order the regions step
        # added them, which is the cluster.conf the nodes hold since
        ocfs2_state.insert_domain(run.cluster_id, name, threshold=threshold, nodes=rows, luns=luns, datastore=store,
                                  display_name=p['name'], aio_autofix=p['aio_autofix'],
                                  ha_maintenance=p['ha_maintenance'], targets=plan.facts['targets'], held=held,
                                  created_by=run.user, region_target=p.get('region_target') or
                                  ocfs2_state.REGION_TARGET_DEFAULT, primary_array=p.get('primary_array') or '',
                                  placement_ack=rp['ack_key'] if p.get('placement_ack') and rp['ack_key'] else '',
                                  dead_time=f['dead_time']['mode'],
                                  dead_time_basis=ocfs2_eval.dead_time_basis(f['dead_time']),
                                  plan_nodes=f['plan_nodes'], kernel_pin_guard=f.get('kernel_pin_guard', True),
                                  labels={w: f'{name}-hb{i}' for i, w in enumerate(p['hb'], 1)},
                                  **ocfs2_kq.create_choice(f))
        run.log(step, 'ok', f'Domain {name} kept with the datastore {sid}')
        _audit(run, 'ocfs2.domain.create', f"{what} created: threshold {threshold} ({f['dead_time']['mode']} dead "
                                           f"time), datastore {sid} on {data} with {f['slots']} slots, regions on "
                                           f"{', '.join(chosen)}")
        run.finish('done')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        _end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.domain.create', what)
    except Exception as e:
        log.error(f"[OCFS2] domain create {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        _end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.domain.create', what)
    finally:
        nodejobs.close_all(shells)


def _undo_apt_hold(shells, nodes, held, action='unhold'):
    def fn():
        res = _on(shells, nodes, ocfs2_steps.apt(action, held))
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', f'apt {action}: ' + '; '.join(bad))
    return fn


# ---------------------------------------------------------------------------
# domain delete
# ---------------------------------------------------------------------------

def _domain_reinstall(run, shells, nodes, d, b):
    """Put a domain's files, units and o2cb back on `nodes`, from the database."""
    def fn():
        files = ocfs2_files.bundle_files(b)
        files.update(jfence_file())
        files.update(vmlock_file())
        files.update(ocfs2_files.domain_files(d, d.get('targets') or [], ha_maintenance=d.get('ha_maintenance', True),
                                              held=d.get('held') or []))
        res = _install(run, 'rollback', shells, nodes, files=files)
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        # the files above bring the drop-in back; a copy an older stop held aside goes
        acts = ['o2cb-dropin-discard', 'daemon-reload', 'mask:ocfs2.service', 'sysctl'] + units_up(('enable',)) \
            + ['san-start', 'enable-now:o2cb.service'] + units_up(('enable-now', 'restart-on-update'))
        res = _on(shells, _good(res), ocfs2_steps.units(acts))
        _san_said(run, 'rollback', res)
        bad += [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', 'domain back on the nodes: ' + '; '.join(bad))
    return fn


def _unit_states_back(run, shells, nodes):
    """units-restore on every node of a teardown whose domain is gone. Returns what is left
    to do by hand, '' when nothing is: a node that fails, or a job that may not write any
    more, is logged and named, never raised for."""
    step = 'unit-states'
    try:
        run.check(step)
    except nodejobs.StepFailed as e:
        return _units_by_hand(run, {e.message: sorted(nodes)})
    res = _on(shells, nodes, ocfs2_steps.units(['units-restore']))
    back, none, bad = [], [], {}
    for n, r in sorted(res.items()):
        if not r.get('ok'):
            bad.setdefault(r.get('error') or 'no answer', []).append(n)
            continue
        said = (r.get('actions') or [{}])[0].get('detail') or ''
        if said == 'nothing kept':
            none.append(n)
        else:
            back.append(f'{n}: {said}')
    if back:
        run.log(step, 'ok', f"o2cb.service and ocfs2.service set back as noted before the domain - {'; '.join(back)}")
    if none:
        run.log(step, 'ok', f"Nothing noted on {', '.join(none)} (a domain from an earlier PegaProx, or a node "
                            f"cleaned already): ocfs2.service unmasked, o2cb.service left disabled")
    return _units_by_hand(run, bad) if bad else ''


def _units_by_hand(run, bad):
    """What a teardown leaves to the admin for nodes whose unit states did not go back; `bad`
    is {why: [nodes]}. One sentence per kind of trouble, what to do first in each, so a long
    list of nodes cannot cut it off."""
    kept = ocfs2_steps.UNITS_KEPT
    kinds = {}
    for why, ns in sorted(bad.items(), key=lambda x: x[1]):
        if 'nothing kept' in why:
            kind = 'bare'
        elif 'not as this step writes it' in why or 'not a plain file' in why:
            kind = 'unread'
        else:
            kind = 'noted'
        kinds.setdefault(kind, []).append(f"{', '.join(ns)} ({why})")
    said = []
    if 'noted' in kinds:
        said.append(f"Set o2cb.service and ocfs2.service back by hand as {kept} notes them, then delete that "
                    f"file (o2cb.service enabled where it says o2cb.service=enabled, else disabled; ocfs2.service "
                    f"masked where it says ocfs2.service=masked, else unmasked; with no such file, only unmask "
                    f"ocfs2.service), on {'; '.join(kinds['noted'])}.")
    if 'unread' in kinds:
        said.append(f"Check {kept} by hand, it is not as PegaProx writes it and nothing was set from it: set "
                    f"o2cb.service and ocfs2.service as they were before the domain, then delete it, on "
                    f"{'; '.join(kinds['unread'])}.")
    if 'bare' in kinds:
        said.append(f"Only unmask ocfs2.service by hand (no note was taken before the domain), on "
                    f"{'; '.join(kinds['bare'])}.")
    left = ' '.join(said)
    run.log('unit-states', 'failed', left)
    return left


def run_domain_delete(run, plan):
    mgr = plan.ctx['mgr']
    d = plan.ctx['domain']
    nodes = plan.ctx['nodes']
    trail = _Trail(run)
    step = 'login'
    shells = {}
    what = f"OCFS2 domain {d['name']} ({d['display_name'] or 'no display name'})"
    hb = ', '.join(lun['wwid'] for lun in d['luns'] if lun['role'] == 'heartbeat')
    try:
        shells = _open(run, mgr, nodes)
        step = 'timers'
        run.check(step)
        res = _on(shells, nodes, ocfs2_steps.units(units_down()))
        # every node: one whose later action failed, or that gave no answer, may have its
        # timer stopped already, and enabling what is enabled changes nothing
        trail.add('timers and units enabled again', _undo_units(shells, nodes, units_up(), 'units'))
        _require(run, step, res, 'Timers and heartbeat watch stopped, gate and SAN units disabled')

        step = 'o2cb'
        run.check(step)
        _confirm(step, f"o2cb stop of the OCFS2 domain {d['name']}")
        res = _on(shells, nodes, ocfs2_steps.units(['o2cb-stop', 'disable:o2cb.service'] + units_after_o2cb()))
        trail.add('o2cb online again', _undo_units(
            shells, _good(res) + [n for n, r in res.items() if not r.get('ok') and any(
                a['action'] == 'o2cb-stop' and a['result'] == 'done' for a in r.get('actions') or [])],
            ['o2cb-dropin-restore', 'san-start', 'enable-now:o2cb.service'], 'o2cb', run=run))
        _require(run, step, res, 'o2cb stopped and disabled, gate and SAN units stopped')

        step = 'files'
        run.check(step)
        b = plan.ctx['bundle']
        paths = sorted(set(ocfs2_files.bundle_files(b)) | set(ocfs2_files.NODE_FILES))
        # released, not removed: a node an earlier teardown cleaned has the package's
        # /etc/default/o2cb back, which is no file of ours to stop at. With no datastore
        # left, a copy of /etc/fstab an older PegaProx never took away goes as well
        res = _install(run, step, shells, nodes, releases=paths, fstab_orig=True)
        # the o2cb stop's undo starts o2cb with the drop-in in /etc; with the files gone, the
        # whole domain has to come back instead
        trail.undo = [u for u in trail.undo if u[0] != 'o2cb online again']
        trail.add('domain written back to the nodes', _domain_reinstall(run, shells, nodes, d, b))
        _require(run, step, res, 'PegaProx files removed, kept originals back')
        foreign = sorted({e['key'] for r in res.values() for e in r.get('entries') or () if e['result'] == 'foreign'})
        if foreign:
            run.log(step, 'ok', f"Not written by PegaProx, left as they are: {', '.join(foreign)}")
        _fstab_orig_left(run, step, res)
        res = _on(shells, nodes, ocfs2_steps.units(['o2cb-dropin-discard', 'unmask:ocfs2.service', 'daemon-reload',
                                                     'sysctl-restore']))
        _require(run, step, res, 'ocfs2.service unmasked, systemd reloaded, panic settings back')
        # what the node scripts kept and the HA maintenance their gate asked for: neither is
        # worth writing the whole domain back, so what fails there is left to the admin
        res = _on(shells, nodes, ocfs2_steps.units(['state-discard', 'ha-maint-release']))
        bad = sorted(n for n, r in res.items() if not r.get('ok'))
        state_left = ''
        if bad:
            state_left = (f"Remove the state of the node scripts and lift the HA maintenance their gate set on "
                          f"{', '.join(bad)} by hand ({res[bad[0]].get('error')}).")
            run.log(step, 'failed', state_left)
        else:
            run.log(step, 'ok', 'State of the node scripts removed, HA maintenance their gate set lifted')

        step = 'hold'
        run.check(step)
        held = sorted(set(d.get('held') or []) | {HOLD_ALWAYS})
        res = _on(shells, nodes, ocfs2_steps.apt('unhold', held))
        # the domain that comes back on a failure comes back held
        trail.add('apt hold back', _undo_apt_hold(shells, nodes, held, 'hold'))
        _require(run, step, res, f"apt hold of {', '.join(held)} released")
        trail.undo = []          # past here the nodes are clean: nothing to take back
        # a job that ends before the row is gone leaves the domain listed with its nodes
        # clean; every step above passes on such a node, so a second teardown finishes it
        trail.settled = 'the nodes are clean; a domain still listed goes with another teardown'

        # the nodes are clean from here on: a firewall that does not answer leaves its rule
        # behind (it only lets o2net in) rather than a domain whose nodes are gone
        step = 'firewall'
        run.check(step)
        fw_left = ''
        try:
            _drop_firewall(mgr, d['name'], step)
            run.log(step, 'ok', f"Rule and IPSet {ocfs2_eval.ipset_name(d['name'])} deleted")
        except nodejobs.StepFailed as e:
            fw_left = f"The rule and IPSet {ocfs2_eval.ipset_name(d['name'])} stay: {e.message}. Delete them by hand."
            run.log(step, 'failed', fw_left)

        step = 'database'
        run.check(step)
        if not ocfs2_state.delete_domain(d['name'], run.cluster_id):
            raise nodejobs.StepFailed(step, 'The domain was gone from the database already')
        run.log(step, 'ok', f"Domain {d['name']} forgotten; the heartbeat LUNs {hb} keep their filesystem")
        trail.settled = (f'the domain is gone; o2cb.service and ocfs2.service may still be as the teardown left '
                         f'them, {ocfs2_steps.UNITS_KEPT} on a node notes how they were')

        # last, so that a teardown that has to run again still finds the note: a second one
        # unmasks ocfs2.service in its files step like the first and needs the note to mask
        # it again. With the domain gone, what cannot be set back is left to the admin
        step = 'unit-states'
        units_left = _unit_states_back(run, shells, nodes)
        left = ' '.join(x for x in (state_left, fw_left, units_left) if x)
        _audit(run, 'ocfs2.domain.delete', f"{what} removed; the heartbeat LUNs {hb} keep their filesystem"
               + (f'. {left}' if left else ''))
        run.finish('partial' if left else 'done', left)
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        _end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.domain.delete', what)
    except Exception as e:
        log.error(f"[OCFS2] domain delete {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        _end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.domain.delete', what)
    finally:
        nodejobs.close_all(shells)


# ---------------------------------------------------------------------------
# datastores
# ---------------------------------------------------------------------------

def _domain_conf_files(d, targets, fmt=ocfs2_files.CONF_FORMAT):
    return {ocfs2_files.DOMAIN_CONF: ocfs2_files.domain_files(
        d, targets, ha_maintenance=d.get('ha_maintenance', True), held=d.get('held') or [],
        fmt=fmt)[ocfs2_files.DOMAIN_CONF]}


def scripts_refusals(p, probes, nodes, what):
    """Refusals for a change that needs exactly the node scripts this PegaProx ships on each of
    `nodes`: scripts_outdated where a node runs others or none, node_unreadable where its probe
    did not tell. A node with another bundle may lack what the change relies on, whatever
    number it carries. what: the change, for the text."""
    b = p.ctx.get('bundle')
    ship = (b['version'], b['sha256']) if b else None
    for n in nodes:
        cur = ocfs2_eval.scripts_current(probes.get(n), ship)
        if cur is None:
            p.add(_item('node_unreadable', 'refusal', f'Which node scripts {n} runs cannot be told, and {what} needs '
                                                      f'the ones this PegaProx ships.', n))
        elif not cur:
            p.add(_item('scripts_outdated', 'refusal', f'{n} runs other node scripts than this PegaProx ships, and '
                                                       f'{what} needs them: run "Update node scripts" first.', n))


def conf_format(stamps, shipped):
    """The FORMAT a domain.conf or <storeid>.conf of a domain may be written in: 2 only while
    every node runs exactly the shipped node scripts, which read it; older ones refuse it at
    boot. stamps: one per domain node, as ocfs2_eval.stamp_current takes them."""
    stamps = list(stamps)
    return 2 if stamps and all(ocfs2_eval.stamp_current(st, shipped) for st in stamps) else 1


def jfence_file():
    """{JFENCE_CONF: text} with the journal fence switch as it is now, for every write of the
    node scripts: a node that lacks the file fences, so off has to be written. Raises
    Ocfs2StateError when the switch cannot be read."""
    return {ocfs2_files.JFENCE_CONF: ocfs2_files.jfence_conf(ocfs2_state.journal_fence_on())}


def vmlock_file():
    """{VMLOCK_CONF: text} with the VM start guard switch as it is now, written with jfence_file()
    and for the same reason: a node without the file guards. Raises Ocfs2StateError when the
    switch cannot be read."""
    return {ocfs2_files.VMLOCK_CONF: ocfs2_files.vmlock_conf(ocfs2_state.vm_start_guard_on())}


def units_up(modes=None):
    """Unit actions that bring the units of ocfs2_files.NODE_UNITS (those of `modes`, all by
    default) up as their mode says."""
    acts = []
    for unit, mode in ocfs2_files.NODE_UNITS:
        if modes is None or mode in modes:
            acts.append(f"{'enable' if mode == 'enable' else 'enable-now'}:{unit}")
    return acts


def units_down(modes=None):
    """Unit actions that take them down again, last first: the timers stop before the units
    they would start."""
    acts = []
    for unit, mode in reversed(ocfs2_files.NODE_UNITS):
        if modes is None or mode in modes:
            acts += [f'disable:{unit}'] if mode == 'enable' else [f'stop:{unit}', f'disable:{unit}']
    return acts


def units_after_o2cb():
    """The units of mode 'enable' stopped, the gate first, once o2cb is down: the SAN unit and
    the gate are oneshots that stay active after their run, and units_down() only disables
    them. systemd keeps a unit it holds active loaded once its file is gone, until the node
    reboots (MK Dec 2026). Neither has a stop command; the node refuses the stop of the SAN
    unit while o2cb runs, which requires it."""
    return [f'stop:{unit}' for unit, mode in reversed(ocfs2_files.NODE_UNITS) if mode == 'enable']


def units_refresh():
    """After the node scripts were replaced: every unit enabled as its mode says, and the ones
    that run a script all the time restarted, or they keep running the old one."""
    acts = []
    for unit, mode in ocfs2_files.NODE_UNITS:
        if mode == 'restart-on-update':
            acts += [f'enable:{unit}', f'restart:{unit}']
        else:
            acts.append(f'{mode}:{unit}')
    return acts


def _targets_step(run, trail, shells, nodes, d, targets):
    if sorted(targets) == sorted(d.get('targets') or []):
        return
    run.check('targets')
    res = _install(run, 'targets', shells, nodes, files=_domain_conf_files(d, targets))
    trail.add('domain.conf back to its targets', _undo_install(
        run, shells, nodes, 'domain.conf', files=_domain_conf_files(d, d.get('targets') or [])))
    _require(run, 'targets', res, f"domain.conf logs in {len(targets)} iSCSI target portal(s)")


def _storage_create(run, trail, mgr, sid, nodes, mode, preallocation=DEFAULT_PREALLOCATION):
    # qcow2: both snapshot modes need it; a raw file on a directory takes none
    body = {'storage': sid, 'type': 'dir', 'path': ocfs2_files.mountpoint(sid), 'content': 'images',
            'is_mountpoint': 'yes', 'shared': 1, 'preallocation': preallocation, 'format': 'qcow2',
            'nodes': ','.join(sorted(nodes))}
    if mode == 'volume-chain':
        body['snapshot-as-volume-chain'] = 1
    ok, why = _pve_write(mgr, 'POST', '/storage', body)
    if not ok:
        raise nodejobs.StepFailed('storage', f'Proxmox VE did not create the storage {sid}: {why}')
    trail.add(f'storage {sid} deleted', lambda: _storage_drop(mgr, sid, 'rollback'))
    _storage_check(mgr, sid, nodes, mode, preallocation)
    run.log('storage', 'ok', f'Directory storage {sid} on {ocfs2_files.mountpoint(sid)}, shared, {mode} snapshots, '
                             f'preallocation {preallocation}')


def _storage_check(mgr, sid, nodes, mode, preallocation=None):
    st, e = ocfs2_health.pve_read(mgr, f"/storage/{quote(sid, safe='')}")
    if st != 200 or not isinstance(e, dict):
        raise nodejobs.StepFailed('storage', f'The storage {sid} could not be read back')
    bad = []
    if e.get('type') != 'dir' or ocfs2_eval._norm(e.get('path')) != ocfs2_files.mountpoint(sid):
        bad.append('type or path')
    if str(e.get('shared', 0)) not in ('1', 'True', 'true'):
        bad.append('shared')
    ism = str(e.get('is_mountpoint') or '').lower()
    if ism not in ocfs2_eval.TRUE and ocfs2_eval._norm(e.get('is_mountpoint')) != ocfs2_files.mountpoint(sid):
        bad.append('is_mountpoint')
    if ocfs2_eval.snapshot_mode(e) != mode:
        bad.append('snapshot mode')
    # PVE leaves the key out for its default, which is metadata for qcow2 on a directory
    if preallocation is not None and (str(e.get('preallocation') or '').strip() or 'metadata') != preallocation:
        bad.append('preallocation')
    if bad:
        raise nodejobs.StepFailed('storage', f"The storage {sid} reads back otherwise ({', '.join(bad)})")


def _storage_drop(mgr, sid, step):
    ok, why = _pve_write(mgr, 'DELETE', f"/storage/{quote(sid, safe='')}")
    if not ok:
        raise nodejobs.StepFailed(step, f'The storage {sid} could not be deleted: {why}')


def _storage_prealloc(mgr, sid, mode, step, unset=False):
    """Set the preallocation of a storage; unset puts PVE's own default back by deleting the key."""
    ok, why = _pve_write(mgr, 'PUT', f"/storage/{quote(sid, safe='')}",
                         {'delete': 'preallocation'} if unset else {'preallocation': mode})
    if not ok:
        raise nodejobs.StepFailed(step, f'The preallocation of the storage {sid} could not be set: {why}')


def _reclaim_step(run, trail, shells, nodes, d, row):
    """The reclaim file of the domain with `row` among its datastores, written on every node
    when that changes which datastores get no daily trim. A failure later writes the old text back."""
    before = ocfs2_files.reclaim_conf(d['datastores'])
    after = ocfs2_files.reclaim_conf([s for s in d['datastores'] if s['storeid'] != row['storeid']] + [row])
    if before == after:
        return
    run.check('reclaim')
    res = _install(run, 'reclaim', shells, nodes, files={ocfs2_files.RECLAIM_CONF: after})
    trail.add('reclaim file back as it was', _undo_install(run, shells, nodes, 'reclaim file',
                                                          files={ocfs2_files.RECLAIM_CONF: before}))
    _require(run, 'reclaim', res, f"{ocfs2_files.RECLAIM_CONF} written: {row['storeid']} gets no daily trim")


def _new_targets(plan, d):
    """The targets the domain row gets with a new datastore, None when they stay."""
    return plan.ctx['targets'] if plan.ctx['targets'] != sorted(d.get('targets') or []) else None


def _wrote(res, key, results):
    """Whether an installer answer may have changed `key`: it says so, or it broke off
    before it said anything of it."""
    said = {e['key']: e['result'] for e in res.get('entries') or ()}
    if key in said:
        return said[key] in results
    return not res.get('ok')


def _mount_all(run, trail, shells, nodes, sid, row, cluster, live=(), live_line=True):
    """conf, fstab, unit and mount on every node; {node: the answer of its mount step}. The
    undo takes back what this job made and nothing else: a node in `live` had the datastore
    mounted before (an import of one in use, a node added with it mounted) and keeps all of
    it, elsewhere an entry the installer left unchanged stays, and the unit goes off only
    where the job wrote the conf. live_line False: a node in `live` gets no fstab line here,
    an import writes it there once the datastore is kept (_live_lines)."""
    conf, line = ocfs2_files.datastore_files(cluster, row)
    path = ocfs2_files.datastore_conf_path(sid)
    unit = ocfs2_files.mount_unit(sid)
    made = {'conf': [], 'fstab': [], 'unit': [], 'mount': []}
    # a rollback runs them last first: the unit goes off before the unmount, or the retry
    # timer may mount the datastore again in between
    trail.add(f'{sid}.conf and fstab entry removed where this job wrote them',
              _undo_datastore_files(run, shells, made, sid, path))
    trail.add(f'{sid} unmounted where this job mounted it', _undo_unmount(shells, made['mount'], sid))
    trail.add(f'{unit} disabled where this job set it up', _undo_units(
        shells, made['unit'], [f'disable:{unit}', 'daemon-reload'], 'unit'))
    held = [] if live_line else [n for n in nodes if n in live]
    res = _install(run, 'files', shells, [n for n in nodes if n not in held], files=conf, fstab_set={sid: line})
    if held:
        res.update(_install(run, 'files', shells, held, files=conf))
    for n, r in sorted(res.items()):
        if n in live:
            continue
        if _wrote(r, path, ('written',)):
            made['conf'].append(n)
            made['unit'].append(n)
        if _wrote(r, f'fstab {sid}', ('set',)):
            made['fstab'].append(n)
    _require(run, 'files', res, f'{path} and fstab entry written')
    res = _on(shells, nodes, ocfs2_steps.units(['daemon-reload', f'enable:{unit}']))
    _require(run, 'mount', res, f'{unit} enabled')
    res = _on(shells, nodes, ocfs2_steps.mount(sid))
    # a mount that gave no clear answer may have happened all the same; an unmount of
    # nothing answers 'already'
    made['mount'].extend(n for n, r in sorted(res.items()) if n not in live and not r.get('already'))
    _require(run, 'mount', res, f'{sid} mounted')
    return res


def _live_lines(run, shells, nodes, sid, row, cluster):
    """The fstab line of an imported datastore on the nodes that had it mounted, once it is
    kept. '' when each took it, else what is left; never raises, the datastore is kept."""
    if not nodes:
        return ''
    try:
        line = ocfs2_files.datastore_files(cluster, row)[1]
        res = _install(run, 'fstab', shells, nodes, fstab_set={sid: line})
        bad = [f"{n} ({r.get('error') or 'failed'})" for n, r in sorted(res.items()) if not r.get('ok')]
    except Exception as e:
        log.error(f"[OCFS2] job {run.id}: the fstab lines of {sid} broke off: {type(e).__name__}: {e}", exc_info=True)
        bad = [f"{', '.join(nodes)} ({type(e).__name__} - see the PegaProx log)"]
    if not bad:
        run.log('fstab', 'ok', f"fstab line of {sid} on {', '.join(nodes)}, which had it mounted")
        return ''
    text = (f"the fstab line of {sid} may still be the one from before on {', '.join(bad)}; Update node scripts "
            f"writes it as the datastore has it")
    run.log('fstab', 'failed', text)
    return text


def _fstab_orig_left(run, step, res):
    """One line in the job log for the nodes where an fstab removal left no PegaProx entry
    and still kept FSTAB_ORIG, because other lines of /etc/fstab changed since the copy was
    taken. No failure: the file is the admin's to compare."""
    left = sorted({n for n, r in res.items() for e in r.get('entries') or () if e.get('fstab_orig') == 'differs'})
    if left:
        run.log(step, 'warning', f"{ocfs2_files.FSTAB_ORIG} stays on {', '.join(left)}: no PegaProx entry is left in "
                                 f"/etc/fstab, but other lines of it changed since PegaProx took the copy, so it is "
                                 f"yours to compare and delete.")


def _undo_datastore_files(run, shells, made, sid, path):
    def fn():
        bad = []
        groups = {}
        for n in sorted(set(made['conf']) | set(made['fstab'])):
            groups.setdefault((n in made['conf'], n in made['fstab']), []).append(n)
        every = {}
        for (conf, fstab), group in sorted(groups.items()):
            res = _install(run, 'rollback', shells, group, removals=[path] if conf else (),
                           fstab_remove=[sid] if fstab else ())
            bad += [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
            every.update(res)
        _fstab_orig_left(run, 'rollback', every)
        if bad:
            raise nodejobs.StepFailed('rollback', 'datastore files: ' + '; '.join(bad))
    return fn


def _undo_unmount(shells, nodes, sid):
    def fn():
        res = _on(shells, nodes, ocfs2_steps.unmount(sid))
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', 'unmount: ' + '; '.join(bad))
    return fn


def _probe_step(run, shells, nodes, sid, io_uring):
    res = _on(shells, nodes, ocfs2_steps.probe(sid, io_uring=io_uring))
    _require(run, 'probe', res, 'O_DIRECT write and read')
    if io_uring:
        eio = sorted(n for n, r in res.items() if r.get('io_uring') == 'eio')
        other = sorted(f"{n} {r.get('io_uring')}" for n, r in res.items() if r.get('io_uring') not in ('ok', 'eio'))
        if eio:
            run.log('probe', 'warning', f"io_uring fails with EIO on {', '.join(eio)}: disks there need aio=native, "
                                        f"PegaProx sets it on the disks it makes and lists the others")
        if other:
            run.log('probe', 'warning', f"The io_uring probe did not tell: {', '.join(other)}")


def run_datastore_create(run, plan):
    mgr = plan.ctx['mgr']
    d = plan.ctx['domain']
    nodes = plan.ctx['nodes']
    f = plan.facts
    sid, wwid, slots, mode = f['storeid'], f['wwid'], f['slots'], f['snapshot_mode']
    trail = _Trail(run)
    step = 'login'
    shells = {}
    what = f"OCFS2 datastore {sid} on {wwid} in domain {d['name']}"
    try:
        shells = _open(run, mgr, nodes)
        step = 'targets'
        run.check(step)
        _targets_step(run, trail, shells, nodes, d, plan.ctx['targets'])

        step = 'mkfs'
        run.check(step)
        _recheck(run, plan, mgr, nodes, wwid)
        # the check above may take minutes: the switch and the lease once more before mkfs
        run.check(step)
        _confirm(step, f'OCFS2 mkfs of {wwid}')
        r = _mkfs_on(shells, nodes[0], ocfs2_steps.mkfs_data(wwid, d['name'], sid, slots, f['size_bytes']))
        if r.get('formatted') is True:
            trail.formatted.append(wwid)
        elif r.get('formatted') is None:
            trail.maybe.append(wwid)
        if not r.get('ok'):
            raise nodejobs.StepFailed(step, f"{nodes[0]}: {r.get('error') or 'mkfs failed'}"
                                      + (f" (found: {', '.join(r.get('hits') or [])})" if r.get('hits') else ''))
        uuid = r['sb']['uuid']
        run.log(step, 'ok', f'{wwid} formatted as {sid} ({uuid}), {slots} slots, on {nodes[0]}')

        step = 'superblock'
        sbs = _on(shells, nodes, ocfs2_steps.superblock(wwid))
        bad = sorted(n for n, x in sbs.items() if not x.get('ok') or (x.get('fs') or {}).get('uuid') != uuid
                     or x['fs']['cluster'] != d['name'] or x['fs']['stack'] != 'o2cb' or not x['fs']['global']
                     or x.get('slots') != slots or x.get('cluster_size') != DATA_CLUSTER
                     or not isinstance(x.get('fs_size_bytes'), int))
        if bad:
            raise nodejobs.StepFailed(step, f"The new filesystem reads otherwise on {', '.join(bad)}")
        fs_size = sbs[nodes[0]]['fs_size_bytes']
        feats = sbs[nodes[0]].get('features') or ''
        pre = f.get('preallocation', DEFAULT_PREALLOCATION)
        # falloc reserves through unwritten extents: without them every disk create fails
        if pre == 'falloc' and 'unwritten' not in feats.split():
            raise nodejobs.StepFailed(step, f'The new filesystem has no unwritten extents (features: {feats or "unknown"}), '
                                            f'which preallocation falloc needs')
        run.log(step, 'ok', f'Every node reads {uuid} of {d["name"]} ({_gib(fs_size)})')

        row = {'storeid': sid, 'wwid': wwid, 'fs_uuid': uuid, 'size_bytes': fs_size,
               'localalloc_mb': f['localalloc_mb'], 'space_reclaim': f.get('space_reclaim', DEFAULT_RECLAIM),
               'write_barrier': f.get('write_barrier', DEFAULT_WRITE_BARRIER)}
        step = 'files'
        run.check(step)
        _mount_all(run, trail, shells, nodes, sid, row, d['name'])

        step = 'probe'
        _probe_step(run, shells, nodes, sid, True)

        step = 'reclaim'
        _reclaim_step(run, trail, shells, nodes, d, row)

        step = 'storage'
        run.check(step)
        _storage_create(run, trail, mgr, sid, nodes, mode, pre)

        step = 'database'
        run.check(step)
        ocfs2_state.insert_datastore(d['name'], storeid=sid, wwid=wwid, fs_uuid=uuid, slots=slots,
                                     cluster_size=DATA_CLUSTER, size_bytes=fs_size, localalloc_mb=f['localalloc_mb'],
                                     snapshot_mode=mode, preallocation=pre,
                                     guest_trim=bool(f.get('guest_trim', ocfs2_eval.GUEST_TRIM_DEFAULT)),
                                     space_reclaim=row['space_reclaim'], fs_features=feats,
                                     write_barrier=row['write_barrier'], created_by=run.user,
                                     targets=_new_targets(plan, d))
        run.log(step, 'ok', f'Datastore {sid} kept')
        # MK Dec 2026 - from here the datastore is complete and in the database: nothing of it is
        # taken back, a region change that fails ends the job partial
        _kept(trail, sid)
        _raise_plan_nodes(run, d, f.get('plan_nodes'))
        failed = _store_regions_run(run, plan, shells, d)
        _audit(run, 'ocfs2.datastore.create', f'{what} created ({slots} slots, {mode} snapshots, '
                                              f'localalloc {f["localalloc_mb"]} MB, preallocation {pre})'
               + (f'; {failed}' if failed else ''))
        run.finish('partial' if failed else 'done', f'Datastore {sid} created; {failed}' if failed else '')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        _end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.datastore.create', what)
    except Exception as e:
        log.error(f"[OCFS2] datastore create {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        _end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.create', what)
    finally:
        nodejobs.close_all(shells)


def run_datastore_import(run, plan):
    mgr = plan.ctx['mgr']
    d = plan.ctx['domain']
    nodes = plan.ctx['nodes']
    f = plan.facts
    sid, wwid, mode, sb = f['storeid'], f['wwid'], f['snapshot_mode'], plan.ctx['sb']
    trail = _Trail(run)
    step = 'login'
    shells = {}
    what = f"OCFS2 datastore {sid} on {wwid} in domain {d['name']}"
    try:
        shells = _open(run, mgr, nodes)
        step = 'superblock'
        run.check(step)
        sbs = _on(shells, nodes, ocfs2_steps.superblock(wwid))
        moved = sorted(n for n, x in sbs.items() if _sb_print(x) != plan.basis['superblocks'].get(n))
        if moved:
            raise nodejobs.StepFailed(step, f"The OCFS2 on {wwid} reads otherwise than in the plan on "
                                            f"{', '.join(moved)}: make a new plan")
        run.log(step, 'ok', f"Every node reads {sb['uuid']} as in the plan")

        step = 'targets'
        _targets_step(run, trail, shells, nodes, d, plan.ctx['targets'])

        pre = f.get('preallocation') or DEFAULT_PREALLOCATION
        row = {'storeid': sid, 'wwid': wwid, 'fs_uuid': sb['uuid'], 'size_bytes': sb['fs_size_bytes'],
               'localalloc_mb': f['localalloc_mb'], 'space_reclaim': f.get('space_reclaim', DEFAULT_RECLAIM),
               'write_barrier': f.get('write_barrier', DEFAULT_WRITE_BARRIER)}
        # where it is in use, a failure later leaves the datastore as it found it: such a node
        # gets its fstab line only once the datastore is kept
        live = sorted((set(plan.ctx['live']) | {m for x in sbs.values() for m in x.get('mounted_on') or ()})
                      & set(nodes))
        step = 'files'
        run.check(step)
        mounts = _mount_all(run, trail, shells, nodes, sid, row, d['name'], live=set(live), live_line=False)
        # MK Dec 2026 - the plan took the barriers over from the mounts: one switched on since
        # would lose them at its next mount with a line without
        on = [n for n in live if (mounts.get(n) or {}).get('barrier')] if not row['write_barrier'] else []
        if on:
            raise nodejobs.StepFailed('mount', f"{sid} runs with write barriers on {', '.join(on)} now, the plan found "
                                               f"no mount with them: make a new plan")

        step = 'probe'
        _probe_step(run, shells, nodes, sid, False)

        step = 'reclaim'
        _reclaim_step(run, trail, shells, nodes, d, row)

        step = 'storage'
        run.check(step)
        if plan.ctx['adopted'] is not None:
            had = plan.ctx.get('adopted_preallocation') or 'metadata'
            _storage_check(mgr, sid, nodes, mode, had)
            run.log(step, 'ok', f'The storage {sid} is taken over as it is')
            if pre != had:
                step = 'preallocation'
                run.check(step)
                _storage_prealloc(mgr, sid, pre, step)
                unset = not plan.ctx.get('adopted_preallocation_set')
                trail.add(f'preallocation of {sid} back to {had}',
                          lambda: _storage_prealloc(mgr, sid, had, 'rollback', unset=unset))
                _storage_check(mgr, sid, nodes, mode, pre)
                run.log(step, 'ok', f'The storage {sid} preallocates {pre} for new disks, {had} before')
        else:
            _storage_create(run, trail, mgr, sid, nodes, mode, pre)

        step = 'database'
        run.check(step)
        ocfs2_state.insert_datastore(d['name'], storeid=sid, wwid=wwid, fs_uuid=sb['uuid'], slots=sb['slots'],
                                     cluster_size=sb['cluster_size'], size_bytes=sb['fs_size_bytes'],
                                     localalloc_mb=f['localalloc_mb'], snapshot_mode=mode, preallocation=pre,
                                     guest_trim=bool(f.get('guest_trim', ocfs2_eval.GUEST_TRIM_DEFAULT)),
                                     space_reclaim=row['space_reclaim'], fs_features=plan.ctx.get('features') or '',
                                     write_barrier=row['write_barrier'], created_by=run.user,
                                     targets=_new_targets(plan, d),
                                     adopt=bool(plan.ctx.get('adopt_region')))
        run.log(step, 'ok', f'Datastore {sid} kept')
        _kept(trail, sid)
        unlined = _live_lines(run, shells, live, sid, row, d['name'])
        _raise_plan_nodes(run, d, plan.facts.get('plan_nodes'))
        failed = '; '.join(x for x in (unlined, _store_regions_run(run, plan, shells, d)) if x)
        _audit(run, 'ocfs2.datastore.import', f"{what} taken over ({sb['slots']} slots, {mode} snapshots)"
               + (f'; {failed}' if failed else ''))
        run.finish('partial' if failed else 'done', f'Datastore {sid} taken over; {failed}' if failed else '')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        _end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.datastore.import', what)
    except Exception as e:
        log.error(f"[OCFS2] datastore import {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        _end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.import', what)
    finally:
        nodejobs.close_all(shells)


def run_datastore_delete(run, plan):
    mgr = plan.ctx['mgr']
    d = plan.ctx['domain']
    ds = plan.ctx['datastore']
    nodes = plan.ctx['nodes']
    sid, wwid = ds['storeid'], ds['wwid']
    unit = ocfs2_files.mount_unit(sid)
    trail = _Trail(run)
    step = 'login'
    shells = {}
    what = f"OCFS2 datastore {sid} on {wwid} in domain {d['name']}"
    try:
        shells = _open(run, mgr, nodes)
        if plan.ctx['has_storage']:
            step = 'disable'
            run.check(step)
            ok, why = _pve_write(mgr, 'PUT', f"/storage/{quote(sid, safe='')}", {'disable': 1})
            if not ok:
                raise nodejobs.StepFailed(step, f'The storage {sid} could not be disabled: {why}')
            if not plan.ctx.get('was_disabled'):
                trail.add(f'storage {sid} enabled again', lambda: _storage_enable(mgr, sid))
            run.log(step, 'ok', f'Storage {sid} disabled')

        step = 'unmount'
        run.check(step)
        res = _on(shells, nodes, ocfs2_steps.units([f'disable:{unit}']))
        trail.add(f'{unit} enabled again', _undo_units(shells, _good(res), [f'enable:{unit}'], 'unit'))
        _require(run, step, res, f'{unit} disabled')
        res = _on(shells, nodes, ocfs2_steps.unmount(sid))
        gone = [n for n, r in res.items() if r.get('ok') and not r.get('already')]
        trail.add(f'{sid} mounted again', _undo_mount(shells, gone, sid))
        busy = {n: r for n, r in res.items() if r.get('busy')}
        if busy:
            raise nodejobs.StepFailed(step, '; '.join(f"{n}: {r.get('error')}" for n, r in sorted(busy.items()))
                                      + '. Nothing was killed: stop what uses it, then remove it again')
        _require(run, step, res, f'{sid} unmounted')

        step = 'files'
        run.check(step)
        conf, line = ocfs2_files.datastore_files(d['name'], ds)
        res = _install(run, step, shells, nodes, removals=list(conf), fstab_remove=[sid])
        trail.add(f'{sid}.conf and fstab entry written again', _undo_install(
            run, shells, nodes, 'datastore files', files=conf, fstab_set={sid: line}))
        _require(run, step, res, f'{ocfs2_files.datastore_conf_path(sid)} and fstab entry removed')
        # named once the job is through: a rollback writes the entry back, and with it a
        # fresh copy of /etc/fstab over the one that differed
        removed = res
        res = _on(shells, nodes, ocfs2_steps.units(['daemon-reload']))
        _require(run, step, res, 'systemd reloaded')

        if plan.ctx.get('region_change'):
            # before the storage goes: until then a failure here takes everything back
            from pegaprox.core import ocfs2_regions
            step = 'regions'
            ocfs2_regions.run_datastore_delete(run, plan, shells, trail)

        if plan.ctx['has_storage']:
            step = 'storage'
            run.check(step)
            _confirm(step, f'deleting the storage {sid}')
            _storage_drop(mgr, sid, step)
            trail.undo = []
            trail.settled = (f'the storage {sid} is deleted and no node mounts it any more; a datastore still listed '
                             f'goes with another removal')
            run.log(step, 'ok', f'Storage {sid} deleted')

        step = 'database'
        run.check(step)
        keep = bool(plan.ctx.get('keep_region'))
        ocfs2_state.delete_datastore(run.cluster_id, sid, keep_region=keep)
        if plan.ctx.get('region_change'):
            # the placement its region leaves behind was acknowledged with the removal
            from pegaprox.core import ocfs2_regions
            ocfs2_regions._save_policy(run, d, plan)
        run.log(step, 'ok', f'Datastore {sid} forgotten; {wwid} keeps its filesystem'
                + (' and stays a heartbeat LUN of the domain' if keep else ''))
        _fstab_orig_left(run, 'files', removed)
        _audit(run, 'ocfs2.datastore.delete', f'{what} removed; {wwid} keeps its filesystem')
        run.finish('done')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        _end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.datastore.delete', what)
    except Exception as e:
        log.error(f"[OCFS2] datastore delete {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        _end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.delete', what)
    finally:
        nodejobs.close_all(shells)


def _raise_plan_nodes(run, d, plan_nodes):
    """A datastore planned for more nodes than the domain row says raises what the row says,
    so the next datastore gets those slots too. The datastore is kept already: a failure here
    is logged, not taken back."""
    if not isinstance(plan_nodes, int) or plan_nodes <= (d.get('plan_nodes') or 0):
        return
    try:
        ocfs2_state.update_domain(d['name'], run.cluster_id, plan_nodes=plan_nodes)
        run.log('database', 'ok', f"The domain is planned for {plan_nodes} nodes from now on")
    except Exception as e:
        log.warning(f"[OCFS2] plan_nodes of {d['name']} not kept: {type(e).__name__}: {e}")
        run.log('database', 'ok', f'The datastore is kept; the domain still says {d.get("plan_nodes") or "nothing"} '
                                  f'for its planned nodes ({type(e).__name__})')


def _kept(trail, sid):
    """The rollback scope of a datastore job ends with its row in the database."""
    trail.undo = []
    trail.settled = f'the datastore {sid} is kept'


def _store_regions_run(run, plan, shells, d):
    """The region change a datastore plan holds, once its row is in the database; '' when it
    went through or none was planned, else what failed. Never raises: the datastore is kept
    either way."""
    from pegaprox.core import ocfs2_regions
    if not plan.ctx.get('region_change'):
        return ''
    try:
        after = ocfs2_state.get_domain(d['name'], run.cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] domain {d['name']} unreadable for the region change: {type(e).__name__}: {e}")
        return f'its heartbeat region change did not run: the domain could not be read again ({type(e).__name__})'
    if after is None:
        return 'its heartbeat region change did not run: the domain is gone from the database'
    return ocfs2_regions.run_datastore_add(run, plan, shells, after)


def _storage_enable(mgr, sid):
    ok, why = _pve_write(mgr, 'PUT', f"/storage/{quote(sid, safe='')}", {'delete': 'disable'})
    if not ok:
        raise nodejobs.StepFailed('rollback', f'The storage {sid} could not be enabled again: {why}')


def _undo_mount(shells, nodes, sid):
    def fn():
        res = _on(shells, nodes, ocfs2_steps.mount(sid))
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', 'mount: ' + '; '.join(bad))
    return fn


def _storages_on(run, mgr, sids, step):
    for s in sids:
        ok, why = _pve_write(mgr, 'PUT', f"/storage/{quote(s, safe='')}", {'delete': 'disable'})
        if not ok:
            raise nodejobs.StepFailed(step, f'The storage {s} could not be enabled again: {why}')
    if sids:
        run.log(step, 'ok', f"Storages enabled again: {', '.join(sids)}")


def _bring_back(run, trail, shells, d, ds, reenable):
    """A datastore an offline hold kept down, back in service on every node of `shells`: its
    conf without the hold, its unit enabled, the SAN unit and o2cb started, the domain checked
    in configfs, the mount (of this datastore's own LUN), an O_DIRECT probe, then exactly the
    storages the hold switched off enabled again. Shared by the mount job and the fsck job;
    raises StepFailed at the first step that fails on any node, and what is done stays done:
    with the hold gone, the retry timer mounts where this job could not."""
    mgr = cluster_managers.get(run.cluster_id)
    sid = ds['storeid']
    nodes = sorted(shells)
    unit = ocfs2_files.mount_unit(sid)
    run.check('online')
    conf, _line = ocfs2_files.datastore_files(d['name'], ds)
    res = _install(run, 'online', shells, nodes, files=conf)
    _require(run, 'online', res, f'{ocfs2_files.datastore_conf_path(sid)} without the offline hold')
    if trail is not None:
        trail.settled = (f'the offline hold of {sid} is lifted; its storages stay off until a mount of it ends '
                         f'on every node')
    run.check('enable')
    res = _on(shells, nodes, ocfs2_steps.units(['daemon-reload', f'enable:{unit}']))
    _require(run, 'enable', res, f'{unit} enabled')
    run.check('start')
    res = _on(shells, nodes, ocfs2_steps.units(['san-start', 'o2cb-start']))
    _require_san(run, 'start', res, 'SAN unit and o2cb running')
    gen, _o2, cfs = _expected(d)
    res = _on(shells, nodes, ocfs2_steps.verify(d['name']))
    off = {n: r for n, r in res.items() if not r.get('ok') or r['cluster_conf'] != gen or r['configfs'] != cfs}
    if off:
        raise nodejobs.StepFailed('verify', 'cluster.conf or configfs is not the one of the domain on '
                                  + ', '.join(sorted(off)))
    run.check('mount')
    res = _on(shells, nodes, ocfs2_steps.mount(sid))
    _require(run, 'mount', res, f'{sid} mounted')
    _probe_step(run, shells, nodes, sid, False)
    run.check('storage-on')
    _storages_on(run, mgr, list(reenable), 'storage-on')


def _run_bring_back(run, plan):
    mgr = plan.ctx['mgr']
    d, ds = plan.ctx['domain'], plan.ctx['datastore']
    sid = ds['storeid']
    off = plan.ctx['offline']
    trail = _Trail(run)
    step, shells = 'login', {}
    released = ''
    if not off['clean']:
        said = (ocfs2_eval.fsck_said(off['rc'], off['problems'], off['fixed'], off['mode'])
                if off['rc'] is not None and off.get('problems') else f"exit {off['rc']}")
        own = ocfs2_eval.own_said(off.get('own_errors'))
        released = f" released without a clean check (fsck {said}{'; ' + own if own else ''})"
    what = f"OCFS2 datastore {sid} of domain {d['name']}"
    try:
        shells = _open(run, mgr, plan.ctx['nodes'])
        step = 'online'
        _bring_back(run, trail, shells, d, ds, plan.ctx['reenable'])
        _audit(run, 'ocfs2.datastore.mount', f'{what}: back online on every node{released}')
        run.finish('done')
    except nodejobs.StepFailed as e:
        _end(run, trail, e.step, e.message, 'ocfs2.datastore.mount', what, extra=released)
    except Exception as e:
        log.error(f"[OCFS2] mount {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        _end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.mount', what)
    finally:
        nodejobs.close_all(shells)


def run_datastore_mount(run, plan):
    if plan.ctx.get('offline'):
        return _run_bring_back(run, plan)
    mgr = plan.ctx['mgr']
    d = plan.ctx['domain']
    sid = plan.ctx['datastore']['storeid']
    todo = plan.ctx['todo']
    # a node with a mount at the mountpoint whose device could not be told answered, but it
    # was left alone: the job cannot say the datastore is mounted there
    untold = sorted(plan.ctx.get('untold') or [])
    unsure = f"whether {sid} is mounted on {', '.join(untold)} cannot be told" if untold else ''
    step = 'login'
    shells = {}
    what = f"OCFS2 datastore {sid} of domain {d['name']}"
    if not todo:
        if untold:
            run.log('mount', 'failed', f'Nothing mounted: {unsure}, left alone')
            _audit(run, 'ocfs2.datastore.mount', f'{what}: nothing mounted, {unsure}')
            run.finish('partial', f'Nothing mounted: {unsure}')
            return
        run.log('mount', 'ok', f'{sid} is mounted on every node that answered')
        _audit(run, 'ocfs2.datastore.mount', f'{what}: nothing to mount')
        run.finish('done')
        return
    try:
        shells, errors = nodejobs.open_shells(mgr, todo, opener=_opener)
        shells = _leased(run, shells)
        for n, why in sorted(errors.items()):
            run.log('login', 'failed', why)
        gen, _o2, cfs = _expected(d)
        left = sorted(shells)
        stale = [n for n in plan.ctx.get('rewrite') or () if n in shells]
        if stale:
            step = 'conf'
            run.check(step)
            files = ocfs2_files.domain_files(d, d.get('targets') or [], ha_maintenance=d.get('ha_maintenance', True),
                                             held=d.get('held') or [], fmt=plan.ctx.get('rewrite_fmt') or 1)
            res = _install(run, step, shells, stale, files={k: files[k] for k in (ocfs2_files.CLUSTER_CONF,
                                                                                   ocfs2_files.DOMAIN_CONF)})
            for n, r in sorted(res.items()):
                if not r.get('ok'):
                    run.log(step, 'failed', f"{n}: {r.get('error')}; left alone")
                    left.remove(n)
                else:
                    run.log(step, 'ok', f'{n}: cluster.conf and domain.conf of the domain written')
        step = 'verify'
        run.check(step)
        res = _on(shells, left, ocfs2_steps.verify(d['name']))
        for n, r in sorted(res.items()):
            if not r.get('ok') or r['cluster_conf'] != gen:
                run.log(step, 'failed', f"{n}: cluster.conf is not the one of the domain"
                                        f"{'' if r.get('ok') else ' (' + str(r.get('error')) + ')'}; left alone")
                left.remove(n)
        step = 'start'
        run.check(step)
        res = _on(shells, left, ocfs2_steps.units(['san-start', 'o2cb-start']))
        for n, r in sorted(res.items()):
            if not r.get('ok'):
                run.log(step, 'failed', f"{n}: {r.get('error')}")
                left.remove(n)
        _san_said(run, step, res)
        step = 'verify'
        res = _on(shells, left, ocfs2_steps.verify(d['name']))
        for n, r in sorted(res.items()):
            if not r.get('ok') or r['configfs'] != cfs or r['cluster_conf'] != gen:
                run.log(step, 'failed', f'{n}: configfs does not match the domain; not mounted there')
                left.remove(n)
        step = 'mount'
        run.check(step)
        res = _on(shells, left, ocfs2_steps.mount(sid))
        done = []
        for n, r in sorted(res.items()):
            if r.get('ok'):
                done.append(n)
            else:
                run.log(step, 'failed', f"{n}: {r.get('error')}")
        missed = sorted(set(todo) - set(done))
        if done:
            run.log(step, 'ok', f"{sid} mounted on {', '.join(done)}")
        if untold:
            run.log('result', 'failed', f'{unsure[0].upper()}{unsure[1:]}; left alone')
        state = 'done' if not missed and not untold else ('partial' if done else 'failed')
        _audit(run, 'ocfs2.datastore.mount', f"{what}: mounted on {', '.join(done) or 'no node'}"
               + (f", not on {', '.join(missed)}" if missed else '') + (f', {unsure}' if untold else ''))
        error = '; '.join(([f"Not mounted on {', '.join(missed)}"] if missed else []) + ([unsure] if untold else []))
        run.finish(state, error[:1].upper() + error[1:])
    except nodejobs.StepFailed as e:
        _end(run, None, e.step, e.message, 'ocfs2.datastore.mount', what)
    except Exception as e:
        log.error(f"[OCFS2] mount {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        _end(run, None, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.mount', what)
    finally:
        nodejobs.close_all(shells)


def run_scripts_update(run, plan):
    mgr = plan.ctx['mgr']
    d = plan.ctx['domain']
    b = plan.ctx['bundle']
    todo = plan.ctx['todo']
    shells = {}
    what = f"Node scripts {b['version']} of OCFS2 domain {d['name']}"
    try:
        shells, errors = nodejobs.open_shells(mgr, todo, opener=_opener)
        shells = _leased(run, shells)
        for n, why in sorted(errors.items()):
            run.log('login', 'failed', why)
        run.check('files')
        files = ocfs2_files.bundle_files(b)
        files[ocfs2_files.RECLAIM_CONF] = ocfs2_files.reclaim_conf(d['datastores'])
        files.update(jfence_file())
        files.update(vmlock_file())
        # the fstab lines as this version renders them; where a node has them already the
        # installer answers unchanged
        fstab = {s['storeid']: ocfs2_files.datastore_files(d['name'], s)[1] for s in d['datastores']}
        res = _install(run, 'files', shells, sorted(shells), files=files, fstab_set=fstab)
        done = []
        for n, r in sorted(res.items()):
            if r.get('ok'):
                done.append(n)
            else:
                run.log('files', 'failed', f"{n}: {r.get('error')}")
        units_left = []
        if done:
            run.log('files', 'ok', f"Node scripts {b['version']} on {', '.join(done)}")
            res = _on(shells, done, ocfs2_steps.units(['daemon-reload']))
            for n, r in sorted(res.items()):
                if not r.get('ok'):
                    # the files are new, the units systemd runs are not: not done there
                    run.log('reload', 'failed', f"{n}: {r.get('error')}")
                    done.remove(n)
            reloaded = [n for n, r in sorted(res.items()) if r.get('ok')]
            if reloaded:
                run.log('reload', 'ok', f"systemd reloaded on {', '.join(reloaded)}")
        if done:
            run.check('units')
            res = _on(shells, done, ocfs2_steps.units(units_refresh()))
            for n, r in sorted(res.items()):
                if not r.get('ok'):
                    run.log('units', 'failed', f"{n}: {r.get('error')}")
                    units_left.append(n)
            if set(done) - set(units_left):
                run.log('units', 'ok', f"Node units up on {', '.join(sorted(set(done) - set(units_left)))}")
        drift = sorted(set(plan.ctx['nodes']) - set(done))
        if drift:
            run.log('result', 'failed', f"Still on older node scripts: {', '.join(drift)}")
        left = ([f"Not updated: {', '.join(drift)}"] if drift else []) + \
            ([f"Node units not brought up on {', '.join(units_left)}"] if units_left else [])
        state = 'done' if not left else ('partial' if done else 'failed')
        _audit(run, 'ocfs2.scripts.update', f"{what} written on {', '.join(done) or 'no node'}"
               + (f"; drift stays on {', '.join(drift)}" if drift else '')
               + (f"; units left on {', '.join(units_left)}" if units_left else ''))
        run.finish(state, '; '.join(left))
    except nodejobs.StepFailed as e:
        _end(run, None, e.step, e.message, 'ocfs2.scripts.update', what)
    except Exception as e:
        log.error(f"[OCFS2] scripts update {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        _end(run, None, 'files', f'{type(e).__name__} - see the PegaProx log', 'ocfs2.scripts.update', what)
    finally:
        nodejobs.close_all(shells)


def _runs_as_kept(res, d):
    """Why a verify result shows a node that does not run the domain as its row has it, or
    None: cluster.conf, and configfs where o2cb is up."""
    gen, _o2, cfs = _expected(d)
    if not res.get('ok'):
        return res.get('error') or 'no answer'
    if res['cluster_conf'] != gen:
        return 'cluster.conf is not the one of the domain'
    if res['online'] and res['configfs'] != cfs:
        return 'o2cb runs another node or region set than the domain has'
    return None


def run_domain_options(run, d, ha_maintenance):
    """domain.conf with the new HA maintenance switch on every node, then the row. domain.conf
    names the region LUNs the SAN unit waits for at boot: it is written only while every node
    runs the domain as the row has it, and in format 2 only while every node reads it."""
    mgr = cluster_managers.get(run.cluster_id)
    nodes = [n['node'] for n in d['nodes']]
    shells = {}
    what = f"OCFS2 domain {d['name']}: HA maintenance on a missing mount {'on' if ha_maintenance else 'off'}"
    trail = _Trail(run)
    try:
        if mgr is None:
            raise nodejobs.StepFailed('login', 'The cluster is gone from PegaProx')
        shells = _open(run, mgr, nodes)
        run.check('verify')
        res = _on(shells, nodes, ocfs2_steps.verify(d['name']))
        bad = {n: _runs_as_kept(r, d) for n, r in res.items()}
        bad = {n: why for n, why in bad.items() if why}
        if bad:
            raise nodejobs.StepFailed('verify', 'domain.conf stays as it is while a node runs the domain otherwise '
                                                'than PegaProx has it: '
                                      + '; '.join(f'{n}: {w}' for n, w in sorted(bad.items())))
        fmt = conf_format([r.get('bundle') for r in res.values()], ocfs2_health.shipped())
        run.log('verify', 'ok', f"Every node runs the domain as kept; domain.conf in format {fmt}")
        run.check('files')
        new = dict(d, ha_maintenance=ha_maintenance)
        res = _install(run, 'files', shells, nodes, files=_domain_conf_files(new, d.get('targets') or [], fmt))
        trail.add('domain.conf back as it was', _undo_install(run, shells, _good(res), 'domain.conf',
                                                              files=_domain_conf_files(d, d.get('targets') or [], fmt)))
        _require(run, 'files', res, 'domain.conf written')
        ocfs2_state.update_domain(d['name'], run.cluster_id, ha_maintenance=ha_maintenance)
        run.log('database', 'ok', 'Option kept')
        _audit(run, 'ocfs2.domain.options', what)
        run.finish('done')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError) as e:
        _end(run, trail, getattr(e, 'step', 'files'), getattr(e, 'message', str(e)), 'ocfs2.domain.options', what)
    except Exception as e:
        log.error(f"[OCFS2] options {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        _end(run, trail, 'files', f'{type(e).__name__} - see the PegaProx log', 'ocfs2.domain.options', what)
    finally:
        nodejobs.close_all(shells)


RUNNERS = {'domain-create': run_domain_create, 'domain-delete': run_domain_delete,
           'datastore-create': run_datastore_create, 'datastore-import': run_datastore_import,
           'datastore-delete': run_datastore_delete, 'datastore-mount': run_datastore_mount,
           'scripts-update': run_scripts_update}


def start(op, cid, mgr, params, agreed, user='', ip=None, reaches=never_named, typed=None, vet=None,
          answer_first=False):
    """Take the claim, read the plan again under it and launch the job when its digest is
    `agreed` and `typed` is what the plan asks to type (confirm.type_text). vet(plan), the
    route's, says why the caller may not do what this plan does to its guests (None when it
    may). Returns the job view; raises ocfs2_jobs.Refused (400 typed, 403 switched off or
    vetoed, 409 claim held, plan changed or refused, 503 standby).

    answer_first (the routes): only the claim is taken here, and the job reads the plan
    again on its own thread before its first step, so the caller answers before any node is
    read. The checks are the same and come before anything runs: a plan that changed, has
    refusals, asks other typed text or is vetoed ends the job failed with that reason."""
    refused = ocfs2_jobs.write_refusal()
    if refused:
        raise refused
    domain = None
    if op != 'domain-create':
        d, _bad = _managed(cid)
        domain = d['name'] if d else None
    run = ocfs2_jobs.Run(cid, op, domain=domain or '', digest=agreed, user=user, ip=ip)
    run.start()
    if answer_first:
        ocfs2_jobs.launch(run, _planned, op, mgr, params, agreed, reaches, typed, vet)
        return ocfs2_jobs.view(run.row())
    try:
        plan = _held(run, op, mgr, params, agreed, reaches, typed, vet)
    except ocfs2_jobs.Refused:
        raise
    except PlanError as e:
        run.finish('failed', e.message)
        raise ocfs2_jobs.Refused(e.message, e.status)
    except Exception as e:
        log.error(f"[OCFS2] plan of {op} on {cid} broke off: {type(e).__name__}: {e}", exc_info=True)
        run.finish('failed', 'The plan could not be read again - see the PegaProx log')
        raise
    ocfs2_jobs.launch(run, runners()[op], plan)
    return ocfs2_jobs.view(run.row())


def _held(run, op, mgr, params, agreed, reaches, typed, vet):
    """The plan of `op` read again under the job's claim, or the job ended failed with why
    and Refused raised: it is no longer the plan the caller agreed to, it has refusals, the
    typed text is not what it asks, or vet() refuses it."""
    run.log('plan', 'running', 'Reading the plan again under the claim')
    plan = make_plan(op, run.cluster_id, mgr, params, reaches, job_id=run.id)
    if not nodejobs.same_digest(plan.digest(), agreed):
        run.log('plan', 'failed', PLAN_CHANGED)
        run.finish('failed', PLAN_CHANGED)
        raise ocfs2_jobs.Refused(PLAN_CHANGED, 409, 'plan_changed')
    if not plan.ok:
        why = '; '.join(i['message'] for i in plan.refusals[:3])
        run.log('plan', 'failed', why)
        run.finish('failed', why)
        raise ocfs2_jobs.Refused(f'The plan has refusals: {why}', 409, 'plan_refused')
    if plan.type_text and typed != list(plan.type_text):
        run.log('plan', 'failed', TYPED_WRONG)
        run.finish('failed', TYPED_WRONG)
        raise ocfs2_jobs.Refused(TYPED_WRONG, 400, 'typed')
    why = vet(plan) if vet else None
    if why:
        run.log('plan', 'failed', why)
        run.finish('failed', why)
        raise ocfs2_jobs.Refused(why, 403, 'guest_permission')
    run.log('plan', 'ok', f'The plan you agreed to holds ({len(plan.steps)} steps)')
    return plan


def _planned(run, op, mgr, params, agreed, reaches, typed, vet):
    """The job of a start that answered first: its plan held against what the caller agreed
    to (_held), then the job itself. Nothing of a plan that does not hold runs."""
    try:
        plan = _held(run, op, mgr, params, agreed, reaches, typed, vet)
    except ocfs2_jobs.Refused:
        return
    except PlanError as e:
        run.log('plan', 'failed', e.message)
        run.finish('failed', e.message)
        return
    except Exception as e:
        log.error(f"[OCFS2] plan of {op} on {run.cluster_id} broke off: {type(e).__name__}: {e}", exc_info=True)
        run.log('plan', 'failed', 'The plan could not be read again - see the PegaProx log')
        run.finish('failed', 'The plan could not be read again - see the PegaProx log')
        return
    runners()[op](run, plan)


def start_unattended(op, cid, params, user='system'):
    """A job PegaProx starts on its own, the mount after a clean fsck: the plan made now and
    started with its own digest. Never an op that wants a password or typed text: those need
    an admin. Returns the job view, or None when the plan is refused or another job holds the
    claim; neither raises."""
    mgr = cluster_managers.get(cid)
    if mgr is None or not getattr(mgr, 'is_connected', False):
        return None
    try:
        plan = make_plan(op, cid, mgr, params)
    except PlanError as e:
        log.info(f"[OCFS2] {op} on {cid} not started on its own: {e.message}")
        return None
    confirm = plan.public()['confirm']
    if confirm['password'] or confirm['type_text']:
        log.warning(f"[OCFS2] {op} on {cid} wants an admin's password; PegaProx does not start it on its own")
        return None
    if not plan.ok:
        log.info(f"[OCFS2] {op} on {cid} not started on its own: "
                 + '; '.join(i['message'] for i in plan.refusals[:3]))
        return None
    try:
        return start(op, cid, mgr, params, plan.digest(), user=user)
    except ocfs2_jobs.Refused as e:
        log.info(f"[OCFS2] {op} on {cid} not started on its own: {e.message}")
        return None


def _busy_datastore_items(cid, d, ds):
    """Refusals for a change of one datastore that no plan reads the nodes for (its options):
    the last look shows it held offline or under fsck, or does not tell, and a running job
    names the domain under a claim of its own (a fast clone, an aio fix)."""
    sid = ds['storeid']
    out = []
    e = ocfs2_health.cached(cid, d['name'])
    view = next((x for x in (e or {}).get('datastores') or () if x.get('storeid') == sid), None)
    if view is None:
        out.append(_item('offline_state_unknown', 'refusal',
                         f'Whether {sid} is held offline is not known before the first status look of the domain.'))
    elif (view.get('offline') or {}).get('running'):
        out.append(_item('fsck_running', 'refusal', f'fsck runs on {sid}; it is changed once that has ended.'))
    elif view.get('offline'):
        out.append(_item('datastore_offline', 'refusal',
                         f"{sid} is held offline for {view['offline'].get('reason')}: bring it back first."))
    try:
        rows = ocfs2_state.running_jobs(cid)
    except Exception as exc:
        log.warning(f"[OCFS2] running jobs of {cid} unreadable: {exc}")
        return out + [_item('jobs_unreadable', 'refusal', 'The running OCFS2 jobs could not be read.')]
    own = ocfs2_jobs.claim_of(cid, d['name'])
    for r in rows:
        if r.get('domain') == d['name'] and r.get('claim') != own:
            out.append(_item('domain_job_running', 'refusal',
                             f"The job {r.get('kind')} ({r.get('id')}) works on the domain; wait until it is done."))
    return out


def start_options(cid, d, ha_maintenance, user='', ip=None):
    refused = ocfs2_jobs.write_refusal()
    if refused:
        raise refused
    run = ocfs2_jobs.Run(cid, 'domain-options', domain=d['name'], user=user, ip=ip)
    run.start()
    # domain.conf is written whole from the row: read it again under the claim, a job that
    # ended in between (an import that added a target) changed it
    try:
        fresh = ocfs2_state.get_domain(d['name'], cid)
    except Exception as e:
        log.warning(f"[OCFS2] domain {d['name']} could not be read again: {e}")
        run.finish('failed', 'The domain could not be read again')
        raise ocfs2_jobs.Refused('The OCFS2 domain could not be read again', 500)
    if fresh is None:
        run.finish('failed', PLAN_CHANGED)
        raise ocfs2_jobs.Refused(f"The OCFS2 domain {d['name']} is gone from the database", 409, 'plan_changed')
    pend = fresh.get('pending')
    if pend:
        why = (f"A {pend.get('kind')} change of the domain (job {pend.get('job_id')}) has not finished: domain.conf "
               f"stays as it is until it has")
        run.finish('failed', why)
        raise ocfs2_jobs.Refused(why, 409, 'domain_change_pending')
    ocfs2_jobs.launch(run, run_domain_options, fresh, ha_maintenance)
    return ocfs2_jobs.view(run.row())
