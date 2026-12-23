# -*- coding: utf-8 -*-
"""OCFS2 shared datastores: the routes (core/ocfs2_*.py, background/ocfs2_*.py) - MK Nov 2026

  GET .../ocfs2/status              what the background looks found, from the cache only
  GET .../ocfs2/datastores/<storeid>/volumes
                                    the volumes of one datastore as the look last read them,
                                    the ones that take the most space first, from the cache
                                    only (core/ocfs2_provision.py)
  GET .../ocfs2/discover            OCFS2 domains on the nodes that PegaProx does not manage
  GET .../ocfs2/luns                the multipath LUNs of some nodes and what keeps each one
                                    from becoming a datastore or heartbeat LUN
  GET .../ocfs2/luns/<wwid>/check   the deep check of one LUN: its first and last 16 MiB,
                                    256 samples, SCSI-3 registrations, signatures
  GET .../ocfs2/preflight           whether some nodes can form a domain
  GET .../ocfs2/plan?op=...         what a change would do, with the digest to agree to
  GET .../ocfs2/jobs[/<job>]        the jobs of the cluster and their step logs

and the changes, each a job (core/ocfs2_flows.py) that runs only when the plan read again
under its claim has the digest the admin agreed to; the route answers 202 once the job holds
the claim, and the job reads the plan before its first step:

  POST/DELETE .../ocfs2/domain                  prepare or tear down the domain (Admin)
  POST .../ocfs2/datastores, .../import         a datastore from an empty LUN, or one there is
  DELETE .../ocfs2/datastores/<storeid>         remove one (the LUN keeps its filesystem)
  POST .../ocfs2/datastores/<storeid>/mount     mount it where it is missing, or bring it back
                                                from an offline hold (release: without a clean
                                                fsck, with the password and storage.config)
  POST .../ocfs2/scripts                        the shipped node scripts on every node (Admin)
  PUT .../ocfs2/domain/options                  aio auto-fix, HA maintenance, HA coverage and
                                                pause on error of the domain
  POST .../ocfs2/aio-fix                        aio=native on the listed guests, as a job

The heartbeat regions (core/ocfs2_regions.py): the domain is prepared with its first
datastore, whose LUN may carry a region, and up to 5 heartbeat LUNs; datastore create,
import and delete move the regions they need to. On their own:

  POST .../ocfs2/heartbeat-luns                 format a small LUN as a heartbeat region, or take
                                                back a former region of the domain (Admin)
  POST .../ocfs2/heartbeat-luns/release         heartbeat LUNs stop being regions (Admin)
  POST .../ocfs2/regions                        rebalance or repair the regions, take the
                                                nodes' state, rewrite stopped nodes (Admin)
  PUT .../ocfs2/luns/<wwid>                     the array and heartbeat preference of a LUN
                                                of the domain (database only)

The nodes of the domain (core/ocfs2_members.py), as the domain itself the Admin role and the
password; the members change one at a time and nothing on them is unmounted:

  POST .../ocfs2/domain/nodes                   a node of the cluster joins the domain
  DELETE .../ocfs2/domain/nodes/<node>          a node that is up leaves it; also takes back
                                                an add that did not finish, and cleans a node
                                                that runs the domain without being one of it
  POST .../ocfs2/domain/nodes/<node>/dead       a node that is gone for good is taken out, its
                                                name typed as the plan asks

The operations on a running domain (core/ocfs2_grow.py, core/ocfs2_maint.py), each a job as
well; rescan and grow need storage.config and ocfs2_online_grow on top, grow the password:

  POST .../ocfs2/datastores/<storeid>/rescan    the paths read their size again, the maps follow
  POST .../ocfs2/datastores/<storeid>/grow      the filesystem grows to what every node sees
  POST .../ocfs2/datastores/<storeid>/evacuate  its disks move to the other datastores
  POST .../ocfs2/domain/nodes/<node>/rejoin     a node held out for maintenance mounts again

and, for the whole installation, GET/POST /api/ocfs2/kernels and DELETE .../<kernel>: the
kernels OCFS2 ran on (Admin role without a tenant or cluster list, writes with the password).
Leaving maintenance on a domain node answers 202 while its rejoin job runs (api/vms.py).

The data path (core/ocfs2_datapath.py, core/ocfs2_clone.py, background/ocfs2_drive_fix.py):

  PUT .../ocfs2/datastores/<storeid>/options    fill limit and overcommit warning (both with
                                                the switch off too), how new disks allocate,
                                                guest TRIM, the daily trim (a job), whether
                                                PegaProx makes new qcow2 disks there itself
                                                with subclusters (database only;
                                                core/ocfs2_subclusters.py), the write barriers
                                                (a job: the fstab line, then a remount on each
                                                node; off only with barrier_ack); cluster.admin
                                                and storage.config
  POST .../ocfs2/drive-fix                      discard and the error policy on the listed
                                                guest disks, as a job
  POST .../ocfs2/guests-recover                 guests of a node that lost part of its SAN,
                                                stopped, moved and started on a healthy node
                                                (a planned job: digest and password;
                                                cluster.admin and vm.migrate)
  GET .../ocfs2/fast-clone[/<job>]              whether a VM can be cloned fast, and such a
                                                job; vm.clone on the VM, the job for whoever
                                                started it or a cluster.admin
  POST .../ocfs2/vm-guard                       the hookscript of the VM start guard on every VM
                                                with disks on the datastores that has none
                                                (core/ocfs2_vmguard.py; a planned job: digest
                                                and password; cluster.admin and vm.config on
                                                each VM)

The offline work on one datastore (core/ocfs2_offline.py), each a job with a plan like the
others, cluster.admin and storage.config, the password and, for a repair or a slot change,
the storeid typed:

  POST .../ocfs2/datastores/<storeid>/fsck      offline on every node, fsck.ocfs2 on one, mounted
                                                again when it ends clean (a long one goes on
                                                after the job, the status loop mounts it)
  POST .../ocfs2/datastores/<storeid>/slots     more node slots: offline, tunefs.ocfs2 -N, the
                                                check, back; guests shut down first on request

and the support bundle of a domain (core/ocfs2_bundle.py): cluster.admin, reads only, so
with the switch off as well; kept one hour on the active instance:

  POST .../ocfs2/support-bundles                collect it, 202 with its id
  GET .../ocfs2/support-bundles/<id>[/download] its state, the file

The status is storage.view on the whole cluster (require_unconfined: a pool or guest grant
covers no SAN). WWIDs, UUIDs, paths, errors and kernel lines are for a caller with
cluster.admin; anybody else gets the codes, nodes, storages and fixed texts
(ocfs2_health.public_view). The volume list of a datastore is the status' as well; without
cluster.admin it holds the volumes of the guests the caller may see.

Everything else is cluster.admin (the domain and the node scripts: the Admin role, as the
QDevice setup) on the whole cluster. The ops other modules bring (ocfs2_flows.ops()) plan
through the same GET /plan, their query read by the module's PARAMS. The reads that log in
to the nodes do so one probe per node that only reads, never from a poll, one of them per
cluster at a time. All of it is
the active's: a standby that forwards hands the reads on (ha.FORWARDED_READS; the status,
the plans and the jobs are ha.LEADER_ONLY_READS), any other standby refuses them, and every
write refuses on a standby. A write refuses too while ocfs2_enabled is off; the ones that
format, remove or take over a datastore or the domain want the caller's password.

The lock waits the status shows come with an explanation read live, cluster.admin as the
other reads that log in, not behind the switch since it writes nothing (core/ocfs2_watch.py):

  GET .../ocfs2/datastores/<storeid>/locks?node=   the oldest lock waiters of the datastore
                                    on that node, the file and VM behind each, and from the
                                    master of each lock who holds it and who else waits

The dead time (core/ocfs2_deadtime.py) is chosen with the domain (dead_time standard or fast)
and is part of every node's o2net handshake, so it changes later only while the domain runs
on no node; the Admin role and the password as the domain itself, the typed acknowledgement
where the fast one asks it:

  POST .../ocfs2/domain/dead-time               /etc/default/o2cb and domain.conf on every node
                                                with the new threshold, then the row

A kernel is checked on the cluster that runs it (core/ocfs2_kq.py): one node goes through
maintenance, a reboot into the kernel, the OCFS2 checks and a soak, and the kernel is rated
tested or bad for this cluster. The Admin role and the password, as the ops that take a node
out of the domain; the guard is the Admin role too, as the dead time:

  POST .../ocfs2/kernel-qualify                 the check of the plan op=kernel-qualify
  POST .../ocfs2/domain/kernel-pin-guard        the kernel pin guard on or off (audited)

How long the guests on a domain's datastores wait for a disk (core/ocfs2_guest_timeouts.py),
through the QEMU guest agent of each, on demand and at most 50 guests a call; cluster.admin
and vm.config on every guest, as the guest agent's file read, one such call per cluster at a
time:

  GET .../ocfs2/guest-timeouts?domain=[&guests=]   the disk timeout each running guest has now,
                                    against the one recommended for the domain
  POST .../ocfs2/guest-timeouts      set it to the recommended one in the listed guests (a udev
                                    rule on Linux, TimeOutValue on Windows); vm.console on each
                                    as well, since it writes in the guest as root, the switch
                                    and the password; every guest audited
"""

import logging
import re
import threading

from flask import Blueprint, jsonify, request, send_file

from pegaprox.globals import cluster_managers
from pegaprox.core import (
    ocfs2_bundle, ocfs2_clone, ocfs2_datapath, ocfs2_deadtime, ocfs2_eval, ocfs2_flows, ocfs2_guest_timeouts, ocfs2_kq,
    ocfs2_jobs, ocfs2_members, ocfs2_offline, ocfs2_probe, ocfs2_provision, ocfs2_regions, ocfs2_state, ocfs2_watch,
)
from pegaprox.background import ocfs2_aio, ocfs2_drive_fix, ocfs2_health
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.audit import get_client_ip, log_audit
from pegaprox.utils.auth import require_auth, build_authz_user, load_users, verify_password
from pegaprox.utils.rbac import has_permission, user_can_access_vm, user_vm_access
from pegaprox.utils.ssh import check_auth_action_rate_limit
from pegaprox.api.helpers import (check_cluster_access, require_unconfined, caller_is_scoped,
                                  get_connected_manager)
from pegaprox.api import plan_consent

log = logging.getLogger(__name__)

bp = Blueprint('ocfs2', __name__)

NODES_MAX = 32          # nodes one read asks; a domain has at most 8
WWIDS_MAX = 16
BUSY_ERROR = 'Another OCFS2 read of this cluster is running; try again once it is done'
AIO_BLOCKED = 'PegaProx could not change this drive; an administrator of the cluster sees why'
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')
_SLOTS = re.compile(r'[0-9]{1,3}')
_BOOL = {'0': False, '1': True}

# the node logins of these routes; the tests set it
_opener = None

_busy = set()
_busy_lock = threading.Lock()


class _Busy(Exception):
    pass


class _OneAtATime:
    """One live read per cluster: each costs an SSH login on every node it names, and the
    deep check reads 288 MiB of the LUN on each."""

    def __init__(self, cluster_id):
        self.cid = cluster_id

    def __enter__(self):
        with _busy_lock:
            if self.cid in _busy:
                raise _Busy()
            _busy.add(self.cid)
        return self

    def __exit__(self, *exc):
        with _busy_lock:
            _busy.discard(self.cid)
        return False


def _caller():
    return build_authz_user(request.session.get('user', ''), request.session)


def _bad(message):
    return jsonify({'error': message}), 400


def _names(raw, what, rx, limit, length):
    """(list, error text) of a comma list from the query: every entry matching `rx`
    whole, none twice, at most `limit`. None when the parameter is not there."""
    if raw is None:
        return None, None
    if not isinstance(raw, str) or len(raw) > limit * (length + 1):
        return None, f'{what}: too long'
    parts = raw.split(',')
    if parts == ['']:
        return None, f'{what}: none given'
    if len(parts) > limit:
        return None, f'{what}: at most {limit}'
    for p in parts:
        if not rx.fullmatch(p):
            return None, f'{what}: {p[:40]!r} is not one'
    if len(set(parts)) != len(parts):
        return None, f'{what}: listed twice'
    return parts, None


def _live(cluster_id):
    """(manager, None) for a route that reads the nodes, else (None, the answer)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    # the SAN topology of the hosts: no pool or guest grant covers it
    cerr = require_unconfined(cluster_id)
    if cerr:
        return None, cerr
    refusal = plan_consent.standby_refusal('This is a standby instance: the active one reads the OCFS2 nodes')
    if refusal:
        return None, refusal
    mgr, err = get_connected_manager(cluster_id)
    if err:
        return None, err
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None, _bad('OCFS2 datastores are for Proxmox VE clusters')
    return mgr, None


def _cluster_nodes(mgr):
    """({node: online}, None) as Proxmox VE lists them, or (None, the answer)."""
    known = ocfs2_health.online_nodes(ocfs2_health.pve_list(mgr, '/nodes') or [])
    if not known:
        return None, (jsonify({'error': 'Proxmox VE did not list the nodes of this cluster'}), 502)
    return known, None


def _pick(mgr, required):
    """(nodes, {node: online}, None) for ?nodes=, the online nodes by default, or (None,
    None, the answer). A name the cluster does not list is refused before any login."""
    nodes, why = _names(request.args.get('nodes'), 'nodes', ocfs2_state.NODE_RE, NODES_MAX, 63)
    if why:
        return None, None, _bad(why)
    if nodes is None and required:
        return None, None, _bad('nodes: name the nodes, separated by commas')
    known, err = _cluster_nodes(mgr)
    if err:
        return None, None, err
    if nodes is None:
        nodes = sorted(n for n, on in known.items() if on)
        if not nodes:
            return None, None, (jsonify({'error': 'Proxmox VE lists no node of this cluster as online'}), 502)
        if len(nodes) > NODES_MAX:
            return None, None, _bad(f'This cluster has more than {NODES_MAX} online nodes: name the ones to read '
                                    f'with nodes=')
    stray = [n for n in nodes if n not in known]
    if stray:
        return None, None, _bad(f"Not nodes of this cluster: {', '.join(stray)}")
    return nodes, known, None


def _probe(mgr, nodes, known, full):
    """{node: probe}: a node Proxmox VE has offline is not logged in to, it is unreadable."""
    out = {n: ocfs2_probe.unreadable(f'{n} is not online in Proxmox VE', full, n) for n in nodes if not known.get(n)}
    todo = [n for n in nodes if known.get(n)]
    if todo:
        out.update(ocfs2_probe.probe_nodes(mgr, todo, full=full, opener=_opener))
    return out


def _node_view(results):
    return {n: {'readable': bool(r.get('readable')), 'error': r.get('error')} for n, r in sorted(results.items())}


def _busy_answer():
    return jsonify({'error': BUSY_ERROR, 'code': 'OCFS2_READ_BUSY'}), 409


def _reach(user):
    """reaches(cluster id): whether the caller sees that whole cluster, asked once per id."""
    seen = {}

    def reaches(cid):
        if cid not in seen:
            try:
                seen[cid] = not caller_is_scoped(user, cid)
            except Exception:
                seen[cid] = False
        return seen[cid]
    return reaches


# the LUN list and the plans share it (core/ocfs2_flows.py)
_foreign = ocfs2_flows.foreign_luns


# ---------------------------------------------------------------------------
# the routes
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/ocfs2/status', methods=['GET'])
@require_auth(perms=['storage.view'])
def ocfs2_status(cluster_id):
    """The OCFS2 domains of the cluster as the background looks found them, from the cache"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    user = _caller()
    # the SAN health and node list of the hosts, as the multipath status: a pool or guest
    # grant is a claim on guests, not on the storage of the cluster
    cerr = require_unconfined(cluster_id, user=user)
    if cerr:
        return cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    # a standby that does not hand this on has no looks of its own: its empty cache would
    # read as a cluster without trouble
    refusal = plan_consent.standby_refusal('This is a standby instance: the OCFS2 status is kept on the active one')
    if refusal:
        return refusal
    try:
        st = ocfs2_health.status(cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] status of {cluster_id}: {e}")
        return jsonify({'error': 'The OCFS2 domains could not be read'}), 500
    full = has_permission(user, 'cluster.admin')
    body = {'cluster_id': cluster_id, 'full': full, 'switches': ocfs2_state.switches(),
            'defaults': _defaults(), 'interval_s': st['interval_s']}

    def vmid_ok(vmid):
        try:
            return user_can_access_vm(user, cluster_id, int(vmid))
        except Exception:
            return False
    if full:
        body.update(domains=st['domains'], cycle=st['cycle'], discovered_at=st['discovered_at'])
    else:
        body['domains'] = [ocfs2_health.public_view(v, vmid_ok) for v in st['domains']]
    try:
        body['job_id'] = _status_more(cluster_id, body['domains'], None if full else vmid_ok)
    except Exception as e:
        log.warning(f"[OCFS2] status of {cluster_id}: {e}")
        return jsonify({'error': 'The OCFS2 domains could not be read'}), 500
    return jsonify(body)


def _defaults():
    """What a new domain and datastore get when the admin picks nothing, and the choices."""
    return {'snapshot_mode': ocfs2_flows.DEFAULT_SNAPSHOT_MODE, 'snapshot_modes': list(ocfs2_state.SNAPSHOT_MODES),
            'preallocation': ocfs2_flows.DEFAULT_PREALLOCATION, 'preallocation_modes': list(ocfs2_state.PREALLOC_MODES),
            'guest_trim': ocfs2_eval.GUEST_TRIM_DEFAULT, 'space_reclaim': ocfs2_flows.DEFAULT_RECLAIM,
            'space_reclaim_modes': list(ocfs2_state.RECLAIM_MODES), 'fill_limit': ocfs2_state.FILL_LIMIT_DEFAULT,
            'region_target': ocfs2_state.REGION_TARGET_DEFAULT, 'region_targets': list(ocfs2_state.REGION_TARGETS),
            'aio_autofix': True, 'ha_maintenance': True, 'ha_expected': True, 'pause_on_error': False,
            'dead_time': ocfs2_eval.DEAD_TIME_DEFAULT, 'dead_time_modes': list(ocfs2_eval.DEAD_TIME_MODES),
            'plan_nodes_max': ocfs2_state.PLAN_NODES_MAX, 'slots_spare': ocfs2_flows.SLOTS_SPARE,
            'subclusters': ocfs2_state.SUBCLUSTERS_DEFAULT, 'write_barrier': ocfs2_flows.DEFAULT_WRITE_BARRIER}


def _options_of(d):
    return {k: d.get(k, dflt) for k, dflt in (('aio_autofix', True), ('ha_maintenance', True),
                                              ('ha_expected', True), ('pause_on_error', False))}


def _dead_time_of(d, v):
    """The dead time of a managed domain: mode and threshold from its row, what the fast one
    would give and whether it is allowed from the last look (None before the first one)."""
    seen = (v.get('views') or {}).get('ocfs2_deadtime') or {}
    out = {k: seen.get(k) for k in ('fast_allowed', 'fast_why', 'fast_ack', 'budget_s', 'fast_threshold',
                                    'fast_seconds', 'standard_threshold', 'standard_seconds')}
    out.update(mode=d.get('dead_time') or ocfs2_eval.DEAD_TIME_DEFAULT, threshold=d['threshold'],
               seconds=ocfs2_eval.dead_time(d['threshold']), basis=d.get('dead_time_basis') or '')
    return out


def _status_more(cluster_id, views, vmid_ok):
    """What the status adds per domain from the database and this process: its options,
    the snapshot mode, options, fill level and LUN size of each datastore, the aio state, the
    node scripts, the running job, and for cluster.admin an unfinished node or region change,
    the heartbeat regions it has and had (known_regions) and the array, region and heartbeat
    preference of each datastore's LUN. Returns the id of a job that runs on the cluster
    before it has a domain."""
    rows = {d['name']: d for d in ocfs2_state.list_domains(cluster_id)}
    ship = ocfs2_health.shipped()
    jobs = ocfs2_state.running_jobs(cluster_id)
    running = {r['claim']: r['id'] for r in jobs}
    ids = {r['id'] for r in jobs}
    for v in views:
        d = rows.get(v['domain'])
        v['managed'] = d is not None
        v['options'] = _options_of(d) if d else None
        v['dead_time'] = _dead_time_of(d, v) if d else None
        v['plan_nodes'] = ocfs2_state.plan_nodes_of(d) if d else None
        # the kernels as the kernel part of the look saw them (core/ocfs2_kq.py), None before it
        seen = (v.get('views') or {}).get('ocfs2_kq') or {}
        v['kernel_pin_guard'] = bool(d.get('kernel_pin_guard', False)) if d else None
        v['kernels'] = seen.get('kernels') if d else None
        pend = (d or {}).get('pending')
        if vmid_ok is None:
            v['pending'] = {'kind': pend['kind'], 'node': pend.get('node'), 'job_id': pend['job_id'],
                            'job_running': pend['job_id'] in ids} if pend else None
            # every heartbeat region it has and had with the N of its <name>-hbN label, read only:
            # the jobs and the looks keep it
            v['known_regions'] = [dict(k) for k in d.get('known_regions') or ()] if d else None
        kept = {s['storeid']: s for s in d['datastores']} if d else {}
        luns = {x['wwid']: x for x in d['luns']} if d else {}
        # the array of each LUN as the look found it; a probe's key a row keeps is only what it
        # was when the LUN became a region, an admin's name is meant at once
        rv = (v.get('views') or {}).get('ocfs2_regions') or {}
        seen = {x.get('wwid'): x.get('array') for x in list(rv.get('list') or ()) + list(rv.get('candidates') or ())
                if isinstance(x, dict)}
        for ds in v.get('datastores') or []:
            row = kept.get(ds.get('storeid')) or {}
            ds['snapshot_mode'] = row.get('snapshot_mode')
            ds['options'] = {k: row.get(k) for k in ('preallocation', 'guest_trim', 'space_reclaim', 'fill_limit',
                                                     'subclusters', 'overcommit_warn', 'write_barrier',
                                                     'barrier_ack')} if row else None
            if vmid_ok is None:
                # the LUN under it, cluster.admin only: the array it sits on, its place among
                # the heartbeat regions (None: it carries none) and whether it may carry one
                lun = luns.get(row.get('wwid')) or {}
                named = lun.get('array_key') if lun.get('array_source') == 'admin' else ''
                ds['array'] = named or seen.get(row.get('wwid')) or lun.get('array_key') or None
                ds['region'] = lun.get('position')
                ds['region_pref'] = lun.get('region_pref')
            ds.setdefault('mounted_on', None)
            ds.setdefault('mounts_unread', [])
            ds.setdefault('used_bytes', None)
            if ds.get('size_bytes') is None:
                ds['size_bytes'] = row.get('size_bytes')
        a = ocfs2_aio.status(cluster_id, v['domain'], vmid_ok=vmid_ok)
        if vmid_ok is not None:
            # without cluster.admin: which drive and that it is held back, not Proxmox VE's
            # words for it, and not who ran a fix
            for g in a['pending']:
                g['blocked'] = [{'drive': b['drive'], 'why': AIO_BLOCKED} for b in g['blocked']]
            a['fixed_recently'] = [{k: r[k] for k in r if k != 'by'} for r in a['fixed_recently']]
        v['aio'] = {'autofix': a['autofix'], 'pending': a['pending'], 'fixed_recently': a['fixed_recently']}
        have = v.get('scripts') or {}
        v['scripts'] = {'shipped': ship[0] if ship else None,
                        'nodes': {n: have.get(n) for n in sorted(set(v.get('nodes') or {}) | set(have))}}
        v['job_id'] = running.get(ocfs2_jobs.claim_of(cluster_id, v['domain'])) if d else None
    # the fill level as the lock counts it, the LUN under each datastore and what its disks
    # are promised
    from pegaprox.core import ocfs2_grow
    ocfs2_grow.status_fields(cluster_id, views)
    ocfs2_provision.status_fields(views)
    return running.get(ocfs2_jobs.claim_of(cluster_id))


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/volumes', methods=['GET'])
@require_auth(perms=['storage.view'])
def ocfs2_datastore_volumes(cluster_id, storeid):
    """The volumes of one datastore as the status look last read them, the ones that take the most space first; from the cache only"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    user = _caller()
    # the SAN of the hosts, as the status
    cerr = require_unconfined(cluster_id, user=user)
    if cerr:
        return cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    refusal = plan_consent.standby_refusal('This is a standby instance: the OCFS2 status is kept on the active one')
    if refusal:
        return refusal
    try:
        got = ocfs2_provision.volumes(cluster_id, storeid)
    except Exception as e:
        log.warning(f"[OCFS2] volumes of {storeid} on {cluster_id}: {e}")
        return jsonify({'error': 'The OCFS2 domains could not be read'}), 500
    if got is None:
        return jsonify({'error': f'{storeid} is no datastore of an OCFS2 domain of this cluster'}), 404
    got['hidden'] = 0
    if not has_permission(user, 'cluster.admin'):
        # the guests behind the volumes, as the status names them: only those the caller may see
        allowed = user_vm_access(user, cluster_id)
        rows = [r for r in got['volumes'] if r['vmid'] is not None and allowed(r['vmid'])]
        got['hidden'] = len(got['volumes']) - len(rows)
        got['volumes'] = rows
    return jsonify(got)


@bp.route('/api/clusters/<cluster_id>/ocfs2/discover', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_discover(cluster_id):
    """OCFS2 domains on the nodes of the cluster that PegaProx does not manage; reads every node once"""
    mgr, err = _live(cluster_id)
    if err:
        return err
    known, err = _cluster_nodes(mgr)
    if err:
        return err
    nodes = sorted(known)
    if len(nodes) > NODES_MAX * 2:
        return _bad(f'This cluster has more than {NODES_MAX * 2} nodes; a discovery reads at most that many')
    try:
        with _OneAtATime(cluster_id):
            probes = _probe(mgr, nodes, known, full=False)
            storages = ocfs2_health.pve_list(mgr, '/storage')
            cnodes = ocfs2_health.pve_list(mgr, '/cluster/config/nodes') or []
            names = [e.get('node') or e.get('name') for e in cnodes]
            found = ocfs2_health.note_discovery(cluster_id, probes, storages,
                                                [n for n in names if isinstance(n, str)])
    except _Busy:
        return _busy_answer()
    except Exception as e:
        log.warning(f"[OCFS2] discovery on {cluster_id}: {e}")
        return jsonify({'error': 'The discovery could not be completed'}), 500
    # a cluster.conf whose names o2cb would not take describes no domain this can show: said,
    # not left out
    odd = sorted(n for n, p in probes.items() if p.get('readable') and p['cluster_conf']['state'] == 'ok'
                 and p['cluster_conf']['present'] and p['cluster_conf']['parsed'] is None)
    return jsonify({'domains': found, 'nodes': _node_view(probes),
                    'ocfs2_nodes': sorted(n for n, p in probes.items() if ocfs2_health.has_ocfs2(p)),
                    'unknown': ([] if storages is not None else ['storages']) + [f'cluster.conf of {n}' for n in odd]})


@bp.route('/api/clusters/<cluster_id>/ocfs2/luns', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_luns(cluster_id):
    """The multipath LUNs of ?nodes= (the online nodes by default) and what keeps each from becoming an OCFS2 LUN"""
    mgr, err = _live(cluster_id)
    if err:
        return err
    nodes, known, err = _pick(mgr, required=False)
    if err:
        return err
    reaches = _reach(_caller())
    try:
        with _OneAtATime(cluster_id):
            probes = _probe(mgr, nodes, known, full=True)
            storages = ocfs2_health.pve_list(mgr, '/storage')
            if storages is None:
                # without storage.cfg a LUN in use there would look free
                return jsonify({'error': 'Proxmox VE did not list the storages of this cluster'}), 502
            wwids = set()
            for p in probes.values():
                if p.get('readable') and p['blockdev']['state'] == 'ok':
                    wwids.update(p['blockdev']['maps'])
            foreign, unread, hidden = _foreign(cluster_id, sorted(wwids), reaches)
            domains = ocfs2_state.list_domains(cluster_id)
            named = {lun['wwid']: lun['array_key'] for d in domains
                     for lun in d['luns'] if lun['array_source'] == 'admin' and lun['array_key']}
            luns = ocfs2_eval.lun_candidates(nodes, probes, storages=storages, foreign=foreign, labels=named)
            # a heartbeat LUN a domain had before: Add heartbeat LUN takes it back as it is
            for lun in luns:
                lun['former_region'] = next((dict(f, domain=d['name']) for d in domains
                                             for f in [ocfs2_regions.former_region(d, probes, lun['wwid'])] if f), None)
    except _Busy:
        return _busy_answer()
    except Exception as e:
        log.warning(f"[OCFS2] LUN list of {cluster_id}: {e}")
        return jsonify({'error': 'The LUNs could not be listed'}), 500
    if unread or hidden:
        which = ', '.join(unread + ([f'{hidden} other cluster(s)'] if hidden else []))
        for lun in luns:
            lun['refusals'].append(ocfs2_eval.item(
                'lun_other_cluster_unreadable', 'refusal',
                f"The storages of {which} could not be read: whether another PegaProx cluster uses "
                f"{lun['wwid']} is not known.", wwid=lun['wwid'], clusters=unread))
            lun['eligible'] = False
    return jsonify({'luns': luns, 'nodes': _node_view(probes), 'unread_clusters': unread,
                    'unread_other_clusters': hidden})


@bp.route('/api/clusters/<cluster_id>/ocfs2/luns/<wwid>/check', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_lun_check(cluster_id, wwid):
    """The deep check of one LUN on ?nodes= (the online nodes by default); reads only, takes up to minutes"""
    if not (isinstance(wwid, str) and ocfs2_probe.DEEP_WWID.match(wwid) and ocfs2_state.WWID_RE.fullmatch(wwid)):
        return _bad('This is not a WWID')
    mgr, err = _live(cluster_id)
    if err:
        return err
    nodes, known, err = _pick(mgr, required=False)
    if err:
        return err
    try:
        with _OneAtATime(cluster_id):
            res = {n: ocfs2_probe.deep_unreadable(f'{n} is not online in Proxmox VE', wwid)
                   for n in nodes if not known.get(n)}
            todo = [n for n in nodes if known.get(n)]
            if todo:
                res.update(ocfs2_probe.deep_check_nodes(mgr, todo, wwid, opener=_opener))
    except _Busy:
        return _busy_answer()
    sizes = [r['size_bytes'] for _n, r in sorted(res.items()) if r.get('readable') and r.get('size_bytes')]
    items = []
    for n in nodes:
        items.extend(ocfs2_eval.deep_check_items(n, res[n], size_bytes=sizes[0] if sizes else None))
    view = {n: {'readable': bool(r.get('readable')), 'error': r.get('error'), 'dm': r.get('dm'),
                'size_bytes': r.get('size_bytes'), 'samples_read': r['samples']['read'],
                'pr': r['pr']['state']} for n, r in sorted(res.items())}
    return jsonify({'wwid': wwid, 'ok': not ocfs2_eval.refused(items), 'items': items, 'nodes': view})


@bp.route('/api/clusters/<cluster_id>/ocfs2/preflight', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_preflight(cluster_id):
    """Whether the nodes in ?nodes= can form an OCFS2 domain; ?wwids= the LUNs chosen so far"""
    mgr, err = _live(cluster_id)
    if err:
        return err
    wwids, why = _names(request.args.get('wwids'), 'wwids', ocfs2_state.WWID_RE, WWIDS_MAX, 128)
    if why:
        return _bad(why)
    nodes, known, err = _pick(mgr, required=True)
    if err:
        return err
    try:
        with _OneAtATime(cluster_id):
            probes = _probe(mgr, nodes, known, full=False)
            cnodes = ocfs2_health.pve_list(mgr, '/cluster/config/nodes')
            if cnodes is None:
                return jsonify({'error': 'Proxmox VE did not list the corosync nodes of this cluster'}), 502
            res = ocfs2_eval.preflight(nodes, probes, cnodes, wwids=wwids,
                                       storages=ocfs2_health.pve_list(mgr, '/storage'))
    except _Busy:
        return _busy_answer()
    except Exception as e:
        log.warning(f"[OCFS2] preflight on {cluster_id}: {e}")
        return jsonify({'error': 'The preflight could not be completed'}), 500
    res['nodes'] = _node_view(probes)
    return jsonify(res)


# ---------------------------------------------------------------------------
# plans, changes and jobs
# ---------------------------------------------------------------------------

def _user():
    return request.session.get('user', 'unknown')


def _cluster(cluster_id, write=False):
    """(manager, None) for a plan or a change, else (None, the answer): the whole cluster,
    for a change ocfs2_enabled on, the active instance, a connected Proxmox VE cluster."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return None, cerr
    if write and not ocfs2_state.datastores_enabled():
        return None, (jsonify({'error': ocfs2_jobs.SWITCHED_OFF, 'code': 'switched_off'}), 403)
    refusal = plan_consent.standby_refusal(ocfs2_jobs.STANDBY)
    if refusal:
        return None, refusal
    mgr, err = get_connected_manager(cluster_id)
    if err:
        return None, err
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None, _bad('OCFS2 datastores are for Proxmox VE clusters')
    return mgr, None


def _writable(cluster_id):
    return _cluster(cluster_id, write=True)


def _refused(e):
    body = {'error': e.message}
    if e.code:
        body['code'] = e.code
    return jsonify(body), e.status


def _body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _password(data, action):
    """None when data['password'] is the caller's own, else the answer: as the custom
    scripts ask for it before they run on the nodes."""
    password = data.get('password')
    if not isinstance(password, str) or not password:
        return jsonify({'error': 'Confirm this with your password'}), 401
    usr = _user()
    ip = get_client_ip()
    # a wrong password is 401 and a right one goes on to the plan: without a budget a stolen
    # session could try passwords here as fast as it likes. Per account and per address,
    # the budget of the password check before other sensitive changes
    if not check_auth_action_rate_limit(f'ocfs2_password:{usr}', max_attempts=5, window=300) or \
            not check_auth_action_rate_limit(f'ocfs2_password_ip:{ip}', max_attempts=5, window=300):
        log_audit(usr, 'ocfs2.password_denied', f'Too many password attempts, {action} refused', ip_address=ip)
        return jsonify({'error': 'Too many password attempts. Try again in 5 minutes.'}), 429
    rec = load_users().get(usr) or {}
    salt, digest = rec.get('password_salt', ''), rec.get('password_hash', '')
    if not salt or not digest or not verify_password(password, salt, digest):
        log_audit(usr, 'ocfs2.password_denied', f'Wrong password for {action}', ip_address=ip)
        return jsonify({'error': 'Invalid password'}), 401
    return None


def _flag(raw, default):
    """A 0/1 of the query string; None for anything else."""
    if raw is None:
        return default
    return _BOOL.get(raw)


def _text(raw, limit):
    if not isinstance(raw, str) or len(raw) > limit or _CONTROL.search(raw):
        return None
    return raw.strip()


def _one(raw, rx):
    return raw if isinstance(raw, str) and rx.fullmatch(raw) else None


def _create_params(nodes, hb, arrays, name, packages, aio, ha_maint, *, store, array=None, region_target=None,
                   primary_array=None, placement_ack=False, single_region_ack=False, dead_time=None,
                   kernel_check=None, kernel_pin_guard=True):
    """(params, error) of a domain plan, the same from the query and from the body. store: the
    first datastore as _store_params read it; hb the extra heartbeat LUNs (none at all is
    fine), arrays one name per heartbeat LUN ('' leaves it to the probe). dead_time goes into
    the params only when it is fast, plan_nodes (in store) only when given: a plain domain
    plans the same with or without them. A check after setup reboots a node, so it is there
    only when asked for (kernel_check after); the guard only when switched off."""
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= NODES_MAX or \
            not all(isinstance(n, str) and ocfs2_state.NODE_RE.fullmatch(n) for n in nodes) or \
            len(set(nodes)) != len(nodes):
        return None, 'nodes: the node names, each once'
    if not isinstance(hb, list) or len(hb) > ocfs2_flows.HB_MAX or \
            not all(isinstance(w, str) and ocfs2_state.WWID_RE.fullmatch(w) for w in hb) or len(set(hb)) != len(hb):
        return None, f'hb: the WWIDs of up to {ocfs2_flows.HB_MAX} heartbeat LUNs, each once'
    # no comma: the plan's query string lists the labels comma separated, the POST would
    # read one label where the plan read two
    if not isinstance(arrays, list) or len(arrays) != len(hb) or \
            any(_text(a, ocfs2_flows.LABEL_MAX) is None or ',' in a for a in arrays):
        return None, 'arrays: one array or controller name for each heartbeat LUN, up to 64 characters, no comma'
    if array is not None and (_text(array, ocfs2_flows.LABEL_MAX) is None or ',' in array):
        return None, 'array: the array or controller of the datastore LUN, up to 64 characters, no comma'
    if region_target is not None and (type(region_target) is not int or region_target not in ocfs2_state.REGION_TARGETS):
        return None, 'region_target: ' + ', '.join(map(str, ocfs2_state.REGION_TARGETS))
    if primary_array is not None and (_text(primary_array, ocfs2_flows.LABEL_MAX) is None or ',' in primary_array):
        return None, 'primary_array: an array name, up to 64 characters, no comma'
    name = _text(name if name is not None else '', ocfs2_flows.NAME_MAX)
    if name is None:
        return None, 'name: up to 64 characters'
    if dead_time is not None and dead_time not in ocfs2_eval.DEAD_TIME_MODES:
        return None, f"dead_time: {' or '.join(ocfs2_eval.DEAD_TIME_MODES)}"
    if kernel_check is not None and kernel_check not in ocfs2_state.KQ_CHOICES:
        return None, f"kernel_check: {' or '.join(ocfs2_state.KQ_CHOICES)}"
    if not isinstance(kernel_pin_guard, bool):
        return None, 'kernel_pin_guard: true or false'
    if store.get('plan_nodes') is not None and store['plan_nodes'] < len(nodes):
        return None, f'plan_nodes: at least the {len(nodes)} nodes the domain starts with'
    for key, v in (('packages', packages), ('aio_autofix', aio), ('ha_maintenance', ha_maint),
                   ('placement_ack', placement_ack), ('single_region_ack', single_region_ack)):
        if not isinstance(v, bool):
            return None, f'{key}: true or false'
    return dict(store, nodes=sorted(nodes), hb=list(hb), arrays=[_text(a, ocfs2_flows.LABEL_MAX) for a in arrays],
                name=name, packages=packages, aio_autofix=aio, ha_maintenance=ha_maint,
                array=_text(array, ocfs2_flows.LABEL_MAX) if array else '',
                region_target=region_target or ocfs2_state.REGION_TARGET_DEFAULT,
                primary_array=_text(primary_array, ocfs2_flows.LABEL_MAX) if primary_array else '',
                placement_ack=placement_ack, single_region_ack=single_region_ack,
                **({'dead_time': 'fast'} if dead_time == 'fast' else {}),
                **({'kernel_check': 'after'} if kernel_check == 'after' else {}),
                **({} if kernel_pin_guard else {'kernel_pin_guard': False})), None


def _region_store_params(array, region_pref, placement_ack):
    """(params, error): what a new datastore says of its regions, the same from both sides."""
    if array is not None and (_text(array, ocfs2_flows.LABEL_MAX) is None or ',' in array):
        return None, 'array: the array or controller of the LUN, up to 64 characters, no comma'
    if region_pref is not None and region_pref not in ocfs2_state.REGION_PREFS:
        return None, 'region_pref: ' + ', '.join(ocfs2_state.REGION_PREFS)
    if not isinstance(placement_ack, bool):
        return None, 'placement_ack: true or false'
    # only what differs from the defaults: a plain datastore plans the same with or without them
    out = {}
    if array:
        out['array'] = _text(array, ocfs2_flows.LABEL_MAX)
    if region_pref and region_pref != 'auto':
        out['region_pref'] = region_pref
    if placement_ack:
        out['placement_ack'] = True
    return out, None


def _int_or(raw):
    """A whole number of the query string, the raw value for anything else (refused later)."""
    return int(raw) if isinstance(raw, str) and _SLOTS.fullmatch(raw) else raw


def _store_params(wwid, storeid, slots, mode, with_slots=True, *, preallocation=None, guest_trim=None,
                  space_reclaim=None, keep_unset=False, plan_nodes=None, thin_ack=False):
    """(params, error) of a new datastore, the same from the query and from the body; also the
    datastore part of a domain plan. guest_trim True, False or None (the default). keep_unset:
    a preallocation left out stays None, for an import that keeps the one of a storage it
    takes over. plan_nodes: the most nodes the domain is planned for, which sets the slots;
    in the params only when given. thin_ack: the admin's word that thin disks may lose writes
    on the current kernels, which a plan that sets preallocation off asks; only when true."""
    if _one(wwid, ocfs2_state.WWID_RE) is None:
        return None, 'wwid: not a WWID'
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return None, 'storeid: a storage id, a letter first, letters, digits, . _ - after it'
    if mode not in ocfs2_state.SNAPSHOT_MODES:
        return None, "snapshot_mode: 'internal' or 'volume-chain'"
    if preallocation is not None and preallocation not in ocfs2_state.PREALLOC_MODES:
        return None, f"preallocation: one of {', '.join(ocfs2_state.PREALLOC_MODES)}"
    if guest_trim is not None and not isinstance(guest_trim, bool):
        return None, 'guest_trim: true or false'
    if space_reclaim is not None and space_reclaim not in ocfs2_state.RECLAIM_MODES:
        return None, f"space_reclaim: one of {', '.join(ocfs2_state.RECLAIM_MODES)}"
    if plan_nodes is not None and (type(plan_nodes) is not int or not 1 <= plan_nodes <= ocfs2_state.PLAN_NODES_MAX):
        return None, f'plan_nodes: a whole number from 1 to {ocfs2_state.PLAN_NODES_MAX}'
    if not isinstance(thin_ack, bool):
        return None, 'thin_ack: true or false'
    out = {'wwid': wwid, 'storeid': storeid, 'snapshot_mode': mode,
           'preallocation': preallocation if preallocation is not None or keep_unset
           else ocfs2_flows.DEFAULT_PREALLOCATION,
           'guest_trim': ocfs2_eval.GUEST_TRIM_DEFAULT if guest_trim is None else guest_trim,
           'space_reclaim': space_reclaim or ocfs2_flows.DEFAULT_RECLAIM}
    if with_slots:
        if type(slots) is not int or not 0 <= slots <= ocfs2_state.SLOTS_MAX:
            return None, f'slots: a whole number up to {ocfs2_state.SLOTS_MAX}'
        out['slots'] = slots
    if plan_nodes is not None:
        out['plan_nodes'] = plan_nodes
    if thin_ack:
        out['thin_ack'] = True
    return out, None


def _mount_params(storeid, release):
    # release goes into the params only when asked for: the plan of a plain mount is the same
    # from the query and the body
    return {'storeid': storeid, 'release': True} if release else {'storeid': storeid}


def _query_params(op):
    """(params, error) of GET /plan."""
    a = request.args
    if op == 'domain-create':
        got, why = _names(a.get('nodes'), 'nodes', ocfs2_state.NODE_RE, NODES_MAX, 128)
        if why or got is None:
            return None, why or 'nodes: none given'
        hb, why = _names(a.get('hb'), 'hb', ocfs2_state.WWID_RE, 32, 128)
        if why:
            return None, why
        hb = hb or []
        raw = a.get('arrays')
        if raw is None:
            arrays = [''] * len(hb)
        else:
            arrays = raw.split(',') if isinstance(raw, str) and len(raw) <= 32 * 65 else None
        trim = a.get('guest_trim')
        store, why = _store_params(a.get('wwid'), a.get('storeid'), _int_or(a.get('slots', '0')),
                                   a.get('snapshot_mode', 'internal'), preallocation=a.get('preallocation'),
                                   guest_trim=None if trim is None else _BOOL.get(trim, trim),
                                   space_reclaim=a.get('space_reclaim'),
                                   plan_nodes=_int_or(a.get('plan_nodes')) if a.get('plan_nodes') else None,
                                   thin_ack=_flag(a.get('thin_ack'), False))
        if why:
            return None, why
        return _create_params(got, hb, arrays, a.get('name', ''), _flag(a.get('packages'), False),
                              _flag(a.get('aio_autofix'), True), _flag(a.get('ha_maintenance'), True), store=store,
                              array=a.get('array') or None, region_target=_int_or(a.get('region_target'))
                              if a.get('region_target') else None, primary_array=a.get('primary_array') or None,
                              placement_ack=_flag(a.get('placement_ack'), False),
                              single_region_ack=_flag(a.get('single_region_ack'), False),
                              dead_time=a.get('dead_time'), kernel_check=a.get('kernel_check'),
                              kernel_pin_guard=_flag(a.get('kernel_pin_guard'), True))
    if op in ('datastore-create', 'datastore-import'):
        raw = a.get('slots', '0')
        # ASCII digits only: str.isdigit() also takes a superscript two, which int() refuses
        slots = int(raw) if isinstance(raw, str) and _SLOTS.fullmatch(raw) else None
        trim = a.get('guest_trim')
        params, why = _store_params(a.get('wwid'), a.get('storeid'), slots, a.get('snapshot_mode', 'internal'),
                                    with_slots=op == 'datastore-create', preallocation=a.get('preallocation'),
                                    guest_trim=None if trim is None else _BOOL.get(trim, trim),
                                    space_reclaim=a.get('space_reclaim'), keep_unset=op == 'datastore-import',
                                    plan_nodes=_int_or(a.get('plan_nodes')) if a.get('plan_nodes') else None,
                                    thin_ack=_flag(a.get('thin_ack'), False))
        if why:
            return None, why
        more, why = _region_store_params(a.get('array'), a.get('region_pref'), _flag(a.get('placement_ack'), False))
        return (None, why) if why else (dict(params, **more), None)
    if op == 'datastore-delete':
        sid = _one(a.get('storeid'), ocfs2_state.STOREID_RE)
        keep, ack = _flag(a.get('keep_as_heartbeat'), False), _flag(a.get('placement_ack'), False)
        if sid is None:
            return None, 'storeid: a storage id'
        if keep is None or ack is None:
            return None, 'keep_as_heartbeat and placement_ack: 0 or 1'
        return _delete_params(sid, keep, ack), None
    if op == 'datastore-mount':
        sid = _one(a.get('storeid'), ocfs2_state.STOREID_RE)
        release = _flag(a.get('release'), False)
        if sid is None:
            return None, 'storeid: a storage id'
        if release is None:
            return None, 'release: 0 or 1'
        return _mount_params(sid, release), None
    fn = ocfs2_flows.params_of(op)
    if fn is not None:
        try:
            return fn(a), None
        except ocfs2_flows.ParamError as e:
            return None, str(e)
    return {}, None


def _delete_params(sid, keep, ack):
    # the region keys only when set: a plain delete plans the same with or without them
    out = {'storeid': sid}
    if keep:
        out['keep_as_heartbeat'] = True
    if ack:
        out['placement_ack'] = True
    return out


def _typed(data, hb, ack=False):
    """Whether data['typed'] is the last characters of every LUN that gets formatted. ack: one
    more text may follow, the acknowledgement a fast dead time can ask; the job compares the
    whole list with what its plan asks."""
    want = [w[-ocfs2_flows.TYPE_LAST:] for w in hb]
    got = data.get('typed')
    if not isinstance(got, list):
        return False
    return got == want or (ack and len(got) == len(want) + 1 and got[:-1] == want and isinstance(got[-1], str))


def _start(cluster_id, mgr, op, params, data, vet=None):
    # 202 once the job holds the claim: the job reads the plan again before its first step and
    # ends failed, with the reason, where it no longer is the one agreed to
    try:
        view = ocfs2_flows.start(op, cluster_id, mgr, params, data.get('digest'), _user(), get_client_ip(),
                                 _reach(_caller()), typed=data.get('typed'), vet=vet, answer_first=True)
    except ocfs2_jobs.Refused as e:
        return _refused(e)
    except Exception as e:
        log.warning(f"[OCFS2] {op} on {cluster_id} did not start: {type(e).__name__}: {e}")
        return jsonify({'error': 'The job could not be started'}), 500
    return jsonify({'success': True, 'job_id': view['id'], 'job': view}), 202


def _guests_vet(cluster_id, key, perms):
    """vet of ocfs2_flows.start: every guest the plan's ctx[key] lists ({'vmid', 'type'}) needs
    each of `perms` for the caller, as the guest's own route asks it (a disk move vm.config,
    a shutdown vm.stop). Read on the plan the job runs, so no guest it reaches is left out."""
    user = _caller()

    def vet(plan):
        for vmid, kind in sorted({(int(g['vmid']), g.get('type') or 'qemu') for g in plan.ctx.get(key) or ()}):
            for perm in perms:
                if not user_can_access_vm(user, cluster_id, vmid, perm, kind):
                    return f'Permission denied: {perm} on guest {vmid}'
        return None
    return vet


def _vmids_vet(cluster_id, perm):
    """vet of the one-click fixes: the VMs a fix is about to change, the ones it picked from the
    status included, each need `perm` for the caller, as a config change of the VM asks it.
    MK Dec 2026 - a role with cluster.admin but without vm.config on a VM reached its disks
    through the fix"""
    user = _caller()

    def vet(vmids):
        for vmid in sorted(vmids):
            if not user_can_access_vm(user, cluster_id, int(vmid), perm, 'qemu'):
                return f'Permission denied: {perm} on VM {vmid}'
        return None
    return vet


def _typed_storeid(data, storeid):
    # what the plan of a repair or a slot change asks to type, known here without the plan
    if data.get('typed') != [storeid]:
        return jsonify({'error': ocfs2_flows.TYPED_WRONG, 'code': 'typed'}), 400
    return None


def _digest_given(data):
    if plan_consent.digest_of(data.get('digest')) is None:
        return jsonify({'error': 'digest: the digest of the plan you agreed to', 'code': 'consent_required'}), 400
    return None


@bp.route('/api/clusters/<cluster_id>/ocfs2/plan', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_plan(cluster_id):
    """What an OCFS2 change (?op=) would do, with the digest its POST agrees to; reads only"""
    op = request.args.get('op')
    known = ocfs2_flows.ops()
    if op not in known:
        return _bad(f"op: one of {', '.join(known)}")
    params, why = _query_params(op)
    if why:
        return _bad(why)
    mgr, err = _cluster(cluster_id)
    if err:
        return err
    try:
        with _OneAtATime(cluster_id):
            plan = ocfs2_flows.make_plan(op, cluster_id, mgr, params, _reach(_caller()))
    except _Busy:
        return _busy_answer()
    except ocfs2_flows.PlanError as e:
        return jsonify({'error': e.message}), e.status
    except Exception as e:
        log.warning(f"[OCFS2] plan {op} of {cluster_id}: {type(e).__name__}: {e}")
        return jsonify({'error': 'The plan could not be made'}), 500
    return jsonify(plan.public())


@bp.route('/api/clusters/<cluster_id>/ocfs2/domain', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_domain_create(cluster_id):
    """Prepare the OCFS2 domain of the plan agreed to with its first datastore: firewall, packages, node files, mkfs, heartbeat regions, o2cb, the storage"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    hb = data.get('hb', [])
    if not isinstance(hb, list) or not all(isinstance(h, dict) and set(h) <= {'wwid', 'array'} for h in hb):
        return _bad('hb: a list of {"wwid", "array"}')
    store, why = _store_params(data.get('wwid'), data.get('storeid'), data.get('slots', 0),
                               data.get('snapshot_mode', 'internal'), preallocation=data.get('preallocation'),
                               guest_trim=data.get('guest_trim'), space_reclaim=data.get('space_reclaim'),
                               plan_nodes=data.get('plan_nodes'), thin_ack=data.get('thin_ack', False))
    if why:
        return _bad(why)
    params, why = _create_params(data.get('nodes'), [h.get('wwid') for h in hb], [h.get('array', '') for h in hb],
                                 data.get('name', ''), data.get('packages', False), data.get('aio_autofix', True),
                                 data.get('ha_maintenance', True), store=store, array=data.get('array') or None,
                                 region_target=data.get('region_target'), primary_array=data.get('primary_array') or None,
                                 placement_ack=data.get('placement_ack', False),
                                 single_region_ack=data.get('single_region_ack', False),
                                 dead_time=data.get('dead_time'), kernel_check=data.get('kernel_check'),
                                 kernel_pin_guard=data.get('kernel_pin_guard', True))
    if why:
        return _bad(why)
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data)
    if bad:
        return bad
    if not _typed(data, [params['wwid']] + params['hb'], ack=params.get('dead_time') == 'fast'):
        return _bad('typed: the last 8 characters of the datastore LUN, then of every heartbeat LUN, in the order of '
                    'the plan, and the acknowledgement of the fast dead time where the plan asks it')
    bad = _password(data, 'preparing an OCFS2 domain')
    if bad:
        return bad
    return _start(cluster_id, mgr, 'domain-create', params, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/domain', methods=['DELETE'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_domain_delete(cluster_id):
    """Tear the OCFS2 domain down; refused while it has a datastore or anything OCFS2 is mounted"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data) or _password(data, 'removing the OCFS2 domain')
    if bad:
        return bad
    return _start(cluster_id, mgr, 'domain-delete', {}, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores', methods=['POST'])
@require_auth(perms=['cluster.admin', 'storage.create'])
def ocfs2_datastore_create(cluster_id):
    """Format an empty LUN as a datastore of the domain and create its Proxmox VE storage"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    params, why = _store_params(data.get('wwid'), data.get('storeid'), data.get('slots', 0),
                                data.get('snapshot_mode', 'internal'), preallocation=data.get('preallocation'),
                                guest_trim=data.get('guest_trim'), space_reclaim=data.get('space_reclaim'),
                                plan_nodes=data.get('plan_nodes'), thin_ack=data.get('thin_ack', False))
    if why:
        return _bad(why)
    more, why = _region_store_params(data.get('array'), data.get('region_pref'), data.get('placement_ack', False))
    if why:
        return _bad(why)
    params.update(more)
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data)
    if bad:
        return bad
    if not _typed(data, [params['wwid']]):
        return _bad('typed: the last 8 characters of the WWID of the LUN')
    bad = _password(data, f"formatting {params['wwid']}")
    if bad:
        return bad
    return _start(cluster_id, mgr, 'datastore-create', params, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/import', methods=['POST'])
@require_auth(perms=['cluster.admin', 'storage.create'])
def ocfs2_datastore_import(cluster_id):
    """Take over an OCFS2 of this domain on a LUN as a datastore; nothing is formatted"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    params, why = _store_params(data.get('wwid'), data.get('storeid'), None, data.get('snapshot_mode', 'internal'),
                                with_slots=False, preallocation=data.get('preallocation'),
                                guest_trim=data.get('guest_trim'), space_reclaim=data.get('space_reclaim'),
                                keep_unset=True, plan_nodes=data.get('plan_nodes'),
                                thin_ack=data.get('thin_ack', False))
    if why:
        return _bad(why)
    more, why = _region_store_params(data.get('array'), data.get('region_pref'), data.get('placement_ack', False))
    if why:
        return _bad(why)
    params.update(more)
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data) or _password(data, f"taking over {params['wwid']}")
    if bad:
        return bad
    return _start(cluster_id, mgr, 'datastore-import', params, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>', methods=['DELETE'])
@require_auth(perms=['cluster.admin', 'storage.delete'])
def ocfs2_datastore_delete(cluster_id, storeid):
    """Remove a datastore: its storage, its mount on every node, its files; the LUN keeps its filesystem"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    keep, ack = data.get('keep_as_heartbeat', False), data.get('placement_ack', False)
    if not isinstance(keep, bool) or not isinstance(ack, bool):
        return _bad('keep_as_heartbeat and placement_ack: true or false')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data) or _password(data, f'removing the datastore {storeid}')
    if bad:
        return bad
    return _start(cluster_id, mgr, 'datastore-delete', _delete_params(storeid, keep, ack), data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/mount', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def ocfs2_datastore_mount(cluster_id, storeid):
    """Mount a datastore where it is missing, or bring it back from an offline hold; never formats, never writes the filesystem"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    release = data.get('release', False)
    if not isinstance(release, bool):
        return _bad('release: true or false')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data)
    if bad:
        return bad
    if release:
        # mounting a filesystem fsck did not pass is a storage decision, and a costly one
        if not has_permission(_caller(), 'storage.config'):
            return jsonify({'error': 'Releasing a datastore without a clean check needs storage.config',
                            'code': 'storage_config_required'}), 403
        bad = _password(data, f'releasing {storeid} without a clean check')
        if bad:
            return bad
    return _start(cluster_id, mgr, 'datastore-mount', _mount_params(storeid, release), data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/scripts', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_scripts_update(cluster_id):
    """Write the node scripts this PegaProx ships to every reachable node of the domain, without a remount"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data)
    if bad:
        return bad
    return _start(cluster_id, mgr, 'scripts-update', {}, data)


def _domain_view(d):
    return {'name': d['name'], 'display_name': d['display_name'], 'cluster_id': d['cluster_id'],
            'threshold': d['threshold'], 'managed': True, 'options': _options_of(d),
            'nodes': [{'node': n['node'], 'number': n['number']} for n in d['nodes']],
            'datastores': [{'storeid': s['storeid'], 'snapshot_mode': s['snapshot_mode'],
                            'size_bytes': s['size_bytes']} for s in d['datastores']]}


# what the database alone keeps; HA maintenance goes into domain.conf through a job
_DB_OPTIONS = ('aio_autofix', 'ha_expected', 'pause_on_error')
_OPTION_TEXT = {'aio_autofix': 'aio auto-fix', 'ha_expected': 'HA expected for its guests',
                'pause_on_error': 'pause new disks on an I/O error'}


@bp.route('/api/clusters/<cluster_id>/ocfs2/domain/options', methods=['PUT'])
@require_auth(perms=['cluster.admin'])
def ocfs2_domain_options(cluster_id):
    """The options of the domain: aio auto-fix, HA coverage and pause on error (database), HA maintenance on a missing mount (domain.conf, a job)"""
    data = _body()
    if data is None or not data or not set(data) <= set(_DB_OPTIONS) | {'ha_maintenance'} or \
            not all(isinstance(v, bool) for v in data.values()):
        return _bad('aio_autofix, ha_maintenance, ha_expected and pause_on_error: true or false, at least one of them')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    try:
        found = ocfs2_state.list_domains(cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] domains of {cluster_id}: {e}")
        return jsonify({'error': 'The OCFS2 domains could not be read'}), 500
    if not found:
        return jsonify({'error': 'PegaProx manages no OCFS2 domain in this cluster'}), 404
    if len(found) > 1:
        return jsonify({'error': 'This cluster has more than one OCFS2 domain in the database'}), 409
    d = found[0]
    label = getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id
    view = None
    # the job first: when it is refused, the aio switch stays as it was too
    if 'ha_maintenance' in data and data['ha_maintenance'] != d['ha_maintenance']:
        try:
            view = ocfs2_flows.start_options(cluster_id, d, data['ha_maintenance'], _user(), get_client_ip())
        except ocfs2_jobs.Refused as e:
            return _refused(e)
    changed = {k: data[k] for k in _DB_OPTIONS if k in data and data[k] != d.get(k)}
    if changed:
        if not ocfs2_state.update_domain(d['name'], cluster_id, **changed):
            # MK Dec 2026 - a teardown took the domain away since it was read: nothing was kept
            body = {'error': 'The OCFS2 domain is gone from the database; nothing was changed'}
            if view:
                body.update(job_id=view['id'], job=view)
            return jsonify(body), 404
        log_audit(_user(), 'ocfs2.domain.options',
                  f"OCFS2 domain {d['name']}: " + ', '.join(f"{_OPTION_TEXT[k]} {'on' if v else 'off'}"
                                                            for k, v in sorted(changed.items())),
                  ip_address=get_client_ip(), cluster=label, cluster_id=cluster_id)
        d = ocfs2_state.get_domain(d['name'], cluster_id) or d
    if view:
        return jsonify({'success': True, 'job_id': view['id'], 'job': view, 'domain': _domain_view(d)}), 202
    return jsonify({'success': True, 'domain': _domain_view(d)})


@bp.route('/api/clusters/<cluster_id>/ocfs2/aio-fix', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def ocfs2_aio_fix(cluster_id):
    """aio=native (threads for a cache that is not direct) on the guests and drives the status lists, as a job"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    # as sent: left out or [] is every guest the status lists, anything else that is not a
    # list of guests is refused there, never read as "all"
    guests = data.get('guests')
    try:
        row = ocfs2_aio.start_fix(cluster_id, guests, _user(), get_client_ip(), vet=_vmids_vet(cluster_id, 'vm.config'))
    except ocfs2_aio.FixRefused as e:
        return _refused(e)
    view = ocfs2_jobs.view(row)
    return jsonify({'success': True, 'job_id': view['id'], 'job': view}), 202


def _jobs_gate(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    return plan_consent.standby_refusal('This is a standby instance: the OCFS2 jobs run on the active one')


@bp.route('/api/clusters/<cluster_id>/ocfs2/jobs', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_jobs_list(cluster_id):
    """The OCFS2 jobs of the cluster, newest first, at most 50"""
    err = _jobs_gate(cluster_id)
    if err:
        return err
    # MK Dec 2026 - only the jobs of this cluster: a read of one cluster does not end the jobs of
    # another, the status loop sweeps them all
    ocfs2_jobs.sweep(cluster_id=cluster_id)
    try:
        return jsonify({'jobs': [_with_kq(j) for j in ocfs2_jobs.jobs(cluster_id)]})
    except Exception as e:
        log.warning(f"[OCFS2] jobs of {cluster_id}: {e}")
        return jsonify({'error': 'The OCFS2 jobs could not be read'}), 500


@bp.route('/api/clusters/<cluster_id>/ocfs2/jobs/<job_id>', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_job_get(cluster_id, job_id):
    """One OCFS2 job with its step log"""
    err = _jobs_gate(cluster_id)
    if err:
        return err
    ocfs2_jobs.sweep(cluster_id=cluster_id)
    view = ocfs2_jobs.job(cluster_id, job_id)
    if view is None:
        return jsonify({'error': 'Job not found'}), 404
    return jsonify(_with_kq(view))


def _with_kq(view):
    """A job view; a kernel check carries where it stands as well (kq)."""
    if view.get('kind') == 'kernel-qualify':
        row = ocfs2_state.get_kernel_run(view['id']) or {}
        pinned = row.get('pinned')
        view = dict(view, kq={'node': row.get('node'), 'kernel': row.get('kernel'), 'variant': row.get('variant'),
                              'step': row.get('step') or None, 'soak_until': row.get('soak_until'),
                              'checks': row.get('checks') or [], 'result': row.get('result') or None,
                              'pinned': {'kernel': pinned.get('kernel'), 'reason': pinned.get('reason')}
                              if pinned else None})
    return view


# ---------------------------------------------------------------------------
# heartbeat regions
# ---------------------------------------------------------------------------

def _region_start(cluster_id, op, data, action):
    """A region op of core/ocfs2_regions.py from its body: the module's own PARAMS read it the
    way they read the plan's query, so both make one digest."""
    if data is None:
        return _bad('The request body must be a JSON object')
    try:
        params = ocfs2_flows.params_of(op)(data)
    except ocfs2_flows.ParamError as e:
        return _bad(str(e))
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data)
    if bad:
        return bad
    if op == 'heartbeat-add' and not _typed(data, [params['wwid']]):
        return _bad('typed: the last 8 characters of the WWID of the LUN')
    bad = _password(data, action)
    if bad:
        return bad
    return _start(cluster_id, mgr, op, params, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/heartbeat-luns', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_heartbeat_add(cluster_id):
    """Format a LUN every node sees as a heartbeat LUN of the domain and make it a region on every node; one that carried a region of this domain before becomes one again without mkfs"""
    data = _body()
    return _region_start(cluster_id, 'heartbeat-add', data,
                         f"formatting {(data or {}).get('wwid')} as a heartbeat LUN")


@bp.route('/api/clusters/<cluster_id>/ocfs2/heartbeat-luns/release', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_heartbeat_release(cluster_id):
    """Heartbeat LUNs stop being regions on every node, another LUN taking their place first where the domain needs one"""
    return _region_start(cluster_id, 'heartbeat-release', _body(), 'releasing heartbeat LUNs')


@bp.route('/api/clusters/<cluster_id>/ocfs2/regions', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_regions_apply(cluster_id):
    """Rebalance or repair the heartbeat regions of the domain, take the nodes' state into the database, or rewrite stopped nodes"""
    return _region_start(cluster_id, 'regions-apply', _body(), 'changing the heartbeat regions')


@bp.route('/api/clusters/<cluster_id>/ocfs2/luns/<wwid>', methods=['PUT'])
@require_auth(perms=['cluster.admin', 'storage.config'])
def ocfs2_lun_update(cluster_id, wwid):
    """The array of a LUN of the domain (null: what the probe finds) and whether it should carry a heartbeat region; the database only"""
    if not (isinstance(wwid, str) and ocfs2_state.WWID_RE.fullmatch(wwid)):
        return _bad('This is not a WWID')
    data = _body()
    if data is None or not data or not set(data) <= {'array', 'region_pref'}:
        return _bad('array (a name, or null for the detected one) and region_pref: at least one of them')
    kw = {}
    if 'array' in data:
        a = data['array']
        if a is not None and (not isinstance(a, str) or not ocfs2_state.ARRAY_RE.fullmatch(a.strip())):
            return _bad('array: up to 64 characters without a comma, or null')
        kw['array_key'] = a.strip() if isinstance(a, str) else None
    if 'region_pref' in data:
        if data['region_pref'] not in ocfs2_state.REGION_PREFS:
            return _bad('region_pref: ' + ', '.join(ocfs2_state.REGION_PREFS))
        kw['region_pref'] = data['region_pref']
    mgr, err = _writable(cluster_id)
    if err:
        return err
    try:
        lun = ocfs2_state.set_lun(cluster_id, wwid, **kw)
    except ocfs2_state.Ocfs2StateError as e:
        return _bad(str(e))
    except Exception as e:
        log.warning(f"[OCFS2] LUN {wwid} of {cluster_id}: {type(e).__name__}: {e}")
        return jsonify({'error': 'The LUN could not be saved'}), 500
    if lun is None:
        return jsonify({'error': 'No OCFS2 domain of this cluster owns this LUN'}), 404
    label = getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id
    said = []
    if 'array_key' in kw:
        said.append(f"array {kw['array_key']}" if kw['array_key'] else 'array as detected')
    if 'region_pref' in kw:
        said.append(f"heartbeat {kw['region_pref']}")
    log_audit(_user(), 'ocfs2.lun.update', f"OCFS2 LUN {wwid}: {', '.join(said)}", ip_address=get_client_ip(),
              cluster=label, cluster_id=cluster_id)
    return jsonify({'success': True, 'lun': lun})


# --- the nodes of the domain ------------------------------------------------------------------

def _node_start(cluster_id, op, node, data, action, packages=False):
    """The POST of a node change: the params as the plan made them, the switch and the role,
    the digest, for a dead node its name typed, then the password."""
    params, why = ocfs2_members.body_params(op, node, packages)
    if why:
        return _bad(why)
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data)
    if bad:
        return bad
    if op == 'node-dead' and data.get('typed') != [params['node']]:
        return _bad('typed: the node name, as the plan asks')
    bad = _password(data, action)
    if bad:
        return bad
    return _start(cluster_id, mgr, op, params, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/domain/nodes', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_node_add(cluster_id):
    """Add a node of the cluster to the OCFS2 domain: its SAN and node files, every member one at a time, o2cb, the datastores"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    return _node_start(cluster_id, 'node-add', data.get('node'), data, 'adding a node to the OCFS2 domain',
                       data.get('packages', False))


@bp.route('/api/clusters/<cluster_id>/ocfs2/domain/nodes/<node>', methods=['DELETE'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_node_remove(cluster_id, node):
    """Take a node that is up out of the OCFS2 domain, take back an add that did not finish, or clean a node that left"""
    if not ocfs2_state.NODE_RE.fullmatch(node or ''):
        return _bad('node: a node name')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    return _node_start(cluster_id, 'node-remove', node, data, 'removing a node from the OCFS2 domain')


@bp.route('/api/clusters/<cluster_id>/ocfs2/domain/nodes/<node>/dead', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_node_dead(cluster_id, node):
    """Take a dead node out of the OCFS2 domain once it is out of the corosync membership and silent on every region"""
    if not ocfs2_state.NODE_RE.fullmatch(node or ''):
        return _bad('node: a node name')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    return _node_start(cluster_id, 'node-dead', node, data, 'removing a dead node from the OCFS2 domain')


# ---------------------------------------------------------------------------
# grow, evacuate, rejoin and the tested kernels
# ---------------------------------------------------------------------------

def _grow_switch():
    if not ocfs2_state.online_grow_enabled():
        from pegaprox.core import ocfs2_grow
        return jsonify({'error': ocfs2_grow.GROW_SWITCHED_OFF, 'code': 'grow_switched_off'}), 403
    return None


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/rescan', methods=['POST'])
@require_auth(perms=['cluster.admin', 'storage.config'])
def ocfs2_datastore_rescan(cluster_id, storeid):
    """Rescan the LUN of a datastore: every path reads its size again, then the multipath maps follow, one node at a time"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _grow_switch() or _digest_given(data)
    if bad:
        return bad
    return _start(cluster_id, mgr, 'datastore-rescan', {'storeid': storeid}, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/grow', methods=['POST'])
@require_auth(perms=['cluster.admin', 'storage.config'])
def ocfs2_datastore_grow(cluster_id, storeid):
    """Grow the filesystem of a datastore online to the size every node sees; it never shrinks again"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _grow_switch() or _digest_given(data) or _password(data, f'growing the datastore {storeid}')
    if bad:
        return bad
    return _start(cluster_id, mgr, 'datastore-grow', {'storeid': storeid}, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/evacuate', methods=['POST'])
@require_auth(perms=['cluster.admin', 'storage.config'])
def ocfs2_datastore_evacuate(cluster_id, storeid):
    """Move every disk of a datastore to the other datastores of the domain, each within the fill limit of its target"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data)
    if bad:
        return bad
    # each disk moves and its source goes, as a storage migration does: vm.config on every guest
    return _start(cluster_id, mgr, 'datastore-evacuate', {'storeid': storeid}, data,
                  vet=_guests_vet(cluster_id, 'moves', ('vm.config',)))


@bp.route('/api/clusters/<cluster_id>/ocfs2/domain/nodes/<node>/rejoin', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def ocfs2_node_rejoin(cluster_id, node):
    """Bring a node back into its domain: marker off, o2cb and the SAN unit up, every datastore mounted and probed"""
    if _one(node, ocfs2_state.NODE_RE) is None:
        return _bad('This is not a node name')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data)
    if bad:
        return bad
    return _start(cluster_id, mgr, 'maint-rejoin', {'node': node}, data)


_KERNEL_TEXT = 'a kernel release as uname -r prints it, or a series X.Y'


def _kernels_admin():
    """None for an admin whom no tenant or cluster list limits (the list holds for every
    cluster of the installation), else the answer. Fails closed."""
    try:
        from pegaprox.api.ha import _unconfined
        from pegaprox.utils.rbac import acts_as_admin
        user = _caller()
        if acts_as_admin(user) and _unconfined(user):
            return None
    except Exception as e:
        log.warning(f"[OCFS2] who changes the tested kernels could not be told: {e}")
    return jsonify({'error': 'The tested kernels are kept by administrators who are not limited to a tenant or to '
                             'specific clusters', 'code': 'OCFS2_ADMIN_ONLY'}), 403


def _kernel_list():
    from pegaprox.core import ocfs2_kernels
    # every cluster's checks: each entry says which cluster it rates a kernel for
    admin = ocfs2_state.list_kernels() + ocfs2_state.list_kernel_checks()
    return {'kernels': ocfs2_kernels.listing(admin), 'shipped': [e['release'] for e in ocfs2_kernels.SHIPPED],
            'issues': ocfs2_kernels.issue_list(), 'list_version': ocfs2_kernels.LIST_VERSION}


@bp.route('/api/ocfs2/kernels', methods=['GET'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_kernels_list():
    """The kernels OCFS2 ran on: those PegaProx ships, known bad ones, what administrators added, and what kernel checks rated on each cluster"""
    bad = _kernels_admin() or plan_consent.standby_refusal('This is a standby instance: the active one keeps the '
                                                           'tested kernels')
    if bad:
        return bad
    try:
        return jsonify(_kernel_list())
    except Exception as e:
        log.warning(f"[OCFS2] tested kernels: {e}")
        return jsonify({'error': 'The tested kernels could not be read'}), 500


@bp.route('/api/ocfs2/kernels', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_kernels_add():
    """Mark a kernel release or series as tested for OCFS2: a node of a domain then reboots into it"""
    from pegaprox.core import ocfs2_kernels
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    kernel, note = data.get('kernel'), data.get('note', '')
    if _one(kernel, ocfs2_state.KERNEL_RE) is None:
        return _bad(f'kernel: {_KERNEL_TEXT}')
    if _text(note, ocfs2_state.KERNEL_NOTE_MAX) is None:
        return _bad(f'note: text up to {ocfs2_state.KERNEL_NOTE_MAX} characters')
    bad = _kernels_admin() or plan_consent.standby_refusal(ocfs2_jobs.STANDBY)
    if bad:
        return bad
    bad = _password(data, f'marking the kernel {kernel} as tested')
    if bad:
        return bad
    if any(e['release'] == kernel for e in ocfs2_kernels.SHIPPED):
        return jsonify({'error': f'{kernel} is on the list PegaProx ships', 'code': 'kernel_shipped'}), 409
    try:
        added = ocfs2_state.add_kernel(kernel, _text(note, ocfs2_state.KERNEL_NOTE_MAX), _user())
    except ocfs2_state.Ocfs2StateError as e:
        return _bad(str(e))
    if not added:
        return jsonify({'error': f'{kernel} is on the list already', 'code': 'kernel_listed'}), 409
    log_audit(_user(), 'ocfs2.kernel.accept', f'Kernel {kernel} marked as tested for OCFS2'
              + (f': {_text(note, ocfs2_state.KERNEL_NOTE_MAX)}' if note else ''), ip_address=get_client_ip())
    return jsonify(dict(_kernel_list(), success=True))


@bp.route('/api/ocfs2/kernels/<kernel>', methods=['DELETE'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_kernels_remove(kernel):
    """Take a kernel an administrator added off the tested list, or with ?cluster= what a kernel check rated for that cluster; the shipped ones stay"""
    from pegaprox.core import ocfs2_kernels
    if _one(kernel, ocfs2_state.KERNEL_RE) is None:
        return _bad(f'This is not {_KERNEL_TEXT}')
    cluster = request.args.get('cluster')
    if cluster is not None and (not isinstance(cluster, str) or not cluster or len(cluster) > 64
                                or _CONTROL.search(cluster)):
        return _bad('cluster: the id of the cluster whose check entry goes')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    bad = _kernels_admin() or plan_consent.standby_refusal(ocfs2_jobs.STANDBY)
    if bad:
        return bad
    bad = _password(data, f'removing the kernel {kernel} from the tested list')
    if bad:
        return bad
    if cluster is not None:
        if not ocfs2_state.delete_kernel_check(cluster, kernel):
            return jsonify({'error': f'No kernel check of {kernel} is kept for that cluster'}), 404
        log_audit(_user(), 'ocfs2.kernel.remove', f'The kernel check entry of {kernel} on cluster {cluster} removed',
                  ip_address=get_client_ip(), cluster_id=cluster)
        return jsonify(dict(_kernel_list(), success=True))
    if any(e['release'] == kernel for e in ocfs2_kernels.SHIPPED):
        return jsonify({'error': f'{kernel} is on the list PegaProx ships and stays', 'code': 'kernel_shipped'}), 409
    if not ocfs2_state.delete_kernel(kernel):
        return jsonify({'error': f'{kernel} is not on the list'}), 404
    log_audit(_user(), 'ocfs2.kernel.remove', f'Kernel {kernel} taken off the tested list for OCFS2',
              ip_address=get_client_ip())
    return jsonify(dict(_kernel_list(), success=True))


# ---------------------------------------------------------------------------
# the data path: datastore options, the drive fix, guest recovery, fast clones
# ---------------------------------------------------------------------------

_DS_OPTIONS = ('fill_limit', 'preallocation', 'guest_trim', 'space_reclaim', 'subclusters', 'overcommit_warn',
               'write_barrier')
# what only keeps PegaProx's own operations off a datastore or makes its status warn, and writes
# nothing anywhere else: taken with the switch off
_DS_DB_ONLY = frozenset(('fill_limit', 'overcommit_warn'))
# the admin's word for a risky choice, which goes along with it and is no option of its own
_DS_ACKS = frozenset(('thin_ack', 'barrier_ack'))


def _ds_view(ds):
    return {'storeid': ds['storeid'], **{k: ds.get(k) for k in _DS_OPTIONS}, 'barrier_ack': ds.get('barrier_ack')}


def _ds_options_bad(data):
    """None when every option of the body is one this route takes, else the 400 text. thin_ack
    goes along with preallocation off, barrier_ack with write_barrier false."""
    if data is None or not set(data) - _DS_ACKS or not set(data) <= set(_DS_OPTIONS) | _DS_ACKS:
        return ('fill_limit, preallocation, guest_trim, space_reclaim, subclusters, overcommit_warn and '
                'write_barrier, at least one of them, thin_ack with preallocation off and barrier_ack with '
                'write_barrier false')
    for flag in sorted(_DS_ACKS):
        if not isinstance(data.get(flag, False), bool):
            return f'{flag}: true or false'
    if data.get('barrier_ack') and data.get('write_barrier') is not False:
        return 'barrier_ack: only with write_barrier false'
    fl = data.get('fill_limit', ocfs2_state.FILL_LIMIT_DEFAULT)
    if type(fl) is not int or not ocfs2_state.FILL_LIMIT_MIN <= fl <= ocfs2_state.FILL_LIMIT_MAX:
        return f'fill_limit: a whole number from {ocfs2_state.FILL_LIMIT_MIN} to {ocfs2_state.FILL_LIMIT_MAX}'
    ow = data.get('overcommit_warn')
    if ow is not None and (type(ow) is not int
                           or not ocfs2_state.OVERCOMMIT_WARN_MIN <= ow <= ocfs2_state.OVERCOMMIT_WARN_MAX):
        return (f'overcommit_warn: null for off, or a whole number from {ocfs2_state.OVERCOMMIT_WARN_MIN} to '
                f'{ocfs2_state.OVERCOMMIT_WARN_MAX}')
    if 'preallocation' in data and data['preallocation'] not in ocfs2_state.PREALLOC_MODES:
        return f"preallocation: one of {', '.join(ocfs2_state.PREALLOC_MODES)}"
    for flag in ('guest_trim', 'subclusters', 'write_barrier'):
        if flag in data and not isinstance(data[flag], bool):
            return f'{flag}: true or false'
    if 'space_reclaim' in data and data['space_reclaim'] not in ocfs2_state.RECLAIM_MODES:
        return f"space_reclaim: one of {', '.join(ocfs2_state.RECLAIM_MODES)}"
    return None


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/options', methods=['PUT'])
@require_auth(perms=['cluster.admin', 'storage.config'])
def ocfs2_datastore_options(cluster_id, storeid):
    """The options of a datastore: fill limit and overcommit warning (also while OCFS2 changes are off), how new disks allocate, guest TRIM, the daily trim, subcluster disks, write barriers"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    data = _body()
    why = _ds_options_bad(data)
    if why:
        return _bad(why)
    thin_ack = data.pop('thin_ack', False)
    barrier_ack = data.pop('barrier_ack', False)
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return cerr
    # the fill limit only keeps PegaProx's own disk operations off a full datastore, the
    # overcommit warning is one of the status: both are taken with the switch off
    if set(data) - _DS_DB_ONLY and not ocfs2_state.datastores_enabled():
        return jsonify({'error': ocfs2_jobs.SWITCHED_OFF, 'code': 'switched_off'}), 403
    refusal = plan_consent.standby_refusal(ocfs2_jobs.STANDBY)
    if refusal:
        return refusal
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    try:
        found = [(d, s) for d in ocfs2_state.list_domains(cluster_id) for s in d['datastores']
                 if s['storeid'] == storeid]
    except Exception as e:
        log.warning(f"[OCFS2] datastores of {cluster_id}: {e}")
        return jsonify({'error': 'The OCFS2 datastores could not be read'}), 500
    if not found:
        return jsonify({'error': f'{storeid} is no OCFS2 datastore PegaProx manages here'}), 404
    d, ds = found[0]
    changed = {k: v for k, v in data.items() if v != ds.get(k)}
    if 'preallocation' in data and 'preallocation' not in changed:
        # MK Dec 2026 - the database has it already, the storage may not: setting it again is
        # how the status tells to put a drift right. A client that sends every option each time
        # sends the same preallocation along: a storage that cannot be read then holds back
        # nothing else, and is the answer only when the preallocation is all there is to do
        dmgr, err = get_connected_manager(cluster_id)
        try:
            if err is None and ocfs2_datapath.preallocation_drifted(dmgr, ds):
                changed['preallocation'] = data['preallocation']
        except ocfs2_datapath.OptionRefused as e:
            err = jsonify({'error': e.message}), e.status
        if err is not None:
            if not changed:
                return err
            log.warning(f"[OCFS2] {storeid}: whether its storage drifted from preallocation "
                        f"{data['preallocation']} was not read; the other options go on")
    if 'write_barrier' in data:
        changed.pop('write_barrier', None)
        changed.update(_barrier_change(cluster_id, d, ds, data['write_barrier'], barrier_ack))
        if changed.get('write_barrier') is False and not barrier_ack:
            return jsonify({'error': f'{ocfs2_flows.BARRIER_RISK} Keep write barriers on, or send barrier_ack with '
                                     f'write_barrier false.', 'code': 'write_barrier_off_needs_ack'}), 409
        if 'write_barrier' not in changed:
            # MK Dec 2026 - "nothing to do", or the word alone, holds only with no job on the
            # domain: one that runs may be about to change them the other way
            busy = _domain_job(cluster_id, d['name'])
            if busy:
                return jsonify({'error': busy[0], 'code': busy[1]}), 409
    if not changed:
        return jsonify({'success': True, 'datastore': _ds_view(ds)})
    if {'preallocation', 'space_reclaim', 'write_barrier'} & set(changed):
        busy = ocfs2_flows._busy_datastore_items(cluster_id, d, ds)
        if busy:
            return jsonify({'error': busy[0]['message'], 'code': busy[0]['code']}), 409
    if 'write_barrier' in changed:
        bad = ocfs2_datapath.barrier_refusals(cluster_id, d['name'], storeid)
        if bad:
            return jsonify({'error': bad[0]['message'], 'code': bad[0]['code']}), 409
    if 'preallocation' in changed:
        bad = ocfs2_eval.prealloc_refusals(changed['preallocation'], ds['snapshot_mode'], ds.get('fs_features') or None)
        if bad:
            return jsonify({'error': bad[0]['message'], 'code': bad[0]['code']}), 409
        if changed['preallocation'] == 'off' and not thin_ack:
            return jsonify({'error': f'{ocfs2_flows.THIN_RISK} Choose metadata, or send thin_ack with off.',
                            'code': 'preallocation_off_needs_ack'}), 409
    mgr = None
    if 'preallocation' in changed:
        mgr, err = get_connected_manager(cluster_id)
        if err:
            return err
    user, ip = _user(), get_client_ip()
    label = getattr(getattr(cluster_managers.get(cluster_id), 'config', None), 'name', None) or cluster_id
    view = None
    # the job first: when its claim is held nothing else changes either
    if {'space_reclaim', 'write_barrier'} & set(changed):
        try:
            view = ocfs2_datapath.start_datastore_options(cluster_id, d, storeid, changed.get('space_reclaim'), user,
                                                          ip, barrier=changed.get('write_barrier'), expect=ds)
        except ocfs2_jobs.Refused as e:
            return _refused(e)
    try:
        if 'preallocation' in changed:
            ocfs2_datapath.set_preallocation(mgr, cluster_id, ds, changed['preallocation'], user, ip)
        rest = {k: changed[k] for k in ('fill_limit', 'guest_trim', 'subclusters', 'overcommit_warn')
                if k in changed}
        # the word alone, for barriers that are off already: nothing on the nodes changes
        if 'barrier_ack' in changed and 'write_barrier' not in changed:
            rest['barrier_ack'] = changed['barrier_ack']
        if rest and not ocfs2_state.update_datastore(cluster_id, storeid, **rest):
            return jsonify({'error': f'{storeid} is gone from the database'}), 404
    except ocfs2_datapath.OptionRefused as e:
        body = {'error': e.message}
        if view:
            body.update(job_id=view['id'], job=view)
        return jsonify(body), e.status
    except ocfs2_state.Ocfs2StateError as e:
        # MK Dec 2026 - the row changed between the checks above and this write: a job that started
        # in between turned the barriers on under the word alone, which goes with barriers off
        # only. The write refused it; that was a 500
        body = {'error': f'{storeid} changed while this was saved ({e}): read it again',
                'code': 'datastore_changed'}
        if view:
            body.update(job_id=view['id'], job=view)
        return jsonify(body), 409
    # the job audits what it does itself
    said = {k: v for k, v in changed.items() if k not in ('space_reclaim', 'write_barrier')}
    if said:
        log_audit(user, 'ocfs2.datastore.options',
                  f'OCFS2 datastore {storeid}: ' + ', '.join(
                      'write barriers off, acknowledged' if k == 'barrier_ack' else f"{k} {'off' if v is None else v}"
                      for k, v in sorted(said.items())),
                  ip_address=ip, cluster=label, cluster_id=cluster_id)
    fresh = next((s for s in (ocfs2_state.get_domain(d['name'], cluster_id) or d)['datastores']
                  if s['storeid'] == storeid), ds)
    body = {'success': True, 'datastore': _ds_view(fresh)}
    if {'preallocation', 'subclusters'} & set(changed):
        body['affects'] = 'new disks only'
    if view:
        # MK Dec 2026 - the datastore above is the row as read right after the job started: it
        # may hold what the job sets or not yet, so the answer names that apart
        body.update(job_id=view['id'], job=view,
                    pending={k: changed[k] for k in ('write_barrier', 'barrier_ack', 'space_reclaim') if k in changed})
        return jsonify(body), 202
    return jsonify(body)


def _barrier_change(cluster_id, d, ds, want, ack):
    """What of {write_barrier, barrier_ack} a request for `want` changes. The job: for a
    datastore whose row has the other value, or whose last look shows a node that has it
    mounted otherwise (a mount from before, or one an earlier job did not remount), either
    way; sent once more, that is how such a node is put right. Off goes only with `ack`, the
    route asks for it. For a datastore without them and no node to change, the word alone,
    kept in the database."""
    if (ds.get('write_barrier') is True) is not want or \
            ocfs2_datapath.barrier_differs(cluster_id, d['name'], ds['storeid'], want):
        return {'write_barrier': want}
    if want:
        return {}
    return {'barrier_ack': True} if ack and not ds.get('barrier_ack') else {}


def _domain_job(cluster_id, name):
    """(message, code) of a job that works on the domain `name`, under any claim; None."""
    try:
        rows = ocfs2_state.running_jobs(cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] running jobs of {cluster_id} unreadable: {e}")
        return 'The running OCFS2 jobs could not be read.', 'jobs_unreadable'
    r = next((r for r in rows if r.get('domain') == name), None)
    if r is None:
        return None
    return f"The job {r.get('kind')} ({r.get('id')}) works on the domain; wait until it is done.", 'domain_job_running'


@bp.route('/api/clusters/<cluster_id>/ocfs2/drive-fix', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def ocfs2_drive_fix_start(cluster_id):
    """discard=on and werror/rerror=stop on the guest disks the status lists for them, as a job"""
    data = _body()
    if data is None or not set(data) <= {'guests', 'what'}:
        return _bad('The request body is {"guests": [...], "what": [...]}, both optional')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    try:
        row = ocfs2_drive_fix.start_fix(cluster_id, data.get('guests'), data.get('what'), _user(), get_client_ip(),
                                        vet=_vmids_vet(cluster_id, 'vm.config'))
    except ocfs2_aio.FixRefused as e:
        return _refused(e)
    view = ocfs2_jobs.view(row)
    return jsonify({'success': True, 'job_id': view['id'], 'job': view}), 202


@bp.route('/api/clusters/<cluster_id>/ocfs2/guests-recover', methods=['POST'])
@require_auth(perms=['cluster.admin', 'vm.migrate'])
def ocfs2_guests_recover(cluster_id):
    """Stop the listed guests, move them offline to a healthy node of the domain and start them there; one not confirmed stopped stays where it is"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    params, why = ocfs2_datapath.recover_params(data.get('guests'), data.get('target'))
    if why:
        return _bad(why)
    mgr, err = _writable(cluster_id)
    if err:
        return err
    # each guest is shut down, moved and started on the target: what each of those asks
    need = ('vm.migrate', 'vm.stop', 'vm.start')
    user = _caller()
    for vmid in params['guests']:
        for perm in need:
            if not user_can_access_vm(user, cluster_id, vmid, perm, 'qemu'):
                return jsonify({'error': f'Permission denied: {perm} on VM {vmid}'}), 403
    bad = _digest_given(data) or _password(data, 'recovering guests on another node')
    if bad:
        return bad
    return _start(cluster_id, mgr, 'guests-recover', params, data, vet=_guests_vet(cluster_id, 'guests', need))


@bp.route('/api/clusters/<cluster_id>/ocfs2/vm-guard', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def ocfs2_vm_guard(cluster_id):
    """Give the VMs with disks on the datastores of the domain the hookscript of the VM start guard, where they have none or still name the copy on a datastore; a VM with a hookscript of its own keeps it"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data) or _password(data, 'guarding the VM starts on the datastores')
    if bad:
        return bad
    return _start(cluster_id, mgr, 'vm-guard', {}, data, vet=_guests_vet(cluster_id, 'guests', ('vm.config',)))


def _fast_clone_gate(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return cerr
    return plan_consent.standby_refusal('This is a standby instance: fast clones run on the active one')


@bp.route('/api/clusters/<cluster_id>/ocfs2/fast-clone', methods=['GET'])
@require_auth(perms=['vm.clone'])
def ocfs2_fast_clone_check(cluster_id):
    """Whether ?node=&vmid= can be cloned fast on its OCFS2 datastore, and why not; reads Proxmox VE, never a node"""
    node, vmid = request.args.get('node'), request.args.get('vmid')
    if not (isinstance(node, str) and ocfs2_state.NODE_RE.fullmatch(node)):
        return _bad('node: a node name')
    if not (isinstance(vmid, str) and re.fullmatch(r'[1-9][0-9]{0,8}', vmid)):
        return _bad('vmid: a VM id')
    ts, tn = request.args.get('target_storage'), request.args.get('target_node')
    if ts is not None and _one(ts, ocfs2_state.STOREID_RE) is None:
        return _bad('target_storage: a storage id')
    if tn is not None and not ocfs2_state.NODE_RE.fullmatch(tn):
        return _bad('target_node: a node name')
    err = _fast_clone_gate(cluster_id)
    if err:
        return err
    if not user_can_access_vm(_caller(), cluster_id, int(vmid), 'vm.clone', 'qemu'):
        return jsonify({'error': 'Permission denied: vm.clone'}), 403
    mgr, err = get_connected_manager(cluster_id)
    if err:
        return err
    try:
        el = ocfs2_clone.eligibility(cluster_id, mgr, node, int(vmid), target_storage=ts, target_node=tn,
                                     relayed=bool(request.session.get('fed_relay')))
    except Exception as e:
        log.warning(f"[OCFS2] fast clone check of {vmid} on {cluster_id}: {type(e).__name__}: {e}")
        return jsonify({'error': 'Whether a fast clone is possible could not be told'}), 500
    return jsonify(ocfs2_clone.public_eligibility(el))


@bp.route('/api/clusters/<cluster_id>/ocfs2/fast-clone/<job_id>', methods=['GET'])
@require_auth(perms=['vm.clone'])
def ocfs2_fast_clone_job(cluster_id, job_id):
    """A fast clone job: for whoever started it, or a cluster.admin"""
    err = _fast_clone_gate(cluster_id)
    if err:
        return err
    try:
        view = ocfs2_clone.view(cluster_id, job_id, _user(), has_permission(_caller(), 'cluster.admin'))
    except Exception as e:
        log.warning(f"[OCFS2] fast clone job of {cluster_id}: {e}")
        return jsonify({'error': 'The job could not be read'}), 500
    if view is None:
        return jsonify({'error': 'Job not found'}), 404
    return jsonify(view)


# ---------------------------------------------------------------------------
# lock waits, explained
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/locks', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_datastore_locks(cluster_id, storeid):
    """Who waits for which cluster lock of a datastore on ?node=, and who holds it; reads the nodes live"""
    if not (isinstance(storeid, str) and ocfs2_state.STOREID_RE.fullmatch(storeid)):
        return _bad('This is not a datastore id')
    node = request.args.get('node')
    if not (isinstance(node, str) and ocfs2_state.NODE_RE.fullmatch(node)):
        return _bad('node: name the node whose lock waiters to read')
    mgr, err = _live(cluster_id)
    if err:
        return err
    try:
        with _OneAtATime(cluster_id):
            res = ocfs2_watch.explain_locks(mgr, cluster_id, storeid, node, opener=_opener)
    except _Busy:
        return _busy_answer()
    except ocfs2_watch.LockReadError as e:
        if e.status == 404:
            return jsonify({'error': str(e)}), 404
        if e.status == 400:
            return _bad(str(e))
        log.info(f"[OCFS2] lock read of {storeid} in {cluster_id}: {e}")
        return jsonify({'error': str(e)}), 502
    except Exception as e:
        log.warning(f"[OCFS2] lock read of {storeid} in {cluster_id}: {e}")
        return jsonify({'error': 'The lock waits could not be read'}), 500
    return jsonify(res)


# ---------------------------------------------------------------------------
# offline work on a datastore
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/fsck', methods=['POST'])
@require_auth(perms=['cluster.admin', 'storage.config'])
def ocfs2_datastore_fsck(cluster_id, storeid):
    """Take a datastore offline on every node and run fsck.ocfs2 on one, check or repair; mounted again once it ends clean"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    try:
        params = ocfs2_offline.fsck_params(storeid, data.get('mode', 'check'), data.get('node'),
                                           data.get('remount', True))
    except ocfs2_flows.ParamError as e:
        return _bad(str(e))
    mgr, err = _writable(cluster_id)
    if err:
        return err
    typed = _typed_storeid(data, storeid) if params['mode'] == 'repair' else None
    bad = _digest_given(data) or typed or _password(data, f"checking the filesystem of {storeid}")
    if bad:
        return bad
    return _start(cluster_id, mgr, 'datastore-fsck', params, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/datastores/<storeid>/slots', methods=['POST'])
@require_auth(perms=['cluster.admin', 'storage.config'])
def ocfs2_datastore_slots(cluster_id, storeid):
    """Raise the node slots of a datastore: offline on every node, tunefs.ocfs2 -N, a check, mounted again"""
    if _one(storeid, ocfs2_state.STOREID_RE) is None:
        return _bad('This is not a storage id')
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    try:
        params = ocfs2_offline.slots_params(storeid, data.get('slots'), data.get('stop_guests', False))
    except ocfs2_flows.ParamError as e:
        return _bad(str(e))
    mgr, err = _writable(cluster_id)
    if err:
        return err
    what = f"raising the node slots of {storeid}"
    bad = _digest_given(data) or _typed_storeid(data, storeid) or _password(data, what)
    if bad:
        return bad
    # the guests it shuts down and starts again: what a shutdown and a start of each ask
    return _start(cluster_id, mgr, 'datastore-slots', params, data,
                  vet=_guests_vet(cluster_id, 'stop', ('vm.stop', 'vm.start')))


# ---------------------------------------------------------------------------
# support bundles
# ---------------------------------------------------------------------------

BUNDLE_GONE = ('This support bundle is gone: it expired, or PegaProx restarted or failed over since. '
               'Collect it again.')


def _bundle_refused(e):
    body = {'error': e.message}
    if e.code:
        body['code'] = e.code
    if e.bundle_id:
        body['bundle_id'] = e.bundle_id
    return jsonify(body), e.status


def _bundle_gate(cluster_id, bundle_id):
    if not isinstance(bundle_id, str) or not ocfs2_bundle.BID_RE.fullmatch(bundle_id):
        return _bad('This is not the id of a support bundle')
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # addresses, WWIDs and kernel logs of the hosts: no pool or guest grant covers them
    cerr = require_unconfined(cluster_id)
    if cerr:
        return cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    return plan_consent.standby_refusal('This is a standby instance: support bundles are kept on the active one')


@bp.route('/api/clusters/<cluster_id>/ocfs2/support-bundles', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def ocfs2_support_bundle_create(cluster_id):
    """Collect the support bundle of one OCFS2 domain from its nodes and from PegaProx; reads only, kept one hour"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    domain = data.get('domain')
    if not isinstance(domain, str) or not ocfs2_bundle.NAME_RE.fullmatch(domain):
        return _bad('domain: the name of an OCFS2 domain of this cluster')
    _mgr, err = _live(cluster_id)
    if err:
        return err
    try:
        view = ocfs2_bundle.start(cluster_id, domain, _user(), get_client_ip())
    except ocfs2_bundle.BundleRefused as e:
        return _bundle_refused(e)
    except Exception as e:
        log.warning(f"[OCFS2] support bundle of {cluster_id}: {type(e).__name__}: {e}")
        return jsonify({'error': 'The support bundle could not be started'}), 500
    return jsonify({'success': True, 'bundle_id': view['id'], 'bundle': view}), 202


@bp.route('/api/clusters/<cluster_id>/ocfs2/support-bundles/<bundle_id>', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_support_bundle_get(cluster_id, bundle_id):
    """A support bundle of the cluster: running, done or failed, per node what was read, its size and sha256"""
    err = _bundle_gate(cluster_id, bundle_id)
    if err:
        return err
    view = ocfs2_bundle.view(cluster_id, bundle_id)
    if view is None:
        return jsonify({'error': BUNDLE_GONE, 'code': 'bundle_gone'}), 404
    return jsonify(view)


@bp.route('/api/clusters/<cluster_id>/ocfs2/support-bundles/<bundle_id>/download', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def ocfs2_support_bundle_download(cluster_id, bundle_id):
    """The file of a finished support bundle, application/gzip"""
    err = _bundle_gate(cluster_id, bundle_id)
    if err:
        return err
    got = ocfs2_bundle.file_of(cluster_id, bundle_id)
    if got is None:
        view = ocfs2_bundle.view(cluster_id, bundle_id)
        if view is not None and view['state'] == 'running':
            return jsonify({'error': 'The support bundle is still being collected', 'code': 'bundle_running'}), 409
        if view is not None and view['state'] == 'failed':
            return jsonify({'error': view['error'] or 'The support bundle failed', 'code': 'bundle_failed'}), 409
        return jsonify({'error': BUNDLE_GONE, 'code': 'bundle_gone'}), 404
    path, filename, digest = got
    try:
        # opened before the answer goes out: a sweep in between takes the name, not the file
        fh = open(path, 'rb')
    except OSError:
        return jsonify({'error': BUNDLE_GONE, 'code': 'bundle_gone'}), 404
    mgr = cluster_managers.get(cluster_id)
    log_audit(_user(), 'ocfs2.bundle.download', f'OCFS2 support bundle {bundle_id} downloaded (sha256 {digest})',
              ip_address=get_client_ip(), cluster=getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id,
              cluster_id=cluster_id)
    resp = send_file(fh, mimetype='application/gzip', as_attachment=True, download_name=filename, max_age=0)
    resp.headers['X-Content-SHA256'] = digest
    return resp


# ---------------------------------------------------------------------------
# the dead time
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/ocfs2/domain/dead-time', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_domain_dead_time(cluster_id):
    """Set the dead time of the domain (standard or fast) while it runs on no node: /etc/default/o2cb and domain.conf on every node, then the row"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    try:
        params = ocfs2_deadtime.params_dead_time(data)
    except ocfs2_flows.ParamError as e:
        return _bad(str(e))
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data) or _password(data, 'changing the dead time of the OCFS2 domain')
    if bad:
        return bad
    return _start(cluster_id, mgr, 'dead-time', params, data)


# ---------------------------------------------------------------------------
# kernel checks and the kernel pin guard
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/ocfs2/kernel-qualify', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_kernel_qualify(cluster_id):
    """Check a kernel on one node of the domain: maintenance, a reboot into it, the OCFS2 checks and the soak; it is rated tested or bad for this cluster"""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    try:
        params = ocfs2_kq.params_qualify(data)
    except ocfs2_flows.ParamError as e:
        return _bad(str(e))
    mgr, err = _writable(cluster_id)
    if err:
        return err
    bad = _digest_given(data) or _password(data, f"checking the kernel on {params['node']}")
    if bad:
        return bad
    return _start(cluster_id, mgr, 'kernel-qualify', params, data)


@bp.route('/api/clusters/<cluster_id>/ocfs2/domain/kernel-pin-guard', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def ocfs2_kernel_pin_guard(cluster_id):
    """Switch the kernel pin guard of the domain: PegaProx pins a member's tested kernel while its next boot is not"""
    data = _body()
    if data is None or not isinstance(data.get('enabled'), bool):
        return _bad('enabled: true or false')
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return cerr
    refusal = plan_consent.standby_refusal(ocfs2_jobs.STANDBY)
    if refusal:
        return refusal
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    bad = _password(data, 'switching the kernel pin guard of the OCFS2 domain')
    if bad:
        return bad
    try:
        found = ocfs2_state.list_domains(cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] domains of {cluster_id}: {e}")
        return jsonify({'error': 'The OCFS2 domains could not be read'}), 500
    if len(found) != 1:
        return jsonify({'error': 'PegaProx manages no OCFS2 domain in this cluster' if not found else
                        'This cluster has more than one OCFS2 domain in the database'}), 404 if not found else 409
    d = found[0]
    if d.get('kernel_pin_guard', False) != data['enabled']:
        if not ocfs2_state.update_domain(d['name'], cluster_id, kernel_pin_guard=data['enabled']):
            return jsonify({'error': 'The OCFS2 domain is gone from the database; nothing was changed'}), 404
        mgr = cluster_managers.get(cluster_id)
        label = getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id
        log_audit(_user(), 'ocfs2.domain.kernel_pin_guard',
                  f"OCFS2 domain {d['name']}: kernel pin guard {'on' if data['enabled'] else 'off'}",
                  ip_address=get_client_ip(), cluster=label, cluster_id=cluster_id)
    return jsonify({'success': True, 'kernel_pin_guard': data['enabled']})


# ---------------------------------------------------------------------------
# guest disk timeouts
# ---------------------------------------------------------------------------

_VMID = re.compile(r'[1-9][0-9]{0,8}')


def _guest_ids(raw):
    """([vmid], None) of a list of VM ids, (None, the 400 text) for anything else."""
    most = ocfs2_guest_timeouts.GUESTS_MAX
    if not isinstance(raw, list) or not 1 <= len(raw) <= most:
        return None, f'guests: a list of 1 to {most} VM ids'
    if not all(type(v) is int and 1 <= v <= 999999999 for v in raw):
        return None, 'guests: VM ids are whole numbers'
    if len(set(raw)) != len(raw):
        return None, 'guests: a VM listed twice'
    return list(raw), None


def _timeouts_domain(cluster_id, name):
    """(domain row, None) of a managed domain of the cluster, else (None, the answer)."""
    try:
        d = ocfs2_state.get_domain(name, cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] domain {name} of {cluster_id}: {e}")
        return None, (jsonify({'error': 'The OCFS2 domains could not be read'}), 500)
    if d is None:
        return None, (jsonify({'error': f'{name} is no OCFS2 domain PegaProx manages here'}), 404)
    return d, None


@bp.route('/api/clusters/<cluster_id>/ocfs2/guest-timeouts', methods=['GET'])
@require_auth(perms=['cluster.admin', 'vm.config'])
def ocfs2_guest_timeouts_read(cluster_id):
    """The disk timeouts inside the running guests on the datastores of ?domain=, read through their guest agent"""
    name = request.args.get('domain')
    if not (isinstance(name, str) and ocfs2_state.NAME_RE.fullmatch(name)):
        return _bad('domain: the name of an OCFS2 domain')
    raw, why = _names(request.args.get('guests'), 'guests', _VMID, ocfs2_guest_timeouts.GUESTS_MAX, 9)
    if why:
        return _bad(why)
    guests = [int(v) for v in raw] if raw is not None else None
    mgr, err = _live(cluster_id)
    if err:
        return err
    user = _caller()
    for vmid in guests or ():
        if not user_can_access_vm(user, cluster_id, vmid, 'vm.config', 'qemu'):
            return jsonify({'error': f'Permission denied: vm.config on VM {vmid}'}), 403
    d, err = _timeouts_domain(cluster_id, name)
    if err:
        return err

    def may(vmid):
        try:
            return user_can_access_vm(user, cluster_id, vmid, 'vm.config', 'qemu')
        except Exception:
            return False
    try:
        with _OneAtATime(f'{cluster_id}/guest-timeouts'):
            got = ocfs2_guest_timeouts.check(mgr, cluster_id, d, guests, may)
    except _Busy:
        return jsonify({'error': 'The guest disk timeouts of this cluster are read or set right now; try again '
                                 'once that is done', 'code': 'OCFS2_READ_BUSY'}), 409
    except ocfs2_guest_timeouts.CheckError as e:
        return jsonify({'error': e.message}), e.status
    except Exception as e:
        log.warning(f"[OCFS2] guest disk timeouts of {name} on {cluster_id}: {type(e).__name__}: {e}")
        return jsonify({'error': 'The guest disk timeouts could not be read'}), 500
    return jsonify(got)


@bp.route('/api/clusters/<cluster_id>/ocfs2/guest-timeouts', methods=['POST'])
@require_auth(perms=['cluster.admin', 'vm.config', 'vm.console'])
def ocfs2_guest_timeouts_set(cluster_id):
    """Set the disk timeout inside the listed guests to the one recommended for the domain, through their guest agent"""
    data = _body()
    if data is None or not set(data) <= {'domain', 'guests', 'password'}:
        return _bad('The request body is {"domain": ..., "guests": [...], "password": ...}')
    name = data.get('domain')
    if not (isinstance(name, str) and ocfs2_state.NAME_RE.fullmatch(name)):
        return _bad('domain: the name of an OCFS2 domain')
    guests, why = _guest_ids(data.get('guests'))
    if why:
        return _bad(why)
    mgr, err = _writable(cluster_id)
    if err:
        return err
    user = _caller()
    # what this writes in a guest, it writes as root: a console's worth on each of them
    for vmid in guests:
        for perm in ('vm.config', 'vm.console'):
            if not user_can_access_vm(user, cluster_id, vmid, perm, 'qemu'):
                return jsonify({'error': f'Permission denied: {perm} on VM {vmid}'}), 403
    bad = _password(data, 'setting the disk timeouts of guests')
    if bad:
        return bad
    d, err = _timeouts_domain(cluster_id, name)
    if err:
        return err
    try:
        with _OneAtATime(f'{cluster_id}/guest-timeouts'):
            got = ocfs2_guest_timeouts.apply(mgr, cluster_id, d, guests, _user(), get_client_ip())
    except _Busy:
        return jsonify({'error': 'The guest disk timeouts of this cluster are read or set right now; try again '
                                 'once that is done', 'code': 'OCFS2_READ_BUSY'}), 409
    except ocfs2_guest_timeouts.CheckError as e:
        return jsonify({'error': e.message}), e.status
    except Exception as e:
        log.warning(f"[OCFS2] setting guest disk timeouts of {name} on {cluster_id}: {type(e).__name__}: {e}")
        return jsonify({'error': 'The guest disk timeouts could not be set'}), 500
    return jsonify(got)
