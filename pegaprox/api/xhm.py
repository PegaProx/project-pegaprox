# -*- coding: utf-8 -*-
"""Cross-Hypervisor Migration API - LW Mar 2026
Endpoints for Proxmox <-> XCP-ng <-> ESXi migration.
"""

import logging
import re
import threading
import types
import uuid
from datetime import datetime, timedelta
from flask import Blueprint, jsonify, request

from pegaprox.globals import cluster_managers, _xhm_migrations
from pegaprox.utils.auth import require_auth, load_users, build_authz_user
from pegaprox.utils.audit import log_audit, get_client_ip
from pegaprox.utils.rbac import user_can_access_vm, acts_as_admin
from pegaprox.api.helpers import (check_cluster_access, caller_is_scoped, incus_side_refusal, is_incus, incus_caller,
                                  xapi_permission_missing)
from pegaprox.utils.sanitization import validate_hostname
from pegaprox.core.xhm import (
    XHMigrationTask, plan_xcpng_to_pve, plan_pve_to_xcpng,
    _run_xcpng_to_pve, _run_pve_to_xcpng,
    plan_esxi_to_pve, plan_esxi_to_xcpng,
    _run_esxi_to_pve, _run_esxi_to_xcpng,
    INCUS_DIRECTIONS,
)
from pegaprox.core import xhm_incus_vm, xhm_incus_ct, xhm_incus_remote
from pegaprox.core.incus_client import (valid_project, valid_member, valid_name, valid_network_name,
                                        valid_instance_name, scrub)
from pegaprox.core.incus_policy import ADMIN_ONLY, DROP_RULE, NO_CALLER, drop_names

bp = Blueprint('xhm', __name__)

_xhm_lock = threading.Lock()

# How long a finished migration stays in the in-memory registry, and how many we keep at all.
# The UI reads the list to show recent results, so this is a retention window, not a cleanup.
_XHM_RETENTION_SECONDS = 6 * 3600
_XHM_MAX_FINISHED = 100


# NS Oct 2026 (#1039) - a standalone ESXi host sits in cluster_managers under its vmware_id,
# and the Proxmox check found no ACL there and fell through to the role. Its guests are
# governed by the vmware:<id> ACLs and the vmware.vm.* permissions instead.
_ESXI_PERMS = {'vm.migrate': 'vmware.vm.migrate', 'vm.delete': 'vmware.vm.manage'}
_XHM_NOT_ON_INCUS = 'A migration between hypervisors to or from an Incus cluster is not in this release'


def _may_migrate_source(user, cluster_id, vmid, perm='vm.migrate'):
    from pegaprox.globals import vmware_managers
    from pegaprox.utils.rbac import user_can_access_vmware_vm
    mgr = cluster_managers.get(cluster_id)
    if getattr(mgr, 'cluster_type', '') == 'esxi' or cluster_id in vmware_managers:
        # MK Jan 2027 - who reaches a host is read from the links of its server's manager, and
        # with none user_can_access_vmware_vm takes it for a host linked to nothing, which is
        # open. An adapter without its manager is what is left of a removed host
        if cluster_id not in vmware_managers:
            return False
        return user_can_access_vmware_vm(user, cluster_id, str(vmid), _ESXI_PERMS[perm])
    # MK Jan 2027 - on an XCP-ng pool the vm.* permission goes with its xapi.vm.* twin, as
    # the pool's own migrate and delete routes ask it (#1110)
    if xapi_permission_missing(cluster_id, user, perm):
        return False
    return user_can_access_vm(user, cluster_id, int(vmid), perm)


def _xapi_target_refusal(user, cluster_id):
    """403 when the target is an XCP-ng pool and the caller lacks xapi.vm.migrate, else None.
    The guest is made there over XAPI, the way the pool's own migrate routes make it"""
    missing = xapi_permission_missing(cluster_id, user, 'vm.migrate')
    if missing:
        return jsonify({'error': f'Permission denied: {missing}'}), 403
    return None


# MK Dec 2026 - phase 4a (#542): Proxmox VE and Incus both ways, and Incus to Incus, of a VM
# or a container (vm_type). The plan and the run of each leg are looked up in its module when
# asked: a leg that is not there answers NOT_ON_INCUS, as does every other pair with an Incus
# side (XCP-ng and ESXi are not in this release). Such a move is an admin's, asked before
# anything of either cluster is read (the same rule as the backup export and import).
_INCUS_PAIRS = {('proxmox', 'incus'): 'pve_to_incus', ('incus', 'proxmox'): 'incus_to_pve',
                ('incus', 'incus'): 'incus_to_incus'}
_INCUS_LEGS = {
    ('pve_to_incus', 'qemu'): (xhm_incus_vm, 'plan_pve_to_incus', 'run_pve_to_incus'),
    ('incus_to_pve', 'qemu'): (xhm_incus_vm, 'plan_incus_to_pve', 'run_incus_to_pve'),
    ('pve_to_incus', 'lxc'): (xhm_incus_ct, 'plan_pve_ct_to_incus', 'run_pve_ct_to_incus'),
    ('incus_to_pve', 'lxc'): (xhm_incus_ct, 'plan_incus_ct_to_pve', 'run_incus_ct_to_pve'),
    ('incus_to_incus', 'qemu'): (xhm_incus_remote, 'plan_incus_to_incus', 'run_incus_to_incus'),
    ('incus_to_incus', 'lxc'): (xhm_incus_remote, 'plan_incus_to_incus', 'run_incus_to_incus'),
}
_OTHER_SIDE = {'xcpng': 'XCP-ng', 'esxi': 'ESXi'}
XHM_SOURCE_BUSY = 'XHM_SOURCE_BUSY'
INCUS_DISK_MOVING = 'INCUS_DISK_MOVING'
_MID_RE = re.compile(r'^[0-9a-f]{8}\Z')
_OP_PATH_RE = re.compile(r'/1\.0/operations/[^\s"\'<>]+')


def incus_task(t):
    """Whether the registry entry `t` is a move with an Incus side."""
    return getattr(t, 'direction', None) in INCUS_DIRECTIONS


def _not_on_incus(error):
    from pegaprox.core.incus_routes import NOT_ON_INCUS
    return jsonify(dict(NOT_ON_INCUS, error=error)), 400


def _incus_leg(source_cluster, target_cluster, user, vm_type, step):
    """(leg, None) for a move with an Incus side that may go on, (None, response) for one
    that may not, (None, None) for a move without one. step is 'plan' or 'run', the function
    of the leg the route calls. Nothing of either cluster is read here.

    leg: direction, vm_type, fn, caller (the Caller for an Incus source, else None) and
    target_caller (the same for the target)."""
    src, tgt = cluster_managers.get(source_cluster), cluster_managers.get(target_cluster)
    if not (is_incus(src) or is_incus(tgt)):
        return None, None
    if src is None or tgt is None:
        return None, (jsonify({'error': f"{'Source' if src is None else 'Target'} cluster not found"}), 404)
    kinds = (getattr(src, 'cluster_type', 'proxmox'), getattr(tgt, 'cluster_type', 'proxmox'))
    direction = _INCUS_PAIRS.get(kinds)
    if direction is None:
        other = kinds[1] if kinds[0] == 'incus' else kinds[0]
        return None, _not_on_incus(f"A migration between {_OTHER_SIDE.get(other, 'this hypervisor')} "
                                   'and Incus is not in this release')
    if source_cluster == target_cluster:
        return None, (jsonify({'error': 'Source and target are the same Incus cluster: move the guest '
                                        'to another member with Migrate', 'code': 'XHM_SAME_CLUSTER'}), 400)
    if not acts_as_admin(user):
        return None, (jsonify({'error': 'Only an admin moves a guest to or from an Incus cluster',
                               'code': ADMIN_ONLY}), 403)
    vm_type = 'qemu' if vm_type in (None, '') else vm_type
    if vm_type not in ('qemu', 'lxc'):
        return None, (jsonify({'error': 'vm_type is qemu (a VM) or lxc (a container)',
                               'code': 'INVALID_FIELD', 'field': 'vm_type'}), 400)
    module, plan_name, run_name = _INCUS_LEGS[(direction, vm_type)]
    fn = getattr(module, plan_name if step == 'plan' else run_name, None)
    if not callable(fn):
        return None, _not_on_incus(_XHM_NOT_ON_INCUS)
    callers = {}
    for key, cid, mgr in (('caller', source_cluster, src), ('target_caller', target_cluster, tgt)):
        c = incus_caller(user, cid) if is_incus(mgr) else None
        # fail closed: no caller, or one that is no admin's, writes nothing on that side
        if is_incus(mgr) and not getattr(c, 'is_admin', False):
            return None, (jsonify({'error': 'Permission denied', 'code': NO_CALLER}), 403)
        callers[key] = c
    return types.SimpleNamespace(direction=direction, vm_type=vm_type, fn=fn, **callers), None


def _running_moves(cluster_id, vmid):
    """(id, task) of the running migrations whose source is guest `vmid` of `cluster_id`.
    Call with _xhm_lock held."""
    return [(mid, t) for mid, t in _xhm_migrations.items()
            if getattr(t, 'status', None) == 'running'
            and str(getattr(t, 'source_cluster', '')) == str(cluster_id)
            and str(getattr(t, 'source_vmid', '')) == str(vmid)]


def _busy_refusal(cluster_id, vmid, incus):
    """409 when the guest is the source of a running migration that this one may not run
    beside: any for a move with an Incus side (incus), one with an Incus side for the other
    directions, which run side by side as before. Call with _xhm_lock held."""
    for mid, t in _running_moves(cluster_id, vmid):
        if incus or incus_task(t):
            return jsonify({'error': f'Guest {vmid} is moving already (migration {mid}): one move '
                                     'of a guest at a time', 'code': XHM_SOURCE_BUSY,
                            'migration_id': mid}), 409
    return None


def _pool_move_refusal(cluster_id, vmid):
    """409 while the root disk of the Incus guest moves to another pool (Move Disk, the other
    half of xhm_source_busy), None otherwise."""
    mgr = cluster_managers.get(cluster_id)
    look = getattr(mgr, 'pool_move_running', None) if is_incus(mgr) else None
    upid = look(vmid) if callable(look) else None
    if not isinstance(upid, str) or not upid:
        return None
    return jsonify({'error': f'The disk of guest {vmid} moves to another pool right now: move the guest once that '
                             'has ended', 'code': INCUS_DISK_MOVING}), 409


def _as_requester(fn):
    """The run of a leg with an Incus side: its Incus writes name the user and address that
    started the move (task rows, their audit rows), as in a request."""
    from pegaprox.core.incus_guests import acting_for

    def run(task):
        with acting_for(task.user, task.ip):
            return fn(task)
    return run


def xhm_source_busy(cluster_id, vmid):
    """The id of a running migration whose source is this guest, None for none. MK Dec 2026
    - for a pool move of an Incus guest, which would take such a run's temporary backup."""
    with _xhm_lock:
        for mid, _t in _running_moves(cluster_id, vmid):
            return mid
    return None


def _reraise_lease(e):
    """A write refused at the exit for a missing lease is answered as every such write."""
    from pegaprox.core.federation import LeaseRefused
    from pegaprox.core.ha import NoLease
    if isinstance(e, (NoLease, LeaseRefused)):
        raise e


def _incus_plan(leg, source_cluster, source_node, vmid, target_cluster):
    """The plan of a leg with an Incus side, as the plan route answers it."""
    if leg.direction == 'pve_to_incus' and not source_node:
        return jsonify({'error': 'source_node required for Proxmox source'}), 400
    if source_node and not validate_hostname(source_node):
        return jsonify({'error': 'Invalid node name'}), 400
    try:
        result = leg.fn(source_cluster, source_node, str(vmid), target_cluster, vm_type=leg.vm_type,
                        caller=leg.caller, target_caller=leg.target_caller)
    except Exception as e:
        _reraise_lease(e)
        # no secret and no operation path in the log (a migration's is half of the way in)
        said = _OP_PATH_RE.sub('/1.0/operations/[hidden]', scrub(f'{type(e).__name__}: {e}'))
        logging.error(f"[XHM] plan {leg.direction} of {vmid} failed: {said[:300]}")
        return jsonify({'error': 'The migration plan failed, see the server log'}), 500
    if not isinstance(result, dict):
        return jsonify({'error': 'The migration plan failed, see the server log'}), 500
    if 'error' in result or result.get('success') is False:
        status = result.get('http_status')
        if isinstance(status, bool) or not isinstance(status, int) or not 400 <= status <= 599:
            status = 400
        body = {k: v for k, v in result.items() if k != 'http_status'}
        body.setdefault('error', 'The migration plan failed')
        return jsonify(body), status
    return jsonify(result)


def _incus_start_fields(leg, data):
    """(fields, None) of a start with an Incus side: target_project and target_member of an
    Incus target ('' for a Proxmox VE one), or (None, response 400)."""
    def bad(msg, field):
        return None, (jsonify({'error': msg, 'code': 'INVALID_FIELD', 'field': field}), 400)
    # 'false' as text is true, and remove_source destroys the source
    for key in ('remove_source', 'start_after'):
        if key in data and not isinstance(data[key], bool):
            return bad(f'{key} is true or false', key)
    # MK Dec 2026 - the backups that may go are named, as the plan showed them: true named none
    if drop_names(data.get('drop_backups')) is None:
        return bad(DROP_RULE, 'drop_backups')
    if leg.direction == 'pve_to_incus' and not data.get('source_node'):
        return None, (jsonify({'error': 'source_node is required for a Proxmox VE source'}), 400)
    if leg.target_caller is None:
        return {'target_project': '', 'target_member': ''}, None
    project = data.get('target_project') or 'default'
    if not valid_project(project):
        return bad('target_project is the name of an Incus project', 'target_project')
    member = data.get('target_member') or ''
    if member and not valid_member(member):
        return bad('target_member is the name of a member of the target cluster, or empty', 'target_member')
    if not valid_name(data['target_storage']):
        return bad('target_storage is the name of an Incus storage pool', 'target_storage')
    name = data.get('vm_name') or ''
    if name and not valid_instance_name(name):
        return bad('vm_name is the name of the new guest, a host name', 'vm_name')
    if any(v is not None and not valid_network_name(v) for v in (data.get('network_map') or {}).values()):
        return bad('network_map maps a source network or NIC index to an Incus network', 'network_map')
    return {'target_project': project, 'target_member': member}, None


def _prune_finished_migrations():
    """Drop old finished migrations. Call with _xhm_lock held.

    Nothing ever removed from this dict, so every migration a server had ever run stayed
    resident for the process lifetime — each one holding its full log — and the list endpoint
    re-authorized all of them on every call. Running tasks are never touched."""
    finished = [(t.completed_at, mid) for mid, t in _xhm_migrations.items()
                if t.status in ('completed', 'failed') and t.completed_at]
    if not finished:
        return
    cutoff = datetime.now() - timedelta(seconds=_XHM_RETENTION_SECONDS)
    stale = {mid for ts, mid in finished if ts < cutoff}
    # plus the oldest beyond the cap, so a burst of migrations can't outrun the window
    if len(finished) - len(stale) > _XHM_MAX_FINISHED:
        keep = sorted((f for f in finished if f[1] not in stale), reverse=True)
        stale.update(mid for _, mid in keep[_XHM_MAX_FINISHED:])
    for mid in stale:
        _xhm_migrations.pop(mid, None)


@bp.route('/api/xhm/plan', methods=['GET'])
@require_auth(perms=['vm.migrate'])
def xhm_plan():
    """Get migration plan - analyzes source VM and lists available targets."""
    source_cluster = request.args.get('source_cluster', '')
    source_vmid = request.args.get('source_vmid', '')
    target_cluster = request.args.get('target_cluster', '')
    direction = request.args.get('direction', '')

    if not source_cluster or not source_vmid or not target_cluster:
        return jsonify({'error': 'source_cluster, source_vmid, and target_cluster are required'}), 400

    # Authorization: check source cluster access
    ok, err = check_cluster_access(source_cluster)
    if not ok:
        return err

    # Authorization: check target cluster access
    ok, err = check_cluster_access(target_cluster)
    if not ok:
        return err

    # Authorization: check source VM access
    user = build_authz_user(request.session['user'], request.session)
    try:
        vmid_int = int(source_vmid)
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid source_vmid'}), 400
    # MK Dec 2026 - phase 4a (#542): an Incus side is an admin's, asked before any read
    leg, refused = _incus_leg(source_cluster, target_cluster, user, request.args.get('vm_type'), 'plan')
    if refused:
        return refused
    if leg:
        with _xhm_lock:
            refused = _busy_refusal(source_cluster, vmid_int, True)
        if refused:
            return refused

    if not _may_migrate_source(user, source_cluster, vmid_int):
        return jsonify({'error': 'Access denied to source VM'}), 403
    # sec (audit): the target got check_cluster_access only — which admits a pool-/ACL-scoped
    # caller — yet this creates a BRAND-NEW guest there on a caller-chosen node and storage.
    # A new vmid matches no per-object grant, so confinement is the right question to ask.
    if caller_is_scoped(user, target_cluster):
        return jsonify({'error': 'Access denied to target cluster'}), 403
    refused = _xapi_target_refusal(user, target_cluster)
    if refused:
        return refused

    # auto-detect direction from cluster types
    src_mgr = cluster_managers.get(source_cluster)
    tgt_mgr = cluster_managers.get(target_cluster)
    if not src_mgr:
        return jsonify({'error': 'Source cluster not found'}), 404
    if not tgt_mgr:
        return jsonify({'error': 'Target cluster not found'}), 404
    if leg:
        return _incus_plan(leg, source_cluster, request.args.get('source_node', ''), vmid_int, target_cluster)

    src_type = getattr(src_mgr, 'cluster_type', 'proxmox')
    tgt_type = getattr(tgt_mgr, 'cluster_type', 'proxmox')
    # MK Dec 2026 - an Incus source toward XCP-ng ran the Proxmox VE leg (#542)
    refused = incus_side_refusal((source_cluster, target_cluster), _XHM_NOT_ON_INCUS)
    if refused:
        return refused

    if src_type == tgt_type:
        return jsonify({'error': f'Both clusters are {src_type} - use native migration instead'}), 400

    # route to correct plan function based on cluster types
    if src_type == 'esxi' and tgt_type == 'proxmox':
        result = plan_esxi_to_pve(source_cluster, source_vmid, target_cluster)
    elif src_type == 'esxi' and tgt_type == 'xcpng':
        result = plan_esxi_to_xcpng(source_cluster, source_vmid, target_cluster)
    elif src_type == 'xcpng' and tgt_type == 'proxmox':
        result = plan_xcpng_to_pve(source_cluster, source_vmid, target_cluster)
    elif tgt_type == 'xcpng':
        source_node = request.args.get('source_node', '')
        if not source_node:
            return jsonify({'error': 'source_node required for Proxmox source'}), 400
        # MK Nov 2026 - it goes into the API paths of the source's config and status reads
        if not validate_hostname(source_node):
            return jsonify({'error': 'Invalid node name'}), 400
        result = plan_pve_to_xcpng(source_cluster, source_node, source_vmid, target_cluster)
    else:
        return jsonify({'error': f'Unsupported migration: {src_type} -> {tgt_type}'}), 400

    if 'error' in result:
        return jsonify(result), 400
    return jsonify(result)


@bp.route('/api/xhm/migrate', methods=['POST'])
@require_auth(perms=['vm.migrate'])
def xhm_start():
    """Start cross-hypervisor migration."""
    data = request.json or {}
    required = ['source_cluster', 'source_vmid', 'target_cluster', 'target_storage']
    for f in required:
        if not data.get(f):
            return jsonify({'error': f'{f} is required'}), 400

    # MK May 2026 (#481 port) — target_storage is embedded in pvesm alloc cmds
    # in core/xhm.py. Validate at api boundary.
    from pegaprox.utils.sanitization import validate_storage_name
    if not validate_storage_name(data['target_storage']):
        return jsonify({'error': 'Invalid target_storage name. Must be alphanumeric with hyphens, underscores, or dots only.'}), 400
    # MK Nov 2026 - {source network or NIC index: target network}. Anything else failed the
    # migration half way, after the guest and its disks were already made on the target
    _nm = data.get('network_map')
    if _nm is not None and not (isinstance(_nm, dict) and all(
            isinstance(k, str) and (v is None or isinstance(v, str)) for k, v in _nm.items())):
        return jsonify({'error': 'network_map maps a source network or NIC index to a target network name',
                        'code': 'INVALID_FIELD', 'field': 'network_map'}), 400

    # Authorization: check source cluster access
    ok, err = check_cluster_access(data['source_cluster'])
    if not ok:
        return err

    # Authorization: check target cluster access
    ok, err = check_cluster_access(data['target_cluster'])
    if not ok:
        return err

    # Authorization: check source VM access
    user = build_authz_user(request.session['user'], request.session)
    try:
        vmid_int = int(data['source_vmid'])
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid source_vmid'}), 400
    # MK Dec 2026 - phase 4a (#542): an Incus side is an admin's, asked before any read, and
    # one move of a guest at a time
    leg, refused = _incus_leg(data['source_cluster'], data['target_cluster'], user, data.get('vm_type'), 'run')
    if refused:
        return refused
    if leg:
        with _xhm_lock:
            refused = _busy_refusal(data['source_cluster'], vmid_int, True) or \
                _pool_move_refusal(data['source_cluster'], vmid_int)
        if refused:
            return refused

    if not _may_migrate_source(user, data['source_cluster'], vmid_int):
        return jsonify({'error': 'Access denied to source VM'}), 403
    # MK Sep 2026 - remove_source DESTROYS the source guest once the copy lands. That is
    # vm.delete, not vm.migrate, and the distinction is load-bearing here: vm.delete is
    # deliberately absent from the inherit_role permission set, so a VM-ACL user holds
    # vm.migrate and never vm.delete. Without this check the migration path was the way
    # around that - copy the guest somewhere, tick the box, and the original is gone.
    if data.get('remove_source'):
        if not _may_migrate_source(user, data['source_cluster'], vmid_int, 'vm.delete'):
            return jsonify({'error': 'Access denied: removing the source guest needs '
                                     'vm.delete on it'}), 403
    if caller_is_scoped(user, data['target_cluster']):
        return jsonify({'error': 'Access denied to target cluster'}), 403
    refused = _xapi_target_refusal(user, data['target_cluster'])
    if refused:
        return refused

    src_mgr = cluster_managers.get(data['source_cluster'])
    tgt_mgr = cluster_managers.get(data['target_cluster'])
    if not src_mgr:
        return jsonify({'error': 'Source cluster not found'}), 404
    if not tgt_mgr:
        return jsonify({'error': 'Target cluster not found'}), 404
    # MK Nov 2026 - both ends write, and a run must not start where the federation's
    # lease is missing: its writes would be refused at the exit half way
    from pegaprox.api.federation import refuse_unleased
    for _cid in (data['source_cluster'], data['target_cluster']):
        refused = refuse_unleased(_cid, f'cluster {_cid}')
        if refused:
            return refused

    src_type = getattr(src_mgr, 'cluster_type', 'proxmox')
    tgt_type = getattr(tgt_mgr, 'cluster_type', 'proxmox')
    # G1 for every other pair with an Incus side (_incus_leg answered those already)
    refused = None if leg else incus_side_refusal((data['source_cluster'], data['target_cluster']), _XHM_NOT_ON_INCUS)
    if refused:
        return refused

    if leg:
        direction = leg.direction
    elif src_type == 'esxi' and tgt_type == 'proxmox':
        direction = 'esxi_to_pve'
    elif src_type == 'esxi' and tgt_type == 'xcpng':
        direction = 'esxi_to_xcpng'
    elif src_type == 'xcpng' and tgt_type == 'proxmox':
        direction = 'xcpng_to_pve'
    elif src_type != 'xcpng' and tgt_type == 'xcpng':
        direction = 'pve_to_xcpng'
    else:
        return jsonify({'error': 'Invalid cluster combination for cross-hypervisor migration'}), 400

    if direction in ('xcpng_to_pve', 'esxi_to_pve', 'incus_to_pve') and not data.get('target_node'):
        return jsonify({'error': 'target_node is required for migration to Proxmox'}), 400
    # MK Dec 2026 - the copy lands on the target storage: not onto an OCFS2 datastore at its fill limit
    if direction in ('xcpng_to_pve', 'esxi_to_pve', 'incus_to_pve'):
        from pegaprox.core import ocfs2_fill
        _fill = ocfs2_fill.refusal(tgt_mgr, data['target_cluster'], [data['target_storage']], 'import')
        if _fill:
            return jsonify({'error': _fill, 'code': ocfs2_fill.LOCK_CODE}), 409
    # MK Nov 2026 - a node of the Proxmox VE side goes into the API paths the task calls there
    # (the new guest and its config on the target, the config reads on the source). An XCP-ng
    # host keeps its free name, it is never part of a path; an Incus member name is checked too
    for _key, _pve in (('source_node', direction in ('pve_to_xcpng', 'pve_to_incus', 'incus_to_pve',
                                                     'incus_to_incus')),
                       ('target_node', direction in ('xcpng_to_pve', 'esxi_to_pve', 'incus_to_pve'))):
        _v = data.get(_key)
        if _pve and _v not in (None, '') and not (isinstance(_v, str) and validate_hostname(_v)):
            return jsonify({'error': 'Invalid node name'}), 400
    _incus = {'target_project': '', 'target_member': ''}
    if leg:
        _incus, refused = _incus_start_fields(leg, data)
        if refused:
            return refused
    # MK Dec 2026 - a source that goes takes its backups along: one the start does not name (made
    # after the plan was read) is refused here with every name, so the dialog asks again. The move
    # reads them once more before it sends anything
    if leg and leg.direction == 'incus_to_incus' and data.get('remove_source') is True:
        check = getattr(src_mgr, 'remote_backups_refusal', None)
        got = check(vmid_int, leg.vm_type, data.get('drop_backups'), caller=leg.caller) if callable(check) else None
        if isinstance(got, dict) and got.get('success') is False:
            status = got.get('http_status')
            if isinstance(status, bool) or not isinstance(status, int) or not 400 <= status <= 599:
                status = 409
            return jsonify({k: v for k, v in got.items() if k != 'http_status'}), status

    # MK Jan 2027 - the copy is started on the target unless start_after says no: the power
    # route's question there (xapi.vm.power on XCP-ng, vm.start elsewhere). Asked for, it is a
    # 403 without it; left out, the copy stays stopped. An ESXi source starts nothing here
    from pegaprox.core.manager import _switched_on
    warnings = []
    data = dict(data, start_after=_switched_on(data.get('start_after', True)))
    if data['start_after'] and direction not in ('esxi_to_pve', 'esxi_to_xcpng'):
        from pegaprox.api.vms import _start_after_create_refused
        refused = _start_after_create_refused({'start': True}, tgt_mgr)
        if refused and 'start_after' in (request.json or {}):
            return refused
        if refused:
            data['start_after'] = False
            warnings.append('the copy stays stopped on the target: starting it needs the '
                            f"{refused[0].get_json()['required']} permission, which this account lacks")

    # MK Oct 2026 - the copy is a new guest on the target, the size of its source. It counts
    # for the tenant quota unless it only moves between two clusters the tenant has.
    # MK Dec 2026 - a container is read as one (#542)
    vm_type = leg.vm_type if leg else 'qemu'
    from pegaprox.api.helpers import tenant_quota_gate, guest_size
    from pegaprox.utils.rbac import landing_adds, quota_tenant
    _qerr, _qwarn = tenant_quota_gate(
        user, f"cross-hypervisor migration of {data['source_vmid']}",
        lambda: landing_adds(quota_tenant(user), data['target_cluster'],
                             guest_size(src_mgr, data.get('source_node', ''), vm_type, vmid_int),
                             source_cluster=data['source_cluster'],
                             source_removed=bool(data.get('remove_source'))),
        cluster=getattr(getattr(tgt_mgr, 'config', None), 'name', '') or data['target_cluster'],
        hold={'cluster_id': data['target_cluster']})
    if _qerr:
        return _qerr

    who = request.session.get('user', 'admin') if hasattr(request, 'session') else 'admin'
    mid = str(uuid.uuid4())[:8]
    task = XHMigrationTask(
        mid=mid,
        direction=direction,
        source_cluster=data['source_cluster'],
        source_node=data.get('source_node', ''),
        # the id the gates above checked, not the raw one (it reaches qm destroy)
        source_vmid=str(vmid_int),
        target_cluster=data['target_cluster'],
        # only a Proxmox target needs one (checked above), an XCP-ng pool places the VM itself;
        # an Incus target names its member ('' for the one Incus picks)
        target_node=(_incus['target_member'] if leg and leg.target_caller else data.get('target_node') or ''),
        target_storage=data['target_storage'],
        vm_name=data.get('vm_name', ''),
        config=data,
        vm_type=vm_type, user=who, ip=get_client_ip(),
        target_project=_incus['target_project'], target_member=_incus['target_member'],
        caller=leg.caller if leg else None, target_caller=leg.target_caller if leg else None,
    )

    with _xhm_lock:
        _prune_finished_migrations()
        # the check before stands for the reads in between; this one decides
        refused = _busy_refusal(data['source_cluster'], vmid_int, bool(leg)) or \
            (_pool_move_refusal(data['source_cluster'], vmid_int) if leg else None)
        if refused:
            return refused
        _xhm_migrations[mid] = task
    # the quota holds the copy while the task runs; once it ended the target shows it, or not
    from pegaprox.api.helpers import quota_hold_alive
    quota_hold_alive(alive=lambda: task.status == 'running')

    _runners = {
        'xcpng_to_pve': _run_xcpng_to_pve,
        'pve_to_xcpng': _run_pve_to_xcpng,
        'esxi_to_pve': _run_esxi_to_pve,
        'esxi_to_xcpng': _run_esxi_to_xcpng,
    }
    runner = _as_requester(leg.fn) if leg else _runners.get(direction)
    if not runner:
        return jsonify({'error': f'No runner for direction {direction}'}), 400
    # a user job: in an automatic group each call it sends asks for the lease (#625)
    from pegaprox.core import ha
    t = threading.Thread(target=ha.as_job(runner, 'cross-hypervisor migration'), args=(task,), daemon=True)
    t.start()

    log_audit(who, 'xhm.migration.started',
              f"XHM {direction}{f' ({vm_type})' if leg else ''}: {data.get('vm_name', data['source_vmid'])} -> "
              f"{data['target_cluster']}/{task.target_node}")

    return jsonify({
        'migration_id': mid,
        'message': f'Migration started ({direction})',
        'task': task.to_dict(),
        **({'quota_warning': _qwarn} if _qwarn else {}),
        **({'warnings': warnings} if warnings else {}),
    }), 202


def _xhm_reachable(t):
    # NS Jul 2026 (CodeAnt IDOR) — show a migration only if the caller reaches one of its clusters.
    from pegaprox.api.helpers import check_cluster_access
    cids = [c for c in (getattr(t, 'target_cluster', None), getattr(t, 'source_cluster', None)) if c]
    if cids and not any(check_cluster_access(c)[0] for c in cids):
        return False
    # NS Aug 2026 (Aikido #469089253) — and only if the caller can access the source VM itself,
    # matching the plan/start gate; cluster reach alone leaked other VMs' migration records.
    # MK Dec 2026 - phase 4a (#542): a move with an Incus side is an admin's, and so is its
    # record (utils/realtime asks the same for the SSE frames)
    _u = None
    if incus_task(t):
        try:
            # built once: it reads the user table, for each row of the list
            _u = build_authz_user(request.session.get('user', ''), request.session)
            if not acts_as_admin(_u):
                return False
        except Exception:
            return False
    svmid, scluster = getattr(t, 'source_vmid', None), getattr(t, 'source_cluster', None)
    if svmid and scluster:
        try:
            _u = _u or build_authz_user(request.session.get('user', ''), request.session)
            return _may_migrate_source(_u, scluster, svmid)
        except Exception:
            return False
    return True


# NS Aug 2026 (#654) — same slip as the vmware list route: decorators were on _xhm_reachable
# instead of this handler, so GET /api/xhm/migrations 500'd with a missing-arg TypeError.
@bp.route('/api/xhm/migrations', methods=['GET'])
@require_auth(perms=['vm.migrate'])
def xhm_list():
    return jsonify([t.to_dict() for t in _xhm_migrations.values() if _xhm_reachable(t)])


@bp.route('/api/xhm/migrations/<mid>', methods=['GET'])
@require_auth(perms=['vm.migrate'])
def xhm_detail(mid):
    if mid not in _xhm_migrations:
        return jsonify({'error': 'Migration not found'}), 404
    if not _xhm_reachable(_xhm_migrations[mid]):
        return jsonify({'error': 'Migration not found'}), 404
    return jsonify(_xhm_migrations[mid].to_dict())


@bp.route('/api/xhm/migrations/<mid>/cancel', methods=['POST'])
@require_auth(perms=['vm.migrate'])
def xhm_cancel(mid):
    """Ask a running move with an Incus side to stop. MK Dec 2026 - phase 4a (#542): its run
    takes away what it made so far (the temporary backup, a partial volume, the import hold)
    and ends failed; the source stays. The other directions have no cancel."""
    t = _xhm_migrations.get(mid) if isinstance(mid, str) and _MID_RE.match(mid) else None
    if t is None or not _xhm_reachable(t):
        return jsonify({'error': 'Migration not found'}), 404
    if not incus_task(t):
        return jsonify({'error': 'Only a move with an Incus side can be cancelled', 'code': 'XHM_NO_CANCEL'}), 400
    if t.status != 'running':
        return jsonify({'error': f'The migration has ended already ({t.status})', 'code': 'XHM_ENDED'}), 409
    who = request.session.get('user', 'admin')
    t.cancel_event.set()
    t.log(f'Cancel asked by {who}')
    log_audit(who, 'xhm.migration.cancel_requested',
              f"XHM {t.direction} ({t.vm_type}): {t.vm_name or t.source_vmid} -> {t.target_cluster}",
              cluster=str(t.target_cluster) if t.target_cluster else None)
    return jsonify({'migration_id': mid, 'message': 'Cancel asked, the migration stops at its next step',
                    'task': t.to_dict()}), 202
