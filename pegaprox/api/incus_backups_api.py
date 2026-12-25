# -*- coding: utf-8 -*-
"""The export and the import of Incus backups - MK Dec 2026

Incus support, phase 3a (#542). Under /api/clusters/<cluster_id>, for an administrator; a
cluster that is no Incus cluster gets 400 ONLY_ON_INCUS:

  GET  .../incus/vms/<vmid>/backups/<name>/export   the tarball of a backup, streamed
  POST .../incus/backups/upload                     a tarball as a new guest, the raw body
                                                    with its Content-Length (the path ends
                                                    in /upload, else app.py caps the body)

A backup is the whole guest, its disks and its secrets: both are an admin's in this
release, and the export opens only where consoles do (ha.consoles_here), as the page that
asked for it is on this instance. Neither reads a body or a tarball into memory: the
export goes out as Incus sends it (core/incus_backups.py export_backup), the import goes
to the member as the page sends it, after every check and the claim of the cluster's one
import (import_backup). The list, create and delete of backups go through the routes of
Proxmox VE (api/vms.py).

Each route lives under /api/clusters/<cluster_id>, so the route gate of
core/incus_routes.py refuses it on an Incus cluster until it is listed there.
"""

from flask import Blueprint, Response, jsonify, request

from pegaprox.api.helpers import check_cluster_access, get_connected_manager, incus_failed
from pegaprox.core import ha
from pegaprox.core.incus_policy import caller_of
from pegaprox.globals import cluster_managers
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.audit import get_client_ip, log_audit
from pegaprox.utils.auth import build_authz_user, require_auth
from pegaprox.utils.rbac import user_can_access_vm

bp = Blueprint('incus_backups', __name__)

ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}
STANDBY_EXPORT_ERROR = 'A backup is exported on the active instance only.'
RAW_BODY = 'application/octet-stream'


def _sl(value, limit=80):
    return ''.join(c if c.isprintable() else '?' for c in str(value))[:limit]


def _gate(cluster_id):
    """(manager, username, caller, None) or (None, None, None, the response): the cluster
    reachable for the caller, an Incus one and connected. Who may is the manager's to say
    as well (an admin's Caller, incus_backups): require_auth has asked for the role."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, None, None, err
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return None, None, None, (jsonify({'error': 'Cluster not found'}), 404)
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return None, None, None, (jsonify(ONLY_ON_INCUS), 400)
    _mgr, err = get_connected_manager(cluster_id)
    if err:
        return None, None, None, err
    session = getattr(request, 'session', None) or {}
    username = session.get('user', '')
    return mgr, username, caller_of(build_authz_user(username, session), cluster_id), None


def _audit(username, mgr, cluster_id, action, text):
    log_audit(username, action, text, ip_address=get_client_ip(),
              cluster=getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id, cluster_id=cluster_id)


@bp.route('/api/clusters/<cluster_id>/incus/vms/<int:vmid>/backups/<name>/export', methods=['GET'])
@require_auth(roles=[ROLE_ADMIN])
def export_backup(cluster_id, vmid, name):
    """Download a backup Incus keeps of a guest, the tarball `incus export` writes

    Admin only: the tarball is the whole guest. Streamed as Incus sends it, with its
    Content-Length and a file name of PegaProx (incus-<vmid>-<guest>-<backup>.tar.gz, the
    ending by the compression), never cached. One export per user at a time (409
    INCUS_EXPORT_RUNNING) and PEGAPROX_INCUS_EXPORTS_MAX (4) at once (429
    INCUS_EXPORTS_BUSY); 409 HA_STANDBY on a standby that serves no users. A tarball that
    stops coming from Incus ends the download short of its length.
    """
    # #625 - the page that downloads it is on this instance, as a console's is
    if not ha.consoles_here():
        return jsonify({'error': STANDBY_EXPORT_ERROR, 'code': 'HA_STANDBY'}), 409
    mgr, username, caller, err = _gate(cluster_id)
    if err:
        return err
    # MK Dec 2026 - and the guest itself, as every guest route asks: an admin's API token may be
    # held to other guests (build_authz_user applies its role)
    if not user_can_access_vm(build_authz_user(username, request.session), cluster_id, vmid, 'vm.backup'):
        return jsonify({'error': 'Access denied to this VM (vm.backup)'}), 403
    fn = getattr(mgr, 'export_backup', None)
    if not callable(fn):
        from pegaprox.api.helpers import incus_missing
        return incus_missing()
    got = fn(vmid, None, name, caller=caller)
    if isinstance(got, dict) or not isinstance(got, tuple):
        return incus_failed(got)
    chunks, length, filename = got
    _audit(username, mgr, cluster_id, 'backup.exported',
           f"Exported backup {_sl(name, 64)} of VM {vmid} as {_sl(filename, 160)}"
           + (f" ({length} bytes)" if length is not None else ''))
    resp = Response(chunks, status=200, mimetype=RAW_BODY, direct_passthrough=True)
    if length is not None:
        resp.headers['Content-Length'] = str(length)
    resp.headers['Content-Disposition'] = f'attachment; filename="{filename}"'
    # never cached: add_security_headers puts no-store, private on every /api/ answer
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


@bp.route('/api/clusters/<cluster_id>/incus/backups/upload', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def import_backup(cluster_id):
    """Import a backup tarball as a new guest of an Incus cluster

    Admin only. The body is the tarball as it is (Content-Type application/octet-stream,
    415 otherwise) with its Content-Length (411 without one, a chunked body too), at most
    PEGAPROX_INCUS_BACKUP_MAX_GB (32 GB, 413), one import per cluster at a time (409
    INCUS_IMPORT_RUNNING). Query: name (the new guest, required), node (the member it goes
    to, required on a cluster: Incus makes it on the member that gets the tarball),
    project (default), storage (the pool; that of the root disk of the default profile
    when not given). Refused before the body is read: a name in use (409
    INCUS_NAME_TAKEN), a member in maintenance (409 INCUS_MEMBER_EVACUATED), less than
    twice the size free on the pool (507 INCUS_NO_SPACE). The answer is the task; once it
    ended the guest is checked as a create of the caller would be and for a uuid another
    guest has, and a refused one is deleted again (the task says why).
    """
    mgr, username, caller, err = _gate(cluster_id)
    if err:
        return err
    if request.mimetype != RAW_BODY:
        return jsonify({'error': 'The tarball goes as the body itself, application/octet-stream',
                        'code': 'INVALID_BODY'}), 415
    # a chunked body has no length, and the manager refuses it (411) as one past the cap
    # (413): before a byte of it is read
    length = request.content_length
    fn = getattr(mgr, 'import_backup', None)
    if not callable(fn):
        from pegaprox.api.helpers import incus_missing
        return incus_missing()
    args = request.args
    name = args.get('name') or ''
    result = fn(request.stream, length, name=name, project=args.get('project') or 'default',
                member=args.get('node') or None, pool=args.get('storage') or None, caller=caller)
    if not isinstance(result, dict) or not result.get('success'):
        return incus_failed(result)
    _audit(username, mgr, cluster_id, 'backup.imported',
           f"Import of a backup ({length} bytes) as {_sl(result.get('project'), 64)}/{_sl(name, 64)} on "
           f"{_sl(result.get('node'), 64)} ({_sl(result.get('pool'), 64)})"
           + (' started' if result.get('task') else ' done'))
    return jsonify({k: result.get(k) for k in ('success', 'task', 'name', 'project', 'node', 'pool', 'message',
                                               'warnings')})
