# -*- coding: utf-8 -*-
"""The settings of an Incus cluster that Incus keeps itself - MK Dec 2026

Incus support, phase 3b (#542). Under /api/clusters/<cluster_id>; a cluster that is no
Incus cluster gets 400 ONLY_ON_INCUS:

  PUT .../incus/healing   cluster.healing_threshold of Incus (core/incus_ha.py set_healing),
                          sent with the ETag of GET /1.0 read right before it; an admin's
                          with ha.config who is not confined. Refused without a remote
                          pool unless accept_local

The HA status and the balancer of an Incus cluster go through the routes of
api/clusters.py.

Each route lives under /api/clusters/<cluster_id>, so the route gate of
core/incus_routes.py refuses it on an Incus cluster until it is listed there.
"""

from flask import Blueprint, jsonify, request

from pegaprox.api.helpers import (check_cluster_access, get_connected_manager, incus_failed, incus_missing,
                                  require_unconfined)
from pegaprox.core.incus_policy import caller_of
from pegaprox.globals import cluster_managers
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.audit import get_client_ip, log_audit
from pegaprox.utils.auth import build_authz_user, require_auth

bp = Blueprint('incus_cluster', __name__)

ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}


@bp.route('/api/clusters/<cluster_id>/incus/healing', methods=['PUT'])
@require_auth(roles=[ROLE_ADMIN], perms=['ha.config'])
def set_healing(cluster_id):
    """Set how long a member of an Incus cluster is down before Incus heals it

    Admin only, with ha.config, and not for a caller confined to some guests. Body:
    {"healing_threshold": seconds (0 switches healing off, at most 604800), "accept_local":
    false}. Incus raises a threshold below cluster.offline_threshold to it, the answer says
    so. Refused with 409 INCUS_NO_REMOTE_POOL when no storage pool is remote (Incus would
    evacuate a member that stays down and bring none of its guests back) unless
    accept_local is true, 409 INCUS_CHANGED when the cluster settings changed twice while
    it was sent, 403 INCUS_RESTRICTED for a certificate restricted to projects, 400
    INCUS_NOT_CLUSTERED on a standalone server.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return cerr
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return jsonify({'error': 'Cluster not found'}), 404
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return jsonify(ONLY_ON_INCUS), 400
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'error': 'Expected a JSON object', 'code': 'INVALID_BODY'}), 400
    _mgr, err = get_connected_manager(cluster_id)
    if err:
        return err
    fn = getattr(mgr, 'set_healing', None)
    if not callable(fn):
        return incus_missing()
    session = getattr(request, 'session', None) or {}
    username = session.get('user', '')
    result = fn(body, caller=caller_of(build_authz_user(username, session), cluster_id))
    if not isinstance(result, dict) or not result.get('success'):
        return incus_failed(result)
    if result.get('changed'):
        log_audit(username, 'ha.healing_changed',
                  f"Incus healing threshold {result['previous']} s -> {result['healing_threshold']} s"
                  + (' with no remote pool (accept_local)' if result.get('local_only') else ''),
                  ip_address=get_client_ip(), cluster=getattr(mgr.config, 'name', None) or cluster_id,
                  cluster_id=cluster_id)
    return jsonify(result)
