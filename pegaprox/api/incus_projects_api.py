# -*- coding: utf-8 -*-
"""The projects of an Incus cluster - MK Dec 2026

Incus support, phase 3b (#542). Under /api/clusters/<cluster_id>; a cluster that is no
Incus cluster gets 400 ONLY_ON_INCUS:

  GET .../incus/projects                    the projects the caller may make guests in, for
                                            the create dialog (vm.create): whose images
                                            each takes and where the caller may pull
  GET .../incus/projects/<project>/limits   the limits of a project and what its guests use
                                            of them, read only (core/incus_projects.py
                                            project_limits); editing a limit is phase 4

A project is a pool of PegaProx: its grants, its members and the pool cache go through the
pool routes of api/users.py. A caller confined to part of the cluster is answered for the
projects it holds a grant on only, as those routes answer it for its pools.

Each route lives under /api/clusters/<cluster_id>, so the route gate of
core/incus_routes.py refuses it on an Incus cluster until it is listed there.
"""

from flask import Blueprint, jsonify, request

from pegaprox.api.helpers import check_cluster_access, incus_failed, unread_failure
from pegaprox.core.incus_client import valid_project
from pegaprox.core.incus_policy import caller_of
from pegaprox.globals import cluster_managers
from pegaprox.utils.auth import build_authz_user, require_auth

bp = Blueprint('incus_projects', __name__)

ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}


def _gate(cluster_id):
    """(manager, None) for an Incus cluster the caller reaches, else (None, the response)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return None, (jsonify(ONLY_ON_INCUS), 400)
    return mgr, None


def _caller(cluster_id):
    session = getattr(request, 'session', None) or {}
    return caller_of(build_authz_user(session.get('user', ''), session), cluster_id)


@bp.route('/api/clusters/<cluster_id>/incus/projects', methods=['GET'])
@require_auth(perms=['vm.create'])
def get_create_projects(cluster_id):
    """The projects of an Incus cluster the caller may make guests in

    Answers projects, a list of {name, images, pull}: images is the project whose local
    images a create there takes (default for a project without images of its own), pull
    whether the caller may pull a catalogue image into it. default is the project a create
    or a pull takes when the body names none, null when the caller has to name one. A caller
    confined to part of the cluster gets the projects it holds a grant on with vm.create or
    pool.admin (403 INCUS_CONFINED without one) and pulls only into a project with images of
    its own. 503 while the projects were not read.
    """
    mgr, err = _gate(cluster_id)
    if err:
        return err
    got = mgr.create_projects(_caller(cluster_id))
    bad = unread_failure(got, 'the projects of this cluster')
    if bad:
        return bad
    if isinstance(got, dict) and got.get('success') is False:
        return incus_failed(got)
    return jsonify(got)


@bp.route('/api/clusters/<cluster_id>/incus/projects/<project>/limits', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_project_limits(cluster_id, project):
    """The limits of an Incus project and what its guests use of them, read only

    Answers project, limits ({resource: number, null for no limit}) and usage ({resource:
    number}), as Incus counts them: cpu, memory and disk in bytes, processes, instances,
    containers, virtual-machines, networks and disk.<pool>. A caller confined to part of the
    cluster reads the projects it holds a grant on only (403 otherwise). 404 for a project
    the cluster has not, 403 for one its certificate may not read, 502 when Incus did not
    answer. Editing a limit is not in this release.
    """
    mgr, err = _gate(cluster_id)
    if err:
        return err
    if not valid_project(project):
        return jsonify({'error': 'Invalid project', 'code': 'INCUS_BAD_REQUEST'}), 400
    from pegaprox.api.users import _pool_visibility
    try:
        confined, granted = _pool_visibility(cluster_id)
    except Exception:
        # the grants could not be read: no answer for anyone confined or not
        return jsonify({'error': 'Cannot read your grants on this cluster - check the server logs'}), 503
    if confined and project not in granted:
        return jsonify({'error': 'Access denied to this project'}), 403
    got = mgr.project_limits(project)
    if not isinstance(got, dict) or got.get('success') is not True:
        return incus_failed(got, 'The limits of the project could not be read')
    return jsonify({k: got[k] for k in ('project', 'limits', 'usage')})
