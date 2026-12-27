# -*- coding: utf-8 -*-
"""The projects of an Incus cluster - MK Dec 2026

Incus support, phase 3b (#542). Under /api/clusters/<cluster_id>; a cluster that is no
Incus cluster gets 400 ONLY_ON_INCUS:

  GET .../incus/projects                    the projects the caller may make guests in, for
                                            the create dialog (vm.create): whose images
                                            each takes and where the caller may pull
  GET .../incus/projects/<project>/limits   the limits of a project and what its guests use
                                            of them (core/incus_projects.py project_limits)

Phase 4b (D15, D16): an admin's, for an account that is not limited to a tenant or to
clusters, as a project and its limits change what every tenant there sees:

  GET    .../incus/projects/<project>          one project with the ETag of its GET
  POST   .../incus/projects                    a new project, with the preset of D15
  PUT    .../incus/projects/<project>          its description and features (If-Match)
  POST   .../incus/projects/<project>/rename   an empty project, no grant naming it
  DELETE .../incus/projects/<project>          an empty project, no grant naming it, never
                                               with ?force
  PUT    .../incus/projects/<project>/limits   its limits and restrictions (If-Match)

Each write names the request user in its audit row (incus.project.created, .updated,
.renamed, .deleted, .limits_changed with the old and the new values); a write whose
outcome Incus left unknown writes incus.project.<verb>_unknown, a refusal writes none.

A project is a pool of PegaProx: its grants, its members and the pool cache go through the
pool routes of api/users.py. A caller confined to part of the cluster is answered for the
projects it holds a grant on only, as those routes answer it for its pools.

Each route lives under /api/clusters/<cluster_id>, so the route gate of
core/incus_routes.py refuses it on an Incus cluster until it is listed there.
"""

from flask import Blueprint, jsonify, request

from pegaprox.api.helpers import check_cluster_access, incus_failed, refuse_confined, unread_failure
from pegaprox.core import incus_projects as pj
from pegaprox.core.incus_client import valid_project
from pegaprox.core.incus_policy import caller_of
from pegaprox.globals import cluster_managers
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.audit import get_client_ip, log_audit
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
    answer. An admin changes them with a PUT to the same address.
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


# -- an admin's (phase 4b) --------------------------------------------------------------------

# what a failure of the manager carries besides its text and its code
_FAILURE_FIELDS = ('field', 'project', 'grants', 'used_by', 'missing', 'missing_cut', 'keys', 'unknown', 'new_name',
                   'changed')


def _admin_gate(cluster_id, body=True):
    """(manager, caller, username, body, None) of a project write of an admin who is not
    limited to a tenant or to clusters, else (None, None, None, None, the response). The
    role is asked by require_auth before; nothing of Incus is read here."""
    refused = refuse_confined('Managing the projects of an Incus cluster')
    if refused:
        return None, None, None, None, refused
    mgr, err = _gate(cluster_id)
    if err:
        return None, None, None, None, err
    data = None
    if body:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return None, None, None, None, (jsonify({'error': 'Expected a JSON object', 'code': 'INVALID_BODY'}), 400)
    session = getattr(request, 'session', None) or {}
    username = session.get('user', '')
    return mgr, caller_of(build_authz_user(username, session), cluster_id), username, data, None


def _audit(username, mgr, cluster_id, action, text):
    log_audit(username, action, text, ip_address=get_client_ip(),
              cluster=getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id, cluster_id=cluster_id)


def _answer(result, status=200):
    if isinstance(result, dict) and result.get('success') is True:
        return jsonify(result), status
    more = {k: result[k] for k in _FAILURE_FIELDS if isinstance(result, dict) and k in result}
    return incus_failed(result, 'The Incus cluster refused it', **more)


def _audit_unknown(username, mgr, cluster_id, result, verb, text):
    """The row of a write Incus left unknown: what was asked, never that it happened."""
    if isinstance(result, dict) and result.get('code') == pj.PROJECT_UNKNOWN:
        _audit(username, mgr, cluster_id, f'incus.project.{verb}_unknown', text)


@bp.route('/api/clusters/<cluster_id>/incus/projects/<project>', methods=['GET'])
@require_auth(roles=[ROLE_ADMIN])
def get_project(cluster_id, project):
    """One project of an Incus cluster, for its editor

    Admin only, for an account that is not limited to a tenant or to clusters. Answers name,
    description, config (user.* values and secrets masked), features ({features.<k>: bool}),
    limits ({limits.<k>: text}), restricted ({restricted and restricted.<k>: text}), used_by
    (how many guests, images, volumes and profiles use it), empty (nothing but its own
    default profile does), grants (how many grants of users and groups name it, null when
    they could not be read) and etag, which is also the ETag header: a change of the
    project or of its limits goes with it. 404 INCUS_NO_PROJECT, 403 INCUS_RESTRICTED for a
    project the cluster's certificate may not read, 502 to 504 when Incus did not answer.
    """
    mgr, caller, _user, _body, err = _admin_gate(cluster_id, body=False)
    if err:
        return err
    got = mgr.get_project(project, caller=caller)
    if not isinstance(got, dict) or got.get('success') is not True:
        return _answer(got)
    row = {k: v for k, v in got.items() if k != 'success'}
    resp = jsonify(row)
    if row.get('etag'):
        resp.headers['ETag'] = f'"{row["etag"]}"'
    return resp


@bp.route('/api/clusters/<cluster_id>/incus/projects', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def create_project(cluster_id):
    """Create a project on an Incus cluster

    Admin only, for an account that is not limited to a tenant or to clusters. Body: name,
    description. The project takes the images, profiles and networks of the default project
    and has storage volumes and buckets of its own (features.images, features.profiles and
    features.networks false, features.storage.volumes and features.storage.buckets true), so
    a guest made there by a tenant with a grant on it takes the profile default. Grant it to
    users and groups under its pool permissions. 201 with the project as get_project answers
    it. 400 INCUS_BAD_REQUEST for a name Incus takes not, 409 INCUS_PROJECT_EXISTS, 409
    INCUS_PROJECT_GRANTED while a grant names a project of that name already (the new one
    would take it), 409 INCUS_PROJECT_BUSY, 504 INCUS_PROJECT_UNKNOWN when Incus did not
    answer and the project could not be read back.
    """
    mgr, caller, username, data, err = _admin_gate(cluster_id)
    if err:
        return err
    name = data.get('name')
    result = mgr.create_project(name, description=data.get('description') or '', caller=caller)
    if result.get('success'):
        _audit(username, mgr, cluster_id, 'incus.project.created',
               f"Project {name} created (images, profiles and networks of default, volumes and buckets of its own)"
               + (' - the answer of Incus was lost, read back' if result.get('read_back') else ''))
        return _answer(result, 201)
    _audit_unknown(username, mgr, cluster_id, result, 'create',
                   f'Project {str(name)[:63]}: create sent, Incus did not answer and it could not be read back')
    return _answer(result)


@bp.route('/api/clusters/<cluster_id>/incus/projects/<project>', methods=['PUT'])
@require_auth(roles=[ROLE_ADMIN])
def update_project(cluster_id, project):
    """Change the description and the features of a project of an Incus cluster

    Admin only, for an account that is not limited to a tenant or to clusters. Body: etag
    (from get_project), description, features ({features.<k>: true or false}). Sent with
    If-Match of etag as the whole project, never merged into what Incus has meanwhile. 200
    with changed ({key: [old, new]}) and the project as read after it. 428
    INCUS_ETAG_REQUIRED without etag, 409 INCUS_CHANGED when the project changed since, 403
    INCUS_PROJECT_DEFAULT for a feature of the default project, 400 INCUS_FEATURE_REFUSED
    with what Incus said (a feature of a project that is not empty), 409 INCUS_PROJECT_BUSY,
    504 INCUS_PROJECT_UNKNOWN when Incus did not answer and it could not be read back.
    """
    mgr, caller, username, data, err = _admin_gate(cluster_id)
    if err:
        return err
    result = mgr.update_project(project, etag=data.get('etag'), description=data.get('description'),
                                features=data.get('features'), caller=caller)
    if result.get('success') and result.get('action') == 'updated':
        said = [f"features {pj.changes_text(result.get('changed') or {})}"] if result.get('changed') else []
        if result.get('description_changed'):
            said.append('description changed')
        _audit(username, mgr, cluster_id, 'incus.project.updated', f"Project {project}: {', '.join(said)}"
               + (' - the answer of Incus was lost, read back' if result.get('read_back') else ''))
    _audit_unknown(username, mgr, cluster_id, result, 'update',
                   f"Project {project}: change sent ({pj.changes_text(result.get('changed') or {}) or 'description'}),"
                   f" Incus did not answer and it could not be read back")
    return _answer(result)


@bp.route('/api/clusters/<cluster_id>/incus/projects/<project>/rename', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def rename_project(cluster_id, project):
    """Rename a project of an Incus cluster

    Admin only, for an account that is not limited to a tenant or to clusters. Body:
    new_name. Only an empty project (nothing in it but its own default profile), and only
    while no grant names the project or the new name: remove those first. 200 with the
    project under its new name. 403 INCUS_PROJECT_DEFAULT, 409 INCUS_PROJECT_NOT_EMPTY,
    INCUS_PROJECT_GRANTED (grants: how many), INCUS_PROJECT_EXISTS, INCUS_PROJECT_BUSY, 504
    INCUS_PROJECT_UNKNOWN when Incus did not answer and neither name could tell.
    """
    mgr, caller, username, data, err = _admin_gate(cluster_id)
    if err:
        return err
    new_name = data.get('new_name')
    result = mgr.rename_project(project, new_name, caller=caller)
    if result.get('success'):
        _audit(username, mgr, cluster_id, 'incus.project.renamed', f'Project {project} renamed to {new_name}'
               + (' - the answer of Incus was lost, read back' if result.get('read_back') else ''))
    _audit_unknown(username, mgr, cluster_id, result, 'rename',
                   f'Project {project}: rename to {str(new_name)[:63]} sent, Incus did not answer and it could not '
                   f'be read back')
    return _answer(result)


@bp.route('/api/clusters/<cluster_id>/incus/projects/<project>', methods=['DELETE'])
@require_auth(roles=[ROLE_ADMIN])
def delete_project(cluster_id, project):
    """Delete a project of an Incus cluster

    Admin only, for an account that is not limited to a tenant or to clusters. Only an
    empty project (nothing in it but its own default profile), and only while no grant
    names it: remove those first. PegaProx never asks Incus to delete a project with what
    is in it. 200 {success, project, deleted: true}. 403 INCUS_PROJECT_DEFAULT, 409
    INCUS_PROJECT_NOT_EMPTY, INCUS_PROJECT_GRANTED, INCUS_PROJECT_BUSY, 504
    INCUS_PROJECT_UNKNOWN when Incus did not answer and it could not be read back.
    """
    mgr, caller, username, _data, err = _admin_gate(cluster_id, body=False)
    if err:
        return err
    result = mgr.delete_project(project, caller=caller)
    if result.get('success'):
        _audit(username, mgr, cluster_id, 'incus.project.deleted', f'Project {project} deleted'
               + (' - the answer of Incus was lost, it reads as gone' if result.get('read_back') else ''))
    _audit_unknown(username, mgr, cluster_id, result, 'delete',
                   f'Project {project}: delete sent, Incus did not answer and it could not be read back')
    return _answer(result)


@bp.route('/api/clusters/<cluster_id>/incus/projects/<project>/limits', methods=['PUT'])
@require_auth(roles=[ROLE_ADMIN])
def set_project_limits(cluster_id, project):
    """Change the limits and restrictions of a project of an Incus cluster

    Admin only, for an account that is not limited to a tenant or to clusters. Body: etag
    (from get_project), limits ({key: text, or null to take it away}: limits.instances,
    limits.containers, limits.virtual-machines, limits.memory, limits.processes, limits.cpu,
    limits.disk, limits.disk.pool.<pool>, limits.networks, restricted and restricted.<k>),
    confirm_restricted (true, needed for any restricted key). Sent with If-Match of etag as
    the whole project. Incus checks a limit against what the guests are configured with and
    changes no guest. 200 with changed ({key: [old, new]}) and the new etag. 428
    INCUS_ETAG_REQUIRED, 409 INCUS_CHANGED, 409 INCUS_LIMIT_CONFIRM, 409 INCUS_PROJECT_LIMIT:
    missing names the guests that lack a key Incus sums (limits.cpu, limits.memory,
    limits.processes, limits.disk), else what Incus said (a limit under what the project
    holds, restricted on a project without profiles of its own), 504 INCUS_PROJECT_UNKNOWN.
    """
    mgr, caller, username, data, err = _admin_gate(cluster_id)
    if err:
        return err
    result = mgr.set_project_limits(project, data.get('limits'), etag=data.get('etag'),
                                    confirm_restricted=data.get('confirm_restricted') is True, caller=caller)
    if result.get('success') and result.get('changed'):
        _audit(username, mgr, cluster_id, 'incus.project.limits_changed',
               f"Project {project}: {pj.changes_text(result['changed'])}"
               + (' - the answer of Incus was lost, read back' if result.get('read_back') else ''))
    _audit_unknown(username, mgr, cluster_id, result, 'limits_change',
                   f"Project {project}: limits sent ({pj.changes_text(result.get('changed') or {})}), Incus did "
                   f"not answer and they could not be read back")
    return _answer(result)
