# -*- coding: utf-8 -*-
"""The profiles of an Incus cluster - MK Dec 2026

Incus support, phase 4b (#542). Under /api/clusters/<cluster_id>; a cluster that is no
Incus cluster gets 400 ONLY_ON_INCUS. The manager methods are in core/incus_profiles.py:

  GET    .../incus/profiles?project=<p>     the profiles a project uses, masked as the config
                                            of a guest is (cluster.view); a caller confined to
                                            part of the cluster reads the projects it holds a
                                            grant on, and counts only the guests it may view
  GET    .../incus/profiles/<name>          one of them with its ETag, for the editor
  POST   .../incus/profiles                 an admin's create
  PUT    .../incus/profiles/<name>          an admin's change, a diff with the ETag of the GET
  POST   .../incus/profiles/<name>/rename   an admin's rename
  DELETE .../incus/profiles/<name>          an admin's delete of a profile no guest uses

An admin here acts as admin and is limited to no tenant and to no clusters (D14): a profile
of the default project is what every project without profiles of its own uses, so a tenant
admin or a custom role with the same rights writes none (helpers.refuse_confined). The order
of a write is the admin bar: the role, refuse_confined, the cluster
access, the manager, the body, the Caller; the manager asks for an admin's Caller again.

Audit (D18): incus.profile.created, .updated, .renamed, .deleted for a write Incus confirmed
or a read back showed, incus.profile.<verb>_unknown when its outcome could not be told; the
request user on each, names of keys and devices, never a value. A refusal writes no row.

Each route lives under /api/clusters/<cluster_id>, so the route gate of
core/incus_routes.py refuses it on an Incus cluster until it is listed there.
"""

from flask import Blueprint, jsonify, request

from pegaprox.api import helpers
from pegaprox.api.helpers import check_cluster_access, refuse_confined, unread_failure
from pegaprox.core.incus_client import valid_project
from pegaprox.core.incus_policy import caller_of
from pegaprox.globals import cluster_managers
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.audit import get_client_ip, log_audit
from pegaprox.utils.auth import build_authz_user, require_auth

bp = Blueprint('incus_profiles', __name__)

ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}
ADMIN_WHAT = 'Managing the profiles of an Incus cluster'
# what a failure answer carries besides its text and code
_FAILURE_KEYS = ('confirm', 'field', 'used_by', 'outcome')
_UNKNOWN = 'INCUS_PROFILE_UNKNOWN'


def _sl(value, limit=80):
    return ''.join(c if c.isprintable() else '?' for c in str(value))[:limit]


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


def _who(cluster_id):
    """(request user, the identity it was authorized as, its Caller in this cluster)."""
    session = getattr(request, 'session', None) or {}
    username = session.get('user', '')
    user = build_authz_user(username, session)
    return username, user, caller_of(user, cluster_id)


def _project_arg(value):
    return 'default' if value in (None, '') else value


def _failed(result):
    """The response of a manager answer that did not go through, with the status and code
    it said and what the page needs to ask again (the confirm)."""
    if not isinstance(result, dict):
        return jsonify({'error': 'The Incus cluster gave no answer'}), 500
    status = result.get('http_status')
    if isinstance(status, bool) or not isinstance(status, int) or not 400 <= status <= 599:
        status = 500
    body = {'error': str(result.get('error') or 'The Incus cluster refused it')}
    if result.get('code'):
        body['code'] = str(result['code'])
    for key in _FAILURE_KEYS:
        if key in result:
            body[key] = result[key]
    return jsonify(body), status


def _read_scope(cluster_id, project, user):
    """(may_view or None, None) for a read of the profiles of `project`, else (None, the
    response): a confined caller reads a project it holds a grant on, and gets the guests
    it may view counted (rbac.user_vm_access, read once for the whole list)."""
    from pegaprox.api.users import _pool_visibility
    try:
        confined, granted = _pool_visibility(cluster_id)
    except Exception:
        return None, (jsonify({'error': 'Cannot read your grants on this cluster - check the server logs'}), 503)
    if not confined:
        return None, None
    if project not in granted:
        return None, (jsonify({'error': 'Access denied to this project'}), 403)
    from pegaprox.utils.rbac import user_vm_access
    return user_vm_access(user, cluster_id, 'vm.view'), None


def _read(cluster_id, name=None):
    """The answer of a read of the profiles (name: one of them)."""
    mgr, err = _gate(cluster_id)
    if err:
        return err
    project = _project_arg(request.args.get('project'))
    if not valid_project(project):
        return jsonify({'error': 'Invalid project', 'code': 'INCUS_BAD_REQUEST'}), 400
    _username, user, caller = _who(cluster_id)
    may_view, err = _read_scope(cluster_id, project, user)
    if err:
        return err
    if name is None:
        got = mgr.get_profiles(project, caller=caller, may_view=may_view)
        what = f'the profiles of project {project}'
    else:
        got = mgr.get_profile(name, project, caller=caller, may_view=may_view)
        what = f'profile {_sl(name, 64)}'
    bad = unread_failure(got, what)
    if bad:
        return bad
    if not isinstance(got, dict) or got.get('success') is False:
        return _failed(got)
    # the admin bar of a write: an admin limited to no tenant and to no clusters
    got = dict(got, may_edit=got.get('may_edit') is True and helpers.caller_unconfined())
    resp = jsonify(got)
    if name is not None and got.get('etag'):
        resp.headers['ETag'] = f'"{got["etag"]}"'
    return resp


def _admin_write(cluster_id):
    """(manager, username, caller, body, None) of an admin's write, or (None, ..., the
    response): the role was asked by require_auth, then the bar of the whole installation,
    the cluster, the body."""
    refused = refuse_confined(ADMIN_WHAT)
    if refused:
        return None, None, None, None, refused
    mgr, err = _gate(cluster_id)
    if err:
        return None, None, None, None, err
    body = request.get_json(silent=True)
    if request.method == 'DELETE' and body is None:
        body = {}
    if not isinstance(body, dict):
        return None, None, None, None, (jsonify({'error': 'Expected a JSON object', 'code': 'INVALID_BODY'}), 400)
    username, _user, caller = _who(cluster_id)
    return mgr, username, caller, body, None


def _audit_text(result, verb):
    name, eff = _sl(result.get('name'), 64), _sl(result.get('project'), 64)
    asked = _sl(result['asked'], 64) if result.get('asked') else ''
    text = f'Profile {name} of Incus project {eff}'
    if result.get('old_name'):
        text = f'Profile {_sl(result["old_name"], 64)} of Incus project {eff} renamed to {name}'
    elif result.get('new_name'):
        text += f', rename to {_sl(result["new_name"], 64)}'
    if asked and asked != eff:
        text += f' (asked for project {asked}, which uses the profiles of {eff})'
    keys, devs = result.get('changed_keys') or [], result.get('changed_devices') or []
    if keys:
        text += f'; keys {_sl(", ".join(keys), 400)}'
    if devs:
        text += f'; devices {_sl(", ".join(devs), 200)}'
    if result.get('read_back'):
        text += '; Incus did not answer clearly, read back'
    if result.get('success') and result.get('applied_to_all') is False:
        text += '; not every guest took it'
    elif result.get('success') and 'applied_to_all' in result and result['applied_to_all'] is None:
        text += '; whether every guest took it is not known'
    if result.get('code') == _UNKNOWN:
        text += f'; the {verb} got no answer and could not be read back, its outcome is not known'
    return text


def _write_answer(mgr, cluster_id, username, result, verb, ok_status=200):
    """The response of a write, and its audit row: incus.profile.<action> for one that went
    through, incus.profile.<verb>_unknown for one whose outcome is not known, none for a
    refusal."""
    if isinstance(result, dict) and result.get('success') is True:
        if result.get('changed') is not False:
            log_audit(username, f'incus.profile.{result.get("action")}', _audit_text(result, verb),
                      ip_address=get_client_ip(), cluster=getattr(getattr(mgr, 'config', None), 'name', None)
                      or cluster_id, cluster_id=cluster_id)
        return jsonify({k: v for k, v in result.items() if k != 'http_status'}), ok_status
    if isinstance(result, dict) and result.get('code') == _UNKNOWN:
        log_audit(username, f'incus.profile.{verb}_unknown', _audit_text(result, verb), ip_address=get_client_ip(),
                  cluster=getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id, cluster_id=cluster_id)
    return _failed(result)


# -- reads ----------------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/incus/profiles', methods=['GET'])
@require_auth(perms=['cluster.view'])
def list_profiles(cluster_id):
    """The profiles an Incus project uses

    ?project= (default: default). A project without profiles of its own (features.profiles
    false) uses those of the default project: profiles_project names where they live and
    shared says so. Each profile: name, description, config and devices masked as the
    config of a guest is (cloud-init, user and environment keys and secrets as ***, the
    host side of a device), used_by (how many guests use it), used_by_names (project/name,
    at most 200) and vmids. may_edit is true for an admin limited to no tenant and to no
    clusters. A caller confined to part of the cluster reads only projects it holds a grant
    on (403 otherwise, 503 when its grants cannot be read) and counts and sees named only
    the guests it may view. 404 INCUS_NO_PROJECT for a project the cluster has not, 503
    or 502 while Incus does not answer (never an empty list).
    """
    return _read(cluster_id)


@bp.route('/api/clusters/<cluster_id>/incus/profiles/<name>', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_profile(cluster_id, name):
    """One profile of an Incus project, for the editor

    ?project= as the list. The row of the list plus project, profiles_project, shared and
    etag, which is also sent as the ETag header: a change sends it back, and is refused
    when the profile is not what was shown any more. 404 INCUS_NO_PROFILE for no profile
    of that name.
    """
    return _read(cluster_id, name)


# -- writes ---------------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/incus/profiles', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def create_profile(cluster_id):
    """Make a profile in an Incus project

    Admin only, for an account limited to no tenant and to no clusters. Body: {"project":
    "default", "name", "description", "config": {key: text}, "devices": {name: {field:
    text}}, "confirm_used": false}. raw.* and volatile.* keys are refused for everyone. A
    project without profiles of its own makes it among the profiles of the default
    project: that is answered 409 INCUS_PROFILE_CONFIRM with confirm {used_by, lands_in}
    and nothing is made until the request comes again with confirm_used true. 201 with
    name, project (where it was made), asked, action, etag, used_by, applied_to_all,
    warnings and message. 409 INCUS_PROFILE_EXISTS for a name that is taken, 409
    INCUS_PROFILE_BUSY while another write of it runs, 504 INCUS_PROFILE_UNKNOWN when
    Incus did not answer and the profile could not be read back: it is not sent again.
    """
    mgr, username, caller, body, err = _admin_write(cluster_id)
    if err:
        return err
    result = mgr.create_profile(body.get('name'), _project_arg(body.get('project')),
                                description=body.get('description', ''), config=body.get('config'),
                                devices=body.get('devices'), confirm_used=body.get('confirm_used') is True,
                                caller=caller)
    return _write_answer(mgr, cluster_id, username, result, 'create', 201)


@bp.route('/api/clusters/<cluster_id>/incus/profiles/<name>', methods=['PUT'])
@require_auth(roles=[ROLE_ADMIN])
def update_profile(cluster_id, name):
    """Change a profile of an Incus project

    Admin only, for an account limited to no tenant and to no clusters. Body: {"project",
    "etag" (of the GET the editor showed), "description", "config": {key: text, "" removes
    it}, "delete": [key], "devices": {name: the whole device}, "delete_devices": [name],
    "confirm_used"}. A diff against the profile as Incus has it now: a key or a device the
    body does not name stays as it is, and a masked value (***) is never taken back. Sent
    as a PUT with If-Match. 428 INCUS_ETAG_REQUIRED without an etag, 409 INCUS_CHANGED when
    the profile changed since it was loaded. A profile guests use, whose change reaches
    the running ones at once, and one of the default project reached through a project
    without profiles of its own, answer 409 INCUS_PROFILE_CONFIRM {used_by, lands_in}
    until confirm_used is true. A change Incus saved but could not apply to every guest
    answers 200 with applied_to_all false and Incus' text in warnings; one whose answer was
    lost and that reads back as saved, while guests use the profile, with applied_to_all
    null (whether every guest took it is not known). 504 INCUS_PROFILE_UNKNOWN when Incus
    did not answer and the profile could not be read back.
    """
    mgr, username, caller, body, err = _admin_write(cluster_id)
    if err:
        return err
    result = mgr.update_profile(name, _project_arg(body.get('project')), etag=body.get('etag'),
                                description=body.get('description'), config=body.get('config'),
                                delete=body.get('delete'), devices=body.get('devices'),
                                delete_devices=body.get('delete_devices'),
                                confirm_used=body.get('confirm_used') is True, caller=caller)
    return _write_answer(mgr, cluster_id, username, result, 'update')


@bp.route('/api/clusters/<cluster_id>/incus/profiles/<name>/rename', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def rename_profile(cluster_id, name):
    """Rename a profile of an Incus project

    Admin only, for an account limited to no tenant and to no clusters. Body: {"project",
    "new_name", "confirm_used"}. The default profile is never renamed (403
    INCUS_PROFILE_DEFAULT). The guests that use the profile name it by its new name after
    it: a used profile, and one of the default project reached through a project without
    profiles of its own, answer 409 INCUS_PROFILE_CONFIRM until confirm_used is true. 409
    INCUS_PROFILE_EXISTS for a new name that is taken. A lost answer is read back by both
    names, never sent again (504 INCUS_PROFILE_UNKNOWN when neither read tells).
    """
    mgr, username, caller, body, err = _admin_write(cluster_id)
    if err:
        return err
    result = mgr.rename_profile(name, body.get('new_name'), _project_arg(body.get('project')),
                                confirm_used=body.get('confirm_used') is True, caller=caller)
    return _write_answer(mgr, cluster_id, username, result, 'rename')


@bp.route('/api/clusters/<cluster_id>/incus/profiles/<name>', methods=['DELETE'])
@require_auth(roles=[ROLE_ADMIN])
def delete_profile(cluster_id, name):
    """Delete a profile of an Incus project

    Admin only, for an account limited to no tenant and to no clusters. ?project= and
    ?confirm_used=1. The default profile is never deleted (403 INCUS_PROFILE_DEFAULT), a
    profile guests use neither (409 INCUS_PROFILE_IN_USE, no confirm helps). One of the
    default project reached through a project without profiles of its own answers 409
    INCUS_PROFILE_CONFIRM until confirm_used=1. 504 INCUS_PROFILE_UNKNOWN when Incus did not
    answer and the profile could not be read back.
    """
    mgr, username, caller, _body, err = _admin_write(cluster_id)
    if err:
        return err
    confirm = str(request.args.get('confirm_used') or '').lower() in ('1', 'true')
    result = mgr.delete_profile(name, _project_arg(request.args.get('project')), confirm_used=confirm,
                                caller=caller)
    return _write_answer(mgr, cluster_id, username, result, 'delete')
