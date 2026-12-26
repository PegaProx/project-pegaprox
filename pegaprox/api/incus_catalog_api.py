# -*- coding: utf-8 -*-
"""The image catalogue of the Incus image remotes - MK Dec 2026

Incus support, phase 2 (#542). What the configured image remotes offer, as PegaProx reads
it (core/incus_catalog.py), and the pull of one of those images into a cluster, which goes
through the Incus server; a guest is then created from the local image.

Under /api/clusters/<cluster_id> (vm.create, the cluster reachable for the caller, a cluster
that is no Incus cluster gets 400 ONLY_ON_INCUS):

  GET  .../incus/catalog?remote=&q=&type=&arch=   the catalogue of one remote
  GET  .../incus/catalog/remotes                  the remotes, and what is kept of each
  POST .../incus/catalog/pull                     {remote, alias, type, target?}
  GET  .../incus/catalog/pulls                    the pulls in flight and of the last hour

The pull and the list of pulls are for callers not confined to part of the cluster: the
image lands in the image store of the whole cluster, as a template download on Proxmox VE
does (#1109). MK Dec 2026 - phase 3b: or for one confined to the projects of its grants
with vm.create or pool.admin, into such a project with images of its own. The route gate of core/incus_routes.py refuses these on an Incus cluster until
they are listed there.

The remotes themselves are one list for the installation (the server setting
incus_image_remotes), outside the cluster routes and so outside the gate:

  GET  /api/incus/image-remotes    admin.settings
  PUT  /api/incus/image-remotes    admin.settings, and an administrator by role whom no
                                   tenant or cluster list limits (the bar of the directory
                                   admin settings, api/settings.py)
"""

import logging

from flask import Blueprint, jsonify, request

from pegaprox.api.helpers import (
    check_cluster_access, get_connected_manager, refuse_confined, require_unconfined, unread_failure,
)
from pegaprox.core import incus_catalog
from pegaprox.core.db import get_db
from pegaprox.core.incus_policy import caller_of
from pegaprox.globals import cluster_managers
from pegaprox.utils.audit import get_client_ip, log_audit
from pegaprox.utils.auth import build_authz_user, require_auth

bp = Blueprint('incus_catalog', __name__)

ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}


def _incus_manager(cluster_id):
    """(manager, None) for an Incus cluster, else (None, the response)."""
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return None, (jsonify(ONLY_ON_INCUS), 400)
    return mgr, None


def _caller_user():
    session = getattr(request, 'session', None) or {}
    return session.get('user', ''), build_authz_user(session.get('user', ''), session)


def _refused(message, code, status):
    return jsonify({'error': message, 'code': code}), status


@bp.route('/api/clusters/<cluster_id>/incus/catalog', methods=['GET'])
@require_auth(perms=['vm.create'])
def get_catalog(cluster_id):
    """The image catalogue of one image remote, as the cluster can run it

    Query: remote (required, a configured remote name), q (words that must all be found in
    the aliases, os, release, variant or arch), type (container or virtual-machine), arch
    (amd64 or x86_64 and the like; without it, what the members run). Answers remote, url,
    fetched_at, age, stale (the last refresh failed, this is the last good list),
    stale_reason, arches, total, truncated and images. 503 with the reason when the remote
    was never read.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    mgr, err = _incus_manager(cluster_id)
    if err:
        return err
    remote = request.args.get('remote')
    if not remote:
        return _refused('remote is required: one of the configured image remotes', 'INCUS_CATALOG_REMOTE_REQUIRED', 400)
    try:
        got = mgr.catalog_images(remote=remote, q=request.args.get('q', ''), itype=request.args.get('type') or None,
                                 arch=request.args.get('arch') or None)
    except incus_catalog.CatalogRefused as e:
        return _refused(e.message, e.code, e.http)
    if getattr(got, 'unavailable', False):
        return unread_failure(got, f'the image catalogue of remote {remote}', reason=got.text, remote=remote)
    return jsonify(got)


@bp.route('/api/clusters/<cluster_id>/incus/catalog/remotes', methods=['GET'])
@require_auth(perms=['vm.create'])
def get_catalog_remotes(cluster_id):
    """The configured image remotes and what is kept of each (fetched_at, age, stale, error); reads no remote"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    mgr, err = _incus_manager(cluster_id)
    if err:
        return err
    return jsonify({'remotes': mgr.catalog_remotes()})


@bp.route('/api/clusters/<cluster_id>/incus/catalog/pull', methods=['POST'])
@require_auth(perms=['vm.create'])
def pull_catalog_image(cluster_id):
    """Pull an image of a configured remote into the cluster

    Body: remote (a configured remote name), alias (as the catalogue lists it), type
    (container or virtual-machine), target (optional, the member that pulls it, one that
    reaches the internet), project (optional, the one the create of the guest takes; the
    default project of a create without it). The Incus server pulls it; the answer carries
    the operation as task and the member as node. One pull per alias and project at a time:
    409 INCUS_PULL_RUNNING names the task in flight. A project the create could not use is
    refused before anything is pulled. A caller confined to part of the cluster pulls only
    into a project it holds a grant on with vm.create or pool.admin and that has images of
    its own (403 INCUS_PROJECT_NOT_GRANTED, INCUS_PROJECT_SHARED_IMAGES).
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    mgr, err = _incus_manager(cluster_id)
    if err:
        return err
    username, user = _caller_user()
    refused = require_unconfined(cluster_id, user)
    # MK Dec 2026 - phase 3b (B2): a caller confined here pulls into a project of its create
    # grants, which the manager holds it to (core/incus_projects.py project_for)
    caller = caller_of(user, cluster_id)
    if refused and not (caller is not None and caller.confined and caller.projects):
        return refused
    _, err = get_connected_manager(cluster_id)
    if err:
        return err
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _refused('A JSON object is required', 'INVALID_BODY', 400)
    remote, alias, itype, target = data.get('remote'), data.get('alias'), data.get('type'), data.get('target')
    if not isinstance(remote, str) or not remote:
        return _refused('remote is required: one of the configured image remotes', 'INCUS_CATALOG_REMOTE_REQUIRED', 400)
    if not isinstance(alias, str) or not alias:
        return _refused('alias is required', 'INCUS_BAD_ALIAS', 400)
    if not isinstance(itype, str) or itype not in incus_catalog.IMAGE_TYPES:
        return _refused('type is container or virtual-machine', 'INCUS_BAD_TYPE', 400)
    if target is not None and not isinstance(target, str):
        return _refused('target is a member name', 'INCUS_BAD_MEMBER', 400)
    project = data.get('project')
    if project is not None and not isinstance(project, str):
        return _refused('project is the name of a project', 'INCUS_BAD_REQUEST', 400)
    result = mgr.pull_image(remote, alias, itype, target or None, caller=caller,
                            user=username, ip=get_client_ip(), project=project or None)
    if not result.get('success'):
        body = {'error': result.get('error') or 'The pull failed', 'code': result.get('code')}
        if result.get('task'):
            body['task'] = result['task']
        return jsonify(body), result.get('http_status') or 500
    name = getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id
    log_audit(username, 'incus.image_pull',
              f"Pull of image {alias} ({itype}) from remote {remote} started on {result.get('node')}",
              ip_address=get_client_ip(), cluster=name, cluster_id=cluster_id)
    return jsonify(result)


@bp.route('/api/clusters/<cluster_id>/incus/catalog/pulls', methods=['GET'])
@require_auth(perms=['vm.create'])
def get_catalog_pulls(cluster_id):
    """The image pulls of the cluster in flight and of the last hour: state, and the fingerprint of the local image once one succeeded; a caller confined to part of the cluster gets those into the projects it may pull into"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    mgr, err = _incus_manager(cluster_id)
    if err:
        return err
    _username, user = _caller_user()
    refused = require_unconfined(cluster_id, user)
    if refused:
        # MK Dec 2026 - phase 3b (B2): the pulls into its projects, as it may pull there
        caller = caller_of(user, cluster_id)
        if not (caller is not None and caller.confined and caller.projects):
            return refused
        return jsonify({'pulls': mgr.catalog_pulls(projects=caller.projects)})
    return jsonify({'pulls': mgr.catalog_pulls()})


# -- the remotes of the installation ------------------------------------------------------

def _refuse_confined_admin():
    """403 unless the caller is an administrator by the role stored on its account (an API
    token's own role for a token), whom no tenant or cluster list limits: the bar of the
    directory admin settings (api/settings.py _refuse_directory_admin_grant). A remote is a
    host every Incus cluster pulls from; a custom role with admin.settings does not pass.
    Fails closed."""
    try:
        from pegaprox.api.ha import _unconfined
        from pegaprox.utils.rbac import acts_as_admin
        _name, user = _caller_user()
        if acts_as_admin(user) and _unconfined(user):
            return None
    except Exception as e:
        logging.warning(f"[INCUS] could not resolve who sets the image remotes: {e}")
    return _refused('The Incus image remotes are set by administrators who are not limited to a tenant '
                    'or to specific clusters', 'INCUS_REMOTES_ADMIN_ONLY', 403)


def _remotes_answer(remotes):
    return {'remotes': [dict(r, **incus_catalog.remote_state(r)) for r in remotes],
            'default': [dict(r) for r in incus_catalog.DEFAULT_REMOTES], 'max': incus_catalog.REMOTES_MAX}


@bp.route('/api/incus/image-remotes', methods=['GET'])
@require_auth(perms=['admin.settings'])
def get_image_remotes():
    """The image remotes of the Incus clusters: name, url, allow_private, and what is kept of each catalogue"""
    # MK Dec 2026 - every Incus cluster pulls from these, whoever's tenant it is in; read by an
    # account that sees every cluster, set by an admin among those (_refuse_confined_admin)
    refused = refuse_confined('Reading the Incus image remotes')
    if refused:
        return refused
    return jsonify(_remotes_answer(incus_catalog.image_remotes()))


@bp.route('/api/incus/image-remotes', methods=['PUT'])
@require_auth(perms=['admin.settings'])
def set_image_remotes():
    """Set the image remotes of the Incus clusters

    Body: remotes, a list of at most 16 {name, url, allow_private}: a unique name, an https
    URL without user, query or fragment, and allow_private true for a mirror on a private
    address (link-local and metadata addresses stay refused). An empty list leaves no remote.
    Only an administrator whom no tenant or cluster list limits.
    """
    refused = _refuse_confined_admin()
    if refused:
        return refused
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or 'remotes' not in data:
        return _refused('A JSON object with remotes is required', 'INVALID_BODY', 400)
    clean, problem = incus_catalog.clean_remotes(data['remotes'])
    if problem:
        return jsonify(dict(problem, code='INVALID_FIELD')), 400
    before = incus_catalog.image_remotes()
    # the one key alone: the bulk save (helpers.save_server_settings) leaves it out
    try:
        get_db().save_server_setting(incus_catalog.REMOTES_SETTING, clean)
    except Exception as e:
        logging.error(f"[INCUS] could not save the image remotes: {e}")
        return _refused('The image remotes could not be saved', 'SAVE_FAILED', 500)
    incus_catalog.prune_catalogues(clean)
    username, _user = _caller_user()
    said = ', '.join(f"{r['name']}={r['url']}" + (' (private)' if r['allow_private'] else '') for r in clean) or 'none'
    log_audit(username, 'settings.incus_image_remotes',
              f"Incus image remotes set to {said} (were {len(before)})", ip_address=get_client_ip())
    return jsonify(dict(_remotes_answer(clean), success=True))
