# -*- coding: utf-8 -*-
"""Storage pools, networks and the connection check of Incus clusters - MK Dec 2026

Incus support, phase 2 (#542). The routes that have no Proxmox VE route to stand in for:
a storage pool created pending on every member and then finalized, and taken down
again (storage.create, storage.delete), a bridge network the same way (node.network),
both for callers who are not confined to part of the cluster, and the connection check
of the members (cluster.config). A cluster that is no Incus cluster gets a 400
ONLY_ON_INCUS.

  GET    .../incus/storage-pools/options   what the guided pool dialog offers (storage.create)
  POST   .../incus/storage-pools           {name, driver, members?, size?, description?}
  DELETE .../incus/storage-pools/<pool>    (storage.delete)
  POST   .../incus/networks                {name, config?, description?} (node.network)
  DELETE .../incus/networks/<network>      (node.network)
  GET    .../incus/check                   the connection check (cluster.config)

The manager methods are create_storage_pool and delete_storage_pool (create_pool and
delete_pool of a Proxmox VE manager are its resource pools). The volumes, the ISO upload,
the disks of a member and the network lists go through the routes of Proxmox VE
(api/vms.py, nodes.py, datacenter.py) and core/incus_storage.py.

They all live under /api/clusters/<cluster_id>, so the route gate of core/incus_routes.py
refuses each one on an Incus cluster until it is listed there.
"""

import logging

from flask import Blueprint, jsonify, request

from pegaprox.api.helpers import (
    check_cluster_access, get_connected_manager, paused_refusal, require_unconfined, unread_failure,
)
from pegaprox.core.incus_policy import caller_of
from pegaprox.globals import cluster_managers
from pegaprox.utils.audit import get_client_ip, log_audit
from pegaprox.utils.auth import build_authz_user, require_auth

bp = Blueprint('incus_infra', __name__)

ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}


def _sl(value, limit=80):
    return ''.join(c if c.isprintable() else '?' for c in str(value))[:limit]


def _incus_manager(cluster_id):
    """(manager, None) for an Incus cluster, else (None, the response)."""
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    if getattr(mgr, 'cluster_type', None) != 'incus':
        return None, (jsonify(ONLY_ON_INCUS), 400)
    return mgr, None


def _gate(cluster_id, connected=True):
    """(manager, username, authorized user, None) or (None, None, None, the response): the
    cluster reachable for the caller, an Incus one, the caller not confined there, and with
    connected the cluster connected."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, None, None, err
    mgr, err = _incus_manager(cluster_id)
    if err:
        return None, None, None, err
    session = getattr(request, 'session', None) or {}
    username = session.get('user', '')
    user = build_authz_user(username, session)
    refused = require_unconfined(cluster_id, user)
    if refused:
        return None, None, None, refused
    if connected:
        _mgr, err = get_connected_manager(cluster_id)
        if err:
            return None, None, None, err
    return mgr, username, user, None


def _body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _answer(result, ok_status=200):
    """The response of a manager write: its message and data, or its error with the status
    and code it said."""
    if not isinstance(result, dict):
        return jsonify({'error': 'The Incus cluster gave no answer'}), 500
    if result.get('success'):
        return jsonify({k: v for k, v in result.items() if k != 'http_status'}), ok_status
    status = result.get('http_status')
    if isinstance(status, bool) or not isinstance(status, int) or not 400 <= status <= 599:
        status = 500
    body = {'error': str(result.get('error') or 'The Incus cluster refused it')}
    for key in ('code', 'taken_back', 'in_use'):
        if key in result:
            body[key] = result[key]
    return jsonify(body), status


def _audit(username, mgr, cluster_id, action, text):
    log_audit(username, action, text, ip_address=get_client_ip(),
              cluster=getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id, cluster_id=cluster_id)


# -- storage pools ------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/incus/storage-pools/options', methods=['GET'])
@require_auth(perms=['storage.create'])
def pool_options(cluster_id):
    """What the guided pool dialog of an Incus cluster offers

    drivers (name, remote, guided: PegaProx leads its create and every member has it,
    members, missing), members (name, status, online), clustered, loop_gb_max, restricted.
    The disks of each member come from GET .../nodes/<node>/disks.
    """
    mgr, _username, _user, err = _gate(cluster_id)
    if err:
        return err
    got = mgr.pool_options()
    bad = unread_failure(got, 'the members of this cluster')
    return bad or jsonify(got)


@bp.route('/api/clusters/<cluster_id>/incus/storage-pools', methods=['POST'])
@require_auth(perms=['storage.create'])
def create_pool(cluster_id):
    """Create a storage pool on every member of an Incus cluster

    Body: name, driver (dir, btrfs, zfs or lvm), members ({member: {disk} or {size} or {}}
    for every member; left out: every member without a disk), size (GiB of the loop file
    of a member without a disk, btrfs, zfs and lvm; Incus picks one without it),
    description, wipe (true: the disks picked may be formatted, required with a disk). No
    path: a dir pool goes where Incus puts it, a disk is one of the member's disk list that
    has no partitions and is no pool's, all Incus tells of it: a disk used whole (LVM, ZFS,
    RAID, a file system) is listed as free as well. A pending row per member, then the
    finalize; when one fails the pending rows are taken back (taken_back in the answer),
    not when the finalize got no answer (504 INCUS_POOL_UNKNOWN). Refused while a member
    is offline.
    """
    mgr, username, user, err = _gate(cluster_id)
    if err:
        return err
    data = _body()
    if data is None:
        return jsonify({'error': 'A JSON object is required', 'code': 'INVALID_BODY'}), 400
    name, driver = data.get('name'), data.get('driver')
    if not isinstance(name, str) or not name:
        return jsonify({'error': 'name is required', 'code': 'INVALID_FIELD'}), 400
    if not isinstance(driver, str) or not driver:
        return jsonify({'error': 'driver is required', 'code': 'INVALID_FIELD'}), 400
    members = data.get('members')
    config = {'size': data['size']} if data.get('size') not in (None, '') else None
    result = mgr.create_storage_pool(name, driver, members, config, description=data.get('description') or '',
                             caller=caller_of(user, cluster_id), wipe=data.get('wipe') is True)
    if result.get('success'):
        _audit(username, mgr, cluster_id, 'incus.storage_pool_created',
               f"Storage pool {_sl(name)} ({_sl(driver, 16)}) created on "
               f"{', '.join(_sl(m, 64) for m in (result.get('data') or {}).get('members') or [])}")
    elif result.get('taken_back') is False:
        logging.warning(f"[INCUS] pool {_sl(name)} on {_sl(cluster_id)} left behind: {_sl(result.get('error'), 300)}")
    return _answer(result, 201)


@bp.route('/api/clusters/<cluster_id>/incus/storage-pools/<pool>', methods=['DELETE'])
@require_auth(perms=['storage.delete'])
def delete_pool(cluster_id, pool):
    """Delete a storage pool of an Incus cluster: refused while a guest, a profile or a
    custom volume uses it (409 INCUS_POOL_IN_USE); a pending one a create left goes too"""
    mgr, username, user, err = _gate(cluster_id)
    if err:
        return err
    result = mgr.delete_storage_pool(pool, caller=caller_of(user, cluster_id))
    if result.get('success'):
        _audit(username, mgr, cluster_id, 'incus.storage_pool_deleted', f'Storage pool {_sl(pool)} deleted')
    return _answer(result)


# -- networks -----------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/incus/networks', methods=['POST'])
@require_auth(perms=['node.network'])
def create_network(cluster_id):
    """Create a bridge network on every member of an Incus cluster

    Body: name (at most 15 characters), config (ipv4.address and ipv6.address: auto, none or
    the bridge's address with its prefix; ipv4.nat, ipv4.dhcp, ipv6.nat, ipv6.dhcp: true or
    false; dns.domain; bridge.mtu), description. What is not given Incus picks. A pending row
    per member, then the finalize; when one fails the pending rows are taken back, not when
    the finalize got no answer (504 INCUS_NETWORK_UNKNOWN). Refused while a member is
    offline, for a name in use and for a subnet another network has.
    """
    mgr, username, user, err = _gate(cluster_id)
    if err:
        return err
    data = _body()
    if data is None:
        return jsonify({'error': 'A JSON object is required', 'code': 'INVALID_BODY'}), 400
    name = data.get('name')
    if not isinstance(name, str) or not name:
        return jsonify({'error': 'name is required', 'code': 'INVALID_FIELD'}), 400
    result = mgr.create_network(name, data.get('config'), description=data.get('description') or '',
                                caller=caller_of(user, cluster_id))
    if result.get('success'):
        cfg = (result.get('data') or {}).get('config') or {}
        said = ', '.join(f'{_sl(k, 32)}={_sl(v, 64)}' for k, v in sorted(cfg.items())) or 'Incus defaults'
        _audit(username, mgr, cluster_id, 'incus.network_created', f'Network {_sl(name, 16)} (bridge) created: {said}')
    return _answer(result, 201)


@bp.route('/api/clusters/<cluster_id>/incus/networks/<network>', methods=['DELETE'])
@require_auth(perms=['node.network'])
def delete_network(cluster_id, network):
    """Delete a managed network of an Incus cluster: refused while a guest or a profile
    uses it (409 INCUS_NETWORK_IN_USE), and for a host interface"""
    mgr, username, user, err = _gate(cluster_id)
    if err:
        return err
    result = mgr.delete_network(network, caller=caller_of(user, cluster_id))
    if result.get('success'):
        _audit(username, mgr, cluster_id, 'incus.network_deleted', f'Network {_sl(network, 16)} deleted')
    return _answer(result)


# -- the connection check -----------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/incus/check', methods=['GET'])
@require_auth(perms=['cluster.config'])
def connection_check(cluster_id):
    """The connection check of an Incus cluster, on demand

    Reads only: the certificate PegaProx uses and the pinned one with their expiry, every
    address PegaProx dials (GET /1.0 with its timing), every member (GET /1.0?target=), the
    versions and the API extensions. Items {id, kind, status (ok, warn, fail, skip), hint,
    ...} as the check of Proxmox VE has them, and the summary. 409 while another check of
    the cluster runs, and on a paused cluster.
    """
    mgr, username, _user, err = _gate(cluster_id, connected=False)
    if err:
        return err
    paused = paused_refusal(mgr)
    if paused:
        return paused
    report = mgr.connection_check()
    if report.get('success') is False:
        return _answer(report)
    report['cluster_id'] = cluster_id
    s = report['summary']
    _audit(username, mgr, cluster_id, 'cluster.connection_check',
           f"Connection check of {_sl(getattr(mgr.config, 'name', cluster_id))}: {s['ok']} ok, {s['warn']} warnings, "
           f"{s['fail']} failed")
    return jsonify(report)
