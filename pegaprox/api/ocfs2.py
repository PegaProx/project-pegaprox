# -*- coding: utf-8 -*-
"""OCFS2 shared datastores: the reads (core/ocfs2_*.py, background/ocfs2_health.py) - MK Nov 2026

  GET .../ocfs2/status              what the background looks found, from the cache only
  GET .../ocfs2/discover            OCFS2 domains on the nodes that PegaProx does not manage
  GET .../ocfs2/luns                the multipath LUNs of some nodes and what keeps each one
                                    from becoming a datastore or heartbeat LUN
  GET .../ocfs2/luns/<wwid>/check   the deep check of one LUN: its first and last 16 MiB,
                                    256 samples, SCSI-3 registrations, signatures
  GET .../ocfs2/preflight           whether some nodes can form a domain

The status is storage.view on the whole cluster (require_unconfined: a pool or guest grant
covers no SAN). WWIDs, UUIDs, paths, errors and kernel lines are for a caller with
cluster.admin; anybody else gets the codes, nodes, storages and fixed texts
(ocfs2_health.public_view).

The other four log in to the nodes when they are called, one probe per node that only
reads, and never from a poll: cluster.admin and the whole cluster (require_unconfined), one
of them per cluster at a time. They are the active's: a standby that forwards hands them on
(ha.FORWARDED_READS), any other standby refuses them, and so it does the status, which is
the active's cache (ha.LEADER_ONLY_READS).

Nothing here writes to a node or the database, whatever the switches say.
"""

import logging
import threading

from flask import Blueprint, jsonify, request

from pegaprox.globals import cluster_managers
from pegaprox.core import ocfs2_eval, ocfs2_probe, ocfs2_state
from pegaprox.background import ocfs2_health
from pegaprox.utils.auth import require_auth, build_authz_user
from pegaprox.utils.rbac import has_permission, user_can_access_vm
from pegaprox.api.helpers import (check_cluster_access, require_unconfined, caller_is_scoped,
                                  get_connected_manager)
from pegaprox.api import plan_consent

log = logging.getLogger(__name__)

bp = Blueprint('ocfs2', __name__)

NODES_MAX = 32          # nodes one read asks; a domain has at most 8
WWIDS_MAX = 16
OTHER_CLUSTERS_BUDGET = 30
BUSY_ERROR = 'Another OCFS2 read of this cluster is running; try again once it is done'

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


def _storage_text(entry):
    return ' '.join(str(v) for k, v in entry.items() if k != 'digest').lower()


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


def _foreign(cluster_id, wwids, reaches):
    """({wwid: where else it is used}, [clusters whose storages could not be read], how many
    more of those the caller does not reach): the LUNs of every OCFS2 domain in the
    database, and the storage.cfg of every other Proxmox VE cluster of this PegaProx. A LUN
    in use elsewhere is refused whoever asks, but another cluster, its storages and domains
    are named only to a caller who reaches it. Raises when the database cannot be read."""
    out = {}
    elsewhere = 'another cluster PegaProx manages'
    for w, u in ocfs2_state.wwids_in_use().items():
        role = 'heartbeat LUN' if u.get('role') == 'heartbeat' else f"datastore {u.get('storeid')}"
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
            'interval_s': st['interval_s']}
    if full:
        body.update(domains=st['domains'], cycle=st['cycle'], discovered_at=st['discovered_at'])
    else:
        def vmid_ok(vmid):
            try:
                return user_can_access_vm(user, cluster_id, int(vmid))
            except Exception:
                return False
        body['domains'] = [ocfs2_health.public_view(v, vmid_ok) for v in st['domains']]
    return jsonify(body)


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
            luns = ocfs2_eval.lun_candidates(nodes, probes, storages=storages, foreign=foreign)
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
