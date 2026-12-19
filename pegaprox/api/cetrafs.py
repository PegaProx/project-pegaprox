# -*- coding: utf-8 -*-
"""cetrafs storages, highly experimental in PegaProx: the routes (core/cetrafs.py) - MK Dec 2026

  GET  .../storage/cetrafs/status      what every node has of cetrafs (packages, DKMS, module,
                                       plugin, mounts and their info) and the status items;
                                       storage.view, the kernels, versions, devices and errors
                                       for a caller with cluster.admin only
  POST .../storage/cetrafs/install     cetrafs-dkms, cetrafs-tools and pve-storage-cetrafs from
                                       the signed repository with the pinned key; admin.settings
                                       as the StarWind plugin install, experimental_ack
  POST .../storage/cetrafs/caw-probe   whether one LUN offers atomic COMPARE AND WRITE, read on
                                       one node; admin.settings, experimental_ack

Proxmox VE only, and never for a confined caller: require_unconfined runs before the first
login. The node logins go through core/nodejobs.py, FANOUT at a time, each with its deadline.
"""

import logging
import threading

from flask import Blueprint, jsonify, request

from pegaprox.globals import cluster_managers
from pegaprox.core import cetrafs, nodejobs
from pegaprox.utils.audit import log_audit
from pegaprox.utils.auth import require_auth, build_authz_user
from pegaprox.utils.rbac import acts_as_admin, has_permission
from pegaprox.api.helpers import check_cluster_access, require_unconfined, get_connected_manager
# the URL guard of the StarWind install: charset and SSRF check
from pegaprox.api.nodes import _safe_repo_url

log = logging.getLogger(__name__)

bp = Blueprint('cetrafs', __name__)

NEEDS_ACK = 'cetrafs_experimental_needs_ack'
ACK_TEXT = ('cetrafs is highly experimental in PegaProx and not recommended for production use. '
            'Send experimental_ack: true to go ahead anyway.')

# the node logins of these routes; the tests set it
_opener = None

_busy = set()
_busy_lock = threading.Lock()


class _Busy(Exception):
    pass


class _OneAtATime:
    """One status read, one install and one CAW check per cluster at a time: each logs in to
    nodes, and two installs would only queue on the dpkg lock of every node."""

    def __init__(self, cluster_id, what):
        self.key = (cluster_id, what)

    def __enter__(self):
        with _busy_lock:
            if self.key in _busy:
                raise _Busy()
            _busy.add(self.key)
        return self

    def __exit__(self, *exc):
        with _busy_lock:
            _busy.discard(self.key)
        return False


def _caller():
    return build_authz_user(request.session.get('user', ''), request.session)


def _gate(cluster_id, user=None):
    """(manager, None) for a cetrafs route, else (None, the answer)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    # the SAN and kernel of every node: no pool or guest grant covers it
    cerr = require_unconfined(cluster_id, user=user)
    if cerr:
        return None, cerr
    if cluster_id not in cluster_managers:
        return None, (jsonify({'error': 'Cluster not found'}), 404)
    mgr, err = get_connected_manager(cluster_id)
    if err:
        return None, err
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None, (jsonify({'error': 'cetrafs is a Proxmox VE storage plugin: Proxmox-only'}), 400)
    return mgr, None


def _needs_ack():
    return jsonify({'error': ACK_TEXT, 'error_code': NEEDS_ACK}), 409


def _pve_list(mgr, path):
    """The list a GET of the cluster API answers, None for anything else: a list that could
    not be read is never an empty one."""
    try:
        resp = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json{path}", timeout=15)
    except Exception as e:
        log.debug(f"[cetrafs] GET {path} failed: {type(e).__name__}")
        return None
    if getattr(resp, 'status_code', None) != 200:
        return None
    try:
        data = resp.json().get('data')
    except Exception:
        return None
    if not isinstance(data, list):
        return None
    return [e for e in data if isinstance(e, dict)]


def _cluster_nodes(mgr):
    """({node: online}, None), or (None, the answer) when PVE did not list them."""
    listed = _pve_list(mgr, '/nodes')
    known = {}
    for e in listed or ():
        n = e.get('node')
        if isinstance(n, str) and cetrafs._NODE.fullmatch(n):
            known[n] = e.get('status') == 'online'
    if not known:
        return None, (jsonify({'error': 'Proxmox VE did not list the nodes of this cluster'}), 502)
    return known, None


def _on_node(mgr, node, script, data=None, timeout=60, limit=nodejobs.NODE_OUT_MAX):
    """(rc, out, None) of the script as root on the node, or (None, None, why) without a login."""
    opener = _opener or nodejobs.open_shell
    try:
        shell = opener(mgr, node)
    except nodejobs.NodeError as e:
        return None, None, nodejobs.short(str(e), 200)
    except Exception as e:
        return None, None, f'node {node}: {type(e).__name__}'
    if shell is None:
        return None, None, f'node {node}: no SSH login'
    try:
        rc, out, _err = shell.run(script, data=data, timeout=timeout, limit=limit)
    finally:
        shell.close()
    return rc, out, None


def _fan_out(nodes, fn, each):
    from pegaprox.utils.concurrent import run_per_node
    if not nodes:
        return {}
    return run_per_node({n: fn for n in nodes}, max_concurrent=nodejobs.FANOUT,
                        timeout=nodejobs.budget(len(nodes), each + 20), whole=True)


# ---------------------------------------------------------------------------
# the routes
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/status', methods=['GET'])
@require_auth(perms=['storage.view'])
def cetrafs_status(cluster_id):
    """What every node has of cetrafs, and what is wrong with it

    cetrafs is highly experimental in PegaProx. One read-only login per online node: the
    packages cetrafs-dkms, cetrafs-tools and pve-storage-cetrafs, the apt source and keyring,
    what DKMS built for the running kernel and the one the node boots next, the module and
    its stale_secs and hb_interval_secs, the plugin file, and per mount the fenced, stopped
    and corruptions lines of /proc/fs/cetrafs/<dev>/info (the device itself is never read).
    The storages of type cetrafs come from the cluster API and from the storage.cfg of the
    nodes, which names them where PVE skips a type it has no plugin for.

    items: {code, severity, node, storage, text, args} with the codes cetrafs_experimental
    (info, once whenever cetrafs is there at all), cetrafs_kernel_unsupported (critical: a
    node of a storage runs a kernel outside 7.0 to 7.3), cetrafs_next_kernel_unsupported
    (warning: it boots one next that is outside that range, reason outside_range, or that
    DKMS has not built cetrafs for, reason not_built), cetrafs_module_missing (critical),
    cetrafs_plugin_missing (warning), cetrafs_mount_stopped (critical, with the reason the
    info names) and cetrafs_corruptions (critical). What could not be read is listed in
    unknown and never counts as fine: state is ok only when everything was read.

    Without cluster.admin the answer holds the codes, nodes, storages and fixed texts
    (details false). One read per cluster at a time: 409 cetrafs_read_busy otherwise."""
    user = _caller()
    mgr, err = _gate(cluster_id, user=user)
    if err:
        return err
    nodes, err = _cluster_nodes(mgr)
    if err:
        return err
    try:
        with _OneAtATime(cluster_id, 'status'):
            listed = _pve_list(mgr, '/storage')
            storages = None if listed is None else [e for e in listed if e.get('type') == 'cetrafs']
            facts = {n: cetrafs.unreadable(n, f'{n} is not online in Proxmox VE') for n, on in nodes.items() if not on}
            todo = sorted(n for n, on in nodes.items() if on)

            def one(node):
                rc, out, why = _on_node(mgr, node, cetrafs.STATUS_SCRIPT, timeout=cetrafs.STATUS_TIMEOUT,
                                        limit=cetrafs.STATUS_OUT_MAX)
                if why:
                    return cetrafs.unreadable(node, why)
                if rc == 124:
                    return cetrafs.unreadable(node, f'no answer within {cetrafs.STATUS_TIMEOUT} s')
                if rc != 0:
                    return cetrafs.unreadable(node, f'the read failed (exit code {rc})')
                return cetrafs.node_facts(node, out)
            got = _fan_out(todo, one, cetrafs.STATUS_TIMEOUT)
            for n in todo:
                r = got.get(n)
                facts[n] = r if isinstance(r, dict) and 'readable' in r else cetrafs.unreadable(n, 'no answer in time')
    except _Busy:
        return jsonify({'error': 'Another cetrafs read of this cluster is running; try again once it is done',
                        'error_code': 'cetrafs_read_busy'}), 409
    res = cetrafs.evaluate(nodes, facts, storages)
    answer = dict(res, nodes=dict(sorted(facts.items())), experimental=True, details=True)
    if not has_permission(user, 'cluster.admin'):
        answer = cetrafs.public_view(answer)
    return jsonify(answer)


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/install', methods=['POST'])
@require_auth(perms=['admin.settings'])  # root apt-install on the nodes, as the StarWind plugin
def install_cetrafs(cluster_id):
    """Install cetrafs on the nodes of the cluster over SSH (highly experimental)

    Body: {experimental_ack: true (required, else 409 cetrafs_experimental_needs_ack and
    nothing is done), nodes: [names] (default: every online node), force: bool, and for a
    global admin only repo_url, key_url and key_fingerprint (a key of its own needs its
    fingerprint, 40 hex digits)}.

    Per node: Proxmox VE 9 or later and a running kernel of 7.0 to 7.3, else nothing is
    installed; the signing key over HTTPS, its fingerprint checked against the pinned one
    before any keyring or apt source is written; a signed deb822 source; the kernel headers
    of the running kernel; cetrafs-dkms, cetrafs-tools and pve-storage-cetrafs, and DKMS must
    have built cetrafs for the running kernel. pvedaemon and pveproxy restart; the module is
    not loaded. A node that has it all already answers already_installed."""
    mgr, err = _gate(cluster_id)
    if err:
        return err
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = {}
    if not cetrafs.ack_given(body):
        return _needs_ack()

    # MK Dec 2026 - the key is the trust anchor of a root apt-install on every node: another
    # one is the global admin's call, as with the StarWind plugin. admin.settings alone (a
    # custom role) installs from the pinned repository with the pinned key and nothing else
    overrides = [k for k in ('repo_url', 'key_url', 'key_fingerprint') if body.get(k)]
    if overrides and not acts_as_admin(_caller()):
        return jsonify({'error': 'Only a global admin can install from a repository or signing key other '
                                 'than the default'}), 403
    repo_url, key_url, fpr = cetrafs.REPO_DEFAULT, cetrafs.KEY_DEFAULT, cetrafs.KEY_FINGERPRINT
    try:
        if any(not isinstance(body[k], str) for k in overrides):
            raise ValueError('repo_url, key_url and key_fingerprint are strings')
        if body.get('key_url') and not body.get('key_fingerprint'):
            raise ValueError('a signing key of your own needs its fingerprint (key_fingerprint)')
        if body.get('repo_url'):
            repo_url = _safe_repo_url(body['repo_url'], cetrafs.REPO_DEFAULT)
        if body.get('key_url'):
            key_url = _safe_repo_url(body['key_url'], cetrafs.KEY_DEFAULT)
            if not key_url.startswith('https://'):
                raise ValueError('the signing key is fetched over https only')
        if body.get('key_fingerprint'):
            fpr = cetrafs.check_fingerprint(body['key_fingerprint'])
        force = body.get('force', False)
        if not isinstance(force, bool):
            raise ValueError('force is true or false')
        script = cetrafs.install_script(repo_url, key_url, fpr, force)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400

    known, err = _cluster_nodes(mgr)
    if err:
        return err
    wanted = body.get('nodes')
    if wanted is None:
        nodes = sorted(n for n, on in known.items() if on)
    else:
        if not isinstance(wanted, list) or not wanted or not all(isinstance(n, str) for n in wanted):
            return jsonify({'error': 'nodes is a list of node names'}), 400
        stray = sorted({n for n in wanted if n not in known})
        if stray:
            return jsonify({'error': f"Not nodes of this cluster: {', '.join(stray[:10])}"}), 400
        nodes = sorted(set(wanted))
    if not nodes:
        return jsonify({'error': 'No online node to install on'}), 404

    # MK Dec 2026 - the fan-out gives up at its budget but does not stop the installs it
    # started: each node holds its own mark until its script is back, so the next install
    # waits for them, and a node that never got its turn is told apart from one still running
    started = set()

    def one(node):
        if not known.get(node):
            return {'node': node, 'success': False, 'error_code': 'offline', 'error': 'the node is offline'}
        mark = (cluster_id, 'install-node', node)
        with _busy_lock:
            _busy.add(mark)
        started.add(node)
        try:
            rc, out, why = _on_node(mgr, node, script, timeout=cetrafs.INSTALL_TIMEOUT, limit=64 * 1024)
        finally:
            with _busy_lock:
                _busy.discard(mark)
        if why:
            return {'node': node, 'success': False, 'error_code': 'no_login', 'error': why}
        return dict(cetrafs.install_result(rc, out), node=node)

    try:
        with _OneAtATime(cluster_id, 'install'):
            with _busy_lock:
                still = sorted(k[2] for k in _busy if k[:2] == (cluster_id, 'install-node'))
            if still:
                return jsonify({'error': f"An earlier cetrafs install still runs on {', '.join(still[:10])}",
                                'error_code': 'cetrafs_install_busy', 'nodes': still}), 409
            got = _fan_out(nodes, one, cetrafs.INSTALL_TIMEOUT)
    except _Busy:
        return jsonify({'error': 'A cetrafs install on this cluster is running already',
                        'error_code': 'cetrafs_install_busy'}), 409
    results = []
    for n in nodes:
        r = got.get(n)
        if isinstance(r, dict):
            results.append(r)
        elif n in started:
            results.append({'node': n, 'success': False, 'error_code': 'timeout',
                            'error': 'no result in time; the install may still be running on the node'})
        else:
            results.append({'node': n, 'success': False, 'error_code': 'not_started',
                            'error': 'not started in time; nothing ran on the node'})
    done = sum(1 for r in results if r.get('success'))
    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'storage.cetrafs_install',
              f"cetrafs install (experimental): {done}/{len(nodes)} nodes, repo={repo_url}, key fingerprint={fpr}"
              f"{', forced' if force else ''}",
              cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify({'success': done == len(nodes), 'installed': done, 'total': len(nodes),
                    'results': results, 'experimental': True})


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/caw-probe', methods=['POST'])
# MK Dec 2026 - admin.settings, as the install: this loads an out-of-tree beta module into the
# kernel of a node, and a crash in it takes every guest of that node along. The OCFS2 LUN
# check gets by with cluster.admin because it only reads the LUN
@require_auth(perms=['admin.settings'])
def cetrafs_caw_probe(cluster_id):
    """Whether a LUN offers atomic COMPARE AND WRITE, the cetrafs way (highly experimental)

    Body {node, device, experimental_ack: true}: the ack is required (409
    cetrafs_experimental_needs_ack), since this loads the cetrafs kernel module on the node
    when it is not loaded yet. device is a stable path, /dev/disk/by-id/wwn-..., scsi-...,
    dm-uuid-mpath-..., dm-name-... or /dev/mapper/<name>. caw-probe.cetra writes nothing to
    the device. caw: yes (atomic CAW, several nodes may mount it), no (one node only) or
    unknown (the probe could not tell, or did not run: error_code says why), with the
    probe's own lines."""
    mgr, err = _gate(cluster_id)
    if err:
        return err
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = {}
    if not cetrafs.ack_given(body):
        return _needs_ack()
    try:
        device = cetrafs.check_device(body.get('device'))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    node = body.get('node')
    if not isinstance(node, str) or not cetrafs._NODE.fullmatch(node):
        return jsonify({'error': 'node: the name of a node of this cluster'}), 400
    known, err = _cluster_nodes(mgr)
    if err:
        return err
    if node not in known:
        return jsonify({'error': f'{node} is not a node of this cluster'}), 400
    if not known[node]:
        return jsonify({'error': f'{node} is not online in Proxmox VE'}), 409
    try:
        with _OneAtATime(cluster_id, 'caw'):
            # the device goes on stdin: no part of it is ever in the script
            rc, out, why = _on_node(mgr, node, cetrafs.CAW_SCRIPT, data=device + '\n', timeout=cetrafs.CAW_TIMEOUT,
                                    limit=64 * 1024)
    except _Busy:
        return jsonify({'error': 'Another cetrafs CAW check of this cluster is running',
                        'error_code': 'cetrafs_caw_busy'}), 409
    if why:
        return jsonify({'error': why, 'node': node}), 502
    res = cetrafs.caw_result(rc, out)
    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'storage.cetrafs_caw_probe',
              f"cetrafs CAW check (experimental) of {device} on {node}: {res['caw']}"
              f"{' (' + res['error_code'] + ')' if res['error_code'] else ''}",
              cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify(dict(res, node=node, device=device, experimental=True))
