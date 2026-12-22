# -*- coding: utf-8 -*-
"""cetrafs datastores, highly experimental in PegaProx: the routes (core/cetrafs.py,
core/cetrafs_flows.py) - MK Dec 2026

  GET    .../storage/cetrafs/status        what every node has of cetrafs (packages, DKMS,
                                           module, node scripts, datastore confs and units,
                                           mounts and their info) and the status items;
                                           storage.view, the kernels, versions, devices and
                                           errors for a caller with cluster.admin only
  POST   .../storage/cetrafs/install       cetrafs-dkms and cetrafs-tools from the signed
                                           repository with the pinned key, then the node
                                           scripts; admin.settings as the StarWind plugin
                                           install, experimental_ack
  POST   .../storage/cetrafs/scripts       the node scripts of this PegaProx once more (after
                                           an update of PegaProx); admin.settings, experimental_ack
  POST   .../storage/cetrafs/caw-probe     whether one LUN offers atomic COMPARE AND WRITE, read
                                           on one node; admin.settings, experimental_ack
  POST   .../storage/cetrafs/datastores    PegaProx mounts a cetrafs LUN on the nodes and adds a
                                           shared directory storage on it; admin.settings and
                                           storage.create, experimental_ack
  DELETE .../storage/cetrafs/datastores/<storage_id>
                                           the datastore goes again, refused while anything uses
                                           it; admin.settings and storage.delete
  GET    .../storage/cetrafs/datastores    the datastores PegaProx keeps and whether Proxmox VE
                                           lists them, no node login; storage.view
  GET    .../storage/cetrafs/guests        the guests with a disk on a datastore and the aio of
                                           those disks; storage.view, the caller's guests only
  POST   .../storage/cetrafs/datastores/<storage_id>/restart
                                           mounts a datastore again on one node after cetrafs
                                           stopped its mount there or its unit failed;
                                           admin.settings, experimental_ack
  GET    .../storage/cetrafs/luns          the LUNs the nodes see, with the stable path PegaProx
                                           picks and what keeps each from a cetrafs volume, for
                                           the guided add; cluster.admin as the OCFS2 LUN list
  POST   .../storage/cetrafs/luns/<wwid>/format
                                           mkfs.cetra on one empty LUN, with the guards of the
                                           OCFS2 format; admin.settings, experimental_ack and the
                                           WWID typed

Proxmox VE only, and never for a confined caller: require_unconfined runs before the first
login. The node logins go through core/nodejobs.py, FANOUT at a time, each with its deadline.
"""

import logging
import threading

from flask import Blueprint, jsonify, request

from pegaprox.globals import cluster_managers
from pegaprox.core import cetrafs, cetrafs_flows, cetrafs_state, nodejobs
from pegaprox.utils.audit import log_audit
from pegaprox.utils.auth import require_auth, build_authz_user
from pegaprox.utils.rbac import acts_as_admin, has_permission
from pegaprox.api.helpers import (caller_is_scoped, check_cluster_access, require_unconfined, get_connected_manager,
                                  safe_error, scope_vm_rows)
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
# MK Dec 2026 - the node steps of datastore changes that still run, {(cluster_id, node): count}:
# the fan-out gives up at its budget but does not stop a step it started, and a late mount or
# unmount must not land after the rollback, or on the conf of the next change of that name
_node_work = {}
# the datastore id a change of the cluster works on now, {cluster_id: storage id}: the generic
# storage delete leaves that one alone meanwhile (api/storage.py)
_changing = {}
# a counter of the datastore rows per cluster: a status read that began before an add or a
# remove ended must not put back, or put in, what that change decided
_rows_gen = {}


class _Busy(Exception):
    pass


class _OneAtATime:
    """One status read, one install, one script update, one CAW check and one datastore change
    per cluster at a time: each logs in to nodes, and two installs would only queue on the dpkg
    lock of every node."""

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


def _user_name():
    return getattr(request, 'session', {}).get('user', 'system')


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
        return None, (jsonify({'error': 'cetrafs datastores are Proxmox VE storage: Proxmox-only'}), 400)
    return mgr, None


def _needs_ack():
    return jsonify({'error': ACK_TEXT, 'error_code': NEEDS_ACK}), 409


def _body():
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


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


def _tracked(cluster_id, run):
    """run as the datastore flows get it: every node step counts as running until it is back,
    also after the change itself gave up on it."""
    def go(node, steps):
        key = (cluster_id, node)
        with _busy_lock:
            _node_work[key] = _node_work.get(key, 0) + 1
        try:
            return run(node, steps)
        finally:
            with _busy_lock:
                left = _node_work.get(key, 1) - 1
                if left > 0:
                    _node_work[key] = left
                else:
                    _node_work.pop(key, None)
    return go


def _still_working(cluster_id):
    """The nodes a datastore change, or an install, of cluster_id still runs a step on: a late
    install changes the packages and the node scripts an add checks."""
    with _busy_lock:
        late = {n for (c, n), k in _node_work.items() if c == cluster_id and k > 0}
        late |= {k[2] for k in _busy if len(k) == 3 and k[:2] == (cluster_id, 'install-node')}
        return sorted(late)


def changing(cluster_id):
    """The datastore id a change of cluster_id works on now, None when none runs."""
    with _busy_lock:
        return _changing.get(cluster_id)


Busy = _Busy


class StorageChange:
    """The datastore mark of a cluster for a generic storage delete (api/storage.py): while it
    is held no cetrafs add or remove starts, and it is not had while one runs or a node step of
    an earlier one is not back (Busy then). What the delete checks and does happens under it,
    so neither side can change an entry the other just looked at (MK Dec 2026)."""

    def __init__(self, cluster_id):
        self.key = (cluster_id, 'datastore')
        self.cluster_id = cluster_id

    def __enter__(self):
        with _busy_lock:
            if self.key in _busy or self.cluster_id in _changing or any(
                    c == self.cluster_id and k > 0 for (c, _n), k in _node_work.items()):
                raise _Busy()
            _busy.add(self.key)
        return self

    def __exit__(self, *exc):
        with _busy_lock:
            _busy.discard(self.key)
        return False


def _late_answer(nodes):
    return jsonify({'error': f"A step of an earlier cetrafs datastore change still runs on {', '.join(nodes[:10])}: "
                             f"try again once it is back", 'error_code': 'cetrafs_datastore_busy',
                    'nodes': nodes}), 409


def _remember(cluster_id, sid, device='', uuid='', gone=False):
    """The row of a datastore PegaProx added, or its end: the generic storage delete and the HA
    heartbeat ask for it. False when the database refused: the datastore itself is done, and
    the answer says so. Under the busy lock, with the counter a status read checks."""
    with _busy_lock:
        _rows_gen[cluster_id] = _rows_gen.get(cluster_id, 0) + 1
        try:
            if gone:
                cetrafs_state.forget(cluster_id, sid)
                return True
            return cetrafs_state.record(cluster_id, sid, device, uuid or '')
        except Exception as e:
            logging.warning(f"[cetrafs] the datastore row of {sid} could not be written: {e}")
            return False


def _row_warning(answer, ok, sid, gone=False):
    if not ok:
        answer.setdefault('warnings', []).append(
            f'PegaProx could not drop its note of {sid} as a datastore: the generic storage delete keeps '
            f'refusing that id until a remove of it succeeds again' if gone else
            f'PegaProx could not note {sid} as its datastore: a status read notes it again')


def _runner(mgr):
    """run(node, steps) for the flows: ([(rc, out)] of every step, None) on one login to the
    node, or (None, why) without a login. A step is (script, stdin, timeout[, output cap])."""
    def run(node, steps):
        opener = _opener or nodejobs.open_shell
        try:
            shell = opener(mgr, node)
        except nodejobs.NodeError as e:
            return None, nodejobs.short(str(e), 200)
        except Exception as e:
            return None, f'node {node}: {type(e).__name__}'
        if shell is None:
            return None, f'node {node}: no SSH login'
        got = []
        try:
            # a step may name its own output cap: the LUN read of a node with many LUNs is longer
            for step in steps:
                script, data, timeout = step[:3]
                limit = step[3] if len(step) > 3 else cetrafs.STATUS_OUT_MAX
                rc, out, _err = shell.run(script, data=data, timeout=timeout, limit=limit)
                got.append((rc, out))
        finally:
            shell.close()
        return got, None
    return run


def _on_node(mgr, node, script, data=None, timeout=60):
    """(rc, out, None) of the script as root on the node, or (None, None, why) without a login."""
    got, why = _runner(mgr)(node, [(script, data, timeout)])
    if why:
        return None, None, why
    rc, out = got[0]
    return rc, out, None


def _fan_out(nodes, fn, each):
    from pegaprox.utils.concurrent import run_per_node
    if not nodes:
        return {}
    return run_per_node({n: fn for n in nodes}, max_concurrent=nodejobs.FANOUT,
                        timeout=nodejobs.budget(len(nodes), each + 20), whole=True)


def _wanted_nodes(body, known):
    """(nodes, None) of the body's nodes or every online node, or (None, the answer)."""
    wanted = body.get('nodes')
    if wanted is None:
        nodes = sorted(n for n, on in known.items() if on)
    else:
        if not isinstance(wanted, list) or not wanted or not all(isinstance(n, str) for n in wanted):
            return None, (jsonify({'error': 'nodes is a list of node names'}), 400)
        stray = sorted({n for n in wanted if n not in known})
        if stray:
            return None, (jsonify({'error': f"Not nodes of this cluster: {', '.join(stray[:10])}"}), 400)
        nodes = sorted(set(wanted))
    if not nodes:
        return None, (jsonify({'error': 'No online node to send it to'}), 404)
    return nodes, None


def _datastores(cluster_id, mgr):
    """([{storage, listed, disabled, entry}], [plugin storage ids], None) of the rows PegaProx
    keeps and one storage list of Proxmox VE, or (None, None, the answer). listed: Proxmox VE
    has a directory storage of that id on /mnt/pve/<id>, entry is its storage entry then."""
    try:
        rows = cetrafs_state.managed(cluster_id)
    except Exception as e:
        log.warning(f"[cetrafs] the datastore rows of {cluster_id} could not be read: {e}")
        return None, None, (jsonify({'error': 'The cetrafs datastores PegaProx keeps could not be read',
                                     'error_code': 'cetrafs_rows_unreadable'}), 503)
    storages = _pve_list(mgr, '/storage')
    if storages is None:
        return None, None, (jsonify({'error': 'Proxmox VE did not list the storages',
                                     'error_code': 'cetrafs_pve_unreadable'}), 502)
    by_id = {e.get('storage'): e for e in storages}
    out = []
    for sid in sorted(rows):
        e = by_id.get(sid)
        listed = e is not None and e.get('type') == 'dir' and \
            cetrafs._norm(e.get('path')) == f'{cetrafs.MOUNT_BASE}/{sid}'
        out.append({'storage': sid, 'listed': listed, 'disabled': listed and cetrafs._disabled(e),
                    'entry': e if listed else None})
    plugin = sorted({p['storage'] for p in map(cetrafs.plugin_entry, storages) if p})
    return out, plugin, None


def _deliver(shell_run, node, b, manifest):
    """The bundle writer's answer of one node, through run(node, steps)."""
    got, why = shell_run(node, [(cetrafs.BUNDLE_SCRIPT, manifest, cetrafs.BUNDLE_TIMEOUT)])
    if why:
        return {'ok': False, 'version': None, 'changed': None, 'error_code': 'no_login', 'error': why}
    rc, out = got[0]
    return cetrafs.bundle_result(rc, out, b)


# ---------------------------------------------------------------------------
# the routes
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/status', methods=['GET'])
@require_auth(perms=['storage.view'])
def cetrafs_status(cluster_id):
    """What every node has of cetrafs, and what is wrong with it

    cetrafs is highly experimental in PegaProx. One read-only login per online node: the
    packages cetrafs-dkms and cetrafs-tools (and whether the upstream plugin is there), the apt
    source and keyring, what DKMS built for the running kernel and the one the node boots next,
    the module, its version and its stale_secs and hb_interval_secs, the node scripts of
    PegaProx (their stamp), the datastore confs and the state of their units, whether the
    module watches a row of this node after an unclean departure, and per mount the fenced,
    stopped and corruptions lines of /proc/fs/cetrafs/<dev>/info and the nodes its cluster file
    names (cluster: id, label, state, stale, departure, last_seen, this; null when not read or
    out of shape), with the same 5 s guard against a hanging device (the device itself is never
    read). Per node default_headers: present or missing (proxmox-default-headers), null when
    not read. The datastores are the directory storages of the cluster API whose id and path a
    node conf names; storages of the upstream plugin type cetrafs come from the API and from
    the storage.cfg of the nodes, and are reported only.

    items: {code, severity, node, storage, text, args} with the codes cetrafs_experimental
    (info, whenever cetrafs is there at all), cetrafs_kernel_unsupported (critical),
    cetrafs_next_kernel_unsupported (warning, reason outside_range or not_built),
    cetrafs_module_missing (critical), cetrafs_version_mixed (warning), cetrafs_mount_missing
    (critical, reason no_conf, unit_failed or not_mounted), cetrafs_mount_waiting (warning,
    reason registration or starting), cetrafs_scripts_outdated (warning, reason missing,
    version or changed), cetrafs_mount_stopped (critical), cetrafs_corruptions (critical) and
    cetrafs_plugin_storage (info). What could not be read is listed in unknown and never counts
    as fine: state is ok only when everything was read.

    Without cluster.admin the answer holds the codes, nodes, storages and fixed texts
    (details false), per node default_headers and the cluster rows per storage (cluster:
    {storage: rows}). One read per cluster at a time: 409 cetrafs_read_busy otherwise."""
    user = _caller()
    mgr, err = _gate(cluster_id, user=user)
    with _busy_lock:
        rows_gen = _rows_gen.get(cluster_id, 0)
    if err:
        return err
    nodes, err = _cluster_nodes(mgr)
    if err:
        return err
    try:
        with _OneAtATime(cluster_id, 'status'):
            storages = _pve_list(mgr, '/storage')
            facts = {n: cetrafs.unreadable(n, f'{n} is not online in Proxmox VE') for n, on in nodes.items() if not on}
            todo = sorted(n for n, on in nodes.items() if on)
            run = _runner(mgr)

            def one(node):
                got, why = run(node, [(cetrafs.STATUS_SCRIPT, None, cetrafs.STATUS_TIMEOUT)])
                if why:
                    return cetrafs.unreadable(node, why)
                rc, out = got[0]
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
    ship = cetrafs.shipped()
    res = cetrafs.evaluate(nodes, facts, storages, ship)
    # a datastore the nodes name gets its row, one older than the table too (core/cetrafs_state.py);
    # not when an add or remove ran or runs since this read began. Only on the read of a
    # cluster.admin: a row keeps a storage from the generic delete and the HA heartbeat, and a
    # caller who may only look writes nothing
    admin = has_permission(user, 'cluster.admin')
    if admin:
        with _busy_lock:
            if _rows_gen.get(cluster_id, 0) == rows_gen and (cluster_id, 'datastore') not in _busy:
                cetrafs_state.fill_in(cluster_id, res.get('datastores'))
    answer = dict(res, nodes=dict(sorted(facts.items())), bundle=ship, experimental=True, details=True)
    if not admin:
        answer = cetrafs.public_view(answer)
    return jsonify(answer)


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/install', methods=['POST'])
@require_auth(perms=['admin.settings'])  # root apt-install on the nodes, as the StarWind plugin
def install_cetrafs(cluster_id):
    """Install cetrafs and the node scripts of PegaProx on the nodes over SSH (highly experimental)

    Body: {experimental_ack: true (required, else 409 cetrafs_experimental_needs_ack and
    nothing is done), nodes: [names] (default: every online node), force: bool, and for a
    global admin only repo_url, key_url and key_fingerprint (a key of its own needs its
    fingerprint, 40 hex digits)}.

    Per node: Proxmox VE 9 or later and a running kernel of 7.0 to 7.3, else nothing is
    installed; the signing key over HTTPS, its fingerprint checked against the pinned one
    before any keyring or apt source is written; a signed deb822 source; the kernel headers
    of the running kernel; cetrafs-dkms and cetrafs-tools, and DKMS must have built cetrafs
    for the running kernel; then proxmox-default-headers and the build for a newer kernel of
    the node, which never fail the install (default_headers, built_also, not_built per
    node). No storage plugin and no restart of a Proxmox VE daemon; the module is not loaded.
    A node that has it all already answers already_installed and fetches nothing. Then the
    node scripts of this PegaProx (bundle), on every node the install succeeded on."""
    mgr, err = _gate(cluster_id)
    if err:
        return err
    body = _body()
    if not cetrafs.ack_given(body):
        return _needs_ack()

    # MK Dec 2026 - the key is the trust anchor of a root apt-install on every node: another
    # one is the global admin's call, as with the StarWind plugin. admin.settings alone (a
    # custom role) installs from the pinned repository with the pinned key and nothing else
    # a value that is there counts, false and 0 included: they are refused below, never read as
    # "not given" with the defaults installed instead
    overrides = [k for k in ('repo_url', 'key_url', 'key_fingerprint') if body.get(k) not in (None, '')]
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
        # MK Dec 2026 - a caller who is no global admin leaves a repository or key a global admin
        # chose for a node as it is (managed-source-other), also with force
        script = cetrafs.install_script(repo_url, key_url, fpr, force, keep=not acts_as_admin(_caller()))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    try:
        b = cetrafs.bundle()
        manifest = cetrafs.bundle_manifest(b)
    except cetrafs.BundleError as e:
        return jsonify({'error': safe_error(e, 'The cetrafs node scripts of this PegaProx could not be read'),
                        'error_code': 'cetrafs_bundle_unreadable'}), 500

    known, err = _cluster_nodes(mgr)
    if err:
        return err
    nodes, err = _wanted_nodes(body, known)
    if err:
        return err

    # MK Dec 2026 - the fan-out gives up at its budget but does not stop the installs it
    # started: each node holds its own mark until its script is back, so the next install
    # waits for them, and a node that never got its turn is told apart from one still running
    started = set()
    run = _runner(mgr)

    def one(node):
        if not known.get(node):
            return {'node': node, 'success': False, 'error_code': 'offline', 'error': 'the node is offline'}
        mark = (cluster_id, 'install-node', node)
        with _busy_lock:
            _busy.add(mark)
        started.add(node)
        try:
            rc, out, why = _on_node(mgr, node, script, timeout=cetrafs.INSTALL_TIMEOUT)
            if why:
                return {'node': node, 'success': False, 'error_code': 'no_login', 'error': why}
            res = dict(cetrafs.install_result(rc, out), node=node)
            if res['success']:
                res['bundle'] = _deliver(run, node, b, manifest)
                if not res['bundle']['ok']:
                    res.update(success=False, error_code='bundle-failed',
                               error=f"the packages are in, the node scripts not: {res['bundle']['error']}")
            return res
        finally:
            with _busy_lock:
                _busy.discard(mark)

    try:
        with _OneAtATime(cluster_id, 'install'):
            with _busy_lock:
                still = sorted(k[2] for k in _busy if k[:2] == (cluster_id, 'install-node'))
            if still:
                return jsonify({'error': f"An earlier cetrafs install still runs on {', '.join(still[:10])}",
                                'error_code': 'cetrafs_install_busy', 'nodes': still}), 409
            got = _fan_out(nodes, one, cetrafs.INSTALL_TIMEOUT + cetrafs.BUNDLE_TIMEOUT)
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
    log_audit(_user_name(), 'storage.cetrafs_install',
              f"cetrafs install (experimental): {done}/{len(nodes)} nodes, repo={repo_url}, key fingerprint={fpr}, "
              f"node scripts {b['version']}{', forced' if force else ''}",
              cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify({'success': done == len(nodes), 'installed': done, 'total': len(nodes),
                    'results': results, 'bundle': {'version': b['version'], 'sha256': b['sha256']},
                    'experimental': True})


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/scripts', methods=['POST'])
@require_auth(perms=['admin.settings'])  # root files and a systemd unit on the nodes, as the install
def update_cetrafs_scripts(cluster_id):
    """Send the cetrafs node scripts of this PegaProx to the nodes again (highly experimental)

    Body: {experimental_ack: true (required), nodes: [names] (default: every online node)}.
    Writes /usr/lib/pegaprox/cetrafs-mount, the unit template pegaprox-cetrafs@.service and the
    stamp /etc/pegaprox/cetrafs/bundle.conf where they differ, reloads systemd when the unit
    changed, and starts or stops nothing: a mount that runs stays as it is, the next start of
    its unit uses the new script. Per node ok, changed (files written) or error_code and error."""
    mgr, err = _gate(cluster_id)
    if err:
        return err
    body = _body()
    if not cetrafs.ack_given(body):
        return _needs_ack()
    try:
        b = cetrafs.bundle()
        manifest = cetrafs.bundle_manifest(b)
    except cetrafs.BundleError as e:
        return jsonify({'error': safe_error(e, 'The cetrafs node scripts of this PegaProx could not be read'),
                        'error_code': 'cetrafs_bundle_unreadable'}), 500
    known, err = _cluster_nodes(mgr)
    if err:
        return err
    nodes, err = _wanted_nodes(body, known)
    if err:
        return err
    run = _runner(mgr)

    def one(node):
        if not known.get(node):
            return {'node': node, 'ok': False, 'error_code': 'offline', 'error': 'the node is offline'}
        return dict(_deliver(run, node, b, manifest), node=node)
    try:
        with _OneAtATime(cluster_id, 'scripts'):
            got = _fan_out(nodes, one, cetrafs.BUNDLE_TIMEOUT)
    except _Busy:
        return jsonify({'error': 'The cetrafs node scripts of this cluster are being sent already',
                        'error_code': 'cetrafs_scripts_busy'}), 409
    results = [got.get(n) if isinstance(got.get(n), dict) else
               {'node': n, 'ok': False, 'error_code': 'timeout', 'error': 'no result in time'} for n in nodes]
    done = sum(1 for r in results if r.get('ok'))
    log_audit(_user_name(), 'storage.cetrafs_scripts',
              f"cetrafs node scripts {b['version']} (experimental): {done}/{len(nodes)} nodes",
              cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify({'success': done == len(nodes), 'updated': done, 'total': len(nodes), 'results': results,
                    'bundle': {'version': b['version'], 'sha256': b['sha256']}, 'experimental': True})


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
    body = _body()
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
            rc, out, why = _on_node(mgr, node, cetrafs.CAW_SCRIPT, data=device + '\n', timeout=cetrafs.CAW_TIMEOUT)
    except _Busy:
        return jsonify({'error': 'Another cetrafs CAW check of this cluster is running',
                        'error_code': 'cetrafs_caw_busy'}), 409
    if why:
        return jsonify({'error': why, 'node': node}), 502
    res = cetrafs.caw_result(rc, out)
    log_audit(_user_name(), 'storage.cetrafs_caw_probe',
              f"cetrafs CAW check (experimental) of {device} on {node}: {res['caw']}"
              f"{' (' + res['error_code'] + ')' if res['error_code'] else ''}",
              cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify(dict(res, node=node, device=device, experimental=True))


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/datastores', methods=['POST'])
# MK Dec 2026 - storage.create for the storage, admin.settings as the CAW check: the mount
# loads the out-of-tree module on every node of the datastore
@require_auth(perms=['admin.settings', 'storage.create'])
def add_cetrafs_datastore(cluster_id):
    """Add a cetrafs datastore: PegaProx mounts the LUN, Proxmox VE sees a directory storage (highly experimental)

    Body {experimental_ack: true, storage, device, nodes, snapshot_mode, preallocation, uuid}:
    storage the new id; device a stable path of a LUN that holds a cetrafs volume already
    (POST .../luns/<wwid>/format makes one on an empty LUN); nodes the nodes of the datastore,
    left out every online node that has the module for its running kernel (the others are
    named in skipped);
    snapshot_mode qcow2 (default, snapshots inside the qcow2) or volume-chain; preallocation
    off, metadata (default), falloc or full, the last two not with volume-chain; uuid (optional)
    the volume meant, as the LUN list or the format named it: another one at the path is refused
    (uuid_changed).

    Checked on every node first: the kernel, the module, the node scripts of this PegaProx,
    the device with a cetrafs volume of one UUID on all nodes, used nowhere, and the
    mountpoint free; anything short of that is 409 cetrafs_precheck_failed with refusals and
    nothing done. Then on each node the conf /etc/pegaprox/cetrafs/<storage>.conf and the unit
    pegaprox-cetrafs@<storage>, enabled and started (always nofilelock), the first node before
    the others; then a directory storage on /mnt/pve/<storage> (content images, qcow2,
    is_mountpoint, shared, the nodes, snapshot-as-volume-chain only for volume-chain), read
    back. A failure takes back what was done (rollback) and answers 502 cetrafs_add_failed with
    the step: mount, storage or verify."""
    mgr, err = _gate(cluster_id)
    if err:
        return err
    body = _body()
    params, refused = cetrafs.add_params(body)
    if refused:
        status, msg, code = refused
        return jsonify({'error': msg, 'error_code': code}), status
    known, err = _cluster_nodes(mgr)
    if err:
        return err
    try:
        with _OneAtATime(cluster_id, 'datastore'):
            late = _still_working(cluster_id)
            if late:
                return _late_answer(late)
            with _busy_lock:
                _changing[cluster_id] = params['storage']
            try:
                status, answer = cetrafs_flows.add_datastore(mgr, known, params, _tracked(cluster_id, _runner(mgr)),
                                                             _fan_out, cetrafs.shipped())
                left = [r.get('node') or 'storage' for r in (answer.get('rollback') or []) if not r.get('ok')]
                # a rollback that did not get everywhere leaves units, confs or the entry: the row
                # keeps the generic delete off them until the remove of that id cleans up. Written
                # while the change still counts as running, so that delete never sees neither
                rowed = None
                if answer.get('success') or (answer.get('step') and left):
                    rowed = _remember(cluster_id, params['storage'], params['device'], answer.get('uuid'))
            finally:
                with _busy_lock:
                    _changing.pop(cluster_id, None)
    except _Busy:
        return jsonify({'error': 'Another cetrafs datastore change or a storage delete of this cluster is running',
                        'error_code': 'cetrafs_datastore_busy'}), 409
    except Exception as e:
        return jsonify({'error': safe_error(e, 'The cetrafs datastore could not be added'),
                        'error_code': 'cetrafs_add_failed'}), 500
    sid = params['storage']
    if rowed is not None:
        _row_warning(answer, rowed, sid)
    if answer.get('success'):
        what = f"added on {', '.join(answer.get('nodes') or [])}"
    elif answer.get('step'):
        # the rollback says itself whether it got everywhere: a failed step of it is named
        what = (f"failed at step {answer['step']} ({answer.get('error_code')}), "
                + (f"rollback incomplete on {', '.join(map(str, left[:10]))}" if left else 'rolled back'))
    else:
        what = f"refused ({answer.get('error_code')})"
    log_audit(_user_name(), 'storage.cetrafs_datastore_add',
              f"cetrafs datastore {sid} (experimental) on {params['device']}, {params['snapshot_mode']} snapshots, "
              f"preallocation {params['preallocation']}: {what}",
              cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify(answer), status


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/datastores/<storage_id>', methods=['DELETE'])
@require_auth(perms=['admin.settings', 'storage.delete'])
def remove_cetrafs_datastore(cluster_id, storage_id):
    """Remove a cetrafs datastore of PegaProx (highly experimental)

    Refused while it is in use (409 cetrafs_in_use with refusals: a volume on it, a guest
    config or snapshot naming it, a backup job writing to it, an HA resource with a disk on it,
    or any of these that could not be read), while a node of it cannot be read (409
    cetrafs_node_unreachable), and for a storage of the upstream plugin type (409
    cetrafs_plugin_storage, never changed) or a directory storage no conf of PegaProx names
    (404 cetrafs_not_a_datastore). Then the storage is disabled, the unit stopped on every node
    with its conf (unmount without -l or -f; a mount that stays busy answers 409 cetrafs_busy
    with its holders, and the units are started and the storage enabled again), the storage
    deleted, the units disabled and the confs removed. A conf left on nodes without its storage
    is cleaned the same way. The LUN and the volume on it stay as they are."""
    mgr, err = _gate(cluster_id)
    if err:
        return err
    try:
        sid = cetrafs.check_storeid(storage_id)
    except ValueError as e:
        return jsonify({'error': str(e), 'error_code': 'cetrafs_bad_request'}), 400
    known, err = _cluster_nodes(mgr)
    if err:
        return err
    try:
        with _OneAtATime(cluster_id, 'datastore'):
            late = _still_working(cluster_id)
            if late:
                return _late_answer(late)
            with _busy_lock:
                _changing[cluster_id] = sid
            try:
                status, answer = cetrafs_flows.remove_datastore(mgr, known, sid, _tracked(cluster_id, _runner(mgr)),
                                                                _fan_out)
                # gone, or neither Proxmox VE nor a node has it any more: no row is left to guard it.
                # Not while a node could not be read: its conf may be the one that makes it a datastore
                rowed = None
                if answer.get('success') or (answer.get('error_code') == 'cetrafs_not_a_datastore'
                                             and not answer.get('unread')):
                    rowed = _remember(cluster_id, sid, gone=True)
            finally:
                with _busy_lock:
                    _changing.pop(cluster_id, None)
    except _Busy:
        return jsonify({'error': 'Another cetrafs datastore change or a storage delete of this cluster is running',
                        'error_code': 'cetrafs_datastore_busy'}), 409
    except Exception as e:
        return jsonify({'error': safe_error(e, 'The cetrafs datastore could not be removed'),
                        'error_code': 'cetrafs_remove_failed'}), 500
    if rowed is not None:
        _row_warning(answer, rowed, sid, gone=True)
    what = 'removed' if answer.get('success') else f"not removed ({answer.get('error_code')})"
    log_audit(_user_name(), 'storage.cetrafs_datastore_remove', f"cetrafs datastore {sid} (experimental): {what}",
              cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify(answer), status


# MK Dec 2026 - what the cetrafs menu reads and the restart of one mount

@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/datastores', methods=['GET'])
@require_auth(perms=['storage.view'])
def list_cetrafs_datastores(cluster_id):
    """The cetrafs datastores PegaProx keeps in a cluster (highly experimental)

    No node login: the datastore rows of PegaProx and one storage list of Proxmox VE. Per
    datastore listed (Proxmox VE has a directory storage of that id on /mnt/pve/<id>) and
    disabled; plugin_storages are the storages of the upstream plugin type cetrafs, which
    PegaProx reports and never changes. 503 cetrafs_rows_unreadable when the rows could not be
    read, 502 cetrafs_pve_unreadable when Proxmox VE did not list the storages."""
    user = _caller()
    mgr, err = _gate(cluster_id, user=user)
    if err:
        return err
    rows, plugin, err = _datastores(cluster_id, mgr)
    if err:
        return err
    return jsonify({'datastores': [{k: r[k] for k in ('storage', 'listed', 'disabled')} for r in rows],
                    'plugin_storages': plugin, 'experimental': True})


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/guests', methods=['GET'])
@require_auth(perms=['storage.view'])
def cetrafs_guests(cluster_id):
    """The guests with a disk on a cetrafs datastore of PegaProx (highly experimental)

    Per datastore Proxmox VE lists, one content list on an online node of it (the next one when
    that fails), then the configs of those guests only, 8 at a time and 400 in all (truncated
    true past that). Only the guests the caller may see. Per guest vmid, name, node, type
    (qemu or lxc), status and its disks there with their aio (io_uring, native, threads, or
    null when the config does not set it: Proxmox VE then uses io_uring); threads true when
    one of them has aio=threads, which cetrafs images do not take well (docs/cetrafs.md, Guest
    disks and aio). A container has no aio. read false: the content or a config could not be
    read, the list of that datastore is not complete. One read per cluster at a time: 409
    cetrafs_read_busy otherwise."""
    user = _caller()
    mgr, err = _gate(cluster_id, user=user)
    if err:
        return err
    rows, _plugin, err = _datastores(cluster_id, mgr)
    if err:
        return err
    entries = [r['entry'] for r in rows if r['listed']]
    known = {}
    if entries:
        known, err = _cluster_nodes(mgr)
        if err:
            return err
    try:
        with _OneAtATime(cluster_id, 'guests'):
            status, answer = cetrafs_flows.guests_on(mgr, known, entries,
                                                     scope=lambda found: scope_vm_rows(cluster_id, found))
    except _Busy:
        return jsonify({'error': 'Another cetrafs guest read of this cluster is running; try again once it is done',
                        'error_code': 'cetrafs_read_busy'}), 409
    return jsonify(answer), status


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/datastores/<storage_id>/restart', methods=['POST'])
# admin.settings as the add: the start loads the out-of-tree module on the node
@require_auth(perms=['admin.settings'])
def restart_cetrafs_datastore(cluster_id, storage_id):
    """Mount a cetrafs datastore again on one node (highly experimental)

    Body {node, experimental_ack: true}. For a mount cetrafs stopped (its lease ran out, it was
    fenced) or whose unit failed: every I/O on such a mount fails until it is mounted again.
    Refused while the mount runs (409 cetrafs_not_stopped, also while its unit is starting or
    its info hangs), while a guest with a disk on it runs on that node (409
    cetrafs_in_use_on_node with guests) or that cannot be read (409 cetrafs_guests_unread), for
    a node that is offline (409 cetrafs_node_offline) or could not be read (409
    cetrafs_node_unreachable) and for an id PegaProx keeps no datastore of, or that node has no
    conf of (404 cetrafs_not_a_datastore). Then the unit is stopped (never with -l or -f: a
    mount that stays busy answers with its holders) and started; the start waits up to 300 s,
    the module watches the row of the node for 120 s first. Under the datastore mark of the
    cluster, as the add and the remove."""
    mgr, err = _gate(cluster_id)
    if err:
        return err
    body = _body()
    if not cetrafs.ack_given(body):
        return _needs_ack()
    try:
        sid = cetrafs.check_storeid(storage_id)
    except ValueError as e:
        return jsonify({'error': str(e), 'error_code': 'cetrafs_bad_request'}), 400
    node = body.get('node')
    if not isinstance(node, str) or not cetrafs._NODE.fullmatch(node):
        return jsonify({'error': 'node: the name of a node of this cluster', 'error_code': 'cetrafs_bad_request'}), 400
    known, err = _cluster_nodes(mgr)
    if err:
        return err
    if node not in known:
        return jsonify({'error': f'{node} is not a node of this cluster', 'error_code': 'cetrafs_bad_request'}), 400
    if not known[node]:
        return jsonify({'error': f'{node} is not online in Proxmox VE', 'error_code': 'cetrafs_node_offline',
                        'nodes': [node]}), 409
    try:
        with _OneAtATime(cluster_id, 'datastore'):
            late = _still_working(cluster_id)
            if late:
                return _late_answer(late)
            # under the mark: no remove takes the row away meanwhile
            try:
                ours = sid in cetrafs_state.managed(cluster_id)
            except Exception as e:
                log.warning(f"[cetrafs] the datastore rows of {cluster_id} could not be read: {e}")
                return jsonify({'error': 'The cetrafs datastores PegaProx keeps could not be read; nothing was done',
                                'error_code': 'cetrafs_rows_unreadable'}), 503
            if not ours:
                status, answer = 404, {'success': False, 'storage': sid, 'node': node, 'experimental': True,
                                       'error_code': 'cetrafs_not_a_datastore',
                                       'error': f'PegaProx keeps no cetrafs datastore {sid} in this cluster (a status '
                                                f'read of a cluster admin notes one the nodes name)'}
            else:
                with _busy_lock:
                    _changing[cluster_id] = sid
                try:
                    status, answer = cetrafs_flows.restart_datastore(
                        mgr, sid, node, _tracked(cluster_id, _runner(mgr)), _fan_out,
                        scope=lambda found: scope_vm_rows(cluster_id, found))
                finally:
                    with _busy_lock:
                        _changing.pop(cluster_id, None)
    except _Busy:
        return jsonify({'error': 'Another cetrafs datastore change or a storage change of this cluster is running',
                        'error_code': 'cetrafs_datastore_busy'}), 409
    except Exception as e:
        return jsonify({'error': safe_error(e, 'The cetrafs datastore could not be mounted again'),
                        'error_code': 'cetrafs_restart_failed'}), 500
    if answer.get('success'):
        what = 'mounted again'
    elif answer.get('step'):
        what = f"failed at step {answer['step']} ({answer.get('error_code')})"
    else:
        what = f"refused ({answer.get('error_code')})"
    log_audit(_user_name(), 'storage.cetrafs_datastore_restart', f"cetrafs datastore {sid} (experimental) on {node}: "
                                                                 f"{what}", cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify(answer), status


# MK Dec 2026 - the guided add: the LUNs the nodes see, and the format of an empty one

def _reach(user):
    """reaches(cluster id): whether the caller sees that whole cluster, asked once per id (as
    the OCFS2 LUN list asks it): another cluster that uses a LUN is named only then."""
    seen = {}

    def reaches(cid):
        if cid not in seen:
            try:
                seen[cid] = not caller_is_scoped(user, cid)
            except Exception:
                seen[cid] = False
        return seen[cid]
    return reaches


def _node_query(raw):
    """(sorted names, None) of ?nodes=, (None, None) without it, (None, why) for a bad one."""
    if raw is None:
        return None, None
    if not isinstance(raw, str) or len(raw) > 512 * 64:
        return None, 'nodes: too long'
    parts = raw.split(',')
    if parts == ['']:
        return None, 'nodes: none given'
    if len(parts) > 512:
        return None, 'nodes: at most 512'
    for p in parts:
        if not cetrafs._NODE.fullmatch(p):
            return None, f'nodes: {p[:40]!r} is not a node name'
    if len(set(parts)) != len(parts):
        return None, 'nodes: a node is listed twice'
    return sorted(parts), None


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/luns', methods=['GET'])
# cluster.admin as the OCFS2 LUN list: the SAN of every node, read with a login on each
@require_auth(perms=['cluster.admin'])
def cetrafs_luns(cluster_id):
    """The LUNs the nodes see, and whether each can take a cetrafs datastore (highly experimental)

    ?nodes=a,b (default: every online node). One read-only login per node, 8 at a time: the
    multipath maps and the SCSI disks (a LUN without multipath is one disk per path), their
    by-id links, holders, partitions, mounts, swap and LVM PVs, the signatures of each (wipefs
    -n, blkid -p, cetrafs_id), the OCFS2 heartbeat regions and the datastore confs of PegaProx.
    Per LUN: wwid, size (bytes), vendor, model, path (the stable path PegaProx picks: the
    dm-uuid-mpath link of a multipath map, else the wwn or scsi link, the same on every node),
    multipath, seen_on, state (cetrafs: a volume no datastore of PegaProx uses, ready to add;
    empty: no signature on any node, it can be formatted; blocked), uuid and label of the
    volume, max_writers (one 1 GiB block group per writing node, 64 at most), reasons and
    warnings ({code, node, text}). Sorted cetrafs, empty, blocked, the largest first.
    truncated: a node's list or the answer was cut. One read per cluster at a time: 409
    cetrafs_read_busy."""
    user = _caller()
    mgr, err = _gate(cluster_id, user=user)
    if err:
        return err
    wanted, why = _node_query(request.args.get('nodes'))
    if why:
        return jsonify({'error': why, 'error_code': 'cetrafs_bad_request'}), 400
    known, err = _cluster_nodes(mgr)
    if err:
        return err
    if wanted is None:
        nodes = sorted(n for n, on in known.items() if on)
        if not nodes:
            return jsonify({'error': 'Proxmox VE lists no node of this cluster as online',
                            'error_code': 'cetrafs_no_node'}), 409
    else:
        stray = [n for n in wanted if n not in known]
        if stray:
            return jsonify({'error': f"Not nodes of this cluster: {', '.join(stray[:10])}",
                            'error_code': 'cetrafs_bad_request'}), 400
        nodes = wanted
    try:
        with _OneAtATime(cluster_id, 'luns'):
            status, answer = cetrafs_flows.list_luns(cluster_id, mgr, known, nodes, _runner(mgr), _fan_out,
                                                     _reach(user))
    except _Busy:
        return jsonify({'error': 'Another cetrafs LUN read of this cluster is running; try again once it is done',
                        'error_code': 'cetrafs_read_busy'}), 409
    except Exception as e:
        log.warning(f"[cetrafs] LUN list of {cluster_id}: {e}")
        return jsonify({'error': safe_error(e, 'The LUNs could not be listed')}), 500
    return jsonify(answer), status


@bp.route('/api/clusters/<cluster_id>/storage/cetrafs/luns/<wwid>/format', methods=['POST'])
# admin.settings as the datastore add: the module and the tools of an out-of-tree filesystem, and
# a format destroys what is on the LUN. cluster.admin as the LUN list: a refusal says what the
# nodes found on the LUN (a label, a volume group, the UUID of a volume)
@require_auth(perms=['admin.settings', 'cluster.admin'])
def format_cetrafs_lun(cluster_id, wwid):
    """Format an empty LUN with mkfs.cetra (highly experimental)

    Body {nodes: [the nodes the LUN was picked for], label (optional, 1 to 32 of A-Z a-z 0-9 _ .
    -), experimental_ack: true, confirm: the WWID, typed}. Under the datastore mark of the cluster,
    as the add (409 cetrafs_datastore_busy), and with cluster.admin as the LUN list. Every picked
    node is online (409 cetrafs_node_offline) and read again right before: the LUN has to read
    empty on each (409 cetrafs_lun_not_empty, cetrafs_lun_in_use, cetrafs_lun_unseen or
    cetrafs_lun_changed, with reasons). Then on the first of them: the WWID behind the path, the size, the first and last 16
    MiB zero, no holder, partition, mount, swap, LVM PV, signature or OCFS2 heartbeat region on it
    or a path of it, then mkfs.cetra <path> -M 64 -n, which counts the Block Groups, and with m
    that count (64 at most; the nodes of the cluster when the dry run names none or fewer than 2)
    mkfs.cetra <path> -M <m> -n when m is below 64, and mkfs.cetra <path> -M <m> [-L label], never
    -f, stdin /dev/null. -M stays for the life of the volume, so a node the cluster gets later
    mounts it too. Then the volume is read back on every picked node. 200 {success, wwid, path,
    uuid, node, max_writers, zone_groups, block_groups, log}; 502 cetrafs_format_failed with the step (check, dry, mkfs or
    read), formatted (true, false, or null when mkfs.cetra may have written) and log."""
    user = _caller()
    # MK Dec 2026 - every format request is in the audit log, the ones refused before the mark as well
    # (no reach of the whole cluster, a missing ack, a WWID typed wrong, a node that is not there); a
    # WWID out of shape is not repeated
    shown = wwid if cetrafs.WWID_RE.fullmatch(wwid or '') else '(not a WWID)'

    def audit(what):
        known = getattr(getattr(cluster_managers.get(cluster_id), 'config', None), 'name', None)
        log_audit(_user_name(), 'storage.cetrafs_format', f"cetrafs format (experimental) of LUN {shown}: {what}",
                  cluster=known, cluster_id=cluster_id)
    mgr, err = _gate(cluster_id, user=user)
    if err:
        audit(f'refused ({err[1] if isinstance(err, tuple) and len(err) > 1 else "no access"})')
        return err
    params, refused = cetrafs.format_params(wwid, _body())
    if refused:
        status, msg, code = refused
        audit(f'refused ({code})')
        return jsonify({'error': msg, 'error_code': code}), status
    known, err = _cluster_nodes(mgr)
    if err:
        audit('refused (the nodes of the cluster could not be read)')
        return err
    stray = [n for n in params['nodes'] if n not in known]
    if stray:
        audit('refused (cetrafs_bad_request, not nodes of this cluster)')
        return jsonify({'error': f"Not nodes of this cluster: {', '.join(stray[:10])}",
                        'error_code': 'cetrafs_bad_request'}), 400
    off = [n for n in params['nodes'] if not known[n]]
    if off:
        audit('refused (cetrafs_node_offline)')
        return jsonify({'error': f"Not online in Proxmox VE: {', '.join(off[:10])}", 'error_code': 'cetrafs_node_offline',
                        'nodes': off}), 409
    try:
        with _OneAtATime(cluster_id, 'datastore'):
            late = _still_working(cluster_id)
            if late:
                audit('refused (cetrafs_datastore_busy, a late node step)')
                return _late_answer(late)
            # no datastore id to put in _changing: the mark alone keeps a generic storage delete or
            # change waiting (StorageChange), and a late mkfs keeps it through _tracked
            status, answer = cetrafs_flows.format_lun(cluster_id, mgr, known, params,
                                                      _tracked(cluster_id, _runner(mgr)), _fan_out, _reach(user))
    except _Busy:
        audit('refused (cetrafs_datastore_busy)')
        return jsonify({'error': 'Another cetrafs datastore change or a storage change of this cluster is running',
                        'error_code': 'cetrafs_datastore_busy'}), 409
    except Exception as e:
        log.warning(f"[cetrafs] format of {wwid} on {cluster_id}: {e}")
        # it may have broken off after mkfs.cetra ran: said so, the LUN is read again before a next try
        audit(f'broke off ({type(e).__name__}), formatted: unknown')
        return jsonify({'success': False, 'wwid': wwid, 'error': safe_error(e, 'The LUN could not be formatted'),
                        'error_code': 'cetrafs_format_failed', 'step': 'check', 'formatted': None, 'log': []}), 500
    if answer.get('success'):
        what = f"formatted on {answer.get('node')}, volume {answer.get('uuid')}"
    elif answer.get('step'):
        done = {True: 'yes', False: 'no'}.get(answer.get('formatted'), 'unknown')
        what = f"failed at step {answer['step']} ({answer.get('error_code')}), formatted: {done}"
    else:
        what = f"refused ({answer.get('error_code')})"
    log_audit(_user_name(), 'storage.cetrafs_format',
              f"cetrafs format (experimental) of LUN {wwid}" + (f" at {answer['path']}" if answer.get('path') else '')
              + f": {what}", cluster=mgr.config.name, cluster_id=cluster_id)
    return jsonify(answer), status
