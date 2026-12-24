# -*- coding: utf-8 -*-
"""CetraFS cluster filesystem: install wizard routes - Dec 2026

  POST .../cetrafs/install        install CetraFS packages on selected nodes
  GET  .../cetrafs/jobs/<job_id>  job status and step log
  GET  .../cetrafs/luns           discover iSCSI LUNs on a target IP
  POST .../cetrafs/format         run mkfs.cetra on the first online node
  POST .../cetrafs/mount          mount on all nodes, register as PVE shared dir

CetraFS is an experimental open-source cluster filesystem for Linux & Proxmox VE.
Copyrights to Massimo Cetra — https://cetrafs.com
"""

import logging
import re
import threading

from flask import Blueprint, jsonify, request

from pegaprox.core import nodejobs, ocfs2_jobs
from pegaprox.api.helpers import check_cluster_access, get_connected_manager, require_unconfined
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.auth import require_auth, build_authz_user
from pegaprox.utils.audit import get_client_ip

log = logging.getLogger(__name__)

bp = Blueprint('cetrafs', __name__)

_NODE_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')
_NAME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{0,62}$')
_DEVICE_RE = re.compile(r'^/dev/[a-zA-Z0-9/_-]{1,100}$')
_IP_RE = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')

INSTALL_TIMEOUT = 300
SSH_TIMEOUT = 60

# The CetraFS install script run verbatim on each selected node
_INSTALL_SCRIPT = r'''
set -e
mkdir -p /etc/apt/keyrings
curl -fsSL https://cetrafs.com/apt-registry/cetrafs.asc \
    -o /etc/apt/keyrings/cetrafs.asc
gpg --show-keys /etc/apt/keyrings/cetrafs.asc
echo "deb [signed-by=/etc/apt/keyrings/cetrafs.asc] https://cetrafs.com/apt-registry trixie main" \
    > /etc/apt/sources.list.d/cetrafs.list
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y linux-headers-$(uname -r) cetrafs-dkms cetrafs-tools
'''.strip()


def _caller():
    return build_authz_user(request.session.get('user', ''), request.session)


def _bad(message):
    return jsonify({'error': message}), 400


def _body():
    try:
        data = request.get_json(force=True, silent=True)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _gate(cluster_id):
    """(manager, None) or (None, error_response)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    cerr = require_unconfined(cluster_id)
    if cerr:
        return None, cerr
    mgr, err = get_connected_manager(cluster_id)
    if err:
        return None, err
    return mgr, None


def _online_nodes(mgr):
    """List of online node names from the PVE API, [] on failure."""
    from pegaprox.background import ocfs2_health
    listed = ocfs2_health.pve_list(mgr, '/nodes') or []
    return [
        e.get('node') for e in listed
        if isinstance(e, dict) and e.get('status') == 'online' and e.get('node')
    ]


def _new_run(cluster_id, kind):
    """A Run with a CetraFS-specific claim so it does not block OCFS2 jobs."""
    caller = _caller()
    run = ocfs2_jobs.Run(cluster_id, kind, user=caller.get('name', ''), ip=get_client_ip())
    run.claim = f'cetrafs:{cluster_id}'
    return run


def _start_run(run):
    """(run, None) or (None, error_response)."""
    try:
        run.start()
        return run, None
    except ocfs2_jobs.Refused as e:
        return None, (jsonify({'error': e.message, 'code': e.code or ''}), e.status)


def _do_cover(run, step, seconds):
    """Cover the job lease for the next SSH command. Returns err string or None."""
    err = run.cover(seconds)
    if err:
        run.log(step, 'failed', err)
        run.finish('failed', err)
    return err


def _do_shell(run, step, mgr, node):
    """Open a NodeShell, uncovering on failure. Returns (shell, None) or (None, err)."""
    try:
        return nodejobs.open_shell(mgr, node), None
    except nodejobs.NodeError as e:
        token = run.take_cover()
        if token is not None:
            run.uncover(token)
        msg = str(e)
        run.log(step, 'failed', msg)
        run.finish('failed', msg)
        return None, msg


def _do_cmd(run, shell, cmd, timeout):
    """Run cmd on shell, always uncover and close. Returns (rc, output)."""
    try:
        rc, out, err_text = shell.run(cmd, timeout=timeout)
        return rc, out or err_text or ''
    finally:
        token = run.take_cover()
        if token is not None:
            run.uncover(token)
        shell.close()


# ---------------------------------------------------------------------------
# POST /api/clusters/<cluster_id>/cetrafs/install
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/cetrafs/install', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def cetrafs_install(cluster_id):
    """Install CetraFS packages on the selected cluster nodes."""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    nodes = data.get('nodes')
    if not isinstance(nodes, list) or not nodes:
        return _bad('nodes: a non-empty list of node names is required')
    if len(nodes) > 32:
        return _bad('nodes: at most 32')
    for n in nodes:
        if not isinstance(n, str) or not _NODE_RE.match(n):
            return _bad(f'nodes: {str(n)[:40]!r} is not a valid node name')
    if len(set(nodes)) != len(nodes):
        return _bad('nodes: a node is listed twice')

    mgr, err = _gate(cluster_id)
    if err:
        return err

    run, err = _start_run(_new_run(cluster_id, 'cetrafs-install'))
    if err:
        return err

    def _worker():
        try:
            run.log('start', 'pending', f'Installing CetraFS on {len(nodes)} node(s)')
            for node in nodes:
                step = f'install-{node}'
                run.log(step, 'pending', f'Connecting to {node}...')
                if _do_cover(run, step, INSTALL_TIMEOUT):
                    return
                shell, err_msg = _do_shell(run, step, mgr, node)
                if err_msg:
                    return
                rc, output = _do_cmd(run, shell, _INSTALL_SCRIPT, INSTALL_TIMEOUT)
                if rc == 0:
                    run.log(step, 'done', f'CetraFS installed on {node}')
                else:
                    msg = nodejobs.short(output or f'exit {rc}')
                    run.log(step, 'failed', msg)
                    run.finish('failed', f'Installation failed on {node}: {msg}')
                    return
            run.log('done', 'done', 'CetraFS installed on all selected nodes')
            run.finish('done')
        except nodejobs.StepFailed as e:
            run.finish('failed', e.message)
        except Exception as e:
            log.error(f'[CetraFS] install job {run.id}: {type(e).__name__}: {e}')
            run.finish('failed', nodejobs.short(str(e)))

    threading.Thread(target=_worker, daemon=True, name=f'cetrafs-install-{run.id}').start()
    return jsonify({'success': True, 'job_id': run.id}), 202


# ---------------------------------------------------------------------------
# GET /api/clusters/<cluster_id>/cetrafs/jobs/<job_id>
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/cetrafs/jobs/<job_id>', methods=['GET'])
@require_auth(roles=[ROLE_ADMIN])
def cetrafs_job_get(cluster_id, job_id):
    """Job status and step log for a CetraFS job."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    ocfs2_jobs.sweep(cluster_id=cluster_id)
    view = ocfs2_jobs.job(cluster_id, job_id)
    if view is None:
        return jsonify({'error': 'Job not found'}), 404
    return jsonify(view)


# ---------------------------------------------------------------------------
# GET /api/clusters/<cluster_id>/cetrafs/luns?iscsi_ip=<ip>
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/cetrafs/luns', methods=['GET'])
@require_auth(roles=[ROLE_ADMIN])
def cetrafs_luns(cluster_id):
    """Discover iSCSI LUNs from the given target IP via the first online node."""
    iscsi_ip = request.args.get('iscsi_ip', '').strip()
    if not iscsi_ip or not _IP_RE.match(iscsi_ip):
        return _bad('iscsi_ip: a valid IPv4 address is required')

    mgr, err = _gate(cluster_id)
    if err:
        return err

    online = _online_nodes(mgr)
    if not online:
        return jsonify({'error': 'No online nodes found in this cluster'}), 502

    node = online[0]
    try:
        shell = nodejobs.open_shell(mgr, node)
    except nodejobs.NodeError as e:
        return jsonify({'error': f'Could not connect to {node}: {e}'}), 502

    # Discover targets on the specific IP, login, then resolve /dev/disk/by-path/ symlinks.
    # by-path names encode the target IP (ip-{ip}:3260-iscsi-{iqn}-lun-{n}), so filtering
    # by that prefix gives only LUNs from the requested target, with no false positives.
    discover_cmd = (
        f'iscsiadm -m discovery -t sendtargets -p {iscsi_ip} 2>/dev/null || true\n'
        f'iscsiadm -m node -p {iscsi_ip} --login 2>/dev/null || true\n'
        f'sleep 3\n'
        f'find /dev/disk/by-path/ -name "ip-{iscsi_ip}*" ! -name "*-part*" 2>/dev/null | sort | '
        f'while IFS= read -r link; do\n'
        f'  dev=$(readlink -f "$link" 2>/dev/null) || continue\n'
        f'  [ -b "$dev" ] || continue\n'
        f'  name=$(basename "$dev")\n'
        f'  size=$(lsblk -d -o SIZE -n "$dev" 2>/dev/null | xargs)\n'
        f'  lun=$(basename "$link" | sed "s/.*-lun-//")\n'
        f'  echo "DEV=$name SIZE=$size LUN=$lun"\n'
        f'done\n'
    )
    try:
        rc, out, _err = shell.run(discover_cmd, timeout=SSH_TIMEOUT)
    finally:
        shell.close()

    luns = []
    for line in (out or '').splitlines():
        line = line.strip()
        if not line.startswith('DEV='):
            continue
        parts = {}
        for token in line.split():
            if '=' in token:
                k, _, v = token.partition('=')
                parts[k] = v
        dev_name = parts.get('DEV', '')
        if dev_name:
            luns.append({
                'device': f'/dev/{dev_name}',
                'size': parts.get('SIZE', ''),
                'lun': parts.get('LUN', ''),
            })

    if not luns:
        log.info(f'[CetraFS] no by-path LUNs found for {iscsi_ip} on {node}; raw: {(out or "")[:300]}')

    return jsonify(luns)


# ---------------------------------------------------------------------------
# POST /api/clusters/<cluster_id>/cetrafs/format
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/cetrafs/format', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def cetrafs_format(cluster_id):
    """Run mkfs.cetra on the given device on the first online node."""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    device = str(data.get('device', '')).strip()
    name = str(data.get('name', '')).strip()
    if not device or not _DEVICE_RE.match(device):
        return _bad('device: a valid /dev/ path is required')
    if not name or not _NAME_RE.match(name):
        return _bad('name: letters, digits, hyphens, underscores; must start with a letter')

    mgr, err = _gate(cluster_id)
    if err:
        return err

    online = _online_nodes(mgr)
    if not online:
        return jsonify({'error': 'No online nodes found in this cluster'}), 502

    first_node = online[0]
    run, err = _start_run(_new_run(cluster_id, 'cetrafs-format'))
    if err:
        return err

    def _worker():
        try:
            step = 'format'
            run.log(step, 'pending', f'Formatting {device} as CetraFS "{name}" on {first_node}...')
            if _do_cover(run, step, 300):
                return
            shell, err_msg = _do_shell(run, step, mgr, first_node)
            if err_msg:
                return
            rc, output = _do_cmd(run, shell, f'mkfs.cetra {device} -f', 300)
            if rc == 0:
                run.log(step, 'done', f'{device} formatted as CetraFS volume "{name}"')
                run.finish('done')
            else:
                msg = nodejobs.short(output or f'exit {rc}')
                run.log(step, 'failed', msg)
                run.finish('failed', f'mkfs.cetra failed: {msg}')
        except nodejobs.StepFailed as e:
            run.finish('failed', e.message)
        except Exception as e:
            log.error(f'[CetraFS] format job {run.id}: {type(e).__name__}: {e}')
            run.finish('failed', nodejobs.short(str(e)))

    threading.Thread(target=_worker, daemon=True, name=f'cetrafs-format-{run.id}').start()
    return jsonify({'success': True, 'job_id': run.id}), 202


# ---------------------------------------------------------------------------
# POST /api/clusters/<cluster_id>/cetrafs/mount
# ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/cetrafs/mount', methods=['POST'])
@require_auth(roles=[ROLE_ADMIN])
def cetrafs_mount(cluster_id):
    """Mount CetraFS on all online nodes and register as shared dir in Proxmox VE."""
    data = _body()
    if data is None:
        return _bad('The request body must be a JSON object')
    device = str(data.get('device', '')).strip()
    name = str(data.get('name', '')).strip()
    if not device or not _DEVICE_RE.match(device):
        return _bad('device: a valid /dev/ path is required')
    if not name or not _NAME_RE.match(name):
        return _bad('name: letters, digits, hyphens, underscores; must start with a letter')

    mgr, err = _gate(cluster_id)
    if err:
        return err

    online = _online_nodes(mgr)
    if not online:
        return jsonify({'error': 'No online nodes found in this cluster'}), 502

    mount_path = f'/mnt/{name}'
    run, err = _start_run(_new_run(cluster_id, 'cetrafs-mount'))
    if err:
        return err

    def _worker():
        try:
            # 1. Mount on every online node
            for node in online:
                step = f'mount-{node}'
                run.log(step, 'pending', f'Mounting {device} at {mount_path} on {node}...')
                if _do_cover(run, step, SSH_TIMEOUT):
                    return
                shell, err_msg = _do_shell(run, step, mgr, node)
                if err_msg:
                    return
                rc, output = _do_cmd(run, shell, f'mkdir -p {mount_path} && mount {device} {mount_path}', SSH_TIMEOUT)
                if rc == 0:
                    run.log(step, 'done', f'Mounted on {node}')
                else:
                    msg = nodejobs.short(output or f'exit {rc}')
                    run.log(step, 'failed', msg)
                    run.finish('failed', f'Mount failed on {node}: {msg}')
                    return

            # 2. Register as shared dir storage in Proxmox VE (run once on first node)
            step = 'pve-register'
            run.log(step, 'pending', f'Registering "{name}" as shared dir storage in Proxmox VE...')
            if _do_cover(run, step, SSH_TIMEOUT):
                return
            shell, err_msg = _do_shell(run, step, mgr, online[0])
            if err_msg:
                return
            pvesm_cmd = (
                f'pvesm add dir {name} --path {mount_path} --shared 1 '
                f'--content images,rootdir,backup'
            )
            rc, output = _do_cmd(run, shell, pvesm_cmd, SSH_TIMEOUT)
            if rc == 0:
                run.log(step, 'done', f'Storage "{name}" registered in Proxmox VE at {mount_path}')
                run.finish('done')
            else:
                msg = nodejobs.short(output or f'exit {rc}')
                run.log(step, 'failed', msg)
                run.finish('failed', f'pvesm registration failed: {msg}')
        except nodejobs.StepFailed as e:
            run.finish('failed', e.message)
        except Exception as e:
            log.error(f'[CetraFS] mount job {run.id}: {type(e).__name__}: {e}')
            run.finish('failed', nodejobs.short(str(e)))

    threading.Thread(target=_worker, daemon=True, name=f'cetrafs-mount-{run.id}').start()
    return jsonify({'success': True, 'job_id': run.id}), 202
