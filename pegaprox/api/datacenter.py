# -*- coding: utf-8 -*-
"""datacenter routes (SDN, firewall, multipath, disks) - split from monolith dec 2025, NS"""

import json
import logging
import hashlib
import os
import re
import shlex
import time
from datetime import datetime
from flask import Blueprint, jsonify, request

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db

from pegaprox.utils.auth import require_auth
from pegaprox.utils.audit import log_audit, get_client_ip
from pegaprox.utils.sanitization import bounded_list
from pegaprox.api.helpers import get_connected_manager, check_cluster_access, safe_error, parse_pve_error, require_unconfined
from pegaprox.api.helpers import upstream_failure, unread_failure, pve_refusal, pve_read_failed
from pegaprox.api.helpers import is_incus, incus_read
from pegaprox.utils.ssh import read_capped as _read_capped
from pegaprox.core import nodejobs
# the multipath probe and the reading of its answer, shared with the OCFS2 probe
from pegaprox.core.multipath_parse import (STATE_PROBE as _MP_STATE_PROBE, MAPS_PROBE as _MP_MAPS_PROBE,
                                          parse as _mp_parse, state as _mp_state, devices as _mp_devices)

bp = Blueprint('datacenter', __name__)

# MK Sep 2026 - every SDN id here arrives as a URL path segment and is then interpolated
# into the PVE API path we speak with the cluster's stored root credential. requests
# resolves dot segments before sending, so an id of ".." moves the whole PUT or DELETE one
# level up the SDN tree and onto a sibling collection - measured, not assumed. The router
# refuses a slash, so it is one level per request rather than the walk the snapshot name
# allowed, but it is the same class and the same fix.
#
# Deliberately here rather than at each of the eighteen handlers: the nineteenth is the one
# that would have been forgotten. subnet_id is excluded because it legitimately contains a
# slash (it is a CIDR) and its handler already percent-encodes it.
_SDN_ID_PARAMS = ('zone_id', 'vnet_id', 'fabric_id', 'controller_id', 'ipam_id', 'dns_id',
                  'routemap_id', 'prefixlist_id')

# MK Dec 2026 - the route map and prefix list routes were left out of the list above, and
# routemaps/.. went out as a PUT or DELETE on /cluster/sdn itself. Proxmox lets those two
# ids start with a digit (pve-sdn-route-map-id, pve-sdn-prefix-list-id), so they get that
# grammar here; a dot or a separator still never passes.
_SDN_DIGIT_FIRST_IDS = ('routemap_id', 'prefixlist_id')
_SDN_DIGIT_FIRST_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_\-]{0,62}\Z')


@bp.before_request
def _reject_unusable_sdn_ids():
    from pegaprox.utils.sanitization import validate_sdn_id
    for key in _SDN_ID_PARAMS:
        val = (request.view_args or {}).get(key)
        if val is None:
            continue
        if key in _SDN_DIGIT_FIRST_IDS:
            usable = isinstance(val, str) and bool(_SDN_DIGIT_FIRST_RE.match(val))
        else:
            usable = validate_sdn_id(val)
        if not usable:
            logging.warning("[SDN] refused %s=%r on %s - not a usable SDN id",
                            key, val, request.path)
            return jsonify({'error': f'invalid {key}'}), 400
    return None



def _list_cluster_node_names(manager):
    """Return node names from the cluster-wide /nodes endpoint."""
    try:
        url = f"https://{manager.host}:{manager.api_port}/api2/json/nodes"
        response = manager._api_get(url)
        if response.status_code != 200:
            return []
        return [
            node.get('node') or node.get('name')
            for node in response.json().get('data', [])
            if node.get('node') or node.get('name')
        ]
    except Exception as e:
        logging.error(f"Failed to list cluster nodes: {e}")
        return []


def _mask_subscription_key(key: str) -> str:
    """Return a redacted form of a PVE subscription key for the cluster-wide
    aggregator. Last four chars stay visible so operators can still tell which
    license is on which node at a glance; everything before that is replaced
    with dots. Empty/short keys come back unchanged.

    NS 2026-05-30 — the cluster-wide endpoint is gated by `cluster.view`, which
    is a much weaker permission than the per-node `/nodes/<n>/subscription`
    flow (admin.settings for writes). Returning the raw key here meant any
    read-only user with cluster access could pull every node's license in
    one call. PVE's own UI gates subscription detail behind `Sys.Audit`, so
    matching that intent. The full key is still reachable on the per-node
    endpoint when needed for rotation / debugging.
    """
    if not key or not isinstance(key, str):
        return ''
    if len(key) <= 8:
        return key  # short / fake key — masking would obscure everything
    return '•' * max(0, len(key) - 4) + key[-4:]


@bp.route('/api/clusters/<cluster_id>/datacenter/subscriptions', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_datacenter_subscriptions(cluster_id):
    """Get subscription status for all nodes in a cluster."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # every node of the cluster with its server id: not for a caller confined to some guests
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    try:
        subscriptions = []
        for node in _list_cluster_node_names(manager):
            sub = manager.get_node_subscription(node) or {}
            # NS 2026-05-30 — see _mask_subscription_key docstring. Aggregator
            # masks; per-node endpoint (admin.settings for writes, node.view
            # for read) keeps the raw value for rotation flows.
            subscriptions.append({
                **sub,
                'node': node,
                'serverid': sub.get('serverid') or '',
                'key': _mask_subscription_key(sub.get('key') or ''),
                'nextduedate': sub.get('nextduedate') or '',
                'status': sub.get('status') or 'unknown',
            })
        return jsonify(subscriptions)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get subscriptions')}), 500

# ============================================
# NS: Multipath Easy Setup - Feb 2026
# Redundant SAN/iSCSI with multipath
# ============================================

# MK Nov 2026 - every command of this section goes through one NodeShell login per node
# (core/qnetd.py): as root directly, through `sudo -n` for a cluster SSH user that is not
# root, and each command with a deadline of its own. The status asks the nodes _MP_FANOUT
# at a time and gives each _MP_NODE_DEADLINE, so a dead node holds its own slot and
# nobody else's; the whole read ends by _MP_STATUS_DEADLINE.
_MP_FANOUT = 8
_MP_NODE_DEADLINE = 30
_MP_STATUS_DEADLINE = 90
_MP_PROBE_TIMEOUT = 20
# a node with a thousand LUNs on four paths each answers past NodeShell's usual 256 KiB;
# a cut answer misses its #end and would read as "not readable" on every big SAN
_MP_PROBE_MAX = 4 * 1024 * 1024
_MP_APT_TIMEOUT = 900
_MP_PACKAGE = 'multipath-tools'
_MP_CONF = '/etc/multipath.conf'
_MP_VENDORS = ('default', 'netapp', 'emc', 'hpe', 'pure', 'dell')
_MP_POLICIES = ('round-robin', 'service-time', 'queue-length')
_MP_PVE_HINT = ('Proxmox VE manages multipath on this node: change it there under '
                'Datacenter > SAN. PegaProx leaves /etc/multipath.conf alone.')

_MP_INSTALL = ('export DEBIAN_FRONTEND=noninteractive\n'
               f'apt-get update -qq && apt-get install -y {_MP_PACKAGE} 2>&1')
_MP_SERVICE = ('systemctl enable multipathd && systemctl restart multipathd && sleep 2 && '
               'systemctl is-active multipathd')
# MK Dec 2026 - a reconfigure or a listing that fails ends with its exit code; only a
# listing that worked and found nothing says so. The echo after `||` stood in for both
_MP_SCAN = ('multipathd reconfigure || exit $?\n'
            'sleep 1\n'
            'out=$(multipath -ll 2>/dev/null) || exit $?\n'
            '[ -n "$out" ] || out="No multipath devices found"\n'
            'printf \'%s\\n\' "$out" | head -20')
# the words sudo answers with when it will not run the command as root
_MP_SUDO_WORDS = ('sudo', 'sudoers', 'not allowed to execute', 'a password is required',
                  'a terminal is required')


class _MpNodeError(Exception):
    """A node this section cannot read or change, with a short code for the UI."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _mp_shell(manager, node):
    """A root shell on a member node. Raises with the reason when there is none."""
    from pegaprox.core.nodejobs import NodeShell
    return NodeShell(manager, node)


def _mp_login_error(node, exc):
    from pegaprox.core.nodejobs import NodeError
    if isinstance(exc, NodeError):
        return str(exc)
    return f'node {node}: no SSH session ({type(exc).__name__})'


def _mp_failure(node, rc, err, what):
    """The _MpNodeError for a command that did not go through. A refused sudo is named as
    such: a node half set up because sudo said no is what this has to prevent."""
    said = ' '.join(str(err or '').split())[-300:]
    if rc == 124:
        return _MpNodeError('timeout', f'{node} did not finish {what} in time ({said or "no answer"})')
    # sudo warns on every call, refused or not, when the node cannot resolve its own name;
    # that line alone says nothing about who refused what
    low = ' '.join(ln for ln in str(err or '').lower().splitlines() if 'unable to resolve host' not in ln)
    if any(w in low for w in _MP_SUDO_WORDS):
        return _MpNodeError('sudo_refused',
                            f"{what} on {node} needs root: the cluster's SSH user is not root and "
                            f"sudo -n refused ({said}). Give that user passwordless sudo on the node, "
                            f"or log in as root.")
    return _MpNodeError('command_failed', f'{what} failed on {node} (exit code {rc}): {said or "no output"}')


def _mp_probe(shell, node, maps=False):
    """(state, sections) of a node, as root. Raises _MpNodeError when it cannot be read:
    an answer that is not whole is no answer."""
    script = _MP_STATE_PROBE + (_MP_MAPS_PROBE if maps else '') + "echo '#end'\n"
    rc, out, err = shell.run(script, timeout=_MP_PROBE_TIMEOUT, limit=_MP_PROBE_MAX)
    if rc != 0:
        raise _mp_failure(node, rc, err, 'the multipath probe')
    try:
        fields, sections = _mp_parse(out)
        return _mp_state(fields), sections
    except ValueError as e:
        raise _MpNodeError('probe_unreadable', f'Could not read the multipath state of {node}: {e}')


def _mp_blank(state, error=None):
    """A node result before or without a probe: installed, running and the configuration
    are unknown (None), not "no"."""
    return {
        'state': state,
        'installed': None,
        'running': None,
        'devices': [],
        'paths_total': 0,
        'paths_active': 0,
        'paths_failed': 0,
        'config_exists': None,
        'conf_d': [],
        'managed_by_pve': None,
        'error': error,
    }


def _mp_read_node(manager, node, box):
    result = _mp_blank('error')
    try:
        shell = box['shell'] = _mp_shell(manager, node)
    except Exception as e:
        result.update(error=_mp_login_error(node, e), code='unreachable')
        return result
    try:
        state, sections = _mp_probe(shell, node, maps=True)
    except _MpNodeError as e:
        result.update(error=str(e), code=e.code)
        return result
    for key in ('installed', 'running', 'config_exists', 'conf_d', 'managed_by_pve'):
        result[key] = state[key]
    result['package_installed'] = state['package_installed']
    if not state['running']:
        result['state'] = 'ok'
        return result
    devices, totals, problem = _mp_devices(sections)
    if problem:
        # a list with a line missing could be missing the one failed LUN: no devices at all
        # rather than a summary that counts the rest as healthy
        result.update(error=f'{node}: {problem}', code='probe_unreadable')
        return result
    result['devices'] = devices
    result.update(totals)
    result['state'] = 'ok'
    return result


def _get_node_multipath_data(manager, node):
    """Multipath status of one node as a dict, never a Flask response.

    state: ok (read), error (no login, sudo refused, an answer that is not whole) or
    unknown (no answer within _MP_NODE_DEADLINE). Only ok says anything about installed,
    running and the devices; the others carry an error and never read as healthy.
    """
    from gevent import Timeout
    box = {}
    deadline = _MP_NODE_DEADLINE
    try:
        with Timeout(deadline, False):
            box['result'] = _mp_read_node(manager, node, box)
    except Exception as e:
        logging.error(f"Error getting multipath status for {node}: {e}")
        box['result'] = _mp_blank('error', safe_error(e, 'Failed to get multipath status'))
    finally:
        shell = box.get('shell')
        if shell is not None:
            shell.close()
    return box.get('result') or _mp_blank('unknown', f'{node} did not answer within {deadline} s')


def _mp_luns(nodes):
    """The maps of every node by WWID. A map name is a node's own (mpatha here can be a
    different LUN than mpatha there); the WWID belongs to the LUN."""
    luns = {}
    for node, data in nodes.items():
        for dev in data.get('devices') or []:
            wwid = dev.get('wwid')
            if not wwid:
                continue
            lun = luns.setdefault(wwid, {'wwid': wwid, 'by_id': dev.get('by_id'), 'nodes': {}, 'names': []})
            lun['nodes'][node] = {k: dev.get(k) for k in ('name', 'status', 'active_paths', 'total_paths',
                                                           'size_bytes')}
            if dev.get('name') not in lun['names']:
                lun['names'].append(dev.get('name'))
    for lun in luns.values():
        sizes = {v['size_bytes'] for v in lun['nodes'].values() if v.get('size_bytes')}
        lun['size_bytes'] = max(sizes) if sizes else 0
        lun['sizes_differ'] = len(sizes) > 1
        lun['names_differ'] = len(lun['names']) > 1
    return luns


def _mp_name_conflicts(luns):
    """Map names that stand for different LUNs on different nodes."""
    wwids_of = {}
    for wwid, lun in luns.items():
        for name in lun['names']:
            wwids_of.setdefault(name, set()).add(wwid)
    return sorted(n for n, w in wwids_of.items() if n and len(w) > 1)


def _mp_cluster_nodes(manager):
    """(nodes, None) with every node PVE lists ({'node', 'status'}), or (None, response)
    when the list cannot be read. An empty list is no list: a cluster has a node."""
    host, port = manager.host, manager.api_port
    resp = manager._create_session().get(f"https://{host}:{port}/api2/json/nodes", timeout=10)
    what = 'the node list of the cluster'
    if resp.status_code != 200:
        # pve_read_failed maps a 401/403 of Proxmox VE away from our own session's status
        refused = pve_read_failed(resp.status_code, str(getattr(resp, 'text', '') or ''), what)
        return None, refused
    listed = [n for n in (resp.json().get('data') or []) if isinstance(n, dict) and n.get('node')]
    if not listed:
        return None, pve_read_failed(0, 'Proxmox VE listed no nodes', what)
    return listed, None


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/multipath', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_multipath_status(cluster_id, node):
    """Get multipath status for a node - all devices, paths, and their states"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the SAN paths of a host, read over SSH: cluster infrastructure, which no pool or guest grant covers
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    return jsonify(_get_node_multipath_data(manager, node))


@bp.route('/api/clusters/<cluster_id>/datacenter/multipath/status', methods=['GET'])
@require_auth(perms=['node.view'])
def get_cluster_multipath_status(cluster_id):
    """Get multipath status for entire cluster"""
    # MK Nov 2026 - the nodes are asked _MP_FANOUT at a time, each within its own deadline.
    # A node offline in Proxmox VE, or one that does not answer in time, is in the answer
    # as state unknown; one that answered with an error as state error. luns correlates
    # the maps of all nodes by WWID.
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    try:
        listed, failed = _mp_cluster_nodes(manager)
        if failed:
            return failed
        online = [n['node'] for n in listed if n.get('status') == 'online']

        from pegaprox.utils.concurrent import run_per_node
        got = run_per_node({n: (lambda nn: _get_node_multipath_data(manager, nn)) for n in online},
                           max_concurrent=_MP_FANOUT, timeout=_MP_STATUS_DEADLINE,
                           whole=True) if online else {}

        summary = {
            'total_nodes': len(listed),
            'nodes_with_multipath': 0,
            'nodes_unknown': 0,
            'nodes_error': 0,
            'nodes_managed_by_pve': 0,
            'total_devices': 0,
            'healthy_devices': 0,
            'degraded_devices': 0,
            'failed_devices': 0,
        }
        nodes = {}
        for entry in listed:
            node = entry['node']
            if entry.get('status') != 'online':
                data = _mp_blank('unknown', f'{node} is not online in Proxmox VE')
            else:
                data = got.get(node) or _mp_blank(
                    'unknown', f'{node} was not read within {_MP_STATUS_DEADLINE} s')
            nodes[node] = data
            if data.get('state') == 'unknown':
                summary['nodes_unknown'] += 1
            elif data.get('state') != 'ok':
                summary['nodes_error'] += 1
            if data.get('running'):
                summary['nodes_with_multipath'] += 1
            if data.get('managed_by_pve'):
                summary['nodes_managed_by_pve'] += 1
            for dev in data.get('devices', []):
                summary['total_devices'] += 1
                status = dev.get('status', 'unknown')
                if status == 'healthy':
                    summary['healthy_devices'] += 1
                elif status == 'degraded':
                    summary['degraded_devices'] += 1
                elif status == 'failed':
                    summary['failed_devices'] += 1

        luns = _mp_luns(nodes)
        summary['luns'] = len(luns)
        return jsonify({'nodes': nodes, 'summary': summary, 'luns': luns,
                        'name_conflicts': _mp_name_conflicts(luns)})

    except Exception as e:
        logging.error(f"Error getting cluster multipath status: {e}")
        return jsonify({'error': safe_error(e, 'Failed to get cluster multipath status')}), 500


# the script's own exits, every one of them before the rename
_MP_WRITE_EARLY = range(70, 76)


def _mp_write_script(digest, target=_MP_CONF):
    """The node command that puts the configuration (on stdin) in place: written to a
    temporary file next to the target and checked against its sha256, the old file copied
    to <target>.bak.<timestamp>.<random>, then moved over the target in one rename. Any
    failure before the rename (exit codes _MP_WRITE_EARLY) leaves the old file as it was
    and no temporary file behind.

    mktemp makes the backup file before the copy: with a name that was only tested for, a
    second run in the same second could pick the same one and copy the first run's new
    file over the backup of the original."""
    q = shlex.quote(target)
    tmp_pattern = shlex.quote(f"{os.path.dirname(target) or '.'}/.{os.path.basename(target)}.pegaprox.XXXXXX")
    return f'''set -u
tmp=$(mktemp {tmp_pattern}) || exit 70
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp" || exit 71
printf '%s  %s\\n' {digest} "$tmp" | sha256sum -c --status - || {{ echo "the configuration arrived damaged" >&2; exit 72; }}
chmod 0644 "$tmp" || exit 73
if [ -e {q} ]; then
  bak=$(mktemp {q}.bak."$(date +%Y%m%d%H%M%S)".XXXXXX) || {{ echo "could not back up {target}" >&2; exit 74; }}
  cp -p -- {q} "$bak" || {{ rm -f -- "$bak"; echo "could not back up {target}" >&2; exit 74; }}
  printf 'backup=%s\\n' "$bak"
fi
sync -- "$tmp" 2>/dev/null || sync
mv -f -- "$tmp" {q} || exit 75
trap - EXIT
echo written
'''


def _mp_owner_known(state, node, steps, done='Nothing was changed'):
    """Refuses a node whose probe cannot say whether Proxmox VE manages its multipath."""
    if state['managed_by_pve'] is not None:
        return
    steps.append({'action': 'config', 'success': False,
                  'output': '/etc/pve is not mounted: cannot tell whether Proxmox VE manages multipath'})
    raise _MpNodeError('pve_state_unknown',
                       f'Cannot tell whether Proxmox VE manages multipath on {node}: /etc/pve is not '
                       f'mounted there. {done}; try again once the node is back in the cluster.')


def _mp_setup_steps(shell, node, res, conf_text, skip_existing, allow_install):
    steps = res['steps']
    state, _sections = _mp_probe(shell, node)
    # before apt too: a node that cannot say who runs its multipath gets no package either
    _mp_owner_known(state, node, steps)

    if state['package_installed']:
        steps.append({'action': 'install', 'success': True, 'output': 'Already installed'})
    elif not allow_install:
        # MK Nov 2026 - nodes kept by config management must not grow packages nobody
        # agreed to: without allow_package_install the node is refused and apt never runs
        steps.append({'action': 'install', 'success': False,
                      'output': f"{_MP_PACKAGE} is not installed ({state['package_state'] or 'no package'})"})
        raise _MpNodeError('package_missing',
                           f'{_MP_PACKAGE} is not installed on {node}, and installing packages was not '
                           f'allowed. Allow it in the Easy Setup, or install it on the node yourself '
                           f'(apt-get install {_MP_PACKAGE}).')
    else:
        rc, out, err = shell.run(_MP_INSTALL, timeout=_MP_APT_TIMEOUT)
        step = {'action': 'install', 'success': False, 'output': (out or err or '')[-500:]}
        steps.append(step)
        if rc == 124:
            raise _mp_failure(node, rc, err, f'apt-get install {_MP_PACKAGE}')
        if rc != 0:
            # apt's own words, not _mp_failure's guess: its output may well name sudo
            tail = ' '.join(str(out or err or '').split())[-300:]
            raise _MpNodeError('install_failed', f'apt-get install {_MP_PACKAGE} failed on {node} '
                                                 f'(exit code {rc}): {tail or "no output"}')
        state, _sections = _mp_probe(shell, node)
        if not state['package_installed']:
            raise _MpNodeError('install_failed', f'{_MP_PACKAGE} is still not installed on {node} after apt-get')
        step['success'] = True
        # the answer after apt is the one the rest goes by, so it has to say it as well
        _mp_owner_known(state, node, steps, done=f'Only {_MP_PACKAGE} was installed, nothing written')

    if state['managed_by_pve']:
        # pvestatd writes conf.d with a WWID allow-list; our blacklist_exceptions would
        # open it to every device again. The service is Proxmox VE's to run there, too.
        res.update(managed_by_pve=True, skipped_config=True, hint=_MP_PVE_HINT)
        steps.append({'action': 'config', 'success': True,
                      'output': f'Managed by Proxmox VE, {_MP_CONF} left as it is'})
        steps.append({'action': 'service', 'success': state['running'], 'status': state['service_state'],
                      'output': 'left to Proxmox VE'})
        if not state['running']:
            res['error'] = f'multipathd is not running on {node}; Proxmox VE manages multipath there'
        res['success'] = state['running']
        return

    existing = ([_MP_CONF] if state['config_exists'] else []) + \
        [f'/etc/multipath/conf.d/{n}' for n in state['conf_d']]
    if existing and skip_existing:
        res['skipped_config'] = True
        more = f' and {len(existing) - 3} more' if len(existing) > 3 else ''
        steps.append({'action': 'config', 'success': True,
                      'output': f"Existing config preserved: {', '.join(existing[:3])}{more}"})
    else:
        digest = hashlib.sha256(conf_text.encode()).hexdigest()
        rc, out, err = shell.run(_mp_write_script(digest), data=conf_text, timeout=60)
        lines = str(out or '').strip().splitlines()
        written = rc == 0 and lines[-1:] == ['written']
        backup = next((ln[len('backup='):] for ln in lines if ln.startswith('backup=')), None)
        steps.append({'action': 'config', 'success': written, 'backup': backup,
                      'output': 'Config written' if written else (str(err or '').strip() or f'exit code {rc}')[:200]})
        if not written:
            failure = _mp_failure(node, rc, err, f'writing {_MP_CONF}')
            if rc in _MP_WRITE_EARLY:
                raise _MpNodeError(failure.code, f'{failure} The old file is unchanged.')
            # past the deadline (124), with the login gone (255) or on any other exit the
            # rename may have run on the node all the same
            kept = ''
            if state['config_exists']:
                kept = (f" The old one is then kept next to it as "
                        f"{backup or _MP_CONF + '.bak.<YYYYMMDDhhmmss>.<6 random characters>'}.")
            raise _MpNodeError(failure.code, f'{failure} {_MP_CONF} may have been replaced all the same: '
                                             f'check it on {node}.{kept}')

    rc, out, err = shell.run(_MP_SERVICE, timeout=60)
    last = (str(out or '').strip().splitlines() or [''])[-1].strip()
    # "inactive" holds "active" too
    service_ok = rc == 0 and last == 'active'
    steps.append({'action': 'service', 'success': service_ok, 'status': str(out or '').strip()})
    if not service_ok:
        res['error'] = str(_mp_failure(node, rc, err or out, 'starting multipathd'))

    rc, out, err = shell.run(_MP_SCAN, timeout=60)
    steps.append({'action': 'scan', 'success': rc == 0, 'devices': str(out or '')[:1000]})
    if rc != 0 and not res.get('error'):
        res['error'] = str(_mp_failure(node, rc, err or out, 'the multipath scan'))

    res['success'] = all(s.get('success', False) for s in steps
                         if s['action'] in ('install', 'config', 'service', 'scan'))


def _mp_setup_node(manager, node, conf_text, skip_existing, allow_install):
    res = {'node': node, 'steps': [], 'success': False, 'skipped_config': False, 'managed_by_pve': False}
    try:
        shell = _mp_shell(manager, node)
    except Exception as e:
        res.update(error=_mp_login_error(node, e), code='unreachable')
        return res
    try:
        _mp_setup_steps(shell, node, res, conf_text, skip_existing, allow_install)
    except _MpNodeError as e:
        res.update(success=False, error=str(e), code=e.code)
    except Exception as e:
        res.update(success=False, error=safe_error(e, 'Multipath setup failed on node'))
    finally:
        shell.close()
    return res


# MK Nov 2026 - one Easy Setup per cluster at a time: two side by side ran apt-get, wrote
# multipath.conf and restarted multipathd on the same nodes at once
_MP_SETUPS = nodejobs.Board('multipath')


def _mp_setup_busy(scope, key):
    return 'A multipath Easy Setup runs on this cluster already: wait until it is done, then try again'


@bp.route('/api/clusters/<cluster_id>/datacenter/multipath/setup', methods=['POST'])
@require_auth(perms=['storage.config', 'cluster.admin'])
def setup_multipath(cluster_id):
    """Easy Setup: Install and configure multipath on all nodes

    This will, per node and as root (sudo -n for a cluster SSH user that is not root):
    1. Install multipath-tools when it is missing, only with allow_package_install true;
       without it such a node is refused and apt-get never runs
    2. Write an optimized multipath.conf: never where Proxmox VE manages multipath, kept
       with skipExistingConfig when /etc/multipath.conf or a file in /etc/multipath/conf.d
       exists, else the old file is backed up next to it and the new one moved into place
    3. Enable and start multipathd service
    4. Scan for devices
    A step that fails ends that node; the other nodes go on.

    Once multipathd is running, ALL new iSCSI/FC connections will automatically
    use multipath if multiple paths are available!
    """
    # MK Nov 2026 - cluster.admin on top of storage.config: this installs a package and
    # rewrites a file in /etc on every node it is pointed at, which is host administration.
    # No password prompt: joining and removing nodes under cluster.admin ask for none, and
    # an SSO account or an API token has no local password to give.
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    data = request.get_json(silent=True)
    if data is None:
        # MK Dec 2026 - no body is the setup with its defaults. A body that is no JSON is
        # refused: read as none it chose every online node and wrote over existing configs
        if request.get_data(cache=True).strip():
            return jsonify({'error': 'The request body must be a JSON object'}), 400
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400
    # MK Sep 2026 - one multipath.conf push per entry, and duplicates were pushed twice.
    # Nothing bounded the array, so the request decided how much work the cluster did.
    target_nodes, _lerr = bounded_list(data.get('nodes'), max_items=256, max_length=253,
                                       name='nodes')
    if _lerr:
        return jsonify({'error': _lerr}), 400
    vendor = data.get('vendor', 'default')  # default, netapp, emc, hpe, pure, dell
    policy = data.get('policy', 'service-time')  # round-robin, service-time, queue-length
    # NS Aug 2026 (Aikido pentest) - policy is interpolated raw into `path_selector "{policy} 0"`
    # in the multipath.conf pushed to every node; a `"`-breakout would inject arbitrary stanzas.
    # Allowlist the three real path selectors.
    if policy not in _MP_POLICIES:
        return jsonify({'error': 'Invalid multipath policy'}), 400
    # MK Nov 2026 - the vendor goes into the header line of the file as well, so a newline in
    # it started a stanza of its own there
    if vendor not in _MP_VENDORS:
        return jsonify({'error': 'Invalid storage vendor'}), 400
    allow_install = data.get('allow_package_install', False)
    if not isinstance(allow_install, bool):
        return jsonify({'error': 'allow_package_install must be true or false'}), 400
    skip_existing_config = data.get('skipExistingConfig', False)  # Don't overwrite existing config

    user = getattr(request, 'session', {}).get('user', 'system')
    job = nodejobs.Job(_MP_SETUPS, 'setup', user, get_client_ip())
    try:
        _MP_SETUPS.register(job, [('cluster', cluster_id)], _mp_setup_busy)
    except nodejobs.Busy as e:
        return jsonify({'error': str(e)}), 409
    try:
        if not target_nodes:
            listed, failed = _mp_cluster_nodes(manager)
            if failed:
                return failed
            target_nodes = [n['node'] for n in listed if n.get('status') == 'online']
            if not target_nodes:
                return jsonify({'error': 'No node of this cluster is online'}), 409
        else:
            # NS Aug 2026 (Aikido pentest) - validate caller-supplied nodes against real cluster
            # membership; a non-member name falls through `_get_node_ip() or node` to the raw
            # string below and would leak the cluster SSH password to an attacker host (TOFU).
            _members = set(_list_cluster_node_names(manager))
            _bad = [n for n in target_nodes if n not in _members]
            if _bad:
                return jsonify({'error': f'Unknown cluster node(s): {", ".join(map(str, _bad))}'}), 400

        # Generate multipath.conf based on vendor
        multipath_conf = generate_multipath_conf(vendor, policy)
        results = [_mp_setup_node(manager, node, multipath_conf, skip_existing_config, allow_install)
                   for node in target_nodes]

        # Audit log
        success_count = sum(1 for r in results if r['success'])
        skipped_count = sum(1 for r in results if r.get('skipped_config'))
        pve_count = sum(1 for r in results if r.get('managed_by_pve'))
        log_audit(user, 'multipath.setup',
                  f"Multipath Easy Setup on {success_count}/{len(results)} nodes (vendor={vendor}, "
                  f"policy={policy}, configs_skipped={skipped_count}, managed_by_pve={pve_count}, "
                  f"package_install={'allowed' if allow_install else 'not allowed'})",
                  cluster=manager.config.name)

        all_ok = bool(results) and success_count == len(results)
        return jsonify({
            'success': all_ok,
            'results': results,
            'config_used': multipath_conf if not skip_existing_config else None,
            'message': ('Multipath is now active. All new iSCSI/FC LUNs will automatically use redundant paths!'
                        if all_ok else f'Multipath setup failed on {len(results) - success_count} of '
                                       f'{len(results)} nodes'),
        })

    except Exception as e:
        logging.error(f"Error in multipath setup: {e}")
        return jsonify({'error': safe_error(e, 'Multipath setup failed')}), 500
    finally:
        # however the request ends, a gevent Timeout included: the claim goes with it
        with _MP_SETUPS.lock:
            job.state, job.finished = 'done', time.time()
        _MP_SETUPS.release(job)


def generate_multipath_conf(vendor: str, policy: str) -> str:
    """Generate optimized multipath.conf for different storage vendors"""
    # both go into the file as they are; the route refuses others, this refuses them again
    if vendor not in _MP_VENDORS or policy not in _MP_POLICIES:
        raise ValueError('unknown multipath vendor or policy')

    # Common defaults section. group_by_prio with detect_prio (on by default)
    # orders ALUA arrays and gives a symmetric one a single active group; failover left all
    # but one path idle on every array without a device entry of its own
    defaults = f'''defaults {{
    user_friendly_names yes
    find_multipaths yes
    path_grouping_policy group_by_prio
    path_selector "{policy} 0"
    failback immediate
    no_path_retry 5
    polling_interval 5
}}

blacklist {{
    devnode "^(ram|raw|loop|fd|md|dm-|sr|scd|st)[0-9]*"
    devnode "^hd[a-z]"
    devnode "^vd[a-z]"
    device {{
        vendor "VBOX"
        product "HARDDISK"
    }}
}}

blacklist_exceptions {{
    device {{
        vendor ".*"
        product ".*"
    }}
}}
'''
    
    # Vendor-specific device sections
    vendor_configs = {
        'default': '',
        
        'netapp': '''
devices {
    device {
        vendor "NETAPP"
        product "LUN.*"
        path_grouping_policy group_by_prio
        path_selector "service-time 0"
        prio alua
        failback immediate
        no_path_retry 5
        rr_weight uniform
        rr_min_io 128
        dev_loss_tmo infinity
    }
}
''',
        
        'emc': '''
devices {
    device {
        vendor "EMC"
        product ".*"
        path_grouping_policy group_by_prio
        path_selector "service-time 0"
        prio emc
        failback immediate
        no_path_retry 5
        hardware_handler "1 emc"
    }
    device {
        vendor "DGC"
        product ".*"
        path_grouping_policy group_by_prio
        path_selector "service-time 0"
        prio alua
        failback immediate
        no_path_retry 5
    }
}
''',
        
        'hpe': '''
devices {
    device {
        vendor "HP"
        product ".*"
        path_grouping_policy group_by_prio
        path_selector "service-time 0"
        prio alua
        failback immediate
        no_path_retry 5
    }
    device {
        vendor "3PARdata"
        product "VV"
        path_grouping_policy group_by_prio
        path_selector "service-time 0"
        prio alua
        failback immediate
        no_path_retry 5
    }
}
''',
        
        'pure': '''
devices {
    device {
        vendor "PURE"
        product "FlashArray"
        path_grouping_policy group_by_prio
        path_selector "service-time 0"
        prio alua
        failback immediate
        no_path_retry 5
        fast_io_fail_tmo 10
        dev_loss_tmo 60
    }
}
''',
        
        'dell': '''
devices {
    device {
        vendor "DELL"
        product ".*"
        path_grouping_policy group_by_prio
        path_selector "service-time 0"
        prio alua
        failback immediate
        no_path_retry 5
    }
    device {
        vendor "COMPELNT"
        product "Compellent Vol"
        path_grouping_policy multibus
        path_selector "service-time 0"
        failback immediate
        no_path_retry 5
    }
}
'''
    }
    
    device_config = vendor_configs.get(vendor, vendor_configs['default'])
    
    return f'''# Multipath configuration - Generated by PegaProx
# Vendor: {vendor}
# Policy: {policy}
# Generated: {datetime.now().isoformat()}

{defaults}
{device_config}'''


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/multipath/reconfigure', methods=['POST'])
@require_auth(perms=['storage.config'])
def reconfigure_multipath(cluster_id, node):
    """Reconfigure multipath on a specific node (rescan devices)"""
    # MK Nov 2026 - multipathd reconfigure re-reads the configuration that is on the node
    # and builds the maps from it. Nothing is installed and no file is written, which is
    # why storage.config stays enough here, unlike the Easy Setup. As root, through sudo -n
    # for a cluster SSH user that is not root.
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    # NS Aug 2026 (Aikido pentest) - reject non-member nodes before SSH: `_get_node_ip(node)
    # or node` otherwise falls back to the raw URL segment and would leak the cluster SSH
    # password to an attacker host on TOFU first-connect.
    if node not in set(_list_cluster_node_names(manager)):
        return jsonify({'error': f'Unknown cluster node: {node}'}), 400
    try:
        shell = _mp_shell(manager, node)
    except Exception as e:
        return jsonify({'error': _mp_login_error(node, e)}), 500

    try:
        rc, out, err = shell.run('multipathd reconfigure && sleep 2 && multipath -ll', timeout=60)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to reconfigure multipath')}), 500
    finally:
        shell.close()

    user = getattr(request, 'session', {}).get('user', 'system')
    log_audit(user, 'multipath.reconfigure', f"Reconfigured multipath on {node}", cluster=manager.config.name)

    body = {'success': rc == 0, 'output': out, 'error': None}
    if rc != 0:
        failure = _mp_failure(node, rc, err, 'multipathd reconfigure')
        # the node's own words, as before; a refused sudo or a timeout in ours
        body.update(error=str(failure) if failure.code in ('sudo_refused', 'timeout') else err,
                    code=failure.code)
    return jsonify(body)


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/iscsi/discover', methods=['POST'])
@require_auth(perms=['storage.config'])
def discover_iscsi_targets(cluster_id, node):
    """Discover iSCSI targets on a portal - for Easy Setup"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    data = request.json or {}
    portal = data.get('portal', '')  # IP:port or just IP
    
    if not portal:
        return jsonify({'error': 'Portal address required'}), 400
    
    # Add default port if not specified
    if ':' not in portal:
        portal = f"{portal}:3260"
    
    try:
        host, port = manager.host, manager.api_port
        
        # Use Proxmox API to scan iSCSI targets
        scan_url = f"https://{host}:{port}/api2/json/nodes/{node}/scan/iscsi"
        response = manager._create_session().get(scan_url, params={'portal': portal}, timeout=30)
        
        if response.status_code == 200:
            targets = response.json().get('data', [])
            return jsonify({
                'portal': portal,
                'targets': targets
            })
        else:
            return upstream_failure(response.status_code, parse_pve_error(response.text))

    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to discover iSCSI targets')}), 500


# NS Apr 2026 (F2 fix) — iSCSI parameters used to be interpolated into shell
# commands via Python f-strings. With user-supplied target/portal/username/password
# this was a post-auth RCE-as-root on the Proxmox node (CHAP password
# "x; cat /etc/shadow #" → arbitrary command execution). Pentest finding F2.
#
# Two-layer fix:
#   1. Strict regex validation rejects anything outside the expected character set
#      BEFORE the values reach the shell. Fast-fails with a clear error.
#   2. shlex.quote() wraps every interpolated value as defense-in-depth in case
#      validation has a hole (e.g. unicode normalization tricks).
#
# The multipath conf-write needs neither: the file goes to the node on stdin
# (_mp_write_script), only its sha256 is in the command.
_IQN_RE = re.compile(r'^(iqn\.\d{4}-\d{2}\.[a-z0-9.\-]+(?::[\x21-\x7e]{1,200})?|eui\.[0-9a-fA-F]{16}|naa\.[0-9a-fA-F]{16,32})$')
_PORTAL_RE = re.compile(r'^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.\-]{1,253})(?::\d{1,5})?$')
_CHAP_USER_RE = re.compile(r'^[a-zA-Z0-9._\-]{1,256}$')
# CHAP password: printable ASCII minus the shell metacharacters that bite us.
# RFC 7143 allows more, but we tighten — admins almost always use generated alphanum.
_CHAP_PASS_RE = re.compile(r'^[a-zA-Z0-9._+\-=:/!@%^]{1,256}$')


def _validate_iscsi_inputs(portal, target, username='', password=''):
    """Reject malformed iSCSI parameters before they reach the shell.

    Returns (ok: bool, error: str). Pair with shlex.quote() at the call site
    for defense-in-depth.
    """
    if not _PORTAL_RE.match(portal or ''):
        return False, 'Invalid iSCSI portal — expected host[:port], no shell metacharacters'
    if not _IQN_RE.match(target or ''):
        return False, 'Invalid iSCSI target — expected IQN/EUI/NAA format (e.g. iqn.YYYY-MM.org.example:storage.lun01)'
    if username and not _CHAP_USER_RE.match(username):
        return False, 'Invalid CHAP username — alphanumeric plus . _ - only, max 256 chars'
    if password and not _CHAP_PASS_RE.match(password):
        return False, 'Invalid CHAP password — printable ASCII without shell metacharacters; max 256 chars'
    return True, ''


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/iscsi/login', methods=['POST'])
@require_auth(perms=['storage.config'])
def login_iscsi_target(cluster_id, node):
    """Login to an iSCSI target - creates persistent connection"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    data = request.json or {}
    portal = data.get('portal', '')
    target = data.get('target', '')
    username = data.get('username', '')
    password = data.get('password', '')

    if not portal or not target:
        return jsonify({'error': 'Portal and target required'}), 400

    # F2 fix — fast-fail on shell-unsafe inputs before SSH'ing anywhere
    ok_v, msg = _validate_iscsi_inputs(portal, target, username, password)
    if not ok_v:
        return jsonify({'error': msg}), 400

    # F2 fix — defense-in-depth shell quoting at every interpolation site.
    # shlex.quote wraps in single-quotes and escapes embedded single-quotes,
    # so even if a future regex regression lets a metacharacter through, the
    # shell still parses the value as a single token.
    target_q = shlex.quote(target)
    portal_q = shlex.quote(portal)
    username_q = shlex.quote(username) if username else ''
    # no password_q — the CHAP secret never gets interpolated, see the _exec below

    ssh = None
    try:
        # NS Aug 2026 (Aikido pentest) — reject non-member nodes before SSH: `_get_node_ip(node)
        # or node` otherwise falls back to the raw URL segment and would leak the cluster SSH
        # password to an attacker host on TOFU first-connect.
        if node not in set(_list_cluster_node_names(manager)):
            return jsonify({'error': f'Unknown cluster node: {node}'}), 400
        # Resolve node IP
        node_ip = manager.member_node_ip(node)
        if not node_ip:
            return jsonify({'error': f'Unknown or unreachable node {node!r}'}), 400

        # Connect via paramiko
        ssh = manager._ssh_connect(node_ip, retries=2, retry_delay=1.0, node=node)
        if not ssh:
            return jsonify({'error': f'SSH connection failed to {node} ({node_ip}). Check credentials.'}), 400

        def _exec(cmd, timeout=30, feed=None):
            stdin, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
            if feed is not None:
                try:
                    stdin.write(feed)
                    stdin.flush()
                except (OSError, EOFError):
                    pass  # remote is already gone; the exit status below says so
                stdin.channel.shutdown_write()
            out = _read_capped(stdout)
            err = _read_capped(stderr)
            rc = stdout.channel.recv_exit_status()
            return rc, out, err

        # If CHAP credentials provided, set them first
        if username and password:
            # MK Sep 2026 — the secret travels down the channel on stdin, never in
            # the command string. exec_command hands that string to a shell on the
            # node and /proc/<pid>/cmdline is world-readable there, so the password
            # used to be sitting in `ps` for every local account to read, for the
            # whole length of the attach. `read` keeps it in the shell's own memory.
            # iscsiadm still takes it as -v on its own argv for the single call that
            # writes the field — open-iscsi has no file or stdin form for -v — so the
            # residue is one short-lived process, not the entire operation.
            _exec('IFS= read -r _pp || exit 64; '
                  f'iscsiadm -m node -T {target_q} -p {portal_q} --op update'
                  ' -n node.session.auth.authmethod -v CHAP && '
                  f'iscsiadm -m node -T {target_q} -p {portal_q} --op update'
                  f' -n node.session.auth.username -v {username_q} && '
                  f'iscsiadm -m node -T {target_q} -p {portal_q} --op update'
                  ' -n node.session.auth.password -v "$_pp"',
                  feed=password + '\n')

        # Discovery
        _exec(f'iscsiadm -m discovery -t sendtargets -p {portal_q}')

        # Login
        login_rc, login_out, login_err = _exec(f'iscsiadm -m node -T {target_q} -p {portal_q} --login')

        # Make persistent
        _exec(f'iscsiadm -m node -T {target_q} -p {portal_q} --op update -n node.startup -v automatic')

        # Trigger multipath rescan
        _exec('multipathd reconfigure 2>/dev/null || true')

        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'iscsi.login', f"Logged into iSCSI target {target} on {node}", cluster=manager.config.name)

        return jsonify({
            'success': login_rc == 0,
            'output': login_out,
            'error': login_err if login_rc != 0 else None
        })

    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to login to iSCSI target')}), 500
    finally:
        if ssh:
            try:
                ssh.close()
            except:
                pass


# ============================================
# LW: SDN (Software Defined Networking) - Feb 2026
# View and manage SDN zones, vnets, subnets
# GitHub Issue #38 - requested by multiple users
# MK: Proxmox SDN API is a bit inconsistent, some endpoints return
# different formats depending on PVE version. We normalize everything here.
# ============================================

# MK Nov 2026 - PVE hands the NetBox/phpIPAM token and the PowerDNS key back on every
# read of /cluster/sdn/ipams and /cluster/sdn/dns. We read with the cluster's own login,
# so node.view was enough to get them. The SDN tab never shows them, and an update
# without them keeps the stored one (PVE merges), so they do not leave the server.
_SDN_PLUGIN_SECRETS = ('token', 'key', 'password', 'secret')


def _without_plugin_secrets(entries):
    if not isinstance(entries, list):
        return []
    return [{k: v for k, v in e.items() if k not in _SDN_PLUGIN_SECRETS} if isinstance(e, dict) else e
            for e in entries]


def _plugin_url(u):
    from urllib.parse import urlsplit
    try:
        p = urlsplit(str(u or '').strip())
        scheme = p.scheme.lower()
        return (scheme, (p.hostname or '').rstrip('.'), p.port or {'http': 80, 'https': 443}.get(scheme),
                p.path.rstrip('/'))
    except ValueError:
        return None


def _plugin_fingerprint(f):
    # the certificate PVE accepts for that url instead of a CA-signed one, none if unset
    return str(f or '').strip().upper()


# what decides where PVE sends the stored token or key
_PLUGIN_TARGET = {'url': _plugin_url, 'fingerprint': _plugin_fingerprint}


def _trimmed_plugin_fields(data):
    # MK Nov 2026 - PVE 9.3 (pve-network 006bb97e) takes url, token and key of an IPAM or DNS
    # plugin only without whitespace; one pasted with a space or line feed at its end went
    # through before and is refused now
    if isinstance(data, dict):
        for k in ('url', 'token', 'key'):
            if isinstance(data.get(k), str):
                data[k] = data[k].strip()
    return data


def _plugin_refusal(response):
    # what PVE refuses here it names per field next to the bare 'Parameter verification
    # failed.', since 9.3 also a url, token or key with whitespace inside
    text, errs = pve_refusal(response.text)
    return upstream_failure(response.status_code, text, **({'errors': errs} if errs else {}))


def _plugin_secret_moves(session, entry_url, data, secret, what):
    """A PUT that points an IPAM or DNS entry at another url, or at another certificate,
    without its token or key.

    MK Nov 2026 - PVE merges an update, so a PUT with only a new url keeps the stored token
    (or PowerDNS key), and its update hook calls the new url with it right away. A new
    fingerprint, or 'delete' dropping it, does the same for whoever holds the other
    certificate. Since the reads above drop the secret, it goes only to the server it was
    typed for: a change of either needs it typed again. If we cannot read the current entry
    we do not guess."""
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected a JSON object'}), 400
    # requests leaves None out of the form body, sends a list item by item and a dict by its
    # keys. Only a string here is what PVE gets, so the fields this depends on must be one.
    fields = {k: data[k] for k in (*_PLUGIN_TARGET, 'delete', secret) if data.get(k) is not None}
    for k, v in fields.items():
        if not isinstance(v, str):
            return jsonify({'error': f"'{k}' must be a string"}), 400
    if fields.get(secret, '').strip():
        return None
    dropped = set(re.split(r'[\s,;\0]+', fields.get('delete', '')))
    changed = [k for k in _PLUGIN_TARGET if k in fields or k in dropped]
    if not changed:
        return None
    current = None
    try:
        r = session.get(entry_url, timeout=10)
        if r.status_code == 200:
            current = r.json().get('data')
    except Exception as e:
        logging.warning(f"[SDN] could not read {what} before the update: {e}")
    if isinstance(current, dict):
        new = {k: _PLUGIN_TARGET[k](None if k in dropped else fields.get(k)) for k in changed}
        if all(new[k] is not None and new[k] == _PLUGIN_TARGET[k](current.get(k)) for k in changed):
            # PVE takes the PUT only while the entry is still the one compared here
            seen = current.get('digest')
            if data.get('digest') not in (None, '', seen):
                return jsonify({'error': f'This {what} was changed meanwhile, reload it and try again.'}), 409
            if seen:
                data['digest'] = seen
            return None
    return jsonify({'error': f'Re-enter the {secret} of this {what} to change its url or fingerprint.',
                    'code': 'CREDENTIAL_REQUIRED'}), 400


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_overview(cluster_id):
    """Get complete SDN overview including zones, vnets, subnets, controllers, IPAM, DNS"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the SDN of the whole cluster (subnets, controllers, IPAM and DNS plugins) is read, like it is
    # changed, by no caller confined to some guests. Their NIC dialog gets the vnets with the
    # bridges of their guest's node (vms.get_network_list_api)
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        
        result = {
            'available': False,
            'zones': [],
            'vnets': [],
            'subnets': [],
            'controllers': [],
            'ipams': [],
            'dns': [],
            'pending': False,
            'digest': None,
            'debug': {}  # Debug info for troubleshooting
        }
        
        # Check if SDN is available
        sdn_url = f"https://{host}:{port}/api2/json/cluster/sdn"
        try:
            sdn_resp = session.get(sdn_url, timeout=10)
            result['debug']['sdn_status'] = sdn_resp.status_code
            logging.info(f"SDN API response: status={sdn_resp.status_code}")
            
            if sdn_resp.status_code == 501:
                # SDN not installed/configured - this is normal for clusters without SDN
                logging.info("SDN not available (501 - not installed)")
                return jsonify(result)
            
            if sdn_resp.status_code == 200:
                result['available'] = True
                # MK May 2026 (#413) — PVE 9.x returns /cluster/sdn as a *list* of
                # available SDN endpoints (zones, vnets, ipams, …). Older clusters
                # returned a dict-with-digest. Tolerate both — digest is only used
                # downstream as a cache hint, so it's fine to leave it None when
                # PVE doesn't expose it on the top-level endpoint.
                sdn_payload = sdn_resp.json().get('data')
                if isinstance(sdn_payload, dict):
                    result['digest'] = sdn_payload.get('digest')
                logging.info(f"SDN available, digest={result['digest']}")
            elif sdn_resp.status_code == 403:
                # Permission denied - SDN exists but user can't access
                logging.warning("SDN permission denied (403)")
                result['available'] = True  # Mark as available, permissions issue
                result['error'] = 'Permission denied - check SDN.Audit permission'
            else:
                # Other error - try to continue anyway
                logging.warning(f"SDN API returned {sdn_resp.status_code}: {sdn_resp.text[:200]}")
                # Still try to get zones/vnets - they might work
                result['available'] = True
        except Exception as e:
            logging.error(f"SDN availability check failed: {e}")
            # Try to continue - maybe zones endpoint works
            result['available'] = True
        
        # Get zones
        zones_url = f"https://{host}:{port}/api2/json/cluster/sdn/zones"
        try:
            zones_resp = session.get(zones_url, timeout=10)
            result['debug']['zones_status'] = zones_resp.status_code
            logging.info(f"SDN zones response: status={zones_resp.status_code}")
            if zones_resp.status_code == 200:
                result['zones'] = zones_resp.json().get('data', [])
                result['available'] = True  # If zones works, SDN is available
                logging.info(f"Found {len(result['zones'])} SDN zones")
            elif zones_resp.status_code == 501:
                # Definitely no SDN
                result['available'] = False
                result['debug']['error'] = 'SDN not installed (501 from zones endpoint)'
                logging.info("SDN zones returned 501 - SDN not installed")
                return jsonify(result)
            else:
                result['debug']['zones_error'] = zones_resp.text[:200] if zones_resp.text else 'No response body'
        except Exception as e:
            logging.error(f"SDN zones fetch failed: {e}")
            result['debug']['zones_exception'] = str(e)
        
        # Get vnets
        vnets_url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets"
        vnets_resp = session.get(vnets_url, timeout=10)
        if vnets_resp.status_code == 200:
            result['vnets'] = vnets_resp.json().get('data', [])
        
        # Get subnets for each vnet
        subnets = []
        for vnet in result['vnets']:
            vnet_name = vnet.get('vnet', '')
            if vnet_name:
                subnets_url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets/{vnet_name}/subnets"
                subnets_resp = session.get(subnets_url, timeout=10)
                if subnets_resp.status_code == 200:
                    for subnet in subnets_resp.json().get('data', []):
                        subnet['vnet'] = vnet_name
                        subnets.append(subnet)
        result['subnets'] = subnets
        
        # Get controllers
        try:
            ctrl_url = f"https://{host}:{port}/api2/json/cluster/sdn/controllers"
            ctrl_resp = session.get(ctrl_url, timeout=10)
            if ctrl_resp.status_code == 200:
                result['controllers'] = ctrl_resp.json().get('data', [])
        except:
            pass
        
        # Get IPAM configurations
        try:
            ipam_url = f"https://{host}:{port}/api2/json/cluster/sdn/ipams"
            ipam_resp = session.get(ipam_url, timeout=10)
            if ipam_resp.status_code == 200:
                result['ipams'] = _without_plugin_secrets(ipam_resp.json().get('data', []))
        except:
            pass
        
        # Get DNS configurations
        try:
            dns_url = f"https://{host}:{port}/api2/json/cluster/sdn/dns"
            dns_resp = session.get(dns_url, timeout=10)
            if dns_resp.status_code == 200:
                result['dns'] = _without_plugin_secrets(dns_resp.json().get('data', []))
        except:
            pass
        
        # Check for pending changes
        try:
            pending_url = f"https://{host}:{port}/api2/json/cluster/sdn"
            pending_resp = session.get(pending_url, timeout=10)
            if pending_resp.status_code == 200:
                # If there are pending changes, the running config differs from pending
                pending_data = pending_resp.json().get('data', {})
                result['pending'] = bool(pending_data.get('pending'))
        except:
            pass
        
        return jsonify(result)
        
    except Exception as e:
        logging.error(f"Error getting SDN overview: {e}")
        return jsonify({'error': safe_error(e, 'Failed to get SDN overview')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/zones', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_zones(cluster_id):
    """Get SDN zones"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    # MK: 501 means SDN not enabled on this cluster - return empty list instead of error
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/zones"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        elif response.status_code == 501:
            return jsonify([])
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get SDN zones')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/zones', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_zone(cluster_id):
    # NS: Zone types: simple, vlan, qinq, vxlan, evpn - each has different required params
    """Create a new SDN zone"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/zones"
        response = manager._create_session().post(url, data=data, timeout=10)
        
        if response.status_code in [200, 201]:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.zone_created', f"Created SDN zone: {data.get('zone', 'unknown')}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Zone created'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create SDN zone')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/zones/<zone_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_zone(cluster_id, zone_id):
    """Update an SDN zone"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/zones/{zone_id}"
        response = manager._create_session().put(url, data=data, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.zone_updated', f"Updated SDN zone: {zone_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Zone updated'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update SDN zone')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/zones/<zone_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_zone(cluster_id, zone_id):
    """Delete an SDN zone"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/zones/{zone_id}"
        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.zone_deleted', f"Deleted SDN zone: {zone_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Zone deleted'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete SDN zone')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_vnets(cluster_id):
    """Get SDN VNets"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    # LW: VNets are the main abstraction layer - each vnet belongs to exactly one zone
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        elif response.status_code == 501:
            return jsonify([])
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get SDN vnets')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_vnet(cluster_id):
    """Create a new SDN VNet"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets"
        response = manager._create_session().post(url, data=data, timeout=10)
        
        if response.status_code in [200, 201]:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.vnet_created', f"Created SDN VNet: {data.get('vnet', 'unknown')}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'VNet created'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create SDN vnet')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets/<vnet_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_vnet(cluster_id, vnet_id):
    """Update an SDN VNet"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets/{vnet_id}"
        response = manager._create_session().put(url, data=data, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.vnet_updated', f"Updated SDN VNet: {vnet_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'VNet updated'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update SDN vnet')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets/<vnet_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_vnet(cluster_id, vnet_id):
    """Delete an SDN VNet"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets/{vnet_id}"
        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.vnet_deleted', f"Deleted SDN VNet: {vnet_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'VNet deleted'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete SDN vnet')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets/<vnet_id>/subnets', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_subnets(cluster_id, vnet_id):
    # MK: Subnets are nested under vnets in the API but stored flat in PVE config
    """Get subnets for a VNet"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets/{vnet_id}/subnets"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        elif response.status_code == 501:
            return jsonify([])
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get SDN subnets')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets/<vnet_id>/subnets', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_subnet(cluster_id, vnet_id):
    """Create a subnet in a VNet"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        # JB Nov 2026 - PVE requires it and neither create dialog sends it, multi_sdn.py always did
        data['type'] = 'subnet'
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets/{vnet_id}/subnets"
        response = manager._create_session().post(url, data=data, timeout=10)
        
        if response.status_code in [200, 201]:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.subnet_created', f"Created subnet in VNet {vnet_id}: {data.get('subnet', 'unknown')}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Subnet created'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create SDN subnet')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets/<vnet_id>/subnets/<subnet_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_subnet(cluster_id, vnet_id, subnet_id):
    """Delete a subnet from a VNet"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        
        # Subnet ID needs URL encoding as it contains CIDR notation
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets/{vnet_id}/subnets/{subnet_id}"
        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.subnet_deleted', f"Deleted subnet {subnet_id} from VNet {vnet_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Subnet deleted'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete SDN subnet')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/apply', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def apply_sdn_config(cluster_id):
    """Apply pending SDN configuration changes to all nodes.

    Note: the `dryrun` flag mentioned in some PVE 9.2 docs is NOT in
    9.2.2's /cluster/sdn schema (rejected with 400). We accept the param
    on the wire for forward-compat but silently drop it until PVE adds
    it for real — that way our caller code doesn't need to change later.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn"
        response = manager._create_session().put(url, timeout=30)

        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.config_applied', "Applied SDN configuration to cluster", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'SDN configuration applied'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to apply SDN config')}), 500


# ============================================
# SDN Fabrics (PVE 9.2+ first-class object)
# ============================================
# MK May 2026 — fabrics are a new top-level SDN object family in 9.2. Full
# CRUD passthrough; protocols include the older openfabric/ospf plus the
# new wireguard + bgp. On pre-9.2 the endpoint 404s and the route returns
# an empty list / error transparently.

# MK May 2026 — actual fabric records live at /cluster/sdn/fabrics/fabric on
# 9.2.2; /cluster/sdn/fabrics itself returns three subdir markers
# (fabric/node/all) for the API index. /fabrics/node is the per-node fabric
# assignment list. We surface only the actual fabrics; pre-9.2 the endpoint
# 404s and we return [].

@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/fabrics', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_fabrics(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/fabrics/fabric"
        resp = manager._api_get(url)
        if resp.status_code in (404, 501):
            return jsonify([])  # pre-9.2 or feature not enabled
        if resp.status_code == 200:
            return jsonify(resp.json().get('data', []) or [])
        return upstream_failure(resp.status_code, parse_pve_error(resp.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to list SDN fabrics')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/fabrics', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_fabric(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        host, port = manager.host, manager.api_port
        body = request.json or {}
        if not body.get('fabric') or not body.get('protocol'):
            return jsonify({'error': 'fabric and protocol required'}), 400
        url = f"https://{host}:{port}/api2/json/cluster/sdn/fabrics/fabric"
        resp = manager._api_post(url, data=body)
        if resp.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.fabric_created',
                      f"Created SDN fabric: {body['fabric']} ({body['protocol']})",
                      cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(resp.status_code, parse_pve_error(resp.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create SDN fabric')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/fabrics/<fabric_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_fabric(cluster_id, fabric_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/fabrics/fabric/{fabric_id}"
        resp = manager._api_put(url, data=request.json or {})
        if resp.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.fabric_updated', f"Updated SDN fabric: {fabric_id}", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(resp.status_code, parse_pve_error(resp.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update SDN fabric')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/fabrics/<fabric_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_fabric(cluster_id, fabric_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/fabrics/fabric/{fabric_id}"
        resp = manager._api_delete(url)
        if resp.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.fabric_deleted', f"Deleted SDN fabric: {fabric_id}", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(resp.status_code, parse_pve_error(resp.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete SDN fabric')}), 500


# ============================================
# SDN Route Maps + Prefix Lists (PVE 9.2+)
# ============================================
# NS May 2026 — two new SDN object families for BGP/EVPN policy. We expose
# full CRUD passthrough; on pre-9.2 the upstream endpoint 404s and GETs
# return an empty list. Avoids the UI showing scary 404s on older clusters.

def _sdn_crud_resource(cluster_id, family, item_id=None):
    """Helper: implements GET/POST/PUT/DELETE for /cluster/sdn/<family>[/{id}].
    Returns the (response, status) pair the route hands on. Used by all the
    routemap + prefixlist routes below.
    """
    manager, error = get_connected_manager(cluster_id)
    if error:
        # MK Nov 2026 - error is already the (resp, code) pair, the 404 or the 503 of a
        # cluster that is not connected; wrapped in (None, error) Flask made a 500 of it
        return error
    host, port = manager.host, manager.api_port
    base_url = f"https://{host}:{port}/api2/json/cluster/sdn/{family}"
    method = request.method
    try:
        if method == 'GET':
            url = base_url if not item_id else f"{base_url}/{item_id}"
            resp = manager._api_get(url)
            if resp.status_code in (404, 501):
                # pre-9.2: family doesn't exist
                return (jsonify([] if not item_id else {}), 200)
            if resp.status_code == 200:
                return (jsonify(resp.json().get('data', [] if not item_id else {})), 200)
            return upstream_failure(resp.status_code, parse_pve_error(resp.text))

        if method == 'POST':
            resp = manager._api_post(base_url, data=request.json or {})
        elif method == 'PUT':
            resp = manager._api_put(f"{base_url}/{item_id}", data=request.json or {})
        elif method == 'DELETE':
            # MK Dec 2026 - no body is read here: the UI sends its DELETE without one and
            # without a JSON content type, request.json raised a 415 for it and every
            # delete came back as a 500
            resp = manager._api_delete(f"{base_url}/{item_id}")
        else:
            return (jsonify({'error': 'Method not allowed'}), 405)
        if resp.status_code == 200:
            return (jsonify({'success': True}), 200)
        return upstream_failure(resp.status_code, parse_pve_error(resp.text))
    except Exception as e:
        return (jsonify({'error': safe_error(e, 'SDN operation failed')}), 500)


# --- routemaps ---
@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/routemaps', methods=['GET'])
@require_auth(perms=['node.view'])
def list_sdn_routemaps(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    return _sdn_crud_resource(cluster_id, 'route-maps')


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/routemaps', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_routemap(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    user = getattr(request, 'session', {}).get('user', 'system')
    name = (request.json or {}).get('routemap', '?')
    result = _sdn_crud_resource(cluster_id, 'route-maps')
    if result[1] == 200:
        manager, _ = get_connected_manager(cluster_id)
        log_audit(user, 'sdn.routemap_created', f"Created SDN routemap: {name}",
                  cluster=manager.config.name if manager else cluster_id)
    return result


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/routemaps/<routemap_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_routemap(cluster_id, routemap_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    user = getattr(request, 'session', {}).get('user', 'system')
    result = _sdn_crud_resource(cluster_id, 'route-maps', routemap_id)
    if result[1] == 200:
        manager, _ = get_connected_manager(cluster_id)
        log_audit(user, 'sdn.routemap_updated', f"Updated SDN routemap: {routemap_id}",
                  cluster=manager.config.name if manager else cluster_id)
    return result


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/routemaps/<routemap_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_routemap(cluster_id, routemap_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    user = getattr(request, 'session', {}).get('user', 'system')
    result = _sdn_crud_resource(cluster_id, 'route-maps', routemap_id)
    if result[1] == 200:
        manager, _ = get_connected_manager(cluster_id)
        log_audit(user, 'sdn.routemap_deleted', f"Deleted SDN routemap: {routemap_id}",
                  cluster=manager.config.name if manager else cluster_id)
    return result


# --- prefixlists ---
@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/prefixlists', methods=['GET'])
@require_auth(perms=['node.view'])
def list_sdn_prefixlists(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    return _sdn_crud_resource(cluster_id, 'prefix-lists')


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/prefixlists', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_prefixlist(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    user = getattr(request, 'session', {}).get('user', 'system')
    name = (request.json or {}).get('prefixlist', '?')
    result = _sdn_crud_resource(cluster_id, 'prefix-lists')
    if result[1] == 200:
        manager, _ = get_connected_manager(cluster_id)
        log_audit(user, 'sdn.prefixlist_created', f"Created SDN prefixlist: {name}",
                  cluster=manager.config.name if manager else cluster_id)
    return result


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/prefixlists/<prefixlist_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_prefixlist(cluster_id, prefixlist_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    user = getattr(request, 'session', {}).get('user', 'system')
    result = _sdn_crud_resource(cluster_id, 'prefix-lists', prefixlist_id)
    if result[1] == 200:
        manager, _ = get_connected_manager(cluster_id)
        log_audit(user, 'sdn.prefixlist_updated', f"Updated SDN prefixlist: {prefixlist_id}",
                  cluster=manager.config.name if manager else cluster_id)
    return result


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/prefixlists/<prefixlist_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_prefixlist(cluster_id, prefixlist_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    user = getattr(request, 'session', {}).get('user', 'system')
    result = _sdn_crud_resource(cluster_id, 'prefix-lists', prefixlist_id)
    if result[1] == 200:
        manager, _ = get_connected_manager(cluster_id)
        log_audit(user, 'sdn.prefixlist_deleted', f"Deleted SDN prefixlist: {prefixlist_id}",
                  cluster=manager.config.name if manager else cluster_id)
    return result


# ============================================
# SDN Controllers (BGP, EVPN, ISIS)
# ============================================

@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/controllers', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_controllers(cluster_id):
    # LW: Controllers are optional - only needed for EVPN/BGP setups
    """Get SDN controllers"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/controllers"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        elif response.status_code == 501:
            return jsonify([])
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get SDN controllers')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/controllers', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_controller(cluster_id):
    """Create a new SDN controller (BGP, EVPN, ISIS)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/controllers"
        response = manager._create_session().post(url, data=data, timeout=10)
        
        if response.status_code in [200, 201]:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.controller_created', f"Created SDN controller: {data.get('controller', 'unknown')} ({data.get('type', '')})", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Controller created'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create SDN controller')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/controllers/<controller_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_controller(cluster_id, controller_id):
    """Update an SDN controller"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/controllers/{controller_id}"
        response = manager._create_session().put(url, data=data, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.controller_updated', f"Updated SDN controller: {controller_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Controller updated'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update SDN controller')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/controllers/<controller_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_controller(cluster_id, controller_id):
    """Delete an SDN controller"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/controllers/{controller_id}"
        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.controller_deleted', f"Deleted SDN controller: {controller_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Controller deleted'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete SDN controller')}), 500


# ============================================
# SDN IPAM (IP Address Management)
# ============================================

@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/ipams', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_ipams(cluster_id):
    # NS: IPAM = IP Address Management, default is pve-internal but can use phpIPAM or Netbox
    """Get SDN IPAM configurations"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/ipams"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(_without_plugin_secrets(response.json().get('data', [])))
        elif response.status_code == 501:
            return jsonify([])
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get SDN IPAMs')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/ipams', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_ipam(cluster_id):
    """Create a new IPAM configuration (pve, netbox, phpipam)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = _trimmed_plugin_fields(request.json or {})
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/ipams"
        response = manager._create_session().post(url, data=data, timeout=10)
        
        if response.status_code in [200, 201]:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.ipam_created', f"Created IPAM: {data.get('ipam', 'unknown')} ({data.get('type', '')})", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'IPAM created'})
        return _plugin_refusal(response)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create IPAM')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/ipams/<ipam_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_ipam(cluster_id, ipam_id):
    """Update an IPAM configuration"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = _trimmed_plugin_fields(request.json or {})
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/ipams/{ipam_id}"
        session = manager._create_session()
        refused = _plugin_secret_moves(session, url, data, 'token', 'IPAM')
        if refused:
            return refused
        response = session.put(url, data=data, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.ipam_updated', f"Updated IPAM: {ipam_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'IPAM updated'})
        return _plugin_refusal(response)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update IPAM')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/ipams/<ipam_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_ipam(cluster_id, ipam_id):
    """Delete an IPAM configuration"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/ipams/{ipam_id}"
        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.ipam_deleted', f"Deleted IPAM: {ipam_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'IPAM deleted'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete IPAM')}), 500


# ============================================
# SDN DNS
# ============================================

@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/dns', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_dns(cluster_id):
    # MK: DNS integration for auto-registration of VMs in zones
    """Get SDN DNS configurations"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/dns"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(_without_plugin_secrets(response.json().get('data', [])))
        elif response.status_code == 501:
            return jsonify([])
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get SDN DNS configs')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/dns', methods=['POST'])
@require_auth(perms=['sdn.manage'])
def create_sdn_dns(cluster_id):
    """Create a new DNS configuration (powerdns)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = _trimmed_plugin_fields(request.json or {})
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/dns"
        response = manager._create_session().post(url, data=data, timeout=10)
        
        if response.status_code in [200, 201]:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.dns_created', f"Created DNS: {data.get('dns', 'unknown')}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'DNS created'})
        return _plugin_refusal(response)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create DNS config')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/dns/<dns_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_dns(cluster_id, dns_id):
    """Update a DNS configuration"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = _trimmed_plugin_fields(request.json or {})
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/dns/{dns_id}"
        session = manager._create_session()
        refused = _plugin_secret_moves(session, url, data, 'key', 'DNS server')
        if refused:
            return refused
        response = session.put(url, data=data, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.dns_updated', f"Updated DNS: {dns_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'DNS updated'})
        return _plugin_refusal(response)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update DNS config')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/dns/<dns_id>', methods=['DELETE'])
@require_auth(perms=['sdn.manage'])
def delete_sdn_dns(cluster_id, dns_id):
    """Delete a DNS configuration"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/dns/{dns_id}"
        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.dns_deleted', f"Deleted DNS: {dns_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'DNS deleted'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete DNS config')}), 500


# ============================================
# SDN Zone Details (for editing all options)
# ============================================

@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/zones/<zone_id>', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_zone_details(cluster_id, zone_id):
    """Get detailed zone configuration"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/zones/{zone_id}"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', {}))
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get SDN zone details')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets/<vnet_id>', methods=['GET'])
@require_auth(perms=['node.view'])
def get_sdn_vnet_details(cluster_id, vnet_id):
    """Get detailed VNet configuration"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets/{vnet_id}"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', {}))
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get SDN vnet details')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/sdn/vnets/<vnet_id>/subnets/<path:subnet_id>', methods=['PUT'])
@require_auth(perms=['sdn.manage'])
def update_sdn_subnet(cluster_id, vnet_id, subnet_id):
    """Update a subnet (DHCP range, gateway, etc.)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        data = request.json or {}
        
        # URL encode the subnet ID (contains /)
        from urllib.parse import quote
        encoded_subnet = quote(subnet_id, safe='')
        
        url = f"https://{host}:{port}/api2/json/cluster/sdn/vnets/{vnet_id}/subnets/{encoded_subnet}"
        response = manager._create_session().put(url, data=data, timeout=10)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'sdn.subnet_updated', f"Updated subnet {subnet_id} in VNet {vnet_id}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Subnet updated'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update SDN subnet')}), 500


# ============================================


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_disks_api(cluster_id, node):
    """Get physical disks on a node"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the disks of a host with their serials, SMART, LVM and ZFS: a pool or guest grant is a
    # claim on guests, not on these (see the ZFS detail below)
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    if is_incus(manager):
        # MK Dec 2026 (#542) - the disks of the member as /1.0/resources?target= has them, for the
        # pool dialog; unread is no 'no disks'
        got, bad = incus_read(manager, 'get_node_disks', (node,), f'the disks of {node}')
        return bad or jsonify(got)
    disks = manager.get_node_disks(node)
    return jsonify(disks)


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/<path:disk>/smart', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_disk_smart_api(cluster_id, node, disk):
    """Get SMART data for a disk"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    # disk comes in as "nvme0n1" or "sda" (frontend strips /dev/), PVE needs "/dev/nvme0n1"
    if not disk.startswith('/dev/'):
        disk = '/dev/' + disk.lstrip('/')
    smart_data = manager.get_node_disk_smart(node, disk)
    return jsonify(smart_data)


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/smart-history', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_disk_smart_history_api(cluster_id, node):
    """The stored SMART history of one disk of a node

    The samples the SMART history collector (background/smart_history.py) stored for the
    disk, oldest first. Query parameters:
      key    the name the disk goes by in the history: its by-id link, else serial: and its
             serial, else its device path
      disk   instead of key, a device path such as sda or /dev/sda: the disk of the newest
             sample stored under it on this node. One of the two is required (400)
      hours  the last hours to answer, 24 by default, 1 up to the retention (720 hours at
             the default 30 days, PEGAPROX_SMART_HISTORY_RETENTION_DAYS)
      limit  at most this many samples, the newest of them, 2000 by default, 1 to 5000
    A value out of range is clamped, one that is no number is the default. An unknown disk
    is an empty list, an unknown cluster 404.

    A sample is {'ts', 'health', 'wearout', 'reallocated', 'pending', 'media_errors',
    'temperature', 'hours'}: ts is the epoch second of the pass that read it; health is the
    text Proxmox VE took from smartctl (PASSED, FAILED, OK, SMART Disabled, or UNKNOWN beside
    values where smartctl gave none); wearout is the percent of life left, 0 to 100, as the
    disk list of Proxmox VE (GET /nodes/<n>/disks/list) works it out for an SSD or NVMe disk,
    here from its SMART answer; the others are the reallocated and the pending sectors, the
    media errors, the temperature in degrees Celsius and the hours run, from what Proxmox VE
    answers to GET /nodes/<n>/disks/smart. What a disk does not say is null, never 0. The
    answer carries no server setting: whether the collector is on (the server setting
    smart_history_enabled) and how often it passes is in GET /api/settings/server, for an
    administrator. A standby reads the history from the active, whose table it is.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Dec 2026 (#1132) - the wear and the errors of a host's disks: a pool or guest grant is
    # a claim on guests, not on these, as with the disk reads above
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    from pegaprox.background import smart_history as _smart
    from pegaprox.utils.sanitization import sanitize_int
    db = get_db()
    key = (request.args.get('key') or '').strip()
    # MK Dec 2026 (#1132) - the window on the clock the samples are stamped with, and closed at
    # now: after the wall clock went back, rows dated ahead would take the newest places. The
    # same bound picks the disk: a row dated ahead named a key whose history then came back empty
    now = int(_smart._now())
    # a name longer than any disk goes by is asked for nowhere
    named, devpath = bool(key) and len(key) <= _smart.KEY_MAX, ''
    if named:
        # the device path of the newest sample under the key, where there is one
        devpath = db.smart_history_disk_of(cluster_id, node, disk=key, until=now)[1] or ''
    elif not key:
        asked = re.sub(r'^/+', '/', (request.args.get('disk') or '').strip())
        if not asked:
            return jsonify({'error': 'key or disk is required'}), 400
        if not asked.startswith('/dev/'):
            asked = '/dev/' + asked.lstrip('/')
        key, devpath = db.smart_history_disk_of(cluster_id, node, devpath=asked, until=now)
        # the key the path goes by now, where anything was stored under it
        named = bool(key)
        key, devpath = key or '', devpath or ''
    hours = sanitize_int(request.args.get('hours'), default=24, min_val=1, max_val=24 * _smart.retention_days())
    limit = sanitize_int(request.args.get('limit'), default=2000, min_val=1, max_val=5000)
    samples = db.smart_history(cluster_id, node, key, now - hours * 3600, limit, until=now) if named else []
    for sample in samples:
        sample['health'] = sample['health'] or None
    return jsonify({
        'cluster_id': cluster_id, 'node': node, 'disk': key, 'devpath': devpath,
        'hours': hours, 'count': len(samples), 'samples': samples
    })


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/lvm', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_lvm_api(cluster_id, node):
    """Get LVM volume groups on a node"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    # MK Nov 2026 - a failed read is an error, not a node without any
    got = manager.get_node_lvm(node)
    return unread_failure(got, f'the LVM volume groups of node {node}') or jsonify(got)


def _audit_node_disk(manager, node, action, what, add_storage=None, severity=None):
    """Audit line for a disk or storage write on one node. add_storage is the flag the
    caller sent, None for a write that has no storage entry to add."""
    user = getattr(request, 'session', {}).get('user', 'system')
    details = f"{what} on node {node}"
    if add_storage is not None:
        details += ', added as cluster storage' if add_storage else ', not added as cluster storage'
    log_audit(user, action, details, cluster=manager.config.name, severity=severity)


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/lvm', methods=['POST'])
@require_auth(perms=['storage.config'])
def create_node_lvm_api(cluster_id, node):
    """Create LVM volume group"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    
    device = data.get('device')
    name = data.get('name')
    add_storage = data.get('add_storage', True)
    
    if not device or not name:
        return jsonify({'error': 'Device and name required'}), 400
    
    result = manager.create_node_lvm(node, device, name, add_storage)
    
    if result['success']:
        _audit_node_disk(manager, node, 'disk.lvm_created',
                         f"Created LVM volume group {name} on {device}", add_storage)
        return jsonify(result)
    return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/lvmthin', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_lvmthin_api(cluster_id, node):
    """Get LVM-Thin pools on a node"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    got = manager.get_node_lvmthin(node)
    return unread_failure(got, f'the LVM-Thin pools of node {node}') or jsonify(got)


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/lvmthin', methods=['POST'])
@require_auth(perms=['storage.config'])
def create_node_lvmthin_api(cluster_id, node):
    """Create LVM-Thin pool"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    
    device = data.get('device')
    name = data.get('name')
    add_storage = data.get('add_storage', True)
    
    if not device or not name:
        return jsonify({'error': 'Device and name required'}), 400
    
    result = manager.create_node_lvmthin(node, device, name, add_storage)
    
    if result['success']:
        _audit_node_disk(manager, node, 'disk.lvmthin_created',
                         f"Created LVM-Thin pool {name} on {device}", add_storage)
        return jsonify(result)
    return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/zfs', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_zfs_api(cluster_id, node):
    """Get ZFS pools on a node"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    got = manager.get_node_zfs(node)
    return unread_failure(got, f'the ZFS pools of node {node}') or jsonify(got)


# MK Oct 2026 - one pool in full: the vdev tree with state and error counts, the last
# scrub and the data errors (utils/zpool.py). A pool or guest grant is a claim on guests,
# not on the disks of a node, so a confined caller gets none of it
@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/zfs/<name>', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_zfs_pool_api(cluster_id, node, name):
    """Get the status of one ZFS pool on a node"""
    from pegaprox.utils import zpool
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    manager = cluster_managers[cluster_id]
    if getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'ZFS pools are read from Proxmox VE nodes only'}), 400
    if not zpool.valid_node_name(node):
        return jsonify({'error': 'Invalid node name'}), 400
    if not zpool.valid_pool_name(name):
        return jsonify({'error': 'Invalid pool name'}), 400

    status, data = manager.get_node_zfs_detail(node, name)
    if status == 0:
        return jsonify({'error': f'Node {node} did not answer'}), 503
    if status != 200 or not isinstance(data, dict):
        # zpool status fails for a pool the node does not have, and Proxmox answers 500
        why = 'the API user needs Sys.Audit on /' if status == 403 else f'HTTP {status}'
        return jsonify({'error': f'Pool {name} could not be read on node {node} ({why})'}), 502
    return jsonify(dict(zpool.pool_detail(data), node=node))


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/zfs', methods=['POST'])
@require_auth(perms=['storage.config'])
def create_node_zfs_api(cluster_id, node):
    """Create ZFS pool"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    
    name = data.get('name')
    devices = data.get('devices', [])
    raidlevel = data.get('raidlevel', 'single')
    compression = data.get('compression', 'on')
    ashift = data.get('ashift', 12)
    add_storage = data.get('add_storage', True)
    
    if not name or not devices:
        return jsonify({'error': 'Name and devices required'}), 400
    
    result = manager.create_node_zfs(node, name, devices, raidlevel, compression, ashift, add_storage)
    
    if result['success']:
        disks = ', '.join(map(str, devices)) if isinstance(devices, (list, tuple)) else str(devices)
        _audit_node_disk(manager, node, 'disk.zfs_created',
                         f"Created ZFS pool {name} ({raidlevel}) on {disks}", add_storage)
        return jsonify(result)
    return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/directory', methods=['POST'])
@require_auth(perms=['storage.config'])
def create_node_directory_api(cluster_id, node):
    """Create directory storage"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    
    device = data.get('device')
    name = data.get('name')
    filesystem = data.get('filesystem', 'ext4')
    add_storage = data.get('add_storage', True)
    
    if not device or not name:
        return jsonify({'error': 'Device and name required'}), 400
    
    result = manager.create_node_directory(node, device, name, filesystem, add_storage)
    
    if result['success']:
        _audit_node_disk(manager, node, 'disk.directory_created',
                         f"Created {filesystem} directory {name} on {device}", add_storage)
        return jsonify(result)
    return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/initgpt', methods=['POST'])
@require_auth(perms=['storage.config'])
def init_node_disk_gpt_api(cluster_id, node):
    """Initialize disk with GPT partition table"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    
    disk = data.get('disk')
    uuid = data.get('uuid')
    
    if not disk:
        return jsonify({'error': 'Disk required'}), 400
    
    result = manager.init_disk_gpt(node, disk, uuid)
    
    if result['success']:
        _audit_node_disk(manager, node, 'disk.gpt_initialized', f"Initialized GPT on {disk}")
        return jsonify(result)
    return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/disks/wipe', methods=['POST'])
@require_auth(perms=['storage.config'])
def wipe_node_disk_api(cluster_id, node):
    """Wipe disk (delete partition table)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    
    disk = data.get('disk')
    
    if not disk:
        return jsonify({'error': 'Disk required'}), 400

    # NS: Feb 2026 - SECURITY: require confirmation for destructive disk wipe
    if data.get('confirm_name') != disk:
        return jsonify({'error': 'Confirmation required: send confirm_name matching the disk name'}), 400

    result = manager.wipe_disk(node, disk)

    if result['success']:
        # the action name says nothing of a delete, so the severity would come out as info
        _audit_node_disk(manager, node, 'disk.wiped', f"Wiped disk {disk}", severity='warning')
        return jsonify(result)
    return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/sr/create', methods=['POST'])
@require_auth(perms=['storage.config'])
def create_sr_api(cluster_id, node):
    """Create storage repository on XCP-ng node.
    LW: type-specific dispatch to NFS, iSCSI, LVM, EXT creation methods."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'xcpng':
        return jsonify({'error': 'SR creation is only available for XCP-ng clusters'}), 400

    data = request.json or {}
    sr_type = data.get('type', '')
    name = data.get('name', '')
    if not name:
        return jsonify({'error': 'Storage name required'}), 400

    if sr_type == 'nfs':
        server = data.get('server', '')
        path = data.get('path', '')
        if not server or not path:
            return jsonify({'error': 'NFS server and path required'}), 400
        result = mgr.create_sr_nfs(node, name, server, path, data.get('nfsversion', '3'))
        source = f"{server}:{path}"
    elif sr_type == 'iscsi':
        target = data.get('target', '')
        iqn = data.get('iqn', '')
        scsi_id = data.get('scsi_id', '')
        if not target or not iqn or not scsi_id:
            return jsonify({'error': 'iSCSI target, IQN and SCSI ID required'}), 400
        result = mgr.create_sr_iscsi(node, name, target, iqn, scsi_id,
                                     data.get('port', 3260),
                                     data.get('chap_user', ''), data.get('chap_pass', ''))
        # the CHAP login stays out of the audit line
        source = f"{iqn} on {target}"
    elif sr_type == 'lvm':
        device = data.get('device', '')
        if not device:
            return jsonify({'error': 'Device path required'}), 400
        result = mgr.create_sr_lvm(node, name, device)
        source = device
    elif sr_type == 'ext':
        device = data.get('device', '')
        if not device:
            return jsonify({'error': 'Device path required'}), 400
        result = mgr.create_sr_ext(node, name, device)
        source = device
    else:
        return jsonify({'error': f'Unknown SR type: {sr_type}'}), 400

    if result.get('success'):
        _audit_node_disk(mgr, node, 'storage.sr_created', f"Created {sr_type} SR '{name}' from {source}")
        return jsonify(result)
    return jsonify({'error': result.get('error', 'SR creation failed')}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/sr/discover-iscsi', methods=['POST'])
@require_auth(perms=['storage.config'])
def discover_iscsi_api(cluster_id, node):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({'error': 'Target address required'}), 400

    result = mgr.discover_iscsi(node, target, data.get('port', 3260))
    return jsonify(result)


@bp.route('/api/clusters/<cluster_id>/datacenter/metric-servers', methods=['GET'])
@require_auth(perms=['node.view'])
def get_metric_servers(cluster_id):
    """Get configured metric servers (InfluxDB, Graphite) from Proxmox"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # where the cluster sends its metrics: cluster configuration
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    return jsonify(manager.get_metric_servers())
