# -*- coding: utf-8 -*-
"""VM operations, snapshots, backups, replication & console routes - split from monolith dec 2025, NS/MK"""

import os
import json
import time
import logging
from pegaprox.utils.sanitization import sanitize_log_message as _sl  # CWE-117 tainted-log sanitiser
from pegaprox.utils.ssh_security import apply_host_key_policy, persist_host_keys, secure_ssh_client  # TOFU SSH host-key verification
import threading
import uuid
import types
import hashlib
import re
import shlex
import ssl
import socket
from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify, request, g, current_app, Response

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.models.tasks import ssh_port_of, node_endpoint_of, failover_hosts_of, via_proxy_of
from pegaprox.core.db import get_db

from pegaprox.utils.auth import (require_auth, load_users, validate_session, build_authz_user,
                                 resolve_authz_user)
from pegaprox.utils.audit import log_audit
from pegaprox.utils.rbac import user_can_access_vm, get_user_permissions, get_user_clusters, has_permission


def _require_vm_access(cluster_id, vmid, perm, vm_type=None):
    """Per-VM BOLA/IDOR guard. NS Jul 2026 (pentest): several VM-scoped detail and
    action routes only did check_cluster_access + a role permission and never honoured
    per-VM ACLs (the /resources LIST did) — a confused deputy that let a low-priv or
    tenant user read/act on a restricted VM. Returns None when the acting (token-scoped)
    user may access this VM for `perm`, else a jsonify(403) tuple the caller must return.
    build_authz_user applies effective_role so an admin-owned scoped token can't bypass."""
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, perm, vm_type):
        return jsonify({'error': f'Access denied to this VM ({perm})'}), 403
    return _xapi_refusal(cluster_id, user, perm)


def _held_copy_refusal(cluster_id, vmid, what):
    """409 when guest vmid of cluster_id is the copy a Site Recovery failover left at the
    source (or the plans cannot be read to tell), else None. MK Dec 2026 (#806) - a start is
    not the only way it comes back: a rollback restores the snapshot's config (onboot, the
    NICs without link_down) and resumes a snapshot with RAM, a config edit or a link toggle
    takes the fence off its NICs, and the next node boot or the loop's next look is late."""
    from pegaprox.background.sr_fence import start_refusals
    refused = start_refusals(cluster_id, [vmid], confirmed=True).get(int(vmid))
    if not refused:
        return None
    usr = getattr(request, 'session', {}).get('user', 'system')
    mgr = cluster_managers.get(cluster_id)
    log_audit(usr, 'site_recovery.held_copy_refused', f"{what} of {vmid}: {refused[1]}",
              cluster=getattr(getattr(mgr, 'config', None), 'name', cluster_id))
    return jsonify({'error': f"{what} refused. {refused[1]}", 'code': refused[0]}), 409


def _config_key_list(value):
    """The keys of a delete or revert list of a config change, split where Proxmox VE splits
    it: on commas, semicolons and blanks alike."""
    return [k for k in re.split(r'[,;\s]+', str(value or '')) if k]


def _undoes_the_fence(cfg):
    """The keys of a config change that take the fence off a held copy: onboot on, a NIC
    line without link_down, or a revert of either. MK Dec 2026 - the revert list is split as
    Proxmox VE splits it, and link_down=1 counts only as an option of its own."""
    bad = []
    for k, v in (cfg or {}).items():
        k = str(k)
        if k == 'onboot' and str(v).strip() not in ('0', '', 'False', 'false'):
            bad.append(k)
        elif re.fullmatch(r'net[0-9]+', k) and not any(p.strip() == 'link_down=1' for p in str(v).split(',')):
            bad.append(k)
        elif k == 'revert' and any(p == 'onboot' or re.fullmatch(r'net[0-9]+', p)
                                   for p in _config_key_list(v)):
            bad.append(k)
    return bad


def _xapi_refusal(cluster_id, user, perm):
    """403 when an XCP-ng pool also wants an xapi.vm.* permission the caller lacks (#1110)"""
    missing = xapi_permission_missing(cluster_id, user, perm)
    if missing:
        return jsonify({'error': f'Permission denied: {missing}'}), 403
    return None


def _role_or_grant(user, cluster_id, vmid, role_perm, vm_perm, vm_type=None):
    """The 403 of a route whose role permission is another name than the one a grant on the
    guest carries (backup now, restore, backup delete: backup.* of the role, vm.backup of the
    guest), else None. MK Dec 2026 - the role keeps what it was asked before; an ACL row or a
    pool grant carrying vm_perm on this guest is enough without it, as on the routes whose
    two names are one. The per-VM check after it still decides the guest."""
    from pegaprox.utils.rbac import vm_grant_carries, denied_outright
    if has_permission(user, role_perm):
        return None
    # an account denied the role permission stays denied, whatever grant names the guest
    if not denied_outright(user, role_perm) and vm_grant_carries(user, cluster_id, vmid, vm_perm, vm_type):
        return None
    return jsonify({'error': 'Permission denied', 'code': 'MISSING_PERMISSION',
                    'required': role_perm}), 403
from pegaprox.utils.realtime import broadcast_sse, broadcast_action, push_immediate_update, hold_websocket
from pegaprox.core.config import save_config
from pegaprox.api.helpers import get_connected_manager, check_cluster_access, register_task_user, safe_error, parse_pve_error, scope_vm_rows, require_unconfined, caller_is_scoped
from pegaprox.api.helpers import node_shell_address, node_shell_refusal
from pegaprox.api.helpers import xapi_permission_missing, upstream_failure, tenant_quota_gate, guest_size, quota_hold_alive
from pegaprox.api.helpers import UPSTREAM_AUTH, UPSTREAM_AUTH_STATUSES, pve_refusal
from pegaprox.api.helpers import pve_read_failed, pve_unreachable, _checkbox
from pegaprox.api.helpers import (is_incus, incus_caller, incus_method, incus_missing, incus_failed, IncusMissing,
                                  incus_read as _incus_read)
from pegaprox.api.helpers import incus_member_refusal, unread_failure, incus_side_refusal
from pegaprox.api.helpers import confined_root_refusal as _confined_root_refusal
from pegaprox.api.helpers import evacuation_options, evacuation_options_said, evacuation_at_once, guest_storage_totals
from pegaprox.api.helpers import (sees_whole_maintenance, maintenance_without_guests,
                                  node_map_for_caller, caller_guest_nodes, require_guest_node,
                                  _request_caller, incus_create_members)
from pegaprox.api.ha import standby_console_refusal, STANDBY_CONSOLE_ERROR
from pegaprox.core import ha, ha_transport
from pegaprox.core import transfer_net, preflight, migration_tunnel
from pegaprox.core.transfer_net import transfer_ssh_address
from pegaprox.background import guest_index
from pegaprox.utils.ssh import get_paramiko, ssh_password_for, ssh_password_to, ssh_blocked_for, bare_host, node_login, node_ssh_port
from pegaprox.utils.sanitization import sanitize_int, validate_snapshot_name, redact_url, url_without_login
from urllib.parse import urlencode, quote as url_quote
import requests.exceptions
from pegaprox.api.realtime import sock

bp = Blueprint('vms', __name__)


# MK Apr 2026 — VNC connection hardening helpers. We keep the proxy path through
# pegaprox (most customer browsers can't reach the PVE node directly), so the
# resilience has to come from the proxy code itself. These helpers apply OS-level
# keepalive and a shared connect timeout that's long enough for slow corporate
# inspection middleboxes (TLS DPI, Falcon-style EDR scoring) to finish their work.
VNC_PVE_CONNECT_TIMEOUT = int(os.environ.get('PEGAPROX_VNC_CONNECT_TIMEOUT', '15'))

from pegaprox.utils.ssh import read_capped as _read_capped, login_uid
from pegaprox.utils.vnc_polling import clear_tls_errors_before_io, write_with_deadline


# NS 2026-05-06: cluster-add / -join nehmen frei eingegebene node-targets
# entgegen. Semgrep flagt das als tainted-flask-input -> paramiko.connect.
# Paramiko's connect() ist zwar nicht shell-injectable, aber wir wollen auch
# nicht dass jemand der admin.cluster perm hat hier internal network scans
# triggert via 192.168.1.255 oder so. Strikte regex auf hostname/ipv4/ipv6.
_HOST_RE = re.compile(r'^(?:'
                      r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?'
                          r'(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*)'
                      r'|'
                      r'(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
                      r')$')


def _validate_host(value):
    """Return the host to connect to if value is a hostname/IPv4/IPv6, else None.
    Used at the boundary where flask request input flows into paramiko.connect.

    IPv6 used to pass only in brackets, and paramiko got it that way and could not
    resolve it (#1158). Now '[2001:db8::10]' and '2001:db8::10' both come back as the
    one plain, compressed form, so the host-key pin sees the same name either way.
    A scope id ('fe80::1%eth0') is refused: it carries free text."""
    v = (value or '').strip()
    if not v or len(v) > 253:
        return None
    inner = v[1:-1] if v.startswith('[') and v.endswith(']') else v
    if ':' in inner:
        if '%' in inner:
            return None
        import ipaddress
        try:
            return str(ipaddress.IPv6Address(inner))
        except ValueError:
            return None
    return v if _HOST_RE.match(v) else None


def _apply_vnc_socket_options(sock):
    """Apply TCP_NODELAY + aggressive TCP keepalive to a VNC-forwarding socket.

    Stateful firewalls / EDR-network-filters often drop "established" TCP sessions
    that look idle. RFB has natural quiet periods (user reading, no mouse/key
    activity). Default Linux keepalive is 2h idle which doesn't help. 15s idle +
    5s probe interval + 3 misses survives most enterprise conntrack timeouts.
    Best-effort — failures are logged debug, not raised."""
    try:
        import socket as _s
        sock.setsockopt(_s.IPPROTO_TCP, _s.TCP_NODELAY, 1)
        sock.setsockopt(_s.SOL_SOCKET, _s.SO_KEEPALIVE, 1)
        if hasattr(_s, 'TCP_KEEPIDLE'):
            sock.setsockopt(_s.IPPROTO_TCP, _s.TCP_KEEPIDLE, 15)
        if hasattr(_s, 'TCP_KEEPINTVL'):
            sock.setsockopt(_s.IPPROTO_TCP, _s.TCP_KEEPINTVL, 5)
        if hasattr(_s, 'TCP_KEEPCNT'):
            sock.setsockopt(_s.IPPROTO_TCP, _s.TCP_KEEPCNT, 3)
    except Exception as _e:
        logging.debug(f"[VNC] socket options not fully applied: {_e}")
    # MK Oct 2026 (#713) - every leg calls this on its PVE socket right after connecting,
    # so it is also where that socket starts emptying OpenSSL's error queue before each read
    # and write. See vnc_polling.clear_tls_errors_before_io.
    clear_tls_errors_before_io(sock)


# =====================================================
# DATACENTER / CLUSTER CONFIGURATION API
# =====================================================

def _incus_datacenter_status(manager):
    """The datacenter status of an Incus cluster, from the manager's cache. MK Dec 2026 -
    no quorum figure (Incus has a raft database, no corosync), the CPU in use is what the
    guests use of the members' cores."""
    nodes = manager.get_nodes()
    # the list the cache holds, read only here: no copy of every guest per poll
    guests = manager.get_vm_resources(max_age=60)
    online = sum(1 for n in nodes if n.get('status') == 'online')

    def count(kind):
        rows = [g for g in guests if g.get('type') == kind]
        return {'running': sum(1 for g in rows if g.get('status') == 'running'),
                'stopped': sum(1 for g in rows if g.get('status') == 'stopped'), 'total': len(rows)}

    def share(used, total):
        return {'total': total, 'used': used, 'percent': round(used / total * 100, 1) if total else 0}
    used_disk, total_disk = guest_storage_totals([s for s in manager.get_storages() if s.get('active')])
    standalone = not manager.get_cluster_status().get('clustered')
    stale = manager.stale_projects()
    return {
        'cluster': {'name': nodes[0]['node'] if standalone and nodes else manager.config.name, 'quorate': None,
                    'standalone': standalone, 'version': 0, 'cluster_type': 'incus'},
        'nodes': {'online': online, 'offline': len(nodes) - online, 'total': len(nodes)},
        'guests': {'vms': count('qemu'), 'containers': count('lxc')},
        'resources': {
            'cpu': share(round(sum((n.get('cpu') or 0) * (n.get('maxcpu') or 0) for n in nodes), 2),
                         sum(n.get('maxcpu') or 0 for n in nodes)),
            'memory': share(sum(n.get('mem') or 0 for n in nodes), sum(n.get('maxmem') or 0 for n in nodes)),
            'storage': share(used_disk, total_disk),
        },
        'cpu_basis': 'guests',
        'hardware': None,
        # what of the last refresh failed, and whether the guest counts are live: not while a
        # project of a restricted certificate goes unread either
        'refresh_errors': manager.refresh_errors(),
        'guests_unread': bool(getattr(guests, 'unavailable', False)) or bool(stale),
        'guests_unread_projects': stale,
    }


@bp.route('/api/clusters/<cluster_id>/datacenter/status', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_datacenter_status(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Dec 2026 - the counts and totals of the whole cluster (every node, every guest, all
    # of its CPU, memory and storage, the hardware rollup): no read for a caller confined to
    # some guests. The overview polls this, so the record require_auth fetched is asked.
    _cerr = require_unconfined(cluster_id, user=_request_caller())
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    # MK Oct 2026 - an ESXi connection has no datacenter status; it ran into the Proxmox
    # branch below and answered 500 on every overview poll
    if getattr(manager, 'cluster_type', 'proxmox') not in ('proxmox', 'xcpng', 'incus'):
        return jsonify({'error': 'This connection has no datacenter status', 'code': 'UNSUPPORTED'}), 400

    if manager.cluster_type == 'incus':
        return jsonify(_incus_datacenter_status(manager))

    # MK: XCP-ng clusters build status from their own cached data
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        try:
            st = manager.get_cluster_status()
            nodes = manager.get_nodes()
            vms = manager.get_vms()
            storages = manager.get_storages()
            nodes_online = sum(1 for n in nodes if n.get('status') == 'online')
            used_disk, total_disk = guest_storage_totals(storages)
            vms_running = len([v for v in vms if v.get('status') == 'running'])
            vms_stopped = len([v for v in vms if v.get('status') == 'stopped'])
            return jsonify({
                'cluster': {'name': manager.config.name, 'quorate': None, 'standalone': False, 'version': 0, 'cluster_type': 'xcpng'},
                'nodes': {'online': nodes_online, 'offline': len(nodes) - nodes_online, 'total': len(nodes)},
                'guests': {'vms': {'running': vms_running, 'stopped': vms_stopped, 'total': len(vms)}, 'containers': {'running': 0, 'stopped': 0, 'total': 0}},
                'resources': {
                    'cpu': {'total': st.get('total_cpu', 0), 'used': 0, 'percent': 0},
                    'memory': {'total': st.get('total_mem', 0), 'used': st.get('used_mem', 0), 'percent': round(st['used_mem'] / st['total_mem'] * 100, 1) if st.get('total_mem') else 0},
                    'storage': {'total': total_disk, 'used': used_disk, 'percent': round(used_disk / total_disk * 100, 1) if total_disk else 0},
                }
            })
        except Exception as e:
            return jsonify({'error': safe_error(e, 'Failed to get XCP-ng status')}), 500

    try:
        host, port = manager.host, manager.api_port

        # MK May 2026 — cluster-wide aggregates ([cluster/status] + [cluster/resources])
        # are genuinely expensive on big clusters (PVE walks every node to build the
        # response). 10s was too tight; bump to 15s and mark the host as cold on
        # timeout so subsequent calls roll over to a fallback host via the
        # connect_to_proxmox skip-cache.
        status_url = f"https://{host}:{port}/api2/json/cluster/status"
        resources_url = f"https://{host}:{port}/api2/json/cluster/resources"
        # NS Jul 2026 (SSE-perf): these two full node-walks were issued SERIALLY, so
        # the route's wall-time was the SUM of two heavy aggregations. Fire them
        # concurrently (shared pooled session) → wall-time is the MAX. run_concurrent
        # swallows per-task exceptions into None, so we detect a failed walk and keep
        # the original cold-host + reconnect failover.
        from pegaprox.utils.concurrent import run_concurrent
        sess = manager._create_session()
        status_resp, resources_resp = run_concurrent([
            lambda: sess.get(status_url, timeout=15),
            lambda: sess.get(resources_url, timeout=15),
        ], timeout=20)
        if status_resp is None or resources_resp is None:
            # a walk timed out / errored — mark the primary cold AND force an
            # immediate reconnect so manager.host pivots to a warm fallback for the
            # next request (otherwise the host pointer still points at the dead one).
            manager._mark_host_failure(host)
            try:
                manager.is_connected = False
                manager.connect_to_proxmox()
            except Exception:
                pass  # best-effort; user sees the offline state this round
            return jsonify({'error': 'Cluster temporarily unreachable', 'offline': True}), 503

        # NS Nov 2026 - a read Proxmox refused (401, 403, a 500 from pmxcfs) was taken as an
        # empty list, and the answer was a 200 with zero nodes, zero guests and standalone,
        # which every view showed as the cluster's real state. Say it was not read instead:
        # the pollers keep what they had. A status list with no node in it is no answer either.
        status_data = (status_resp.json().get('data') or []) if status_resp.status_code == 200 else None
        resources_data = (resources_resp.json().get('data') or []) if resources_resp.status_code == 200 else None
        unread = {}
        if status_data is None:
            unread['cluster/status'] = f"HTTP {status_resp.status_code}"
        else:
            listed = sum(1 for s in status_data if s.get('type') == 'node')
            if not listed:
                unread['cluster/status'] = 'no node listed'
            elif listed > 1 and not any(s.get('type') == 'cluster' for s in status_data):
                # one node without a cluster entry is a node in no cluster, several are a
                # list that lost the entry with the quorum (as rolling_runs.quorum_facts reads it)
                unread['cluster/status'] = 'several nodes but no cluster entry'
        if resources_data is None:
            unread['cluster/resources'] = f"HTTP {resources_resp.status_code}"
        if unread:
            why = ', '.join(f"{name} ({reason})" for name, reason in unread.items())
            logging.warning(f"[API] Cluster {cluster_id}: Proxmox did not answer {why} for datacenter/status")
            # what Proxmox answered for the read that failed, its 401/403 marked like upstream_failure
            # does it (#1142); still a 502, and a 200 here is a list that said too little
            codes = [resp.status_code for name, resp in (('cluster/status', status_resp),
                                                         ('cluster/resources', resources_resp)) if name in unread]
            upstream = (next((c for c in codes if c in UPSTREAM_AUTH_STATUSES), None)
                        or next((c for c in codes if c != 200), codes[0]))
            body = {'error': f"Proxmox did not answer {why}", 'unread': list(unread), 'upstream_status': upstream}
            if upstream in UPSTREAM_AUTH_STATUSES:
                body['code'] = UPSTREAM_AUTH
            return jsonify(body), 502

        # calc summary
        nodes_online = sum(1 for s in status_data if s.get('type') == 'node' and s.get('online', 0) == 1)
        nodes_offline = sum(1 for s in status_data if s.get('type') == 'node' and s.get('online', 0) == 0)
        cluster_info = next((s for s in status_data if s.get('type') == 'cluster'), None)
        is_standalone = cluster_info is None

        vms_running = sum(1 for r in resources_data if r.get('type') == 'qemu' and r.get('status') == 'running')
        vms_stopped = sum(1 for r in resources_data if r.get('type') == 'qemu' and r.get('status') == 'stopped')
        cts_running = sum(1 for r in resources_data if r.get('type') == 'lxc' and r.get('status') == 'running')
        cts_stopped = sum(1 for r in resources_data if r.get('type') == 'lxc' and r.get('status') == 'stopped')
        # NS #618-followup: explicit per-type totals count EVERY guest (running, stopped,
        # paused/suspended, templates) so the all-clusters overview denominator matches
        # the cluster-detail 'allVms.length' and can never render total < running.
        vms_total = sum(1 for r in resources_data if r.get('type') == 'qemu')
        cts_total = sum(1 for r in resources_data if r.get('type') == 'lxc')

        # Calculate total resources
        total_cpu = sum(r.get('maxcpu', 0) for r in resources_data if r.get('type') == 'node')
        used_cpu = sum(r.get('cpu', 0) * r.get('maxcpu', 0) for r in resources_data if r.get('type') == 'node')
        total_mem = sum(r.get('maxmem', 0) for r in resources_data if r.get('type') == 'node')
        used_mem = sum(r.get('mem', 0) for r in resources_data if r.get('type') == 'node')
        # MK Oct 2026 (#1159) - Proxmox lists a shared storage once per node and a PBS datastore
        # like any other, so both went into the total: the space VM and CT disks can take, a
        # shared storage once, active ones only (as the storage overview counts them)
        from pegaprox.api.clusters import _storage_overview_rows
        storage_rows = _storage_overview_rows([r for r in resources_data if r.get('type') == 'storage'])
        used_disk, total_disk = guest_storage_totals([r for r in storage_rows if r['active']])

        # NS: single-node Proxmox doesn't return a cluster entry, was showing red X for no reason (#90)
        if is_standalone:
            node_name = next((s.get('name', '') for s in status_data if s.get('type') == 'node'), manager.config.name)
            cluster_result = {
                'name': node_name,
                'quorate': None,
                'standalone': True,
                'version': 0
            }
        else:
            cluster_result = {
                'name': cluster_info.get('name', 'Unknown'),
                'quorate': cluster_info.get('quorate', 0) == 1,
                'standalone': False,
                'version': cluster_info.get('version', 0)
            }

        # #609 phase 2 — compact degraded-hardware rollup for the overview/sidebar
        # badge. Cache-only (populated by the 5-min collector); consent-gated; never
        # SSH here so the hot overview poll stays cheap. None when disabled/no data.
        hw_summary = None
        try:
            from pegaprox.api.nodes import _hw_consent_state
            if _hw_consent_state()[0]:
                _rollup = manager.get_cluster_hw_rollup()
                if _rollup.get('available'):
                    hw_summary = {
                        'health': _rollup['health'],
                        'degraded': len(_rollup.get('degraded') or []),
                        'checked': _rollup.get('checked', 0),
                    }
        except Exception:
            hw_summary = None

        return jsonify({
            'cluster': cluster_result,
            'nodes': {
                'online': nodes_online,
                'offline': nodes_offline,
                'total': nodes_online + nodes_offline
            },
            'guests': {
                'vms': {'running': vms_running, 'stopped': vms_stopped, 'total': vms_total},
                'containers': {'running': cts_running, 'stopped': cts_stopped, 'total': cts_total}
            },
            'resources': {
                'cpu': {'total': total_cpu, 'used': used_cpu, 'percent': round(used_cpu / total_cpu * 100, 1) if total_cpu > 0 else 0},
                'memory': {'total': total_mem, 'used': used_mem, 'percent': round(used_mem / total_mem * 100, 1) if total_mem > 0 else 0},
                'storage': {'total': total_disk, 'used': used_disk, 'percent': round(used_disk / total_disk * 100, 1) if total_disk > 0 else 0}
            },
            'hardware': hw_summary
        })
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        logging.warning(f"[API] Cluster {cluster_id} unreachable for datacenter/status: {e}")
        return jsonify({'error': 'Cluster temporarily unreachable', 'offline': True}), 503
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get datacenter status')}), 500


@bp.route('/api/clusters/<cluster_id>/vms', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_cluster_vms_list(cluster_id):
    """Get all VMs and containers in a cluster
    
    NS: Added Dec 2025 for VM ACL management
    Returns simple list with vmid, name, node, type
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    # NS Aug 2026 (Aikido 469089182) — this endpoint reached the cluster via check_cluster_access,
    # which for a pool-/ACL-scoped user passes on the #555/#248 fallback. It must then still filter
    # per-VM like the sibling /resources (clusters.py) does, or a pool-scoped user gets the WHOLE
    # cluster inventory (incl. unpooled + ACL-restricted VMs). Admins short-circuit True.
    # MK Dec 2026 - the answer for every guest built once (user_vm_access): asked guest by guest
    # it was four or five SQL statements each, 2-11 s of blocked hub per call at 10k guests
    from pegaprox.utils.rbac import user_vm_access as _uva
    from pegaprox.utils.auth import build_authz_user as _bau
    _authz_u = _bau(request.session.get('user', ''), request.session)
    _may_view = _uva(_authz_u, cluster_id, 'vm.view')
    def _visible(_vmid, _vtype):
        try:
            return bool(_vmid) and _may_view(int(_vmid), _vtype)
        except Exception:
            return False

    # MK: XCP-ng clusters use their own get_vms()
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        try:
            vms = manager.get_vms()
            vms = [v for v in vms if _visible(v.get('vmid'), v.get('type'))]
            vms.sort(key=lambda x: x.get('vmid', 0))
            return jsonify({'vms': vms})
        except Exception as e:
            return jsonify({'error': safe_error(e, 'Failed to list XCP-ng VMs')}), 500

    # NS: use manager method instead of raw API call - handles timeouts gracefully
    resources = manager.get_vm_resources()
    vms = []
    for r in resources:
        if r.get('type') in ['qemu', 'lxc'] and r.get('vmid'):
            if not _visible(r.get('vmid'), r.get('type')):
                continue
            vms.append({
                'vmid': r.get('vmid'),
                'name': r.get('name', ''),
                'node': r.get('node'),
                'type': r.get('type'),
                'status': r.get('status', 'unknown')
            })
    vms.sort(key=lambda x: x.get('vmid', 0))
    return jsonify({'vms': vms})


@bp.route('/api/clusters/<cluster_id>/datacenter/cluster-info', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_info(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # every node with its corosync address: not for a caller confined to some guests
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()

        # Try corosync config first (has ring0_addr for join info)
        nodes = []
        try:
            url = f"https://{host}:{port}/api2/json/cluster/config/nodes"
            r = session.get(url, timeout=5)
            if r.status_code == 200:
                nodes = r.json().get('data', [])
        except:
            pass

        # Merge with /nodes to get online status (corosync config doesn't have it)
        # Also serves as fallback for standalone nodes without corosync
        try:
            nodes_url = f"https://{host}:{port}/api2/json/nodes"
            nr = session.get(nodes_url, timeout=5)
            if nr.status_code == 200:
                api_nodes = {n.get('node', n.get('name', '')): n for n in nr.json().get('data', [])}

                if nodes:
                    # Merge online status into corosync nodes
                    for node in nodes:
                        name = node.get('name', '')
                        if name in api_nodes:
                            node['online'] = 1 if api_nodes[name].get('status') == 'online' else 0
                            node['node'] = name
                else:
                    # No corosync data - use /nodes as primary source
                    nodes = [{
                        'name': n.get('node', ''),
                        'node': n.get('node', ''),
                        'online': 1 if n.get('status') == 'online' else 0,
                    } for n in nr.json().get('data', [])]
        except:
            pass

        return jsonify(nodes)
    except:
        return jsonify([])


def _confirmed_api_fingerprint(manager, host, port, node_names):
    """The fingerprint of the certificate host:port presents, but only when the cluster's
    own API reports that certificate for one of `node_names`, else None.

    NS Oct 2026 - join-info without a pve_fp fell back to reading the certificate off an
    unverified handshake, and pvecm add then pinned whatever answered it. The API we are
    signed in to vouches for the result now, as it does for pve_fp itself (#1087)."""
    from pegaprox.core.manager import PegaProxManager
    try:
        wire = PegaProxManager.tls_fingerprint(host, port, timeout=5)
    except Exception as e:
        logging.debug(f"[Join] could not read the certificate of {host}: {e}")
        return None
    names = [n for n in node_names if n]
    session = manager._create_session()
    if not names:
        try:
            r = session.get(f"https://{host}:{port}/api2/json/nodes", timeout=5)
            names = [n.get('node') for n in r.json().get('data', [])] if r.status_code == 200 else []
        except Exception:
            names = []
    for name in names:
        try:
            r = session.get(f"https://{host}:{port}/api2/json/nodes/{url_quote(str(name), safe='')}"
                            f"/certificates/info", timeout=5)
            if r.status_code != 200:
                continue
            if any(str(c.get('fingerprint') or '').upper() == wire for c in r.json().get('data') or []
                   if c.get('filename') in ('pve-ssl.pem', 'pveproxy-ssl.pem')):
                return wire
        except Exception:
            continue
    logging.warning(f"[Join] the certificate {host} presents is not one the cluster reports, "
                    f"not using it as the join fingerprint")
    return None


@bp.route('/api/clusters/<cluster_id>/datacenter/join-info', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_join_info(cluster_id):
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
        
        # try to get join info
        url = f"https://{host}:{port}/api2/json/cluster/config/join"
        r = manager._create_session().get(url, timeout=5)
        
        if r.status_code == 200:
            data = r.json().get('data', {})
            if 'preferred_node' not in data:
                data['preferred_node'] = host
            # LW: Feb 2026 - Proxmox returns fingerprint as 'pve_fp' per node,
            # but frontend expects top-level 'fingerprint'. Extract it.
            if not data.get('fingerprint'):
                for node_entry in data.get('nodelist', []):
                    if isinstance(node_entry, dict) and node_entry.get('pve_fp'):
                        data['fingerprint'] = node_entry['pve_fp']
                        break
            # Still no fingerprint? Get from SSL cert.
            # MK Sep 2026 (#956) - on the cluster's own API port. This read the cert from a
            # literal 8006 two lines after unpacking manager.api_port for the request above,
            # so a cluster reached on any other port silently produced no fingerprint and the
            # join command could not be built.
            if not data.get('fingerprint'):
                _fp = _confirmed_api_fingerprint(
                    manager, host, port,
                    [n.get('name') for n in data.get('nodelist', []) if isinstance(n, dict)])
                if _fp:
                    data['fingerprint'] = _fp
            return jsonify(data)
        
        # fallback
        result = {
            'cluster_name': None,
            'fingerprint': None,
            'preferred_node': host,
            'nodelist': []
        }
        
        status_url = f"https://{host}:{port}/api2/json/cluster/status"
        status_resp = manager._create_session().get(status_url, timeout=5)
        
        if status_resp.status_code == 200:
            status_data = status_resp.json().get('data', [])
            cluster_info = next((s for s in status_data if s.get('type') == 'cluster'), {})
            nodes = [s for s in status_data if s.get('type') == 'node']
            
            result['cluster_name'] = cluster_info.get('name', 'Unknown')
            result['nodelist'] = [{'name': n.get('name'), 'ip': n.get('ip'), 'online': n.get('online', 0)} for n in nodes]
        
        # get nodes config
        nodes_url = f"https://{host}:{port}/api2/json/cluster/config/nodes"
        nodes_resp = manager._create_session().get(nodes_url, timeout=5)
        
        if nodes_resp.status_code == 200:
            nodes_data = nodes_resp.json().get('data', [])
            for node in nodes_data:
                # Update nodelist with ring0_addr
                for n in result['nodelist']:
                    if n['name'] == node.get('name'):
                        n['ring0_addr'] = node.get('ring0_addr')
                        n['pve_addr'] = node.get('pve_addr')
        
        # Try to get fingerprint via SSL certificate, one the cluster itself reports
        result['fingerprint'] = (_confirmed_api_fingerprint(manager, host, port,
                                                            [n.get('name') for n in result['nodelist']])
                                 or f'Run "pvecm status" on {host} to get fingerprint')

        return jsonify(result)

    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        logging.warning(f"[API] Cluster {cluster_id} unreachable for join-info: {e}")
        return jsonify({'error': 'Cluster temporarily unreachable', 'offline': True}), 503
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get cluster info')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/options', methods=['GET'])
@require_auth(perms=["cluster.view"])
def get_datacenter_options(cluster_id):
    """Get datacenter options"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # a caller confined to some guests gets the MAC prefix alone, which the NIC dialog of
    # their guest makes addresses with; the rest is the configuration of the whole cluster
    confined = caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/options"
        response = manager._create_session().get(url, timeout=5)
        
        if response.status_code == 200:
            data = response.json().get('data', {})
            if confined:
                data = {'mac_prefix': data['mac_prefix']} if isinstance(data, dict) and data.get('mac_prefix') else {}
            return jsonify(data)
        return jsonify({})
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get datacenter options')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/options', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def set_datacenter_options(cluster_id):
    """Update datacenter options"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    # LW Feb 2026 - allowlist of valid datacenter options to prevent mass assignment
    ALLOWED_DC_OPTIONS = {
        'keyboard', 'language', 'console', 'email_from', 'max_workers',
        'migration', 'migration_unsecure', 'ha', 'fencing', 'mac_prefix',
        'bwlimit', 'u2f', 'webauthn', 'description', 'tag-style',
        'notify', 'registered-tags', 'user-tag-access', 'crs',
    }
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/options"
        raw_data = request.json or {}
        data = {k: v for k, v in raw_data.items() if k in ALLOWED_DC_OPTIONS}

        # MK May 2026 — version-gate the crs sub-keys. Live-probed PVE 9.2.2:
        #   scheduling=basic  → 400 "property is not defined in schema"
        #   ha-rebalance-on-start=1 → 200 OK
        #   ha-auto-rebalance=1     → 200 OK
        #   ha-auto-rebalance-{threshold,method,margin,hold-duration} → 200 OK
        # Any one rejected sub-key tanks the whole crs PUT — so a UI that
        # picks "Basic" in the Scheduling Mode dropdown blocked every other
        # CRS field too. Strip `scheduling=` on 9.2+ so admins can still
        # save the auto-rebalance settings.
        # (Pre-9.2 keeps scheduling — it's still in the schema there.)
        if 'crs' in data and isinstance(data['crs'], str) and data['crs']:
            pve_ver = manager.get_pve_version_tuple()
            if pve_ver is not None and pve_ver >= (9, 2):
                kept = []
                dropped = []
                for part in data['crs'].split(','):
                    key = part.split('=', 1)[0].strip()
                    if key == 'scheduling':
                        dropped.append(part)
                        continue
                    kept.append(part)
                if dropped:
                    data['crs'] = ','.join(kept)
                    if not data['crs']:
                        data.pop('crs', None)
                    try:
                        log_audit(request.session.get('user', 'system'),
                                  'datacenter.crs.stripped',
                                  f"PVE {pve_ver[0]}.{pve_ver[1]} — dropped {dropped}",
                                  cluster=manager.config.name)
                    except Exception:
                        pass

        # MK May 2026 — /cluster/options PUT can legitimately take 15-25s on
        # busy clusters (PVE writes datacenter.cfg, ipcc-syncs to all nodes,
        # restarts pveproxy on each). The old 10s was tight enough to fail
        # consistently on the ESXi-Test-Env lab; bump to 30s. If it still
        # times out the host is genuinely wedged — mark it cold so the next
        # request goes via fallback instead of waiting 30s again.
        try:
            response = manager._create_session().put(url, data=data, timeout=30)
        except requests.exceptions.Timeout:
            # PVE may still have written it (see the 504 below), so it goes into the log as sent
            log_audit(request.session.get('user', 'system'), 'datacenter.options_changed',
                      f"Datacenter options sent ({', '.join(sorted(data)) or 'none'}), "
                      "Proxmox did not answer in time",
                      cluster=manager.config.name)
            manager._mark_host_failure(host)
            try:
                manager.is_connected = False
                manager.connect_to_proxmox()
            except Exception:
                pass
            raise

        if response.status_code == 200:
            # the keys only: an option value can be a mail address or a notification target
            log_audit(request.session.get('user', 'system'), 'datacenter.options_changed',
                      f"Datacenter options updated: {', '.join(sorted(data)) or 'none'}",
                      cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Options updated'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except requests.exceptions.Timeout:
        # Map to 504 so the frontend knows it's a slow-PVE thing, not a code bug.
        # Settings *may* have applied — pveproxy on busy clusters sometimes
        # commits the write but doesn't reply in time. Operator should re-load.
        return jsonify({
            'error': 'PVE took too long to apply datacenter options. The change may still have been written — reload the page to verify.',
            'timeout': True,
        }), 504
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to set datacenter options')}), 500


# Storage API
@bp.route('/api/clusters/<cluster_id>/datacenter/storage', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_storage_list(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Nov 2026 - every storage of the cluster with its servers, exports and users: not
    # for a caller confined to their own guests
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    # XCP-ng storage list
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        return jsonify(manager.get_storages())
    if is_incus(manager):
        # MK Dec 2026 (#542) - the storage pools, one row per member for a local one; an
        # unread list is an error here, not the [] of get_storages
        got, bad = _incus_read(manager, 'get_cluster_storages', (), 'the storage pools of this cluster')
        return bad or jsonify(got)

    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/storage"
        r = manager._create_session().get(url, timeout=5)

        if r.status_code == 200:
            return jsonify(r.json().get('data', []))
        return jsonify([])
    except:
        return jsonify([])


# NS Jul 2026 (SSE-perf): short per-cluster cache for the datastores aggregate.
# get_datastores fans out /nodes/<node>/storage per ONLINE node (O(nodes), 8-wide,
# ~13 serial waves at 100 nodes) with no cache, and since 0548dc3/32486a6 it rides
# BOTH the 15s selected-cluster poll AND a 30s per-expanded-sidebar-cluster loop —
# so the heavy fan-out fired several times a minute per cluster. Storage totals move
# on grow/add, not per-15s, so a small snapshot collapses the overlapping pollers
# (and multiple browser tabs) onto one fan-out per window. Keyed per cluster; the
# payload is cluster-global, so the route refuses a confined caller before it is read.
_datastores_cache = {}
_DATASTORES_TTL = 12.0


@bp.route('/api/clusters/<cluster_id>/datastores', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_datastores(cluster_id):
    """Get all datastores with usage info"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # MK Nov 2026 - every storage of every node, shared by all callers through the cache below.
    # Polled from every open tab: asked of the caller require_auth fetched, no users table
    _cerr = require_unconfined(cluster_id, user=_request_caller())
    if _cerr:
        return _cerr

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    # XCP-ng: return SR list as datastores
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        storages = manager.get_storages()
        return jsonify({'shared': storages, 'local': {}})
    if is_incus(manager):
        # {'shared': [...], 'local': {member: [...]}} of the pools, as below
        got, bad = _incus_read(manager, 'get_datastores', (), 'the datastores of this cluster')
        return bad or jsonify(got)

    _dc = _datastores_cache.get(cluster_id)
    if _dc and (time.time() - _dc[0]) < _DATASTORES_TTL:
        return jsonify(_dc[1])

    try:
        host, port = manager.host, manager.api_port
        sess = manager._create_session()

        # get storage configs
        storage_url = f"https://{host}:{port}/api2/json/storage"
        storage_resp = sess.get(storage_url, timeout=5)
        storage_configs = {}
        if storage_resp.status_code == 200:
            for s in storage_resp.json().get('data', []):
                storage_configs[s['storage']] = s

        # NS May 2026 — fetch nodes via /cluster/resources to get the *online* flag.
        # /api2/json/nodes alone doesn't tell us which are reachable; if we then
        # try to fetch /storage from a dead node we waste 10s per offline node.
        nodes = []          # [(name, status), ...]
        try:
            cr_resp = sess.get(f"https://{host}:{port}/api2/json/cluster/resources",
                               params={'type': 'node'}, timeout=5)
            if cr_resp.status_code == 200:
                for n in cr_resp.json().get('data', []):
                    nm = n.get('node')
                    if nm:
                        nodes.append((nm, n.get('status', 'unknown')))
        except Exception:
            pass
        if not nodes:
            # fallback to /nodes (no online flag, still iterate but trust try/except)
            nodes_resp = sess.get(f"https://{host}:{port}/api2/json/nodes", timeout=5)
            if nodes_resp.status_code == 200:
                nodes = [(n['node'], n.get('status', 'unknown')) for n in nodes_resp.json().get('data', [])]

        online_nodes = [n for n, st in nodes if st == 'online']
        offline_nodes = [n for n, st in nodes if st != 'online']
        all_node_names = [n for n, _ in nodes]

        shared_storages = {}
        local_storages = {}

        # NS May 2026 — fetch all online nodes' storage in parallel; gevent
        # patches threading so this is cheap. Each call has its own short
        # timeout so a slow node doesn't drag the whole response.
        from concurrent.futures import ThreadPoolExecutor, as_completed
        def _probe_node(node):
            try:
                u = f"https://{host}:{port}/api2/json/nodes/{node}/storage"
                r = sess.get(u, timeout=8)
                if r.status_code == 200:
                    return node, r.json().get('data', []), None
                return node, [], f'HTTP {r.status_code}'
            except Exception as e:
                return node, [], str(e)

        results = []
        if online_nodes:
            with ThreadPoolExecutor(max_workers=min(8, len(online_nodes))) as ex:
                futures = [ex.submit(_probe_node, n) for n in online_nodes]
                for fut in as_completed(futures, timeout=15):
                    try:
                        results.append(fut.result())
                    except Exception as e:
                        logging.debug(f"[datastores] future error: {e}")

        for node, storages, err in results:
            if err:
                logging.debug(f"[datastores] node {node} unreachable: {err}")
                continue
            for storage in storages:
                storage_name = storage.get('storage')
                config = storage_configs.get(storage_name, {})
                is_shared = config.get('shared', 0) == 1
                is_active_here = storage.get('active', 1) == 1 and storage.get('enabled', 1) == 1

                storage_info = {
                    'storage': storage_name,
                    'type': storage.get('type', config.get('type', 'unknown')),
                    'content': storage.get('content', config.get('content', '')),
                    'total': storage.get('total', 0),
                    'used': storage.get('used', 0),
                    'avail': storage.get('avail', 0),
                    'used_fraction': storage.get('used_fraction', 0),
                    'active': storage.get('active', 1),
                    'enabled': storage.get('enabled', 1),
                    'shared': is_shared,
                    'path': config.get('path', ''),
                    'nodes': config.get('nodes', ''),
                }

                # NS Aug 2026 (#708) — honor the storage's node restriction (config `nodes`). A
                # storage enabled only on OTHER nodes must not be shown for this node: PVE still lists
                # it per-node with active=0, which the UI then renders as "unreachable". The offline
                # fallback below already applies this filter; the online path didn't.
                _node_filter = config.get('nodes', '')
                if _node_filter and node not in [x.strip() for x in _node_filter.split(',') if x.strip()]:
                    continue

                if is_shared:
                    if storage_name not in shared_storages:
                        shared_storages[storage_name] = dict(storage_info)
                        shared_storages[storage_name]['active_on'] = []
                        shared_storages[storage_name]['inactive_on'] = []
                    entry = shared_storages[storage_name]
                    (entry['active_on'] if is_active_here else entry['inactive_on']).append(node)
                    # NS May 2026 — always prefer the largest-known total (any reachable
                    # node should report the same number for shared, but rounding +
                    # transient zero values can flap).
                    if is_active_here and storage.get('total', 0) > entry.get('total', 0):
                        entry.update({
                            'total': storage.get('total', 0),
                            'used': storage.get('used', 0),
                            'avail': storage.get('avail', 0),
                            'used_fraction': storage.get('used_fraction', 0),
                        })
                    if is_active_here:
                        entry['active'] = 1
                        entry['enabled'] = 1
                else:
                    if node not in local_storages:
                        local_storages[node] = []
                    local_storages[node].append(storage_info)

        # NS May 2026 — for offline nodes: surface their last-known storages from the
        # cluster's storage config so the UI can render "this node has these storages,
        # node is currently offline" instead of an empty space. We can't get current
        # used/avail without contacting the node, so we mark them as `node_offline`.
        for off_node in offline_nodes:
            local_storages.setdefault(off_node, [])
            for sname, cfg in storage_configs.items():
                if cfg.get('shared', 0) == 1:
                    continue
                node_filter = cfg.get('nodes', '')
                # apply if node_filter is empty (= all nodes) or contains this node
                if node_filter and off_node not in node_filter.split(','):
                    continue
                local_storages[off_node].append({
                    'storage': sname, 'type': cfg.get('type', 'unknown'),
                    'content': cfg.get('content', ''), 'total': 0, 'used': 0, 'avail': 0,
                    'used_fraction': 0, 'active': 0, 'enabled': cfg.get('disable', 0) != 1,
                    'shared': False, 'path': cfg.get('path', ''), 'nodes': node_filter,
                    'node_offline': True,
                })

        # also include shared storages from config that didn't appear (no online node mounted them)
        for sname, cfg in storage_configs.items():
            if sname not in shared_storages and cfg.get('shared', 0) == 1:
                shared_storages[sname] = {
                    'storage': sname, 'type': cfg.get('type', 'unknown'),
                    'content': cfg.get('content', ''), 'total': 0, 'used': 0, 'avail': 0,
                    'used_fraction': 0, 'active': 0, 'enabled': cfg.get('disable', 0) != 1,
                    'shared': True, 'path': cfg.get('path', ''), 'nodes': cfg.get('nodes', ''),
                    'active_on': [], 'inactive_on': list(all_node_names),
                }

        payload = {
            'shared': list(shared_storages.values()),
            'local': local_storages,
            'nodes': all_node_names,
            'offline_nodes': offline_nodes,
        }
        _datastores_cache[cluster_id] = (time.time(), payload)
        return jsonify(payload)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        logging.warning(f"[API] Cluster {cluster_id} unreachable for datastores: {e}")
        return jsonify({'error': 'Cluster temporarily unreachable', 'offline': True}), 503
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get storage list')}), 500


def _fmt_size_human(size):
    size = size or 0
    if size >= 1024**4:
        return f"{size / 1024**4:.2f} TB"
    if size >= 1024**3:
        return f"{size / 1024**3:.2f} GB"
    if size >= 1024**2:
        return f"{size / 1024**2:.2f} MB"
    if size >= 1024:
        return f"{size / 1024:.2f} KB"
    return f"{int(size)} B"


def _pve_size_to_bytes(s):
    # '32G' / '500M' / '1.5T' -> bytes; a bare number is already bytes
    if not s:
        return 0
    s = str(s).strip().upper()
    mult = {'K': 1024, 'M': 1024**2, 'G': 1024**3, 'T': 1024**4, 'P': 1024**5}
    if s and s[-1] in mult:
        try:
            return int(float(s[:-1]) * mult[s[-1]])
        except ValueError:
            return 0
    try:
        return int(float(s))
    except ValueError:
        return 0


# NS Jul 2026 — shared SAN/LVM (and the StarWind starlvm plugin) only report a
# volume's real size on the node whose host currently has the LV active. Browse
# the datastore "from" any other node and the disk shows up but reads 0 bytes
# (Nico hit this on a multi-node shared LVM). The true size still lives
# cluster-wide in the owning guest's config as size=NNG, so backfill the zeros
# from there. No-op on file/thick-LVM storages that already hand us a size.
def _backfill_zero_datastore_sizes(manager, host, port, content):
    zero = [it for it in content if not (it.get('size') or 0) and it.get('vmid')]
    if not zero:
        return
    rr = manager._create_session().get(
        f"https://{host}:{port}/api2/json/cluster/resources?type=vm", timeout=8)
    if rr.status_code != 200:
        return
    vm_loc = {}
    for r in rr.json().get('data', []):
        vm_loc[r.get('vmid')] = (r.get('node'), 'lxc' if r.get('type') == 'lxc' else 'qemu')

    # distinct guests we still need a config from — capped so a 10k-VM estate
    # can't turn one datastore click into thousands of config calls
    want, seen = [], set()
    for it in zero:
        vid = it.get('vmid')
        if vid in vm_loc and vid not in seen:
            seen.add(vid)
            want.append(vid)
    CAP = 250
    if len(want) > CAP:
        logging.info(f"[datastore] size-backfill capped at {CAP}/{len(want)} guests — "
                     f"some remote disks will still read 0")
        want = want[:CAP]

    def _fetch(vid):
        node, vtype = vm_loc[vid]
        try:
            cr = manager._create_session().get(
                f"https://{host}:{port}/api2/json/nodes/{node}/{vtype}/{vid}/config", timeout=6)
            if cr.status_code == 200:
                return vid, cr.json().get('data', {})
        except Exception:
            pass
        return vid, None

    from pegaprox.utils.concurrent import run_concurrent
    got = run_concurrent([lambda v=v: _fetch(v) for v in want], timeout=25)

    # volume-basename -> bytes, harvested from every disk line across those configs
    size_by_vol = {}
    for pair in got:
        if not pair or not pair[1]:
            continue
        for key, val in pair[1].items():
            if not isinstance(val, str) or ':' not in val or 'size=' not in val:
                continue
            base = val.split(',', 1)[0].split(':', 1)[1].split('/')[-1]  # vm-100-disk-0
            m = re.search(r'size=([0-9.]+[KMGTP]?)', val)
            if m and base:
                size_by_vol[base] = _pve_size_to_bytes(m.group(1))

    for it in zero:
        volid = it.get('volid') or ''
        base = (volid.split(':', 1)[1] if ':' in volid else volid).split('/')[-1]
        b = size_by_vol.get(base)
        if b:
            it['size'] = b
            it['size_from_config'] = True  # LW: UI could badge this later if we want


def _bad_node_or_storage(node, storage):
    """A 400 when the node a datastore route was given or its storage is no name, else None.
    Both go into the API path as they come, and a '/', '?' or '#' in one would move the call
    to another endpoint. No node given is fine, the route picks one. MK Nov 2026"""
    from pegaprox.utils.sanitization import validate_hostname, validate_storage_name
    if node and not (isinstance(node, str) and validate_hostname(node)):
        return jsonify({'error': 'Invalid node name'}), 400
    if not validate_storage_name(storage):
        return jsonify({'error': 'Invalid storage name'}), 400
    return None


def _incus_caller_projects(cluster_id, manager):
    """None for a caller who sees every guest of an Incus cluster, else the projects whose
    ISOs and images they are shown: those of the guests they may see, and default. Confined
    when the scope cannot be told. Raises when the guest list was not read.
    MK Dec 2026 - an ISO or image volume is a project's, which a guest of another project
    neither uses nor should see the name of. default stays in: a project without
    features.storage.volumes (the usual tenant project) takes its custom volumes from there"""
    _user = build_authz_user(request.session.get('user', ''), request.session)
    try:
        scoped = caller_is_scoped(_user, cluster_id)
    except Exception as e:
        logging.warning(f"[datastore] scope on {_sl(cluster_id)} unknown, listed as confined: {e}")
        scoped = True
    if not scoped:
        return None
    rows = manager.get_vm_resources()
    if getattr(rows, 'unavailable', False):
        raise RuntimeError(f'the guest list of {cluster_id} did not answer')
    # MK Dec 2026 - phase 3b: and the projects they make guests in (a project is a pool), whose
    # ISOs and images a new guest takes: a grant there carrying vm.create or pool.admin, for an
    # account with vm.create (incus_policy.create_grants, the projects of the create). A grant
    # without either names no project here; one that cannot be read adds none
    from pegaprox.core.incus_policy import create_grants
    from pegaprox.utils.rbac import has_permission
    _granted = create_grants(_user, cluster_id) if has_permission(_user, 'vm.create') else frozenset()
    return {'default'} | _granted | {r.get('project') or 'default'
                                     for r in scope_vm_rows(cluster_id, [r for r in rows or () if isinstance(r, dict)])}


@bp.route('/api/clusters/<cluster_id>/datastores/<storage_name>/content', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_datastore_content(cluster_id, storage_name):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    node = request.args.get('node')
    _bad = _bad_node_or_storage(node, storage_name)
    if _bad:
        return _bad

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    # MK Nov 2026 - ISOs, snippets and templates have no vmid to scope them by: a confined
    # caller lists the storage of a node their guests run on, and is given the first of those
    # when it names none
    if node:
        _nerr = require_guest_node(cluster_id, node)
        if _nerr:
            return _nerr
    else:
        try:
            _mine = caller_guest_nodes(cluster_id)
        except Exception as e:
            logging.error(f"[datastore] cannot read the caller's guests on {cluster_id}: {e}")
            return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
        if _mine is not None:
            if not _mine:
                return jsonify({'error': 'Access denied: none of your guests run on this cluster'}), 403
            node = sorted(_mine)[0]
    if is_incus(manager):
        # the volumes of a pool; rows of a guest's own volume carry its vmid and are scoped
        got, bad = _incus_read(manager, 'get_datastore_content', (storage_name, node or None),
                               f'the content of storage {storage_name}')
        if bad:
            return bad
        rows = [r for r in got if isinstance(r, dict)]
        _ok = {r.get('vmid') for r in scope_vm_rows(cluster_id, [r for r in rows if r.get('vmid') is not None])}
        # MK Dec 2026 - a row of no guest is another tenant's custom volume as well (no owner
        # tag, a guest this cache lacks): a confined caller gets the ISOs and images of the
        # projects its guests are in, which those guests may use, and nothing else of nobody's
        try:
            _projects = _incus_caller_projects(cluster_id, manager)
        except Exception as e:
            logging.error(f"[datastore] cannot read the caller's guests on {_sl(cluster_id)}: {e}")
            return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
        resp = jsonify([r for r in rows if (r.get('vmid') in _ok if r.get('vmid') is not None
                                            else _projects is None or (r.get('content') in ('iso', 'vztmpl')
                                                                       and (r.get('project') or 'default')
                                                                       in _projects))])
        if getattr(got, 'cut', None):
            # the pool has more volumes than one answer lists (incus_storage.MAX_VOLUMES)
            resp.headers['X-PegaProx-Cut'] = str(got.cut)
        return resp
    try:
        host, port = manager.host, manager.api_port

        # If no node specified, find first node that has this storage
        if not node:
            nodes_url = f"https://{host}:{port}/api2/json/nodes"
            nodes_response = manager._create_session().get(nodes_url, timeout=5)
            if nodes_response.status_code == 200:
                for n in nodes_response.json().get('data', []):
                    node = n['node']
                    break
            else:
                return pve_read_failed(nodes_response.status_code, nodes_response.text,
                                       'the nodes of this cluster')
        
        if not node:
            return jsonify({'error': 'No node available'}), 400
        
        # Get storage content
        content_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage_name}/content"
        response = manager._create_session().get(content_url, timeout=5)
        
        if response.status_code == 200:
            content = response.json().get('data', [])
            for item in content:
                item['storage'] = storage_name
                item['node'] = node
                item['in_use'] = bool(item.get('vmid'))

            # backfill sizes PVE reported as 0 for disks whose LV is active on
            # another node (shared SAN/LVM, starlvm) — see helper above
            try:
                _backfill_zero_datastore_sizes(manager, host, port, content)
            except Exception as e:
                logging.debug(f"[datastore] size backfill skipped: {e}")

            for item in content:
                item['size_human'] = _fmt_size_human(item.get('size') or 0)

            # sec (private disclosure Sep 2026 — audit): twin of the node-storage content route.
            # images/rootdir/backup rows carry a vmid + volid (vm-<id>-disk, vzdump-<type>-<id>-...),
            # so an unscoped listing handed every VM's disks and backup archives to any pool-/ACL-
            # scoped storage.view holder — and left the sibling's fix trivially bypassable by URL.
            # Scope vmid-carrying rows; ISO/vztmpl rows have no vmid (shared content) and stay.
            _ok_vmids = {r.get('vmid') for r in scope_vm_rows(cluster_id, [r for r in content
                         if isinstance(r, dict) and r.get('vmid') is not None])}
            content = [r for r in content if not (isinstance(r, dict) and r.get('vmid') is not None)
                       or r.get('vmid') in _ok_vmids]
            # MK Jan 2027 - and of the backups left, those of the guest on the number today
            from pegaprox.api.helpers import backups_of_guests_now, without_foreign_guests
            content = backups_of_guests_now(cluster_id, build_authz_user(
                request.session.get('user', ''), request.session), content)
            # an ESXi storage lists the VMs of its host, rows with no vmid to scope them by
            return jsonify(without_foreign_guests(cluster_id, content))
        # MK Nov 2026 - a read PVE refused answered 200 [] and the storage showed as empty
        return pve_read_failed(response.status_code, response.text,
                               f'the content of storage {storage_name} on node {node}',
                               node=node, storage=storage_name)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        logging.warning(f"[API] Cluster {cluster_id} unreachable for storage content: {e}")
        # MK Nov 2026 - with the code and what was not read, like the refused read above
        if not node:
            return pve_unreachable('the nodes of this cluster', storage=storage_name)
        return pve_unreachable(f'the content of storage {storage_name} on node {node}',
                               node=node, storage=storage_name)
    except Exception as e:
        logging.error(f"Error getting datastore content: {e}")
        return jsonify({'error': safe_error(e, 'Failed to get datastore content')}), 500


def _in_use_response(message, vmid, vm_type, scoped, user, cluster_id):
    """The 'volume is in use' branch names the guest holding it. That scan walks every VM config
    on the cluster, so for a confined caller it can name a guest they cannot see — turning a
    referential-integrity message into a guest-enumeration oracle for shared content (ISOs carry
    no vmid of their own, so the gate above cannot cover them). Keep the identity for callers who
    may see that guest; give everyone else the bare fact that something still references it."""
    from pegaprox.utils.rbac import user_can_access_vm as _ucav
    if scoped:
        try:
            _visible = _ucav(user, cluster_id, int(vmid), 'vm.view')
        except (TypeError, ValueError):
            _visible = False
        if not _visible:
            return jsonify({'error': 'Volume is still in use', 'in_use': True}), 400
    return jsonify({'error': message, 'in_use': True, 'vmid': vmid, 'type': vm_type}), 400


@bp.route('/api/clusters/<cluster_id>/datastores/<storage_name>/content/<path:volid>', methods=['DELETE'])
@require_auth(perms=['storage.delete'])
def delete_datastore_content(cluster_id, storage_name, volid):
    """Delete content from a datastore (ISO, backup, etc.)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _bad = _bad_node_or_storage(request.args.get('node'), storage_name)
    if _bad:
        return _bad
    # sec (audit): this permanently destroys a volume, and the only thing between a scoped caller
    # and another tenant's data was an "is it referenced in a live VM config" scan — which is a
    # referential-integrity check, not authorization, and which backup archives never trip. Its own
    # LIST sibling was scoped this round, so leaving the DELETE open made that fix bypassable by URL.
    # Mirrors the source-vmid guard delete_vm_backup already has.
    #
    # Two deliberate narrowings, both to avoid over-gating:
    #   - only for a CONFINED caller. storage_admin holds storage.delete but neither vm.backup nor
    #     vm.config, so an unconfined storage admin would otherwise be 403'd on every vmid-carrying
    #     volid — the exact job that role exists for.
    #   - vm.view, and vm_type left None. An LXC rootfs on Ceph/LVM-thin is still named
    #     vm-<vmid>-disk-N, so guessing 'qemu' makes the pool-membership lookup miss and denies a
    #     pool user their own container's volume; None makes rbac try both types.
    # A volid with no vmid (iso, vztmpl, snippets, import) is shared content — left alone, since
    # scoped tenant admins do routine ISO housekeeping.
    _dc_scoped = False
    _dc_user = build_authz_user(request.session.get('user', ''), request.session)
    if caller_is_scoped(_dc_user, cluster_id):
        _dc_scoped = True
        # A disk name only belongs to a guest when it sits at the root of the storage
        # (local-lvm:vm-100-disk-0) or under that guest's own numeric directory
        # (local:100/vm-100-disk-0.qcow2). Under any other directory it is just a filename that
        # happens to look like one — local:snippets/vm-100-cloudinit.yml is a user snippet, not
        # guest 100's disk, and attributing it would deny a scoped caller their own file.
        # NS Oct 2026 - PVE takes the owner from the number alone: vm-100-anything at the root,
        # anything under 100/, and a linked clone 99/base-99-disk-0.qcow2/100/<name> belong to
        # guest 100, whatever the rest of the name says (#1066). On ZFS, LVM-thin and RBD a
        # linked clone is base-99-disk-0/vm-100-disk-1, the guest named last
        # MK Jan 2027 - the whole name decides. A backup is one only in the shape PVE hands out
        # (backup_volid_guest), the rest goes by the disk rules above (core.manager._volume_owner).
        # A search for vzdump-lxc-<id>- or /ct/<id>/ anywhere in it read
        # 1/vzdump-lxc-100-.raw/200/vm-200-disk-0.raw as guest 100's, and PVE deletes guest 200's disk
        from pegaprox.api.helpers import backup_volid_guest
        from pegaprox.core.manager import _volume_owner as _disk_owner
        _full = volid if ':' in str(volid) else f'{storage_name}:{volid}'
        _bk = backup_volid_guest(_full)
        _src = _bk[0] if _bk else _disk_owner(_full)
        if _src is not None and not user_can_access_vm(_dc_user, cluster_id, _src, 'vm.view'):
            return jsonify({'error': 'Access denied to this volume'}), 403
        # a backup of the number has to be of the guest holding it today (MK Jan 2027)
        from pegaprox.api.helpers import backup_of_earlier_guest
        if _bk and backup_of_earlier_guest(cluster_id, _dc_user, _full):
            return jsonify({'error': 'Access denied to this volume'}), 403
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    if is_incus(manager):
        # MK Dec 2026 (#542) - a custom volume of a pool; one a guest uses Incus refuses itself,
        # and the manager answers a foreign one as a missing one
        _vnode = request.args.get('node') or None
        return _incus_write(cluster_id, manager, _dc_user, 'delete_datastore_content', (storage_name, volid, _vnode),
                            what=f'delete of {_sl(volid)[:120]} on {_sl(storage_name)}',
                            audit=('storage.content_deleted', f"Deleted {_sl(volid)[:200]} from storage "
                                                              f"{_sl(storage_name)}" + (f" on {_sl(_vnode)}" if _vnode else '')))
    
    try:
        host, port = manager.host, manager.api_port
        node = request.args.get('node')
        
        if not node:
            # Find a node that has this storage
            nodes_url = f"https://{host}:{port}/api2/json/nodes"
            nodes_response = manager._create_session().get(nodes_url, timeout=5)
            if nodes_response.status_code == 200:
                for n in nodes_response.json().get('data', []):
                    node = n['node']
                    break
        
        if not node:
            return jsonify({'error': 'No node available'}), 400
        
        # check volume is in use by any VM or Container
        resources_url = f"https://{host}:{port}/api2/json/cluster/resources?type=vm"
        resources_response = manager._create_session().get(resources_url, timeout=5)
        
        if resources_response.status_code == 200:
            for vm in resources_response.json().get('data', []):
                vm_node = vm.get('node')
                vmid = vm.get('vmid')
                vm_type = 'qemu' if vm.get('type') == 'qemu' else 'lxc'
                
                # Get VM/CT config to check disks and mounted ISOs
                config_url = f"https://{host}:{port}/api2/json/nodes/{vm_node}/{vm_type}/{vmid}/config"
                config_response = manager._create_session().get(config_url, timeout=5)
                if config_response.status_code == 200:
                    config = config_response.json().get('data', {})
                    
                    # Check all config entries for volume reference
                    for key, value in config.items():
                        if not isinstance(value, str):
                            continue
                        
                        # Check for disk images
                        if volid in value:
                            resource_name = 'VM' if vm_type == 'qemu' else 'Container'
                            return _in_use_response(f'Volume is in use by {resource_name} {vmid} ({key})', vmid, vm_type, _dc_scoped, _dc_user,
                                                        cluster_id)
                        
                        # Check for mounted ISOs (ide*, sata*, scsi* with media=cdrom)
                        if volid.endswith('.iso'):
                            # check this ISO is mounted
                            iso_name = volid.split('/')[-1] if '/' in volid else volid
                            if iso_name in value or volid in value:
                                return _in_use_response(f'ISO is mounted in VM {vmid} ({key})', vmid, 'qemu', _dc_scoped, _dc_user,
                                                            cluster_id)
                    
                    # For containers, also check mount points
                    if vm_type == 'lxc':
                        for key, value in config.items():
                            if key.startswith('mp') and isinstance(value, str) and volid in value:
                                return _in_use_response(f'Volume is mounted in Container {vmid} ({key})', vmid, 'lxc', _dc_scoped, _dc_user,
                                                            cluster_id)
        
        # Delete the volume
        # MK Nov 2026 - the whole volid as one segment, a '?' or '#' in it is no part of the path
        encoded_volid = url_quote(volid, safe='')
        delete_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage_name}/content/{encoded_volid}"
        response = manager._create_session().delete(delete_url, timeout=10)
        
        if response.status_code == 200:
            user = request.session.get('user', 'unknown')
            log_audit(user, 'storage.content_deleted', f"Deleted {volid} from {storage_name}", cluster=manager.config.name)
            return jsonify({'success': True, 'message': f'Deleted {volid}'})
        else:
            error_msg = response.json().get('errors', response.text) if response.text else 'Delete failed'
            return upstream_failure(response.status_code, error_msg)
            
    except Exception as e:
        logging.error(f"Error deleting content: {e}")
        return jsonify({'error': safe_error(e, 'Failed to delete datastore content')}), 500


def _uploader_still_may(cluster_id):
    """None while the caller of an upload may still write to this cluster, else the refusal.

    MK Jan 2027 - the checks of the upload route are asked when the headers come, so that
    nobody without the right spools a body of up to 100 GB, and the body comes when the
    client sends it. An upload parked with its body held back went to the node after its
    account had been disabled, lowered, confined or moved to another tenant and its sessions
    ended. So with the body spooled (request.files, as the form below reads it) the gate and
    the cluster's checks are asked once more, before anything goes to the cluster."""
    request.files
    from pegaprox.utils.auth import judge_caller_again
    refused = judge_caller_again()
    if refused is not None:
        return refused
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    return require_unconfined(cluster_id)


def _incus_upload(cluster_id, manager, storage_name):
    """The Incus arm of the upload: an ISO into a pool as a custom volume of type iso, streamed
    from the request's file to Incus (IncusClient.upload), never read into memory. The size
    cap and the one upload per cluster hold before the body is read, and the temp dir of this
    host has to hold it; the free space of the pool is the manager's. A body without a length
    cannot be checked against them before it is read, so it is refused. MK Dec 2026"""
    if request.content_length is None:
        return jsonify({'error': 'An upload needs its length (Content-Length)'}), 411
    # MK Dec 2026 - the ISO cap and the one upload per cluster before request.form below
    # has Werkzeug spool the whole multipart body to disk
    from pegaprox.core import incus_storage as _ist
    if request.content_length > _ist.iso_max_bytes() + _ist.UPLOAD_FORM_SLACK:
        return jsonify({'error': f'The ISO is larger than {_ist.iso_max_bytes() / (1 << 30):g} GB, what '
                                 f'PEGAPROX_INCUS_ISO_MAX_GB allows', 'code': 'INCUS_ISO_TOO_LARGE'}), 413
    # the one upload per cluster is claimed here, not only asked: Werkzeug spools the whole body
    # to the temp dir of this host at the first request.form, and N uploads at once would each
    # spool theirs before the manager refused N-1. The manager is told it is held (claimed=True)
    if not _ist.claim(cluster_id, 'iso'):
        return jsonify({'error': 'Another ISO upload to this cluster runs, try again when it is done',
                        'code': 'INCUS_UPLOAD_RUNNING'}), 409
    try:
        return _incus_upload_claimed(cluster_id, manager, storage_name, _ist)
    finally:
        _ist.release(cluster_id, 'iso')


def _incus_upload_claimed(cluster_id, manager, storage_name, _ist):
    import shutil
    import tempfile
    try:
        free = shutil.disk_usage(tempfile.gettempdir()).free
    except OSError:
        free = None
    if free is None:
        return jsonify({'error': 'The free space of the temp dir of PegaProx could not be read, the upload '
                                 'was not taken', 'code': 'INCUS_NO_TEMP_SPACE'}), 503
    if request.content_length + _ist.UPLOAD_TMP_RESERVE > free:
        return jsonify({'error': f'PegaProx has {free // _ist.MIB} MiB free in its temp dir, where the upload '
                                 f'is held while it goes to Incus: not enough for this one',
                        'code': 'INCUS_NO_TEMP_SPACE'}), 507
    _late = _uploader_still_may(cluster_id)
    if _late:
        return _late
    node = request.form.get('node') or request.args.get('node') or None
    _bad = _bad_node_or_storage(node, storage_name)
    if _bad:
        return _bad
    content_type = request.form.get('content', 'iso')
    if content_type != 'iso':
        return jsonify({'error': 'An Incus pool takes ISO images only (content iso)'}), 400
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    file = request.files['file']
    filename = os.path.basename(file.filename or '')
    if not filename or filename.startswith('.') or not filename.lower().endswith('.iso') \
            or any(c in filename for c in '\x00;|&$`/\\'):
        return jsonify({'error': 'Invalid filename, an .iso is expected'}), 400
    stream = file.stream
    try:
        stream.seek(0, os.SEEK_END)
        length = stream.tell()
        stream.seek(0)
    except (AttributeError, OSError, ValueError):
        return jsonify({'error': 'The upload could not be read'}), 400
    user = build_authz_user(request.session.get('user', ''), request.session)
    return _incus_write(cluster_id, manager, user, 'upload_to_storage',
                        (node, storage_name, filename, stream, content_type), kw={'length': length, 'claimed': True},
                        what=f'upload of {_sl(filename)[:120]} to {_sl(storage_name)}',
                        audit=('storage.upload', f"Uploaded {_sl(filename)[:120]} ({length} bytes) to storage "
                                                 f"{_sl(storage_name)}" + (f" on {_sl(node)}" if node else '')),
                        ok=lambda r: {'success': True, 'message': r.get('message') or f'Upload of {filename} done',
                                      'task': r.get('task'), 'data': r.get('task')})


@bp.route('/api/clusters/<cluster_id>/datastores/<storage_name>/upload', methods=['POST'])
@require_auth(perms=['storage.upload'])
def upload_to_datastore(cluster_id, storage_name):
    """Upload ISO or other content to a datastore"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # NS Oct 2026 - an ISO, template or import image lands on a storage every guest of the
    # cluster draws from, none of it belongs to one guest. A caller confined to some guests
    # here does not write it (#1109), as with the ISO sync.
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    if is_incus(manager):
        return _incus_upload(cluster_id, manager, storage_name)
    # XCP-ng upload handled separately
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        _late = _uploader_still_may(cluster_id)
        if _late:
            return _late
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        file = request.files['file']
        content_type = request.form.get('content', 'iso')
        node = request.form.get('node') or ''
        result = manager.upload_to_storage(node, storage_name, file.filename, file.stream, content_type)
        if result.get('success'):
            return jsonify(result)
        return jsonify({'error': result.get('error', 'Upload failed')}), 500

    tmp_path = None
    try:
        _late = _uploader_still_may(cluster_id)
        if _late:
            return _late
        host, port = manager.host, manager.api_port
        node = request.form.get('node') or request.args.get('node')
        _bad = _bad_node_or_storage(node, storage_name)
        if _bad:
            return _bad
        content_type = request.form.get('content', 'iso')  # iso, vztmpl, etc.

        if not node:
            # NS: pick an online node, not just the first one
            try:
                nodes_resp = manager._api_get(f"https://{host}:{port}/api2/json/nodes")
                if nodes_resp.status_code == 200:
                    for n in nodes_resp.json().get('data', []):
                        if n.get('status') == 'online':
                            node = n['node']
                            break
                    # fallback: first node if none reported online
                    if not node:
                        ndata = nodes_resp.json().get('data', [])
                        if ndata:
                            node = ndata[0]['node']
            except Exception as e:
                logging.warning(f"Node lookup for upload failed: {e}")

        if not node:
            return jsonify({'error': 'No node available'}), 400

        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400

        file = request.files['file']
        if not file.filename:
            return jsonify({'error': 'No file selected'}), 400

        # MK: Mar 2026 - allow disk images alongside ISOs (#115)
        filename = os.path.basename(file.filename)  # strip directory components
        if not filename or filename.startswith('.') or '/' in filename or '\\' in filename:
            return jsonify({'error': 'Invalid filename'}), 400
        _allowed_ext = {
            'iso': ('.iso',),
            'import': ('.vmdk', '.qcow2', '.img', '.raw'),
            'vztmpl': ('.tar.gz', '.tar.xz', '.tar.zst'),
        }
        allowed = _allowed_ext.get(content_type)
        if allowed and not filename.lower().endswith(allowed):
            return jsonify({'error': f'Invalid file type. Allowed: {", ".join(allowed)}'}), 400
        # NS: reject filenames with null bytes or shell metacharacters
        if any(c in filename for c in '\x00;|&$`'):
            return jsonify({'error': 'Invalid characters in filename'}), 400

        # NS: Mar 2026 - save to temp file first, SpooledTemporaryFile + requests is unreliable
        # across werkzeug versions. Temp file is cleaned up in finally block.
        # #119: use app dir for temp, not /tmp (LXC tmpfs is often too small for ISOs)
        import tempfile
        upload_tmp_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tmp')
        os.makedirs(upload_tmp_dir, mode=0o700, exist_ok=True)
        # don't include user extension in temp filename
        fd, tmp_path = tempfile.mkstemp(dir=upload_tmp_dir)
        try:
            # NS Jul 2026 (pentest DoS) — the /upload route permits a very large body
            # (100 GB cap); refuse up front if the appliance temp dir can't hold it
            # (disk-exhaustion DoS) instead of filling the disk mid-write. 256 MB reserve.
            import shutil as _shutil
            _clen = request.content_length or 0
            if _clen and (_clen + 256 * 1024 * 1024) > _shutil.disk_usage(upload_tmp_dir).free:
                os.close(fd)
                try: os.unlink(tmp_path)
                except Exception: pass
                return jsonify({'error': 'Insufficient free space on the appliance to buffer this upload'}), 507
            file.save(tmp_path)
        except Exception as e:
            os.close(fd)
            raise
        else:
            os.close(fd)

        upload_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage_name}/upload"

        with open(tmp_path, 'rb') as fh:
            # MK 2026-06-04 (#525 ccesario): switched from `files=` (which
            # makes requests run fp.read() to encode the whole multipart
            # body into memory before sending — OOMs the appliance for
            # 2+ GB ISOs with MemoryError out of requests.models._encode_files)
            # to MultipartEncoder, which exposes a file-like body that
            # requests streams chunk-by-chunk over the wire. Memory
            # footprint becomes constant in the file size — a 50 GB ISO
            # uses the same RAM as a 5 MB one.
            from requests_toolbelt.multipart.encoder import MultipartEncoder
            # MK 2026-06-17 — field ORDER matters here: Proxmox's upload parser needs the
            # `content` param to arrive BEFORE the file part, otherwise it rejects the whole
            # request with "content: property is missing and it is not optional". The #525
            # switch to MultipartEncoder passed a dict with the file field first, which flipped
            # the order vs the old files=/data= path (data fields came first there) and
            # regressed *every* ISO/template upload. Use an ordered list, content first.
            encoder = MultipartEncoder(fields=[
                ('content', content_type),
                ('filename', (filename, fh, 'application/octet-stream')),
            ])
            # NS: use _api_post for auto-reconnect tracking, 1h timeout for large ISOs
            response = manager._api_post(
                upload_url,
                data=encoder,
                headers={'Content-Type': encoder.content_type},
                timeout=3600,
            )

        if response.status_code == 200:
            result = response.json()
            user = request.session.get('user', 'unknown')
            log_audit(user, 'storage.upload', f"Uploaded {filename} to {storage_name}", cluster=manager.config.name)
            return jsonify({
                'success': True,
                'message': f'Upload started: {filename}',
                'upid': result.get('data')
            })
        else:
            # MK: Mar 2026 - safe error parsing, Proxmox sometimes returns HTML on 5xx
            try:
                pve = response.json()
                errs = pve.get('errors')
                # MK 2026-06-08 (#524 ccesario): PVE returns field errors as a dict
                # (e.g. {'filename': 'invalid format - ...'} when a name carries chars
                # it won't accept, like parentheses). Flatten it — handing the dict
                # straight through showed up as "[object Object]" in the upload alert.
                if isinstance(errs, dict):
                    error_msg = '; '.join(f"{k}: {v}" for k, v in errs.items()) or pve.get('message') or 'Upload failed'
                else:
                    error_msg = errs or pve.get('message') or response.text or 'Upload failed'
            except Exception:
                error_msg = response.text[:500] if response.text else 'Upload failed'
            logging.error(f"Upload to {storage_name} failed: HTTP {response.status_code} - {error_msg}")
            return upstream_failure(response.status_code, error_msg)

    except Exception as e:
        logging.error(f"Error uploading to {storage_name}: {e}")
        return jsonify({'error': safe_error(e, 'Failed to upload to datastore')}), 500
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except Exception:
                pass


# NS: Download ISO from URL - Jan 2026
# Like Proxmox's "Download from URL" feature
# Tracks download progress in memory (for status polling)
_url_downloads = {}  # task_id -> { status, percent, message, ... }

@bp.route('/api/clusters/<cluster_id>/datastores/<storage_name>/download-url', methods=['POST'])
@require_auth(perms=['storage.upload'])
def download_iso_from_url(cluster_id, storage_name):
    """Download ISO/image from URL to storage (like Proxmox)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)   # same as the upload above (#1109)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        data = request.json or {}
        url = data.get('url', '').strip()
        filename = data.get('filename', '').strip()
        node = data.get('node', '').strip()
        _bad = _bad_node_or_storage(node, storage_name)
        if _bad:
            return _bad
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        # NS Jul 2026 (pentest HIGH) — the previous hand-rolled filter FAILED OPEN on an
        # unresolvable host ("let proxmox handle it") and missed multicast / CGNAT /
        # metadata-by-hostname. Delegate to the central guard, which fails CLOSED
        # (require_resolution) and blocks private/loopback/link-local/metadata. The URL is
        # fetched by the Proxmox node, so this SSRF would fire from the PVE management LAN.
        # MK Oct 2026 - for CGNAT that only holds since url_security checks 100.64/10 itself,
        # the stdlib does not call it private. It is refused like RFC1918 now.
        from pegaprox.utils.url_security import resolve_and_pin_url, SsrfError
        try:
            # GHSA-hmcf-9q7f-vx35 — the download is delegated to the PVE node, which re-resolves the
            # host on its own box AND (below) fetches with verify-certificates=0, so a low-TTL rebind
            # could dodge the guard. Pin the vetted IP into the URL (both http and https, since PVE
            # won't verify the cert) so there is no second resolution to rebind.
            url = resolve_and_pin_url(url, allowed_schemes=('https', 'http'), tls_verified=False)
        except SsrfError as _ssrf:
            return jsonify({'error': f'URL rejected by SSRF guard: {_ssrf}'}), 400

        # Extract filename from URL if not provided
        if not filename:
            from urllib.parse import urlparse, unquote
            parsed = urlparse(url)
            filename = unquote(parsed.path.split('/')[-1]) or 'download.iso'
        
        # Ensure proper extension
        if not any(filename.lower().endswith(ext) for ext in ['.iso', '.img', '.qcow2', '.raw']):
            filename += '.iso'
        
        host, port = manager.host, manager.api_port
        
        # Find node if not specified
        if not node:
            nodes_url = f"https://{host}:{port}/api2/json/nodes"
            nodes_response = manager._create_session().get(nodes_url, timeout=5)
            if nodes_response.status_code == 200:
                for n in nodes_response.json().get('data', []):
                    node = n['node']
                    break
        
        if not node:
            return jsonify({'error': 'No node available'}), 400
        
        # Try using Proxmox's native download-url API (PVE 7.0+)
        download_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage_name}/download-url"
        
        download_data = {
            'url': url,
            'filename': filename,
            'content': 'iso'
        }
        
        # Check if it's HTTPS and might need checksum verification disabled
        if url.startswith('https://'):
            download_data['verify-certificates'] = 0  # Skip SSL verification for downloads
        
        response = manager._create_session().post(download_url, data=download_data, timeout=30)
        
        if response.status_code == 200:
            result = response.json()
            upid = result.get('data')
            
            # Generate task ID for tracking
            task_id = f"dl_{int(time.time())}_{os.urandom(4).hex()}"
            
            _url_downloads[task_id] = {
                'status': 'downloading',
                'percent': 0,
                'message': f'Downloading {filename}...',
                'upid': upid,
                'cluster_id': cluster_id,
                'node': node,
                'filename': filename,
                'started': time.time()
            }
            
            # Start background thread to poll Proxmox task status
            def poll_download_status():
                try:
                    while task_id in _url_downloads:
                        task_info = _url_downloads[task_id]
                        if task_info['status'] in ['completed', 'error']:
                            break
                        
                        # Poll Proxmox task status
                        status_url = f"https://{host}:{port}/api2/json/nodes/{node}/tasks/{upid}/status"
                        try:
                            status_resp = manager._create_session().get(status_url, timeout=10)
                            if status_resp.status_code == 200:
                                status_data = status_resp.json().get('data', {})
                                
                                if status_data.get('status') == 'stopped':
                                    if status_data.get('exitstatus') == 'OK':
                                        _url_downloads[task_id] = {
                                            'status': 'completed',
                                            'percent': 100,
                                            'message': f'Download complete: {filename}'
                                        }
                                    else:
                                        _url_downloads[task_id] = {
                                            'status': 'error',
                                            'percent': 0,
                                            'message': status_data.get('exitstatus', 'Download failed')
                                        }
                                    break
                                else:
                                    # Still running - try to get progress from task log
                                    log_url = f"https://{host}:{port}/api2/json/nodes/{node}/tasks/{upid}/log"
                                    log_resp = manager._create_session().get(log_url, timeout=10)
                                    if log_resp.status_code == 200:
                                        log_data = log_resp.json().get('data', [])
                                        for entry in reversed(log_data):
                                            text = entry.get('t', '')
                                            # Look for progress percentage in log
                                            import re
                                            match = re.search(r'(\d+(?:\.\d+)?)\s*%', text)
                                            if match:
                                                _url_downloads[task_id]['percent'] = float(match.group(1))
                                                _url_downloads[task_id]['message'] = f'Downloading... {match.group(1)}%'
                                                break
                        except Exception as e:
                            logging.debug(f"Error polling download status: {e}")
                        
                        time.sleep(2)
                    
                    # Cleanup old entries after 5 minutes
                    time.sleep(300)
                    if task_id in _url_downloads:
                        del _url_downloads[task_id]
                        
                except Exception as e:
                    logging.error(f"Error in download status poll: {e}")
                    if task_id in _url_downloads:
                        _url_downloads[task_id] = {
                            'status': 'error',
                            'percent': 0,
                            'message': str(e)
                        }
            
            import threading
            threading.Thread(target=poll_download_status, daemon=True).start()
            
            user = request.session.get('user', 'unknown')
            # a mirror login in the URL (user:pass@host) or a token in its query goes to the
            # node only; the trail, read with cluster.view, gets the host. The login may hold
            # an '@' or a blank, so it comes off by structure first.
            # NS Jan 2027 - and so does the query: a mirror takes its password under any
            # name (?pass=, ?k=), and redact_url() knows one by its name only
            log_audit(user, 'storage.download',
                      f"Started download: {filename} from {redact_url(url_without_login(url, query=False))}",
                      cluster=manager.config.name)
            
            return jsonify({
                'success': True,
                'task_id': task_id,
                'message': f'Download started: {filename}'
            })
        else:
            # Proxmox API error
            try:
                error_data = response.json()
                error_msg = error_data.get('errors', {})
                if isinstance(error_msg, dict):
                    error_msg = ', '.join(f"{k}: {v}" for k, v in error_msg.items())
                elif not error_msg:
                    error_msg = response.text or 'Download failed'
            except:
                error_msg = response.text or 'Download failed'
            
            return upstream_failure(response.status_code, f'Proxmox API error: {error_msg}')
            
    except Exception as e:
        logging.error(f"Error starting download: {e}")
        return jsonify({'error': safe_error(e, 'Failed to start URL download')}), 500


@bp.route('/api/clusters/<cluster_id>/datastores/<storage_name>/download-status/<task_id>', methods=['GET'])
@require_auth(perms=['storage.upload'])
def get_download_status(cluster_id, storage_name, task_id):
    """Get status of URL download task"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if task_id not in _url_downloads:
        return jsonify({'status': 'unknown', 'message': 'Task not found'}), 404
    
    return jsonify(_url_downloads[task_id])


# ============================================

# NS: VM Backup Management - Dec 2025
# Get backups for a specific VM, restore, delete
# ============================================

@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/backups', methods=['GET'])
@require_auth(perms=['backup.view'])
def get_vm_backups(cluster_id, node, vm_type, vmid):
    """Get all backups for a specific VM

    LW: Scans all backup-capable storages for vzdump files matching the vmid
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    if is_incus(manager):
        # MK Dec 2026 (#542) - the backups Incus keeps with the guest
        got, bad = _incus_read(manager, 'get_backups', (node, vmid, vm_type), f'the backups of {vmid}')
        return bad or jsonify(got)
    
    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        
        backups = []
        
        # get all storages that can hold backups
        # NS: this is kinda slow if you have lots of storages but whatever
        storage_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage"
        stor_resp = session.get(storage_url, timeout=5)
        
        if stor_resp.status_code != 200:
            return jsonify([])
        
        storages = stor_resp.json().get('data', [])
        
        for storage in storages:
            # MK: only check storages that can hold backups
            content = storage.get('content', '')
            if 'backup' not in content:
                continue

            stor_name = storage.get('storage')
            content_url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{stor_name}/content"
            try:
                # #143: pass vmid filter — critical for PBS storages which can have
                # thousands of backups. Without it PVE returns ALL backups and we hang
                content_resp = session.get(content_url, params={'content': 'backup', 'vmid': vmid}, timeout=(5, 30))
            except Exception:
                continue

            if content_resp.status_code != 200:
                continue

            items = content_resp.json().get('data', [])

            for item in items:
                # vzdump naming: vzdump-{type}-{vmid}-{date}_{time}.{ext}
                # LW: proxmox naming conventions are weird but ok
                volid = item.get('volid', '')
                filename = volid.split('/')[-1] if '/' in volid else volid.split(':')[-1]

                # double-check vmid match (PVE filter isn't always exact)
                # #143: PBS volids use path format backup/vm/{vmid}/ instead of vzdump filename
                if (f'-{vmid}-' in filename or filename.startswith(f'vzdump-{vm_type[:4]}-{vmid}')
                        or f'/vm/{vmid}/' in volid or f'/ct/{vmid}/' in volid):
                    backups.append({
                        'volid': volid,
                        'storage': stor_name,
                        'filename': filename,
                        'size': item.get('size', 0),
                        'ctime': item.get('ctime', 0),  # creation time
                        'format': item.get('format', 'unknown'),
                        'notes': item.get('notes', '')
                    })

        # MK Jan 2027 - these are the backups of the number, and only those taken since it last
        # lost its guest are this guest's: a confined caller gets those (backup_of_earlier_guest)
        from pegaprox.api.helpers import backups_of_guests_now
        backups = backups_of_guests_now(cluster_id, build_authz_user(
            request.session.get('user', ''), request.session), backups)

        # sort by creation time, newest first
        backups.sort(key=lambda x: x.get('ctime', 0), reverse=True)
        
        return jsonify(backups)
        
    except Exception as e:
        logging.error(f"[BACKUP] Error getting VM backups: {e}")
        return jsonify({'error': safe_error(e, 'Failed to get VM backups')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/backups/create', methods=['POST'])
@require_auth()
def create_vm_backup(cluster_id, node, vm_type, vmid):
    """Create a backup of a VM

    NS: Uses vzdump to create a backup
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    # MK: Check pool permission for vm.backup
    user = build_authz_user(request.session.get('user', ''), request.session)
    # MK Dec 2026 - the role needs backup.create on top, as before. An ACL row or a pool grant
    # carrying vm.backup on this guest is enough without it: it was asked after the role
    # permission only, and never for an account whose role has none
    denied = _role_or_grant(user, cluster_id, vmid, 'backup.create', 'vm.backup', vm_type)
    if denied:
        return denied
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.backup', vm_type):
        return jsonify({'error': 'Permission denied: vm.backup'}), 403
    if is_incus(manager):
        return _incus_backup(cluster_id, manager, user, node, vm_type, vmid, request.get_json(silent=True))
    
    data = request.json or {}
    storage = data.get('storage', 'local')
    mode = data.get('mode', 'snapshot')  # stop, suspend, snapshot
    compress = data.get('compress', 'zstd')
    notes = data.get('notes', '')
    
    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        
        # vzdump endpoint
        url = f"https://{host}:{port}/api2/json/nodes/{node}/vzdump"
        
        backup_params = {
            'vmid': vmid,
            'storage': storage,
            'mode': mode,
            'compress': compress
        }
        
        if notes:
            backup_params['notes-template'] = notes
        
        response = session.post(url, data=backup_params, timeout=30)
        
        if response.status_code == 200:
            task = response.json().get('data', '')
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'backup.created', f"Started backup for {vm_type}/{vmid}", cluster=manager.config.name)
            return jsonify({'success': True, 'task': task})
        
        return upstream_failure(response.status_code, parse_pve_error(response.text))
        
    except Exception as e:
        logging.error(f"[BACKUP] Error creating backup: {e}")
        return jsonify({'error': safe_error(e, 'Failed to create backup')}), 500


# MK Dec 2026 - Incus support, phase 3a (#542). A backup of an Incus guest is kept by Incus
# with the guest (POST /1.0/instances/<name>/backups) and expires: after 7 days unless the
# body says otherwise, a scheduled one after 3 (background/scheduler.py). Its name is Incus'
# when the body names none. There is no storage to pick, and no restore over the guest.
INCUS_BACKUP_EXPIRY = 7 * 86400
INCUS_BACKUP_EXPIRY_MAX = 366 * 86400
# the name rule of the manager (core/incus_backups.valid_backup_name): what the list shows can be deleted
from pegaprox.core.incus_backups import BACKUP_NAME_RULE as _INCUS_BACKUP_RULE, valid_backup_name as _incus_backup_name


def _incus_backup(cluster_id, manager, user, node, vm_type, vmid, data):
    """POST .../backups/create of an Incus guest, after the route's checks."""
    data = data if isinstance(data, dict) else {}
    name = data.get('name')
    if name not in (None, '') and not _incus_backup_name(name):
        return jsonify({'error': _INCUS_BACKUP_RULE, 'code': 'INVALID_FIELD', 'field': 'name'}), 400
    expires_in = data.get('expires_in', INCUS_BACKUP_EXPIRY)
    if isinstance(expires_in, bool) or not isinstance(expires_in, int) or not 3600 <= expires_in <= INCUS_BACKUP_EXPIRY_MAX:
        return jsonify({'error': f'expires_in is whole seconds from 3600 to {INCUS_BACKUP_EXPIRY_MAX}',
                        'code': 'INVALID_FIELD', 'field': 'expires_in'}), 400
    flags = {}
    for field in ('instance_only', 'optimized'):
        value = data.get(field, False)
        if not isinstance(value, bool):
            return jsonify({'error': f'{field} is true or false', 'code': 'INVALID_FIELD', 'field': field}), 400
        flags[field] = value
    storage = data.get('storage') if isinstance(data.get('storage'), str) else None

    def ok(result):
        task = result.get('task') or (result.get('data') if isinstance(result.get('data'), str) else None)
        body = {'success': True, 'task': task}
        # the manager says what it named the backup and that a storage means nothing here
        body.update({k: result[k] for k in ('name', 'message', 'warning', 'expires_at') if k in result})
        return body
    return _incus_write(cluster_id, manager, user, 'backup_vm', (node, vmid, vm_type),
                        kw=dict(flags, storage=storage, name=name or None, expires_in=expires_in),
                        what=f'backup of {vm_type} {vmid}',
                        audit=('backup.created', f"Started backup for {vm_type}/{vmid}"), ok=ok)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/backups/restore', methods=['POST'])
@require_auth()
def restore_vm_backup(cluster_id, node, vm_type, vmid):
    """Restore a VM from backup
    
    MK: Can restore to same VMID (overwrite) or new VMID

    Body: {volid, target_vmid?, storage?, start?, allow_identity_mismatch?}.
    allow_identity_mismatch (default false): over the same VMID, overwrite a guest the backup
    is not of. Proxmox VE 9.3 refuses that in the restore task without it ('backup belongs
    to another guest'); a node before 9.2.33 has no such check and is not sent the option.
    Asked for and not sent, the answer says why in identity_warning. Over a guest that is
    there and without the option, the task is followed for a few seconds: refused for this
    reason, the answer is 409 with code IDENTITY_MISMATCH, PVE's words and the task, and the
    restore can be sent again with allow_identity_mismatch.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    # MK: Check pool permission for vm.backup
    user = build_authz_user(request.session.get('user', ''), request.session)
    data = request.json or {}
    target_vmid = data.get('target_vmid', vmid)  # default: restore to same vmid
    # MK Dec 2026 - backup.restore of the role as before, or a grant carrying vm.backup on this
    # guest for a restore over the guest itself. Into another VMID it is a new guest, which no
    # grant on this one reaches: that keeps asking the role
    if str(target_vmid) == str(vmid):
        denied = _role_or_grant(user, cluster_id, vmid, 'backup.restore', 'vm.backup', vm_type)
    elif not has_permission(user, 'backup.restore'):
        denied = jsonify({'error': 'Permission denied', 'code': 'MISSING_PERMISSION',
                          'required': 'backup.restore'}), 403
    else:
        denied = None
    if denied:
        return denied
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.backup', vm_type):
        return jsonify({'error': 'Permission denied: vm.backup'}), 403

    volid = data.get('volid')
    target_storage = data.get('storage', '')
    # MK Jan 2027 - read as the create reads it: 'false' as text starts nothing
    from pegaprox.core.manager import _switched_on
    start_after = _switched_on(data.get('start', False))
    
    if not volid:
        return jsonify({'error': 'Backup volume ID required'}), 400

    # MK Jan 2027 - start=1 has Proxmox VE start the guest at the end of the restore: what the
    # power route asks, of the guest that will run (the backup need not be the URL's guest's)
    if start_after:
        try:
            _started = int(target_vmid)
        except (TypeError, ValueError, OverflowError):
            return jsonify({'error': 'target_vmid must be a number'}), 400
        if not user_can_access_vm(user, cluster_id, _started, 'vm.start', vm_type):
            return jsonify({'error': 'Starting the guest after the restore needs the vm.start permission',
                            'code': 'MISSING_PERMISSION', 'required': 'vm.start'}), 403

    # MK Dec 2026 (#806) - a restore over the copy a failover left at the source brings back
    # a guest that runs elsewhere now, and with start it is a start of it
    try:
        _restore_vmid = int(target_vmid)
    except (TypeError, ValueError):
        _restore_vmid = None
    if _restore_vmid is not None:
        from pegaprox.background.sr_fence import start_refusals
        _held = start_refusals(cluster_id, [_restore_vmid], confirmed=True).get(_restore_vmid)
        if _held:
            return jsonify({'error': _held[1], 'code': _held[0]}), 409

    # NS Aug 2026 (audit re-verify) — authorize the SOURCE backup, not only the URL vmid; else a user
    # scoped to their own VM could restore ANOTHER VM's backup image into it (force=1 when
    # target==vmid) and read the contents. Mirrors pbs.py restore_backup's source check.
    _authz_user = build_authz_user(request.session.get('user', ''), request.session)
    from pegaprox.utils.rbac import acts_as_admin
    if not acts_as_admin(_authz_user):
        from pegaprox.api.helpers import backup_volid_guest, backup_of_earlier_guest
        _src = backup_volid_guest(volid)
        if _src is None or not user_can_access_vm(_authz_user, cluster_id, _src[0], 'vm.backup', _src[1]):
            return jsonify({'error': 'Permission denied for source backup'}), 403
        # MK Jan 2027 - and of the guest on the number today, not of one that held it before
        if backup_of_earlier_guest(cluster_id, _authz_user, volid):
            return jsonify({'error': 'Permission denied for source backup'}), 403
        # another VMID makes this a new guest, which keeps to what the PBS twin asks of one
        # (restore_backup, mode 'new'): the tenant's VMID range, and for a confined caller a
        # node one of their guests lives on (#1081). MK Oct 2026 - so does the same VMID when
        # that guest is gone: the restore makes it anew, on the node in the URL
        from pegaprox.api.pbs import _authz_restore_node, guest_is_there
        if str(target_vmid) != str(vmid) or not guest_is_there(cluster_id, vmid):
            from pegaprox.utils.rbac import check_tenant_vmid, quota_tenant
            _rok, _rmsg = check_tenant_vmid(quota_tenant(_authz_user), target_vmid)
            if not _rok:
                return jsonify({'error': _rmsg}), 403
            _nerr = _authz_restore_node(cluster_id, node, _authz_user)
            if _nerr:
                return _nerr

    # MK Oct 2026 - into a new VMID this is a new guest, over the guest it came from it grows
    # that one by what the backup has more of: the tenant quota counts both, as on create
    from pegaprox.core.batch_restore import restore_adds
    from pegaprox.api.pbs import guest_is_there, _hold_while_the_restore_runs
    # MK Jan 2027 - the guest a restore makes is listed at once, locked and empty: held until
    # it has its size and the task is over, as POST /backup-restore holds it
    _makes = str(target_vmid) != str(vmid) or not guest_is_there(cluster_id, vmid)
    _qerr, _qwarn = tenant_quota_gate(
        _authz_user, f'restore of {volid}',
        lambda: restore_adds(manager, node, volid, vmid, target_vmid, str(target_vmid) == str(vmid)),
        cluster=manager.config.name,
        hold={'cluster_id': cluster_id, 'vmid': target_vmid, 'grow': not _makes, 'fill': _makes})
    if _qerr:
        return _qerr

    # MK Dec 2026 - no restore onto an OCFS2 datastore at its fill limit; without a storage
    # Proxmox VE picks one, which may be such a datastore
    from pegaprox.core import ocfs2_fill
    _fill = ocfs2_fill.restore_refusal(manager, cluster_id, target_storage)
    if _fill:
        return jsonify({'error': _fill, 'code': ocfs2_fill.LOCK_CODE}), 409

    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        
        # restore endpoint depends on vm type
        # MK: why does proxmox have different endpoints for this?? annoying
        if vm_type == 'qemu':
            url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu"
        else:
            url = f"https://{host}:{port}/api2/json/nodes/{node}/lxc"
        
        restore_params = {
            'vmid': target_vmid,
            'force': 1 if str(target_vmid) == str(vmid) else 0  # force overwrite if same vmid
        }
        _iwarn = {}
        if restore_params['force'] and data.get('allow_identity_mismatch') is True:
            from pegaprox.core.batch_restore import identity_override_withheld, identity_override_refused
            _why = identity_override_refused(_authz_user, cluster_id) or identity_override_withheld(manager, node)
            if _why:
                _iwarn['identity_warning'] = _why
            else:
                restore_params['allow-identity-mismatch'] = 1
        # MK Oct 2026 - pct has no archive parameter, a container restore is a create from
        # the backup as ostemplate with restore set (same as core/batch_restore.start_restore)
        if vm_type == 'qemu':
            restore_params['archive'] = volid
        else:
            restore_params.update(ostemplate=volid, restore=1)
        
        if target_storage:
            restore_params['storage'] = target_storage
        
        if start_after:
            restore_params['start'] = 1
        
        # TODO: add option to restore with different name?
        # logging.debug(f"restore params: {restore_params}")
        
        response = session.post(url, data=restore_params, timeout=30)
        
        if response.status_code == 200:
            task = response.json().get('data', '')
            _hold_while_the_restore_runs(manager, task)
            # the restored config replaces what the search index read under that id
            guest_index.drop(cluster_id, vm_type, target_vmid)
            user = getattr(request, 'session', {}).get('user', 'system')
            # MK Nov 2026 - over the guest itself and without the override, PVE 9.3 may refuse
            # it in the task: 409 IDENTITY_MISMATCH with PVE's words, the Backups tab shows its
            # hint to tick the box (as POST /backup-restore)
            if restore_params['force'] and data.get('allow_identity_mismatch') is not True:
                from pegaprox.api.pbs import guest_is_there
                from pegaprox.core.batch_restore import identity_refusal_in_task, IDENTITY_MISMATCH
                refused = (identity_refusal_in_task(manager, node, task)
                           if guest_is_there(cluster_id, target_vmid) else '')
                if refused:
                    log_audit(user, 'backup.restore_refused', f"Restore of {volid} to VMID {target_vmid} "
                              f"refused by Proxmox VE: the backup belongs to another guest",
                              cluster=manager.config.name)
                    return jsonify({'error': refused[:500], 'code': IDENTITY_MISMATCH, 'task': task,
                                    'vmid': target_vmid}), 409
            log_audit(user, 'backup.restored', f"Restored {volid} to VMID {target_vmid}"
                      + (' (allow-identity-mismatch)' if 'allow-identity-mismatch' in restore_params else ''),
                      cluster=manager.config.name)
            return jsonify({'success': True, 'task': task, 'vmid': target_vmid,
                            **({'quota_warning': _qwarn} if _qwarn else {}), **_iwarn})
        
        # NS: proxmox sometimes returns weird error messages, should probably parse them better
        return upstream_failure(response.status_code, parse_pve_error(response.text), **_iwarn)
        
    except Exception as e:
        logging.error(f"[BACKUP] Error restoring backup: {e}")
        return jsonify({'error': safe_error(e, 'Failed to restore backup')}), 500


# The guest agent's file-write takes its content as at most 60 KiB of base64 (PVE's
# Agent.pm) and opens the file 'wb' on every call: one call is the whole file, 45 KiB
# of it (#1139)
_AGENT_WRITE_MAX_B64 = 60 * 1024
_AGENT_WRITE_MAX_BYTES = _AGENT_WRITE_MAX_B64 // 4 * 3
# a container takes the file on stdin over SSH; meant for config files, not bulk data
_CT_FILE_RESTORE_MAX_BYTES = 50 * 1024 * 1024


def _vzdump_refusal(volid):
    """400 for a vzdump archive (VMA or tar), else None. PVE's file-restore API opens
    Proxmox Backup Server snapshots only, so it is not asked about anything else."""
    name = volid.rsplit('/', 1)[-1].rsplit(':', 1)[-1]
    if re.search(r'\.vma(\.(zst|gz|lzo))?$', name):
        return jsonify({'error': (
            f"File-level restore is not available for vzdump VMA backups ({name}). "
            "PVE's file-browse API only supports Proxmox Backup Server (PBS) backups. "
            "To restore individual files: use PBS storage for your backups, or restore "
            "the full VM and copy files from inside the running guest.")}), 400
    if re.search(r'\.tar(\.(zst|gz|lzo))?$', name):
        return jsonify({'error': (
            f"File-level restore is not available for vzdump tar backups ({name}). "
            "PVE's file-browse API only supports Proxmox Backup Server (PBS) backups. "
            "To restore individual files from an LXC backup, use PBS storage.")}), 400
    return None


def _backup_source_refusal(user, cluster_id, volid):
    """403 unless the caller may back up the guest the backup was taken of, as
    restore_vm_backup asks. An admin passes; for anyone else the volid has to name its
    guest plainly, storage:backup/(vm|ct)/<vmid>/<time> and nothing more (#1139), and be of the
    guest on that VMID today (backup_of_earlier_guest, MK Jan 2027)."""
    from pegaprox.utils.rbac import acts_as_admin
    from pegaprox.api.helpers import backup_of_earlier_guest
    if acts_as_admin(user):
        return None
    m = re.fullmatch(r'[^:]*:backup/(vm|ct)/(\d+)/[^/]+', volid)
    if (m and user_can_access_vm(user, cluster_id, int(m.group(2)), 'vm.backup',
                                 'lxc' if m.group(1) == 'ct' else 'qemu')
            and not backup_of_earlier_guest(cluster_id, user, volid)):
        return None
    return jsonify({'error': 'Permission denied for source backup'}), 403


def _file_restore_storage(volid, node):
    """(storage, None) for a volid and node the file-restore API may be asked about,
    else (None, the refusal)."""
    if ':' not in volid:
        return None, (jsonify({'error': 'Invalid volid format (expected storage:path)'}), 400)
    storage = volid.split(':', 1)[0]
    if not _PVE_NODE_RE.fullmatch(node or ''):
        return None, (jsonify({'error': 'Invalid node name'}), 400)
    if not _STORAGE_ID_RE.fullmatch(storage):
        return None, (jsonify({'error': 'Invalid storage id'}), 400)
    return storage, None


def _b64_path(value):
    """The path a base64 filepath of PVE's file-restore API names, without the slashes
    around it, or b'' for anything that is not one."""
    import base64
    import binascii
    try:
        return base64.b64decode(value, validate=True).strip(b'/')
    except (binascii.Error, ValueError, TypeError):
        return b''


def _backup_file_entry(session, base, volid, filepath):
    """(entry, None) for the regular file `filepath` names in the backup, as the listing
    of its directory shows it, size included, else (None, the refusal).

    The download is a stream PVE answers 200 for before the extraction has run: one that
    failed sends nothing or a part, and written into the guest that empties its own copy.
    The listing says what the entry is and how big; the download has to match it (#1139)."""
    import base64
    path = _b64_path(filepath)
    if not path:
        return None, (jsonify({'error': 'filepath does not name a file of the backup'}), 400)
    parent = path.rsplit(b'/', 1)[0] if b'/' in path else b''
    resp = session.get(f'{base}/list', timeout=30, params={
        'volume': volid, 'filepath': base64.b64encode(parent).decode('ascii') if parent else '/'})
    if resp.status_code != 200:
        return None, upstream_failure(resp.status_code, parse_pve_error(resp.text))
    entry = next((e for e in (resp.json().get('data') or [])
                  if isinstance(e, dict) and _b64_path(e.get('filepath')) == path), None)
    name = path.rsplit(b'/', 1)[-1].decode('utf-8', 'replace')
    if entry is None:
        return None, (jsonify({'error': f'{name} is not in this backup'}), 404)
    if entry.get('type') != 'f':
        return None, (jsonify({'error': f'{name} is not a regular file. Only a single file can be '
                                        'restored into the guest'}), 400)
    size = entry.get('size')
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        return None, (jsonify({'error': f'Proxmox VE did not say how big {name} is, so a cut off '
                                        'download could not be told apart. Nothing was written'}), 502)
    return entry, None


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/backups/files', methods=['GET'])
@require_auth(perms=['backup.view'])
def browse_backup_files(cluster_id, node, vm_type, vmid):
    """Browse the files inside a Proxmox Backup Server backup (PVE's file-restore API, PVE 7.2+).

    Returns the directory listing at ?path= (the base64 filepath of an entry of an earlier
    listing, the root when left out) of the backup ?volid=. vzdump archives (VMA, tar) are
    refused: PVE cannot open them file by file.

    Needs backup.view, vm.view on this guest, and for anyone but an admin vm.backup on
    the guest the backup was taken of.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied:
        return denied
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    volid = request.args.get('volid', '')
    path = request.args.get('path', '/')

    if not volid:
        return jsonify({'error': 'volid is required'}), 400
    refusal = _vzdump_refusal(volid)
    if refusal:
        return refusal
    user = build_authz_user(request.session.get('user', ''), request.session)
    refusal = _backup_source_refusal(user, cluster_id, volid)
    if refusal:
        return refusal
    storage, refusal = _file_restore_storage(volid, node)
    if refusal:
        return refusal

    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()

        url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage}/file-restore/list"
        # filepath is base64 in PVE's schema: '/' for the root, else the filepath of an
        # entry PVE listed before, handed back as it came
        import base64 as _b64
        if not path or path == '/':
            api_filepath = _b64.b64encode(b'/').decode('ascii')
        else:
            api_filepath = path
        params = {'volume': volid, 'filepath': api_filepath}
        logging.debug(f"[FILE-RESTORE-BROWSE] {url} params={params}")
        resp = session.get(url, params=params, timeout=30)

        if resp.status_code == 200:
            return jsonify(resp.json().get('data', []))
        # a 401/403 of PVE is about the stored credentials, not this session (#1142)
        return upstream_failure(resp.status_code, parse_pve_error(resp.text))

    except Exception as e:
        logging.error(f"[FILE-RESTORE] Error browsing backup files: {e}")
        return jsonify({'error': safe_error(e, 'Failed to browse backup files')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/backups/file-restore', methods=['POST'])
@require_auth(perms=['backup.restore'])
def restore_backup_file(cluster_id, node, vm_type, vmid):
    """Restore one file from a Proxmox Backup Server backup into this running guest.

    The file comes out of the backup through PVE's file-restore API: a regular file as the
    listing of its directory shows it, and only all of its bytes. Then:

    QEMU: the guest agent writes it (POST .../agent/file-write) in one call. The agent
          takes 45 KB at most (60 KiB of base64); a larger file is refused with 413
          before the guest is asked. The VM must run with the guest agent enabled.
    LXC:  `pct exec <vmid> -- sh -c 'cat > <dest>'` on the guest's node takes it on stdin,
          over SSH with the cluster's SSH settings, at the node's own address (through
          sudo -n for a login that is not root). Up to 50 MB. The container must be running.

    Needs backup.restore, vm.backup and vm.console on this guest (writing a file as root
    in the guest is as good as its console), and for anyone but an admin vm.backup on the
    guest the backup was taken of.

    Body JSON: { volid, filepath (as the files listing names it), dest_path (absolute) }
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': f'File restore is not supported for vm_type: {vm_type}'}), 400

    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.backup', vm_type):
        return jsonify({'error': 'Permission denied: vm.backup'}), 403
    # (#1139) a file written as root in the guest is a console's worth of access
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.console', vm_type):
        return jsonify({'error': 'Permission denied: vm.console'}), 403

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    data = request.get_json(silent=True) or {}
    volid = data.get('volid', '')
    filepath = data.get('filepath', '')
    dest_path = data.get('dest_path', '')

    if not all(isinstance(v, str) and v for v in (volid, filepath, dest_path)):
        return jsonify({'error': 'volid, filepath, and dest_path are required'}), 400

    # dest_path must be absolute to prevent accidental relative-path writes
    if not dest_path.startswith('/'):
        return jsonify({'error': 'dest_path must be an absolute path'}), 400
    # no path holds a NUL, and the guest agent's C side would cut it there
    if '\x00' in dest_path or len(dest_path.encode('utf-8', 'replace')) > 4096:
        return jsonify({'error': 'dest_path is not a path the guest can take'}), 400

    refusal = _vzdump_refusal(volid)
    if refusal:
        return refusal
    refusal = _backup_source_refusal(user, cluster_id, volid)
    if refusal:
        return refusal
    storage, refusal = _file_restore_storage(volid, node)
    if refusal:
        return refusal

    node_ip = None
    if vm_type == 'lxc':
        # the stored SSH login goes to a member of this cluster or nowhere (#1143)
        blocked = ssh_blocked_for(manager)
        if blocked:
            return jsonify({'code': blocked,
                            'error': 'Restoring a file into a container goes over SSH, which is '
                                     'not available for this cluster'}), 409
        node_ip = node_shell_address(manager, node)
        if not node_ip:
            return jsonify({'error': f'Could not find the address of node {node}'}), 400

    limit = _AGENT_WRITE_MAX_BYTES if vm_type == 'qemu' else _CT_FILE_RESTORE_MAX_BYTES

    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()

        base = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage}/file-restore"
        entry, refusal = _backup_file_entry(session, base, volid, filepath)
        if refusal:
            return refusal
        size = entry['size']
        if size > limit:
            if vm_type == 'qemu':
                msg = ('VMs take files of up to 45 KB through the guest agent. Restore the '
                       'whole VM for a larger file.')
            else:
                msg = f'File exceeds the {limit // (1024 * 1024)} MB limit for direct restore'
            return jsonify({'error': msg, 'limit_bytes': limit}), 413

        with session.get(f'{base}/download', params={'volume': volid, 'filepath': filepath},
                         stream=True, timeout=60) as dl_resp:
            if dl_resp.status_code != 200:
                # NS Jan 2027 - a streamed call has no bound of the session on it, and .text
                # unpacked the whole error body: of the line or two PVE says, 64 KB at the most
                why = b''
                for chunk in dl_resp.iter_content(chunk_size=16384):
                    why += chunk
                    if len(why) >= 65536:
                        break
                return upstream_failure(dl_resp.status_code, 'Could not download file from backup: '
                                        f"{parse_pve_error(why[:65536].decode('utf-8', 'replace'))}")
            buf = bytearray()
            for chunk in dl_resp.iter_content(chunk_size=65536):
                buf += chunk
                if len(buf) > size:
                    break
        # all of it or nothing: a short file would replace the guest's whole copy
        if len(buf) != size:
            return jsonify({'error': f"The download of {entry.get('text') or 'the file'} brought "
                                     f"{len(buf)} bytes, the backup lists {size}. Nothing was "
                                     'written into the guest', 'code': 'SHORT_DOWNLOAD'}), 502
        file_content = bytes(buf)

        audit_user = getattr(request, 'session', {}).get('user', 'system')

        if vm_type == 'qemu':
            import base64
            # encode=0: the content is base64 already, with 1 PVE encodes it once more
            b64 = base64.b64encode(file_content).decode('ascii')
            agent_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/agent/file-write"
            agent_resp = session.post(agent_url, data={'file': dest_path, 'content': b64, 'encode': 0},
                                      timeout=60)
            if agent_resp.status_code != 200:
                return upstream_failure(agent_resp.status_code,
                                        f'Guest agent file-write failed: {parse_pve_error(agent_resp.text)}')
        else:
            ssh_failure = {}
            ssh = manager._ssh_connect(node_ip, retries=2, retry_delay=1.0, failure=ssh_failure, node=node)
            if not ssh:
                why = ssh_failure.get('kind') or 'error'
                return jsonify({'error': f'SSH to node {node} failed ({why})', 'code': 'SSH_FAILED'}), 502
            try:
                inner_cmd = 'cat > ' + shlex.quote(dest_path)
                cmd = f'pct exec {vmid} -- sh -c {shlex.quote(inner_cmd)}'
                # pct wants root: the login _ssh_connect made, when it is not root, asks
                # sudo, never with a prompt
                cfg = manager.config
                if node_login(cfg) != 'root':
                    cmd = 'sudo -n ' + cmd
                stdin_ch, stdout_ch, stderr_ch = ssh.exec_command(cmd, timeout=60)
                try:
                    stdin_ch.write(file_content)
                    stdin_ch.flush()
                except (OSError, EOFError):
                    pass  # the remote is gone already, its exit status says why
                stdin_ch.channel.shutdown_write()
                err_out = _read_capped(stderr_ch).strip()
                exit_status = stdout_ch.channel.recv_exit_status()
            finally:
                ssh.close()
            if exit_status != 0:
                return jsonify({'error': f'pct exec failed (exit {exit_status}): {err_out[:200]}'}), 500

        restored = _b64_path(filepath).decode('utf-8', 'replace')
        log_audit(audit_user, 'backup.file_restored',
                  f"Restored '/{_sl(restored)}' from {_sl(volid)} to {vm_type}/{vmid}:{_sl(dest_path)}",
                  cluster=manager.config.name)
        return jsonify({'success': True})

    except Exception as e:
        logging.error(f"[FILE-RESTORE] Error restoring file: {e}")
        return jsonify({'error': safe_error(e, 'Failed to restore file')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/backups/<path:volid>', methods=['DELETE'])
@require_auth()
def delete_vm_backup(cluster_id, node, vm_type, vmid, volid):
    """Delete a specific backup

    LW: Deletes from the storage where the backup is located
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # LW Feb 2026 - check VM-level backup permission
    user = build_authz_user(request.session.get('user', ''), request.session)
    # backup.delete of the role, or a grant carrying vm.backup on the guest (_role_or_grant)
    denied = _role_or_grant(user, cluster_id, vmid, 'backup.delete', 'vm.backup', vm_type)
    if denied:
        return denied
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.backup', vm_type):
        return jsonify({'error': 'Permission denied: vm.backup'}), 403
    if is_incus(cluster_managers.get(cluster_id)):
        # MK Dec 2026 (#542) - the name of a backup Incus keeps with the guest of the URL: its
        # source is that guest, checked above, and no other guest's backup is reached by it
        if not _incus_backup_name(volid):
            return jsonify({'error': 'Invalid backup name', 'code': 'INVALID_FIELD', 'field': 'volid'}), 400
        manager, error = get_connected_manager(cluster_id)
        if error:
            return error
        return _incus_write(cluster_id, manager, user, 'delete_backup', (node, vmid, vm_type, volid),
                            what=f'delete of backup {volid} of {vm_type} {vmid}',
                            audit=('backup.deleted', f"Deleted backup {volid} of {vm_type}/{vmid}"),
                            ok=lambda r: {'success': True, 'task': r.get('task')})
    # sec (private disclosure Sep 2026 — audit): authorize the SOURCE backup, not only the URL vmid —
    # else a scoped backup.delete holder could delete ANOTHER VM's backup by naming its volid (the
    # source vmid is embedded in vzdump-<type>-<vmid>-...). Mirrors restore_vm_backup's source check.
    _authz_user = build_authz_user(request.session.get('user', ''), request.session)
    from pegaprox.utils.rbac import acts_as_admin
    if not acts_as_admin(_authz_user):
        from pegaprox.api.helpers import backup_volid_guest, backup_of_earlier_guest
        _src = backup_volid_guest(volid)
        if _src is None or not user_can_access_vm(_authz_user, cluster_id, _src[0], 'vm.backup', _src[1]):
            return jsonify({'error': 'Permission denied for source backup'}), 403
        # nor one the guest that held the VMID before left behind (MK Jan 2027)
        if backup_of_earlier_guest(cluster_id, _authz_user, volid):
            return jsonify({'error': 'Permission denied for source backup'}), 403
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        
        # volid format is usually: storage:backup/vzdump-xxx.vma.zst
        # we need to extract storage name
        if ':' in volid:
            storage = volid.split(':')[0]
        else:
            return jsonify({'error': 'Invalid volume ID format'}), 400
        # MK Nov 2026 - the storage part goes into the path as it is: a name, or nothing is sent
        _bad = _bad_node_or_storage(node, storage)
        if _bad:
            return _bad
        
        # URL encode the volid for the path
        encoded_volid = url_quote(volid, safe='')
        
        url = f"https://{host}:{port}/api2/json/nodes/{node}/storage/{storage}/content/{encoded_volid}"
        
        response = session.delete(url, timeout=30)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'backup.deleted', f"Deleted backup {volid}", cluster=manager.config.name)
            return jsonify({'success': True})
        
        return upstream_failure(response.status_code, parse_pve_error(response.text))
        
    except Exception as e:
        logging.error(f"[BACKUP] Error deleting backup: {e}")
        return jsonify({'error': safe_error(e, 'Failed to delete backup')}), 500
@bp.route('/api/clusters/<cluster_id>/datacenter/replication', methods=['GET'])
@require_auth(perms=["cluster.view"])
def get_replication_jobs(cluster_id):
    """Get all replication jobs (datacenter-level view)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    # MK May 2026 (#333) — go through manager.get_replication_jobs() which merges
    # per-node runtime data (last_sync/last_try/state/error/fail_count) onto the
    # cluster-level job definitions. The plain /cluster/replication endpoint
    # only returns config so the datacenter view used to show "Last sync = Never"
    # for jobs that were running fine.
    try:
        # sec (audit): twin of the per-cluster /replication fix — jobs key the guest as 'guest'
        return jsonify(scope_vm_rows(cluster_id, manager.get_replication_jobs(), vmid_key='guest'))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get replication jobs')}), 500


# MK: HA Manager Status API
@bp.route('/api/clusters/<cluster_id>/datacenter/ha/status', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_ha_manager_status(cluster_id):
    """Get Proxmox HA manager status (quorum, master, lrm nodes)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # every HA guest of the cluster is in here; a confined caller gets theirs (see below)
    try:
        mine = caller_guest_nodes(cluster_id)
    except Exception as e:
        logging.error(f"[HA] cannot read the caller's guests on {cluster_id}: {e}")
        return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        
        # Get manager status (quorum, master, lrm for each node)
        url = f"https://{host}:{port}/api2/json/cluster/ha/status/manager_status"
        resp = manager._create_session().get(url, timeout=30)
        
        if resp.status_code == 200:
            data = resp.json().get('data', {})
        else:
            # Fallback to current status
            url2 = f"https://{host}:{port}/api2/json/cluster/ha/status/current"
            resp2 = manager._create_session().get(url2, timeout=30)
            if resp2.status_code != 200:
                return jsonify([])
            data = resp2.json().get('data', [])
        return jsonify(data if mine is None else _ha_status_for_confined(cluster_id, data, mine))
    except Exception as e:
        logging.error(f"Error getting HA manager status: {e}")
        return jsonify([])


def _ha_status_for_confined(cluster_id, data, mine):
    """The HA manager status for a caller confined to some guests: the services they may see
    (the per-sid check of /proxmox-ha/resources) and the nodes in `mine`, where their guests
    run. Takes both answers, manager_status (a dict) and status/current (a list). What it
    does not know is left out."""
    from pegaprox.api.clusters import _ha_sid_authorized
    from pegaprox.utils.auth import build_authz_user
    user = build_authz_user(request.session.get('user', ''), request.session)

    def sees(sid):
        return _ha_sid_authorized(cluster_id, sid, 'vm.view', user=user)

    if isinstance(data, list):
        out = []
        for row in data:
            kind = row.get('type') if isinstance(row, dict) else None
            if (kind in ('quorum', 'master') or (kind == 'lrm' and row.get('node') in mine)
                    or (kind == 'service' and sees(row.get('sid')))):
                out.append(row)
        return out
    if not isinstance(data, dict):
        return {}
    out = {}
    if isinstance(data.get('quorum'), dict):
        out['quorum'] = data['quorum']
    ms = data.get('manager_status')
    if isinstance(ms, dict):
        services = ms.get('service_status') if isinstance(ms.get('service_status'), dict) else {}
        nodes = ms.get('node_status') if isinstance(ms.get('node_status'), dict) else {}
        out['manager_status'] = {k: ms[k] for k in ('master_node', 'timestamp') if k in ms}
        out['manager_status'].update(node_status={n: v for n, v in nodes.items() if n in mine},
                                     service_status={sid: v for sid, v in services.items() if sees(sid)})
    lrm = data.get('lrm_status')
    if isinstance(lrm, dict):
        out['lrm_status'] = {}
        for node, v in lrm.items():
            if node not in mine:
                continue
            if isinstance(v, dict) and isinstance(v.get('results'), dict):
                v = dict(v, results={uid: r for uid, r in v['results'].items()
                                     if isinstance(r, dict) and sees(r.get('sid'))})
            out['lrm_status'][node] = v
    return out


# Firewall API
@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/options', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_firewall_options(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the datacenter firewall is read, like it is changed, by no caller confined to some guests:
    # its rules, aliases and IP sets name the addresses of other guests. A guest's own firewall
    # has its own routes
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/firewall/options"
        r = manager._create_session().get(url, timeout=5)
        
        if r.status_code == 200:
            return jsonify(r.json().get('data', {}))
        return jsonify({})
    except:
        return jsonify({})


@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/options', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def set_firewall_options(cluster_id):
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
        url = f"https://{host}:{port}/api2/json/cluster/firewall/options"
        data = request.json or {}
        # MK Nov 2026 - switched on without the o2net rule of an OCFS2 domain, the firewall
        # cuts TCP 7777 and every node of the domain fences itself a few minutes later.
        # The body goes out form-encoded: a list (or a list of pairs as the whole body)
        # becomes one field per entry, so only a plain value can be checked here
        if not isinstance(data, dict):
            return jsonify({'error': 'The request body must be a JSON object'}), 400
        enable = data.get('enable')
        if isinstance(enable, (list, tuple, dict)):
            return jsonify({'error': 'enable: 0 or 1'}), 400
        # PVE reads any whole number above 0 as on; only a value that is plainly off skips the check
        if enable is not None and str(enable).strip().lower() not in ('', '0', 'false', 'no', 'off'):
            from pegaprox.core import ocfs2_flows
            why = ocfs2_flows.firewall_refusal(cluster_id)
            if why:
                return jsonify({'error': why, 'code': 'OCFS2_FIREWALL_RULE_MISSING'}), 409

        r = manager._create_session().put(url, data=data, timeout=10)

        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'firewall.options_changed', f"Firewall options updated", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Firewall options updated'})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to set firewall options')}), 500


# MK Nov 2026 - pve-firewall 6.0.8 (PVE 9.3) checks the whole rule again on every update, also
# one that only toggles 'enable', and refuses rules it took before (an ICMP type with a leading
# zero or as a list, a group name over 18 characters). The rule lists hand on its 'errors' per
# rule as they are; a refused write went out as PVE's raw JSON body (the VM rule create: its
# fields as error). Now its reason as text, the fields it named as errors, its status as pve_status.
def _rule_refusal(r):
    text, errs = pve_refusal(r.text, '' if r.status_code in UPSTREAM_AUTH_STATUSES else f'HTTP {r.status_code}')
    return upstream_failure(r.status_code, text, pve_status=r.status_code, **({'errors': errs} if errs else {}))


@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/rules', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_firewall_rules(cluster_id):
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
        url = f"https://{host}:{port}/api2/json/cluster/firewall/rules"
        r = manager._create_session().get(url, timeout=5)
        
        if r.status_code == 200:
            return jsonify(r.json().get('data', []))
        return jsonify([])
    except:
        return jsonify([])


@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/rules', methods=['POST'])
@require_auth(perms=['cluster.config'])
def create_firewall_rule(cluster_id):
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
        url = f"https://{host}:{port}/api2/json/cluster/firewall/rules"
        data = request.json or {}
        
        r = manager._create_session().post(url, data=data, timeout=10)
        
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'firewall.rule_created', f"Firewall rule created", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Firewall rule created'})
        return _rule_refusal(r)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create firewall rule')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/rules/<int:pos>', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def update_firewall_rule(cluster_id, pos):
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
        url = f"https://{host}:{port}/api2/json/cluster/firewall/rules/{pos}"
        data = request.json or {}
        
        r = manager._create_session().put(url, data=data, timeout=10)
        
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'firewall.rule_updated', f"Firewall rule {pos} updated", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Firewall rule updated'})
        return _rule_refusal(r)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update firewall rule')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/rules/<int:pos>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def delete_firewall_rule(cluster_id, pos):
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
        url = f"https://{host}:{port}/api2/json/cluster/firewall/rules/{pos}"
        
        response = manager._create_session().delete(url, timeout=10)
        
        if response.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'firewall.rule_deleted', f"Firewall rule {pos} deleted", cluster=manager.config.name)
            return jsonify({'success': True, 'message': 'Firewall rule deleted'})
        return upstream_failure(response.status_code, parse_pve_error(response.text))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete firewall rule')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/groups', methods=['GET'])
@require_auth(perms=["cluster.view"])
def get_firewall_groups(cluster_id):
    """Get firewall security groups"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/firewall/groups"
        response = manager._create_session().get(url, timeout=5)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        return jsonify([])
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get firewall groups')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/aliases', methods=['GET'])
@require_auth(perms=["cluster.view"])
def get_firewall_aliases(cluster_id):
    """Get firewall aliases"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/firewall/aliases"
        response = manager._create_session().get(url, timeout=5)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        return jsonify([])
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get firewall aliases')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/firewall/ipset', methods=['GET'])
@require_auth(perms=["cluster.view"])
def get_firewall_ipsets(cluster_id):
    """Get firewall IP sets"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/firewall/ipset"
        response = manager._create_session().get(url, timeout=5)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        return jsonify([])
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get firewall IP sets')}), 500


# ============================================
# Per-VM/CT Firewall API
# ============================================

def _vm_fw_url(manager, node, vmtype, vmid, sub=''):
    host, port = manager.host, manager.api_port
    return f"https://{host}:{port}/api2/json/nodes/{node}/{vmtype}/{vmid}/firewall{sub}"


def _fw_name(data, key):
    # a name from the body for the audit text; the body went to PVE as it came, list or not
    v = data.get(key) if isinstance(data, dict) else None
    return v if isinstance(v, str) and v else None


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/options', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_firewall_options(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        r = manager._create_session().get(_vm_fw_url(manager, node, vmtype, vmid, '/options'), timeout=5)
        if r.status_code == 200:
            return jsonify(r.json().get('data', {}))
        return jsonify({})
    except:
        return jsonify({})


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/options', methods=['PUT'])
@require_auth(perms=['vm.config'])
def set_vm_firewall_options(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        data = request.json or {}
        r = manager._create_session().put(_vm_fw_url(manager, node, vmtype, vmid, '/options'), data=data, timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.options', f"VM {vmid} firewall options updated", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to set VM firewall options')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/rules', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_firewall_rules(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        url = _vm_fw_url(manager, node, vmtype, vmid, '/rules')
        r = manager._create_session().get(url, timeout=5)
        if r.status_code == 200:
            return jsonify(r.json().get('data', []))
        logging.warning(f"VM FW rules GET failed: {r.status_code} {r.text[:200]}")
        return jsonify([])
    except Exception as e:
        logging.warning(f"VM FW rules GET exception: {e}")
        return jsonify([])


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/rules', methods=['POST'])
@require_auth(perms=['vm.config'])
def create_vm_firewall_rule(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        data = request.json or {}
        url = _vm_fw_url(manager, node, vmtype, vmid, '/rules')
        r = manager._create_session().post(url, data=data, timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.rule_created', f"VM {vmid} firewall rule created", cluster=manager.config.name)
            return jsonify({'success': True})
        logging.warning(f"VM FW rule create failed: {r.status_code} data={data} pve_response={r.text[:300]}")
        return _rule_refusal(r)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create VM firewall rule')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/rules/<int:pos>', methods=['PUT'])
@require_auth(perms=['vm.config'])
def update_vm_firewall_rule(cluster_id, node, vmtype, vmid, pos):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        data = request.json or {}
        r = manager._create_session().put(_vm_fw_url(manager, node, vmtype, vmid, f'/rules/{pos}'), data=data, timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.rule_updated', f"VM {vmid} firewall rule {pos} updated", cluster=manager.config.name)
            return jsonify({'success': True})
        return _rule_refusal(r)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update VM firewall rule')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/rules/<int:pos>', methods=['DELETE'])
@require_auth(perms=['vm.config'])
def delete_vm_firewall_rule(cluster_id, node, vmtype, vmid, pos):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        r = manager._create_session().delete(_vm_fw_url(manager, node, vmtype, vmid, f'/rules/{pos}'), timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.rule_deleted', f"VM {vmid} firewall rule {pos} deleted", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete VM firewall rule')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/aliases', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_firewall_aliases(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        r = manager._create_session().get(_vm_fw_url(manager, node, vmtype, vmid, '/aliases'), timeout=5)
        if r.status_code == 200:
            return jsonify(r.json().get('data', []))
        return jsonify([])
    except:
        return jsonify([])


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/aliases', methods=['POST'])
@require_auth(perms=['vm.config'])
def create_vm_firewall_alias(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        data = request.json or {}
        r = manager._create_session().post(_vm_fw_url(manager, node, vmtype, vmid, '/aliases'), data=data, timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.alias_created',
                      f"VM {vmid} firewall alias {_fw_name(data, 'name') or '?'} created", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create VM firewall alias')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/aliases/<name>', methods=['PUT'])
@require_auth(perms=['vm.config'])
def update_vm_firewall_alias(cluster_id, node, vmtype, vmid, name):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        data = request.json or {}
        r = manager._create_session().put(_vm_fw_url(manager, node, vmtype, vmid, f'/aliases/{name}'), data=data, timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            # PVE takes 'rename' here as the new name of the alias
            rename = _fw_name(data, 'rename')
            log_audit(usr, 'vm.firewall.alias_updated',
                      f"VM {vmid} firewall alias {name} updated" + (f", renamed to {rename}" if rename and rename != name else ''),
                      cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to update VM firewall alias')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/aliases/<name>', methods=['DELETE'])
@require_auth(perms=['vm.config'])
def delete_vm_firewall_alias(cluster_id, node, vmtype, vmid, name):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        r = manager._create_session().delete(_vm_fw_url(manager, node, vmtype, vmid, f'/aliases/{name}'), timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.alias_deleted', f"VM {vmid} firewall alias {name} deleted", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete VM firewall alias')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/ipset', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_firewall_ipsets(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        r = manager._create_session().get(_vm_fw_url(manager, node, vmtype, vmid, '/ipset'), timeout=5)
        if r.status_code == 200:
            return jsonify(r.json().get('data', []))
        return jsonify([])
    except:
        return jsonify([])


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/ipset', methods=['POST'])
@require_auth(perms=['vm.config'])
def create_vm_firewall_ipset(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        data = request.json or {}
        r = manager._create_session().post(_vm_fw_url(manager, node, vmtype, vmid, '/ipset'), data=data, timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            new, old = _fw_name(data, 'name') or '?', _fw_name(data, 'rename')
            # with 'rename' PVE changes the set of that name: to the new name, or only its comment
            if old:
                action = 'vm.firewall.ipset_updated'
                what = f"IP set {old} renamed to {new}" if old != new else f"IP set {new} updated"
            else:
                action, what = 'vm.firewall.ipset_created', f"IP set {new} created"
            log_audit(usr, action, f"VM {vmid} firewall {what}", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to create VM firewall IP set')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/ipset/<name>', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_firewall_ipset_content(cluster_id, node, vmtype, vmid, name):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        r = manager._create_session().get(_vm_fw_url(manager, node, vmtype, vmid, f'/ipset/{name}'), timeout=5)
        if r.status_code == 200:
            return jsonify(r.json().get('data', []))
        return jsonify([])
    except:
        return jsonify([])


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/ipset/<name>', methods=['POST'])
@require_auth(perms=['vm.config'])
def add_vm_firewall_ipset_entry(cluster_id, node, vmtype, vmid, name):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        data = request.json or {}
        r = manager._create_session().post(_vm_fw_url(manager, node, vmtype, vmid, f'/ipset/{name}'), data=data, timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.ipset_entry_added',
                      f"VM {vmid} firewall IP set {name}: {_fw_name(data, 'cidr') or '?'} added", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to add IP set entry')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/ipset/<name>/<path:cidr>', methods=['DELETE'])
@require_auth(perms=['vm.config'])
def delete_vm_firewall_ipset_entry(cluster_id, node, vmtype, vmid, name, cidr):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        # MK Nov 2026 - one path segment, as the SDN subnet routes send theirs: '10.0.0.0/24' is
        # still one entry, a '?' in it no longer starts a query of its own
        r = manager._create_session().delete(
            _vm_fw_url(manager, node, vmtype, vmid, f"/ipset/{name}/{url_quote(cidr, safe='')}"), timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.ipset_entry_deleted', f"VM {vmid} firewall IP set {name}: {cidr} deleted",
                      cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete IP set entry')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/ipset/<name>', methods=['DELETE'])
@require_auth(perms=['vm.config'])
def delete_vm_firewall_ipset(cluster_id, node, vmtype, vmid, name):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        r = manager._create_session().delete(_vm_fw_url(manager, node, vmtype, vmid, f'/ipset/{name}'), timeout=10)
        if r.status_code == 200:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.firewall.ipset_deleted', f"VM {vmid} firewall IP set {name} deleted", cluster=manager.config.name)
            return jsonify({'success': True})
        return upstream_failure(r.status_code, r.text)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to delete VM firewall IP set')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/refs', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_firewall_refs(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        r = manager._create_session().get(_vm_fw_url(manager, node, vmtype, vmid, '/refs'), timeout=5)
        if r.status_code == 200:
            return jsonify(r.json().get('data', []))
        return jsonify([])
    except:
        return jsonify([])


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vmtype>/<vmid>/firewall/log', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_firewall_log(cluster_id, node, vmtype, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vmtype)
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error: return error
    try:
        params = {}
        if request.args.get('limit'):
            params['limit'] = request.args['limit']
        if request.args.get('start'):
            params['start'] = request.args['start']
        r = manager._create_session().get(_vm_fw_url(manager, node, vmtype, vmid, '/log'), params=params, timeout=10)
        if r.status_code == 200:
            return jsonify(r.json().get('data', []))
        return jsonify([])
    except:
        return jsonify([])


# Resource Mappings API
@bp.route('/api/clusters/<cluster_id>/datacenter/mapping/pci', methods=['GET'])
@require_auth(perms=["cluster.view"])
def get_pci_mappings(cluster_id):
    """Get PCI device mappings"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # the mappings of the whole cluster; a guest's passthrough dialog reads its own through
    # the per-guest passthrough/mappings route
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/mapping/pci"
        response = manager._create_session().get(url, timeout=5)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        return jsonify([])
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get PCI mappings')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/mapping/usb', methods=['GET'])
@require_auth(perms=["cluster.view"])
def get_usb_mappings(cluster_id):
    """Get USB device mappings"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/cluster/mapping/usb"
        response = manager._create_session().get(url, timeout=5)
        
        if response.status_code == 200:
            return jsonify(response.json().get('data', []))
        return jsonify([])
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get USB mappings')}), 500


# MK Oct 2026 - directory mappings (PVE 8.4+): a directory of the host per node, under the
# id a VM's virtiofsN names. A mapping hands that directory to every guest given it, the
# way the node's root sees it, so it is changed with cluster.config and by nobody confined
# to some guests of the cluster; its host paths are not theirs to read either. PVE checks a
# path only on the node that answers the request (assert_valid_map_list), so its rules for
# the path are held here for every node, and a node the cluster does not have is refused
# before PVE stores it.
_PVE_NODE_NAME_RE = re.compile(r'[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?')
_DIR_MAPPING_FIELDS = ('id', 'description', 'map', 'digest')


def _dir_path_problem(path):
    """'' for a path PVE takes in a directory mapping (pve-storage-path-in-property-string),
    else why not"""
    if not isinstance(path, str) or not path:
        return 'a path is required'
    if not path.startswith('/'):
        return f'{path[:80]!r} is not an absolute path'
    if not path.strip('/'):
        return 'the root directory would share the whole file system of the node'
    if len(path) > 4096:
        return 'the path is longer than 4096 characters'
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        return 'a path cannot hold control characters'
    bad = sorted({ch for ch in path if ch in ';,=()'})
    if bad:
        return 'a path cannot hold ' + ' '.join(bad)
    if path != path.rstrip():
        return 'a path cannot end with a space'
    if '..' in path.split('/'):
        return 'write the path without ".." in it'
    return ''


def _dir_mapping_fields(data, mapping_id=None):
    """({id?, description?, map?, digest?}, None) from a request body, or (None, why not).
    Creating (mapping_id None) wants an id and a map; a change wants a map, a description
    or both."""
    if not isinstance(data, dict):
        return None, 'JSON object expected'
    extra = [str(k)[:40] for k in data if k not in _DIR_MAPPING_FIELDS]
    if extra:
        return None, f'Unknown field: {extra[0]}'
    out = {}
    if mapping_id is None:
        mid = data.get('id')
        if not isinstance(mid, str) or not _MAPPING_ID_RE.fullmatch(mid):
            return None, 'The id is 2 to 64 letters, digits, - and _, and starts with a letter'
        out['id'] = mid
    elif 'id' in data and data['id'] != mapping_id:
        return None, 'The id of a mapping cannot change'
    if data.get('description') is not None:
        desc = data['description']
        if not isinstance(desc, str) or len(desc) > 4096 or any(ord(ch) < 32 or ord(ch) == 127 for ch in desc):
            return None, 'The description is one line of at most 4096 characters'
        out['description'] = desc.strip()
    if mapping_id is None or 'map' in data:
        entries = data.get('map')
        if not isinstance(entries, list) or not entries:
            return None, 'map lists at least one node with its path'
        pairs = []
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) - {'node', 'path'}:
                return None, 'Each map entry is {node, path}'
            node, path = entry.get('node'), entry.get('path')
            if not isinstance(node, str) or not _PVE_NODE_NAME_RE.fullmatch(node):
                return None, f'{str(node)[:64]!r} is not a node name'
            if any(node == n for n, _p in pairs):
                return None, f'Node {node} is listed twice'
            why = _dir_path_problem(path)
            if why:
                return None, f'{node}: {why}'
            pairs.append((node, path))
        out['map'] = pairs
    elif 'description' not in out:
        return None, 'Nothing to change: send map, description or both'
    if data.get('digest') is not None:
        if not isinstance(data['digest'], str) or not re.fullmatch(r'[0-9a-fA-F]{1,64}', data['digest']):
            return None, 'Invalid digest'
        out['digest'] = data['digest']
    return out, None


def _cluster_node_names(manager):
    """The names of the cluster's nodes, online or not (GET /nodes), None when unreadable"""
    try:
        r = manager._create_session().get(f"https://{manager.host}:{manager.api_port}/api2/json/nodes", timeout=10)
    except Exception:
        return None
    if r.status_code != 200:
        return None
    return sorted({str(n['node']) for n in (r.json().get('data') or []) if isinstance(n, dict) and n.get('node')})


def _dir_mapping_manager(cluster_id):
    """(manager, None), or (None, response) for a caller or a cluster the directory
    mappings are not open to"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return None, err
    denied = require_unconfined(cluster_id)
    if denied:
        return None, denied
    manager, error = get_connected_manager(cluster_id)
    if error:
        return None, error
    if getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return None, (jsonify({'error': 'Directory mappings are a Proxmox VE feature'}), 400)
    return manager, None


def _dir_mapping_nodes_refusal(manager, pairs):
    """None when every node of `pairs` is one of the cluster's, else the response"""
    nodes = _cluster_node_names(manager)
    if nodes is None:
        return jsonify({'error': 'Could not read the nodes of this cluster'}), 502
    unknown = [n for n, _p in pairs if n not in nodes]
    if unknown:
        return jsonify({'error': f'{unknown[0]} is not a node of this cluster'}), 400
    return None


def _pve_dir_mapping_refusal(resp, what):
    msg = parse_pve_error(resp.text, f'Proxmox refused to {what} the directory mapping')
    # a 403 of Proxmox is about the account PegaProx signs in with, not the caller (#1142)
    if resp.status_code in (401, 403):
        return upstream_failure(resp.status_code, msg)
    low = msg.lower()
    if 'already defined' in low or 'modified configuration' in low or 'digest' in low:
        return jsonify({'error': msg}), 409
    # the node that answered checks its own path, and dies (500) on one it does not have
    if resp.status_code == 400 or 'does not exist' in low or 'not a directory' in low:
        return jsonify({'error': msg}), 400
    return jsonify({'error': msg}), 502


def _dir_map_text(pairs):
    return ', '.join(f'{n}={p}' for n, p in pairs)[:400]


@bp.route('/api/clusters/<cluster_id>/datacenter/mapping/dir', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_dir_mappings(cluster_id):
    """The directory mappings of a Proxmox VE cluster (8.4 or newer), each with its path per node, and the nodes of the cluster"""
    manager, err = _dir_mapping_manager(cluster_id)
    if err:
        return err
    try:
        if _dir_mappings_missing(manager):
            return jsonify({'supported': False, 'min_version': '8.4', 'mappings': [], 'nodes': [], 'digest': ''})
        mappings, read_err = _read_mappings(manager, 'dir')
        if mappings is None:
            return jsonify({'error': read_err}), 502
        rows = [{'id': m['id'], 'description': m['description'], 'nodes': m['nodes'],
                 'entries': [{'node': e['node'], 'path': e['path']} for e in m['entries']]}
                for m in mappings]
        digest = next((m['digest'] for m in mappings if m['digest']), '')
        return jsonify({'supported': True, 'mappings': rows, 'nodes': _cluster_node_names(manager) or [],
                        'digest': digest})
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to read the directory mappings')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/mapping/dir', methods=['POST'])
@require_auth(perms=['cluster.config'])
def create_dir_mapping(cluster_id):
    """Create a directory mapping: {id, description, map: [{node, path}]}, an absolute path per node that VMs share through virtiofs"""
    manager, err = _dir_mapping_manager(cluster_id)
    if err:
        return err
    fields, why = _dir_mapping_fields(request.get_json(silent=True))
    if why:
        return jsonify({'error': why}), 400
    try:
        if _dir_mappings_missing(manager):
            return jsonify({'error': 'Directory mappings need Proxmox VE 8.4 or newer'}), 400
        refused = _dir_mapping_nodes_refusal(manager, fields['map'])
        if refused:
            return refused
        body = {'id': fields['id'], 'map': [f'node={n},path={p}' for n, p in fields['map']]}
        if fields.get('description'):
            body['description'] = fields['description']
        url = f"https://{manager.host}:{manager.api_port}/api2/json/cluster/mapping/dir"
        resp = manager._create_session().post(url, data=body, timeout=15)
        if resp.status_code != 200:
            return _pve_dir_mapping_refusal(resp, 'create')
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'mapping.dir_created', f"Directory mapping {fields['id']}: {_dir_map_text(fields['map'])}",
                  cluster=manager.config.name)
        return jsonify({'success': True, 'id': fields['id']})
    except Exception as e:
        logging.error(f"Error creating a directory mapping: {e}")
        return jsonify({'error': safe_error(e, 'Failed to create the directory mapping')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/mapping/dir/<mapping_id>', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def update_dir_mapping(cluster_id, mapping_id):
    """Change a directory mapping: {map: [{node, path}], description, digest}, map and description each optional. The map replaces the one before."""
    manager, err = _dir_mapping_manager(cluster_id)
    if err:
        return err
    if not _MAPPING_ID_RE.fullmatch(mapping_id or ''):
        return jsonify({'error': 'Invalid mapping id'}), 400
    fields, why = _dir_mapping_fields(request.get_json(silent=True), mapping_id)
    if why:
        return jsonify({'error': why}), 400
    try:
        if _dir_mappings_missing(manager):
            return jsonify({'error': 'Directory mappings need Proxmox VE 8.4 or newer'}), 400
        known, read_err = _read_mappings(manager, 'dir')
        if known is None:
            return jsonify({'error': read_err}), 502
        before = next((m for m in known if m['id'] == mapping_id), None)
        if before is None:
            return jsonify({'error': f'No directory mapping "{mapping_id}" in this cluster'}), 404
        if 'map' in fields:
            refused = _dir_mapping_nodes_refusal(manager, fields['map'])
            if refused:
                return refused
        body = {}
        if 'map' in fields:
            body['map'] = [f'node={n},path={p}' for n, p in fields['map']]
        if 'description' in fields:
            if fields['description']:
                body['description'] = fields['description']
            else:
                body['delete'] = 'description'
        if fields.get('digest'):
            body['digest'] = fields['digest']
        url = f"https://{manager.host}:{manager.api_port}/api2/json/cluster/mapping/dir/{mapping_id}"
        resp = manager._create_session().put(url, data=body, timeout=15)
        if resp.status_code != 200:
            return _pve_dir_mapping_refusal(resp, 'change')
        user = getattr(request, 'session', {}).get('user', 'system')
        old = _dir_map_text([(e['node'], e['path']) for e in before['entries']])
        what = f"'{old}' -> '{_dir_map_text(fields['map'])}'" if 'map' in fields else 'description'
        log_audit(user, 'mapping.dir_updated', f"Directory mapping {mapping_id}: {what}", cluster=manager.config.name)
        return jsonify({'success': True, 'id': mapping_id})
    except Exception as e:
        logging.error(f"Error changing a directory mapping: {e}")
        return jsonify({'error': safe_error(e, 'Failed to change the directory mapping')}), 500


@bp.route('/api/clusters/<cluster_id>/datacenter/mapping/dir/<mapping_id>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def delete_dir_mapping(cluster_id, mapping_id):
    """Remove a directory mapping. A VM whose virtiofs device names it does not start until the device is removed or the mapping is back."""
    manager, err = _dir_mapping_manager(cluster_id)
    if err:
        return err
    if not _MAPPING_ID_RE.fullmatch(mapping_id or ''):
        return jsonify({'error': 'Invalid mapping id'}), 400
    try:
        known, read_err = _read_mappings(manager, 'dir')
        if known is None:
            return jsonify({'error': read_err}), 502
        before = next((m for m in known if m['id'] == mapping_id), None)
        if before is None:
            return jsonify({'error': f'No directory mapping "{mapping_id}" in this cluster'}), 404
        url = f"https://{manager.host}:{manager.api_port}/api2/json/cluster/mapping/dir/{mapping_id}"
        resp = manager._create_session().delete(url, timeout=15)
        if resp.status_code != 200:
            return _pve_dir_mapping_refusal(resp, 'remove')
        user = getattr(request, 'session', {}).get('user', 'system')
        old = _dir_map_text([(e['node'], e['path']) for e in before['entries']])
        log_audit(user, 'mapping.dir_deleted', f"Directory mapping {mapping_id} removed (was {old})",
                  cluster=manager.config.name)
        return jsonify({'success': True})
    except Exception as e:
        logging.error(f"Error removing a directory mapping: {e}")
        return jsonify({'error': safe_error(e, 'Failed to remove the directory mapping')}), 500


# Maintenance Mode API Routes
@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/maintenance-preview', methods=['GET'])
@require_auth(perms=['node.maintenance'])
def maintenance_capacity_preview_api(cluster_id, node_name):
    # #611 — read-only pre-flight: does evacuating this node overcommit the
    # remaining nodes' RAM past `threshold`? Non-blocking hint for the UI.
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # the load of the other nodes, for a maintenance a confined caller may not start (as the
    # plan below)
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    try:
        threshold = float(request.args.get('threshold', 90))
    except (TypeError, ValueError):
        threshold = 90.0
    threshold = max(1.0, min(100.0, threshold))
    if is_incus(mgr):
        refused = incus_member_refusal(mgr, node_name)
        return refused or _incus_capacity_preview(mgr, node_name, threshold)
    try:
        return jsonify(mgr.maintenance_capacity_preview(node_name, threshold=threshold))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to compute maintenance preview')}), 500


def _incus_capacity_preview(mgr, node_name, threshold):
    """The #611 preview of an Incus member, in the shape of PegaProxManager's: its running
    guests, smallest first, each onto the other online member that is least full after it.
    MK Dec 2026 - phase 3a (#542). Incus picks the targets of an evacuation itself, so this
    is the hint it is on Proxmox VE and no more; members or guests that were not read are
    an error, not an empty cluster."""
    status = mgr.get_node_status()
    guests = mgr.get_vm_resources()
    bad = unread_failure(status, 'the members of this cluster') or unread_failure(guests, 'the guests of this cluster')
    if bad:
        return bad
    out = {'ok': True, 'threshold': threshold, 'guest_count': 0, 'total_guest_mem': 0, 'nodes': [],
           'over_threshold': [], 'headroom_sufficient': True}
    source = status.get(node_name) or {}
    if source.get('status') != 'online':
        return jsonify(dict(out, reason='node_not_online'))
    moving = [g for g in guests or () if g.get('node') == node_name and g.get('status') == 'running'
              and g.get('type') in ('qemu', 'lxc')]
    total = sum(int(g.get('mem') or 0) for g in moving)
    out.update(guest_count=len(moving), total_guest_mem=total)
    sim = {n: {'used': float(d.get('mem_used') or 0), 'total': float(d.get('mem_total') or 0),
               'pct': float(d.get('mem_percent') or 0)}
           for n, d in status.items() if n != node_name and isinstance(d, dict)
           and d.get('status') == 'online' and not d.get('maintenance_mode')}
    if not sim:
        # a single member stops its guests (Incus' auto mode), it overfills nothing
        return jsonify(dict(out, ok=not moving, reason='no_target_nodes', headroom_sufficient=not moving))
    for g in sorted(moving, key=lambda x: int(x.get('mem') or 0)):
        mem = float(int(g.get('mem') or 0))
        best = min(sim, key=lambda n: (sim[n]['used'] + mem) / sim[n]['total'] if sim[n]['total'] > 0 else float('inf'))
        sim[best]['used'] += mem
    for n in sorted(sim):
        t = sim[n]['total']
        pct = round(sim[n]['used'] / t * 100.0, 1) if t > 0 else 0.0
        out['nodes'].append({'node': n, 'current_pct': round(sim[n]['pct'], 1), 'projected_pct': pct,
                             'mem_total': int(t)})
        if pct > threshold:
            out['over_threshold'].append(n)
    out['headroom_sufficient'] = not out['over_threshold']
    out['ok'] = out['headroom_sufficient']
    return jsonify(out)


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/maintenance-plan', methods=['GET'])
@require_auth(perms=['node.maintenance'])
def maintenance_evacuation_plan(cluster_id, node_name):
    """MK Oct 2026 (#763, #954) - what moving the templates and letting negative affinity
    rules give way would change for this node's maintenance, for the dialog before it starts.
    Reads only. Templates and HA rules span the cluster: confined callers get nothing, as for
    the maintenance itself."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'supported': False})
    try:
        return jsonify(mgr.evacuation_plan(node=node_name))
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to read the maintenance plan')}), 500


def _maintenance_extras(mgr, **kw):
    """#763, #954 - what only the Proxmox manager takes; the XCP-ng one has neither."""
    return kw if getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox' else {}


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/maintenance', methods=['PUT'])
@require_auth(perms=['node.maintenance'])
def set_maintenance_mode(cluster_id, node_name):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    data = request.json or {}
    enable = data.get('enable', True)
    skip_evacuation = data.get('skip_evacuation', False)  # MK: for non-reboot updates
    usr = getattr(request, 'session', {}).get('user', 'system')
    if is_incus(mgr):
        return _incus_maintenance(mgr, cluster_id, node_name, data, enable, skip_evacuation, usr)

    if enable and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox':
        # MK Dec 2026 - a node of this cluster only: the name is the URL's, and it is kept
        # (and saved) in nodes_in_maintenance, where the reboot and shutdown route takes a
        # name from as a node
        names = _cluster_node_names(mgr)
        if names is None:
            return jsonify({'error': 'Could not read the node list of this cluster'}), 503
        if node_name not in names:
            return jsonify({'error': f'{node_name} is not a node of this cluster'}), 404

    if enable:
        # #763, #954 - the evacuation options of the rolling update, for this
        # node: its templates move with it, and the negative affinity rules over its guests
        # are off until it leaves maintenance. Both off unless asked for, Proxmox only.
        migrate_templates, relax_anti_affinity = evacuation_options(mgr, data)
        # MK Dec 2026 (#1216) - how many guests move off the node at once, 1 as they always did
        try:
            evacuation_parallel = evacuation_at_once(mgr, data)
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
        if skip_evacuation:
            migrate_templates = relax_anti_affinity = False
            evacuation_parallel = 1
        # MK Dec 2026 - a node of an OCFS2 domain goes only while the domain can spare it; a
        # domain below three nodes takes the node name typed as the admin's word. The domain
        # stays held for the node from the gate until the manager has it in maintenance, so a
        # request for another node of it meanwhile is refused as a second one
        from pegaprox.core import ocfs2_maint
        with ocfs2_maint.entering(mgr, node_name) as refused:
            if not refused and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox':
                small = ocfs2_maint.typed_text(data.get('accept_small_domain'))
                refused = ocfs2_maint.maintenance_refusal(
                    mgr, node_name, accepted=('ocfs2_domain_small',) if small == node_name else ())
            if refused:
                return jsonify({'error': refused['message'], 'code': 'OCFS2_MAINTENANCE_REFUSED',
                                'reason': refused['code'], 'typed': refused.get('typed')}), 409
            # MK Aug 2026 (#629): thread the cluster's local-disk-balance flag through so a
            # maintenance evacuation migrates local-disk VMs with --with-local-disks too,
            # like the balancer/anti-affinity path does (same config flag). Off by default,
            # so behaviour is unchanged unless "Balance VMs with Local Disks" is enabled.
            task = mgr.enter_maintenance_mode(node_name, skip_evacuation=skip_evacuation,
                                              allow_local_disks=getattr(mgr.config, 'balance_local_disks', False),
                                              **_maintenance_extras(mgr, migrate_templates=migrate_templates,
                                                                    relax_anti_affinity=relax_anti_affinity,
                                                                    who=usr,
                                                                    **({'evacuation_parallel': evacuation_parallel}
                                                                       if evacuation_parallel > 1 else {})))

        if skip_evacuation:
            log_audit(usr, 'node.maintenance_entered', f"Node {node_name} entered maintenance mode (skip_evacuation=True)", cluster=mgr.config.name)
            broadcast_action('maintenance_enter', 'node', node_name, {'status': 'completed', 'skip_evacuation': True}, cluster_id, usr)
        else:
            # MK Dec 2026 (#1216) - the number the task moves its guests with: a node that is in
            # maintenance already keeps its task, and the number asked for now changes nothing.
            # A task that carries none (XCP-ng) moves them as asked
            at_once = getattr(task, 'evacuation_parallel', None)
            log_audit(usr, 'node.maintenance_entered', f"Node {node_name} entered maintenance mode"
                      + evacuation_options_said(migrate_templates, relax_anti_affinity,
                                                at_once if isinstance(at_once, int) else evacuation_parallel),
                      cluster=mgr.config.name)
            broadcast_action('maintenance_enter', 'node', node_name, {'status': 'evacuating'}, cluster_id, usr)

        return jsonify({
            'message': f'Entering maintenance mode for {node_name}',
            'skip_evacuation': skip_evacuation,
            'warning': 'VMs not evacuated - they may be affected if update fails!' if skip_evacuation else None,
            'task': task.to_dict()
        })
    else:
        return _maintenance_exit(mgr, cluster_id, node_name, usr)

# MK Dec 2026 - Incus support, phase 3a (#542). A member is evacuated and restored by the
# member state API of Incus (core/incus_maintenance.py), after the checks above. As on Proxmox
# VE the manager takes no caller: node.maintenance and require_unconfined decide here. The
# evacuation modes are the ones of cluster.evacuate, without refresh-migrate (a live move that
# copies the disk twice); the restore takes skip, which leaves the guests where they are.
INCUS_EVACUATION_MODES = ('auto', 'migrate', 'live-migrate', 'stop', 'stateful-stop', 'force-stop')
INCUS_RESTORE_MODES = ('skip',)


def _incus_restore_mode(data):
    """(restore_mode, None) from a body or the query string, or (None, the 400)."""
    data = data if isinstance(data, dict) else {}
    mode = data.get('restore_mode', request.args.get('restore_mode'))
    if mode in (None, ''):
        return None, None
    if mode not in INCUS_RESTORE_MODES:
        return None, (jsonify({'error': 'restore_mode is skip or nothing', 'code': 'INCUS_BAD_MODE'}), 400)
    return mode, None


def _incus_maintenance(mgr, cluster_id, node_name, data, enable, skip_evacuation, usr):
    """PUT .../maintenance of an Incus member: in with an evacuation mode, or out."""
    refused = incus_member_refusal(mgr, node_name)
    if refused:
        return refused
    if not isinstance(enable, bool):
        # "false" is a string that reads as true: it would evacuate a member the client meant to bring back
        return jsonify({'error': 'enable is true or false', 'code': 'INVALID_FIELD', 'field': 'enable'}), 400
    if not enable:
        mode, bad = _incus_restore_mode(data)
        return bad or _maintenance_exit(mgr, cluster_id, node_name, usr, restore_mode=mode)
    mode = data.get('mode')
    if mode is not None and mode not in INCUS_EVACUATION_MODES:
        return jsonify({'error': f"mode is one of {', '.join(INCUS_EVACUATION_MODES)}",
                        'code': 'INCUS_BAD_MODE'}), 400
    if not isinstance(skip_evacuation, bool):
        return jsonify({'error': 'skip_evacuation is true or false'}), 400
    try:
        enter = incus_method(mgr, 'enter_maintenance_mode')
    except IncusMissing:
        return incus_missing()
    task = enter(node_name, skip_evacuation=skip_evacuation, who=usr, mode=mode)
    if task is None or getattr(task, 'status', None) == 'failed':
        # refused before anything went out (the last online member, one that is not online)
        body = {'error': getattr(task, 'error', None) or f'{node_name} was not taken into maintenance',
                'code': getattr(task, 'code', None) or 'INCUS_MAINTENANCE_REFUSED'}
        if task is not None:
            body['task'] = task.to_dict()
        return jsonify(body), 409
    said = ' (skip_evacuation=True)' if skip_evacuation else (f' (mode {mode})' if mode else '')
    log_audit(usr, 'node.maintenance_entered', f"Node {node_name} entered maintenance mode{said}",
              cluster=mgr.config.name)
    broadcast_action('maintenance_enter', 'node', node_name,
                     {'status': 'completed', 'skip_evacuation': True} if skip_evacuation else {'status': 'evacuating'},
                     cluster_id, usr)
    return jsonify({'message': f'Entering maintenance mode for {node_name}', 'skip_evacuation': skip_evacuation,
                    'warning': 'VMs not evacuated - they may be affected if update fails!' if skip_evacuation else None,
                    'task': task.to_dict()})


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/maintenance', methods=['GET'])
@require_auth(perms=['node.view'])
def get_maintenance_status(cluster_id, node_name):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK Nov 2026 - the per-node twin of /node-progress keeps to the same nodes, and a node
    # out of a confined caller's reach costs no refresh from PVE
    _nerr = require_guest_node(cluster_id, node_name)
    if _nerr:
        return _nerr
    mgr = cluster_managers[cluster_id]
    if is_incus(mgr) and not all(callable(getattr(mgr, n, None))
                                 for n in ('refresh_maintenance_status', 'get_maintenance_status')):
        return incus_missing()
    # NS: force-refresh from PVE so we don't return stale data (#141)
    mgr.refresh_maintenance_status()
    status = mgr.get_maintenance_status(node_name)
    if not status:
        return jsonify({'maintenance_mode': False})
    # node.view reaches a confined caller too: the progress, as from /node-progress
    if not sees_whole_maintenance(build_authz_user(request.session.get('user', ''), request.session),
                                  cluster_id):
        status = maintenance_without_guests(status)
    return jsonify(status)

@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/maintenance', methods=['DELETE'])
@require_auth(perms=['node.maintenance'])
def exit_maintenance_mode_api(cluster_id, node_name):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    usr = getattr(request, 'session', {}).get('user', 'system')
    if is_incus(mgr):
        # MK Dec 2026 - restore_mode=skip in the body or the query string (#542)
        mode, bad = _incus_restore_mode(request.get_json(silent=True) if request.is_json else None)
        return bad or _maintenance_exit(mgr, cluster_id, node_name, usr, restore_mode=mode)
    return _maintenance_exit(mgr, cluster_id, node_name, usr)


def _maintenance_exit(mgr, cluster_id, node_name, usr, restore_mode=None):
    """The answer of a maintenance exit. MK Dec 2026 - a node of an OCFS2 domain mounts its
    datastores again first: the exit starts that job and answers 202, the job takes the node out
    once it is through; 409 when it could not start or OCFS2 changes are off and a datastore is
    not mounted. An Incus member is restored by Incus, with restore_mode skip its guests stay."""
    in_maint = node_name in (getattr(mgr, 'nodes_in_maintenance', None) or {})
    if is_incus(mgr):
        try:
            leave = incus_method(mgr, 'exit_maintenance_mode')
        except IncusMissing:
            return incus_missing()
        success = leave(node_name, who=usr, restore_mode=restore_mode)
    else:
        success = mgr.exit_maintenance_mode(node_name, **_maintenance_extras(mgr, who=usr))
    if success:
        log_audit(usr, 'node.maintenance_exited', f"Node {node_name} exited maintenance mode"
                  + (' (restore skipped, the guests stay where they are)' if restore_mode == 'skip' else ''),
                  cluster=mgr.config.name)
        broadcast_action('maintenance_exit', 'node', node_name, {}, cluster_id, usr)
        return jsonify({'message': f'Exited maintenance mode for {node_name}'})
    held = (getattr(mgr, '_maint_exit_held', None) or {}).get(node_name) if in_maint else None
    if held:
        from pegaprox.core import ocfs2_maint
        job = ocfs2_maint.rejoin_job_of(mgr, node_name)
        if job:
            log_audit(usr, 'node.maintenance_exit_started', f"Node {node_name} leaves maintenance through the OCFS2 "
                      f"rejoin job {job}", cluster=mgr.config.name)
            return jsonify({'message': f'{node_name} mounts its OCFS2 datastores again first and then leaves '
                                       f'maintenance', 'job_id': job, 'code': 'OCFS2_REJOIN_STARTED'}), 202
        return jsonify({'error': held, 'code': 'OCFS2_REJOIN_FAILED'}), 409
    if in_maint and is_incus(mgr):
        # MK Dec 2026 - phase 3a: still in maintenance (the evacuation runs, Incus refused the
        # restore, the member was not read); the manager put why on the task
        task = (getattr(mgr, 'nodes_in_maintenance', None) or {}).get(node_name)
        return jsonify({'error': getattr(task, 'error', None) or f'{node_name} was not restored',
                        'code': 'INCUS_NOT_RESTORED'}), 409
    return jsonify({'error': f'Node {node_name} is not in maintenance mode'}), 400


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/maintenance/acknowledge', methods=['POST'])
@require_auth(perms=['node.maintenance'])
def acknowledge_maintenance_warning(cluster_id, node_name):
    """Acknowledge maintenance warning (e.g., when some VMs couldn't migrate)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    
    # Store acknowledgment in maintenance task
    if node_name in manager.nodes_in_maintenance:
        manager.nodes_in_maintenance[node_name].acknowledged = True
        
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'node.maintenance_acknowledged', f"User acknowledged maintenance warning for {node_name}", cluster=manager.config.name)
        
        # Broadcast update
        broadcast_action('maintenance_acknowledged', 'node', node_name, {}, cluster_id, user)
        
        return jsonify({'message': f'Maintenance warning acknowledged for {node_name}'})
    else:
        return jsonify({'error': f'Node {node_name} is not in maintenance mode'}), 400


# =============================================================================
# NODE CLUSTER MANAGEMENT API - Join/Remove nodes from cluster
# Added by Node Management Integration
# =============================================================================

@bp.route('/api/clusters/<cluster_id>/nodes/join/test', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def test_node_connection(cluster_id):
    """Test SSH connection to a new node and gather system info"""
    # LW: Feb 2026 - Pre-flight check before join, also detects orphaned cluster configs
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    paramiko = get_paramiko()
    if not paramiko:
        return jsonify({'error': 'SSH not available. Install paramiko: pip install paramiko'}), 500
    
    data = request.get_json() or {}
    node_ip = _validate_host(data.get('node_ip', ''))
    username = data.get('username', 'root')
    password = data.get('password', '')
    ssh_port = sanitize_int(data.get('ssh_port', 22), default=22, min_val=1, max_val=65535)

    if not node_ip:
        return jsonify({'success': False, 'error': 'Node IP is required (must be a valid hostname or IP address)'}), 400
    if not password:
        return jsonify({'success': False, 'error': 'SSH password is required'}), 400

    try:
        # Connect via SSH
        ssh = paramiko.SSHClient()
        apply_host_key_policy(ssh, paramiko)
        ssh.connect(node_ip, port=ssh_port, username=username, password=password, timeout=15)
        persist_host_keys(ssh)

        # Get hostname
        stdin, stdout, stderr = ssh.exec_command('hostname')
        hostname = _read_capped(stdout).strip()
        
        # Check if Proxmox is installed
        stdin, stdout, stderr = ssh.exec_command('pveversion 2>/dev/null || echo "NOT_INSTALLED"')
        pve_output = _read_capped(stdout).strip()
        proxmox_installed = 'NOT_INSTALLED' not in pve_output
        proxmox_version = pve_output if proxmox_installed else None
        
        # Check if already in a cluster
        stdin, stdout, stderr = ssh.exec_command('pvecm status 2>/dev/null || echo "NO_CLUSTER"')
        cluster_output = _read_capped(stdout).strip()
        already_in_cluster = 'NO_CLUSTER' not in cluster_output and 'Cluster information' in cluster_output
        
        current_cluster = None
        if already_in_cluster:
            # Extract cluster name
            for line in cluster_output.split('\n'):
                if 'Cluster Name:' in line:
                    current_cluster = line.split(':')[1].strip()
                    break
        
        # NS: Feb 2026 - Check for orphaned cluster config files
        # LW: /etc/pve/ is a FUSE mount (pmxcfs), test -f doesn't always work there
        # so we also use ls and check for leftover node directories
        stdin, stdout, stderr = ssh.exec_command(
            'test -f /etc/corosync/authkey && echo HAS_AUTHKEY; '
            'test -f /etc/corosync/corosync.conf && echo HAS_COROSYNC; '
            'ls /etc/pve/corosync.conf 2>/dev/null && echo HAS_PVE_COROSYNC; '
            'ls /etc/pve/nodes/ 2>/dev/null | wc -l'
        )
        orphan_output = _read_capped(stdout).strip()
        has_old_config = 'HAS_AUTHKEY' in orphan_output or 'HAS_COROSYNC' in orphan_output or 'HAS_PVE_COROSYNC' in orphan_output
        
        # Check if /etc/pve/nodes/ has dirs for other nodes (leftover from old cluster)
        try:
            lines = orphan_output.strip().split('\n')
            node_dir_count = int(lines[-1]) if lines[-1].isdigit() else 0
            if node_dir_count > 1:
                has_old_config = True
        except:
            pass
        
        ssh.close()
        
        return jsonify({
            'success': True,
            'info': {
                'hostname': hostname,
                'ip': node_ip,
                'proxmox_installed': proxmox_installed,
                'proxmox_version': proxmox_version,
                'already_in_cluster': already_in_cluster,
                'current_cluster': current_cluster,
                'has_old_config': has_old_config
            }
        })
        
    except paramiko.AuthenticationException:
        # the node refused the login typed here, the caller's session is fine (#1142)
        return jsonify({'success': False, 'error': 'Authentication failed. Check username/password.',
                        'code': 'UPSTREAM_AUTH'}), 502
    except paramiko.SSHException as e:
        return jsonify({'success': False, 'error': safe_error(e, 'SSH error')}), 500
    except socket.timeout:
        return jsonify({'success': False, 'error': 'Connection timeout. Check IP and network.'}), 500
    except Exception as e:
        return jsonify({'success': False, 'error': safe_error(e, 'Connection failed')}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/join', methods=['POST'])
@require_auth(perms=['cluster.admin'])
def join_node_to_cluster(cluster_id):
    """Add a new node to the Proxmox cluster"""
    # MK: Feb 2026 - This uses SSH + interactive shell because pvecm add prompts for password
    # LW: Force rejoin option added to handle nodes removed via pvecm delnode that still have stale configs
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    paramiko = get_paramiko()
    if not paramiko:
        return jsonify({'error': 'SSH not available. Install paramiko: pip install paramiko'}), 500
    
    mgr = cluster_managers[cluster_id]
    data = request.get_json() or {}
    
    node_ip = _validate_host(data.get('node_ip', ''))
    username = data.get('username', 'root')
    password = data.get('password', '')
    ssh_port = sanitize_int(data.get('ssh_port', 22), default=22, min_val=1, max_val=65535)
    link0_address = data.get('link0_address', '').strip()
    force_rejoin = data.get('force', False)  # LW: Feb 2026 - Clean old cluster config before join

    if not node_ip or not password:
        return jsonify({'success': False, 'error': 'Node IP and password are required'}), 400
    
    try:
        # Get join information from existing cluster
        # MK: Feb 2026 - Use direct API call (same as get_join_info which works)
        # instead of api_request() wrapper which was silently failing
        host, port = mgr.host, mgr.api_port
        join_url = f"https://{host}:{port}/api2/json/cluster/config/join"
        join_resp = mgr._create_session().get(join_url, timeout=10)
        
        if join_resp.status_code != 200:
            logging.error(f"Join info API returned {join_resp.status_code}: {join_resp.text[:500]}")
            return jsonify({'success': False, 'error': f'Could not get cluster join information (HTTP {join_resp.status_code})'}), 500
        
        join_info = join_resp.json().get('data', {})
        logging.info(f"[Join] Got join info keys: {list(join_info.keys()) if isinstance(join_info, dict) else type(join_info)}")
        
        # Extract fingerprint and join address from nodelist
        # Proxmox returns fingerprint per-node as 'pve_fp', not top-level
        fingerprint = ''
        join_addr = None
        
        # Check top-level first (some PVE versions)
        if isinstance(join_info, dict):
            fingerprint = join_info.get('fingerprint', '') or ''
        
        # Iterate nodelist for pve_fp and ring0_addr
        nodelist = join_info.get('nodelist', []) if isinstance(join_info, dict) else []
        for node_data in nodelist:
            if isinstance(node_data, dict):
                # Get fingerprint from first node that has it
                if not fingerprint and node_data.get('pve_fp'):
                    fingerprint = node_data['pve_fp']
                # Find best node to join to
                if not join_addr and node_data.get('ring0_addr'):
                    join_addr = node_data['ring0_addr']
                # Also try pve_addr as fallback for join address
                if not join_addr and node_data.get('pve_addr'):
                    join_addr = node_data['pve_addr']
        
        if not join_addr:
            # Fallback to cluster host
            join_addr = mgr.config.host
        
        if not fingerprint:
            # Fallback: extract fingerprint from Proxmox SSL certificate
            # Same method as get_join_info uses - this is the cert fingerprint
            # that pvecm add --fingerprint expects
            logging.warning(f"[Join] No pve_fp in API response, extracting from SSL certificate of {host}")
            fingerprint = _confirmed_api_fingerprint(
                mgr, host, port, [n.get('name') for n in nodelist if isinstance(n, dict)]) or ''
            if fingerprint:
                logging.info(f"[Join] Got SSL fingerprint: {fingerprint[:20]}...")

        if not fingerprint:
            logging.error(f"[Join] No fingerprint found! join_info type={type(join_info).__name__}, "
                         f"nodelist={len(nodelist)} entries, "
                         f"first_node_keys={list(nodelist[0].keys()) if nodelist and isinstance(nodelist[0], dict) else 'N/A'}")
            return jsonify({'success': False, 'error': 'Could not get cluster fingerprint. Check server logs for details.'}), 500
        
        # Connect to new node via SSH
        ssh = secure_ssh_client(paramiko, cluster_id=cluster_id)
        ssh.connect(node_ip, port=ssh_port, username=username, password=password, timeout=30)
        persist_host_keys(ssh)
        
        # NS: Feb 2026 - Clean old cluster config if force rejoin
        # This is needed when a node was removed from a cluster but still has
        # old corosync/pve config files (authkey, corosync.conf, etc.)
        if force_rejoin:
            logging.info(f"[Join] Force rejoin: cleaning old cluster config on {node_ip}")
            channel = ssh.invoke_shell()
            time.sleep(0.5)
            if channel.recv_ready():
                channel.recv(4096)
            
            cleanup_commands = [
                'systemctl stop pve-cluster corosync 2>/dev/null',
                'sleep 1',
                'killall -9 pmxcfs 2>/dev/null',
                'sleep 1',
                'rm -f /var/lock/pve-cluster.lck /var/lock/pvecm.lock /var/lib/pve-cluster/.pmxcfs.lockfile',
                'pmxcfs -l &',
                'sleep 3',
                'rm -f /etc/corosync/authkey',
                'rm -f /etc/corosync/corosync.conf',
                'rm -f /etc/pve/corosync.conf',
                'killall -9 pmxcfs 2>/dev/null',
                'sleep 1',
                'rm -f /var/lock/pve-cluster.lck /var/lock/pvecm.lock /var/lib/pve-cluster/.pmxcfs.lockfile',
                'systemctl start pve-cluster',
                'sleep 3',
                'echo CLEANUP_DONE',
            ]
            for cmd in cleanup_commands:
                channel.send(cmd + '\n')
                time.sleep(0.5)
            
            time.sleep(5)
            cleanup_output = ''
            for _ in range(20):
                if channel.recv_ready():
                    cleanup_output += channel.recv(4096).decode('utf-8', errors='ignore')
                if 'CLEANUP_DONE' in cleanup_output:
                    break
                time.sleep(0.5)
            
            channel.close()
            logging.info(f"[Join] Cleanup output: {cleanup_output[-500:]}")
            
            # Reconnect SSH after pve-cluster restart
            ssh.close()
            time.sleep(2)
            ssh = secure_ssh_client(paramiko, cluster_id=cluster_id)
            ssh.connect(node_ip, port=ssh_port, username=username, password=password, timeout=30)
            persist_host_keys(ssh)
        
        # Use interactive shell for pvecm add (it prompts for password)
        channel = ssh.invoke_shell()
        time.sleep(0.5)
        
        # Clear initial output
        if channel.recv_ready():
            channel.recv(4096)
        
        # Build and send the join command
        # both come from the cluster's API (or its stored host) and go into a root shell on
        # the new node: quoted like link0 below. A plain address or AA:BB:.. stays as it is
        join_cmd = f'pvecm add {shlex.quote(str(join_addr))} --fingerprint {shlex.quote(str(fingerprint))}'
        if force_rejoin:
            join_cmd += ' --force'
        if link0_address:
            join_cmd += f' --link0 {shlex.quote(link0_address)}'   # sec (audit): quote — was raw into the ssh shell
        
        channel.send(join_cmd + '\n')
        time.sleep(2)  # Wait for password prompt
        
        # Read output to check for password prompt
        output = ''
        for _ in range(10):
            if channel.recv_ready():
                output += channel.recv(4096).decode('utf-8', errors='ignore')
            time.sleep(0.5)
            if 'password' in output.lower() or 'Password' in output:
                break
        
        # Send password for the cluster root user
        channel.send(password + '\n')
        
        # Wait for completion (join can take 30-60 seconds)
        time.sleep(5)
        full_output = output
        for _ in range(60):  # Wait up to 60 seconds
            if channel.recv_ready():
                chunk = channel.recv(4096).decode('utf-8', errors='ignore')
                full_output += chunk
                if 'successfully' in chunk.lower() or 'joined' in chunk.lower():
                    break
                if 'error' in chunk.lower() or 'failed' in chunk.lower():
                    break
            time.sleep(1)
        
        channel.close()
        ssh.close()
        
        # Check result
        if 'error' in full_output.lower() or 'failed' in full_output.lower():
            # Extract error message
            error_lines = [l for l in full_output.split('\n') if 'error' in l.lower() or 'failed' in l.lower()]
            error_msg = error_lines[0] if error_lines else 'Join command failed'
            return jsonify({'success': False, 'error': error_msg}), 500
        
        # Log the action
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'cluster.node_joined', f"Node {node_ip} joined cluster", cluster=mgr.config.name)
        
        # NS: Feb 2026 - Update fallback hosts and HA after node join
        # Without this, the new node won't be a fallback target until HA's periodic 60s refresh
        def _post_join_update():
            """Background task: update fallback hosts + HA after join settles"""
            time.sleep(15)  # Wait for Proxmox cluster to sync the new node
            try:
                # Refresh connection to discover new node
                mgr.connect_to_proxmox()
                
                # Rediscover fallback hosts (includes the new node)
                if hasattr(mgr, '_auto_discover_fallback_hosts'):
                    old_fallbacks = list(mgr.config.fallback_hosts or [])
                    mgr._auto_discover_fallback_hosts()
                    new_fallbacks = list(mgr.config.fallback_hosts or [])
                    if old_fallbacks != new_fallbacks:
                        logging.info(f"[Join] Updated fallback hosts after node join: {old_fallbacks} → {new_fallbacks}")
                
                # If HA is active, update its node tracking
                if hasattr(mgr, 'ha_enabled') and mgr.ha_enabled:
                    if hasattr(mgr, '_ha_update_fallback_hosts'):
                        mgr._ha_update_fallback_hosts()
                    logging.info(f"[Join] HA fallback hosts updated after node join")
                
            except Exception as e:
                logging.warning(f"[Join] Post-join update error (non-critical): {e}")
        
        threading.Thread(target=_post_join_update, daemon=True).start()
        
        return jsonify({
            'success': True,
            'message': 'Node joined cluster'
        })
        
    except paramiko.AuthenticationException:
        return jsonify({'success': False, 'error': 'SSH authentication failed', 'code': 'UPSTREAM_AUTH'}), 502
    except Exception as e:
        logging.error(f"Error joining node to cluster: {e}")
        return jsonify({'success': False, 'error': safe_error(e, 'Failed to join node to cluster')}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/can-remove', methods=['GET'])
@require_auth(perms=['cluster.admin'])
def check_can_remove_node(cluster_id, node_name):
    """Check if a node can be safely removed from the cluster"""
    # NS: Feb 2026 - Blockers vs warnings: blockers prevent removal, warnings are recommendations
    # MK: Offline check is a warning not a blocker because pvecm delnode runs on another node
    try:
        ok, err = check_cluster_access(cluster_id)
        if not ok: return err
        _cerr = require_unconfined(cluster_id)
        if _cerr:
            return _cerr
        
        if cluster_id not in cluster_managers:
            return jsonify({'can_remove': False, 'error': 'Cluster not found', 'blockers': ['Cluster not found']}), 200
        
        mgr = cluster_managers[cluster_id]
        
        # Check maintenance status
        in_maintenance = node_name in mgr.nodes_in_maintenance
        maintenance_complete = False
        if in_maintenance:
            task = mgr.nodes_in_maintenance[node_name]
            maintenance_complete = getattr(task, 'status', None) in ['completed', 'completed_with_errors']
        
        # Check if node is offline
        is_offline = True
        try:
            host, port = mgr.host, mgr.api_port
            nodes_url = f"https://{host}:{port}/api2/json/nodes"
            nodes_resp = mgr._create_session().get(nodes_url, timeout=10)
            nodes_list = nodes_resp.json().get('data', []) if nodes_resp.status_code == 200 else []
            for n in nodes_list:
                if n.get('node') == node_name:
                    is_offline = n.get('status') != 'online'
                    break
        except Exception as e:
            logging.debug(f"[RemoveNode] Could not check node status: {e}")
        
        # Check for VMs/CTs on the node
        has_vms = False
        vm_count = 0
        try:
            host, port = mgr.host, mgr.api_port
            session = mgr._create_session()
            resources = []
            for endpoint in [f"/nodes/{node_name}/qemu", f"/nodes/{node_name}/lxc"]:
                try:
                    r = session.get(f"https://{host}:{port}/api2/json{endpoint}", timeout=10)
                    if r.status_code == 200:
                        resources += r.json().get('data', [])
                except:
                    pass
            vm_count = len(resources)
            has_vms = vm_count > 0
        except:
            pass
        
        # Determine blockers
        # MK: Feb 2026 - pvecm delnode runs on a REMAINING online node,
        # so the target node doesn't need to be offline.
        # It just needs VMs evacuated (maintenance complete).
        blockers = []
        warnings = []
        if not in_maintenance:
            blockers.append('Node must be in maintenance mode first')
        if not maintenance_complete and in_maintenance:
            blockers.append('Maintenance/evacuation must be complete')
        if has_vms:
            blockers.append(f'Node still has {vm_count} VM(s)/Container(s) - evacuate first')
        if not is_offline:
            warnings.append('Node is still online - it will be removed from cluster config. Recommended: shutdown node after removal.')
        
        can_remove = len(blockers) == 0
        
        return jsonify({
            'can_remove': can_remove,
            'in_maintenance': in_maintenance,
            'maintenance_complete': maintenance_complete,
            'is_offline': is_offline,
            'has_vms': has_vms,
            'vm_count': vm_count,
            'blockers': blockers,
            'warnings': warnings
        })
    except Exception as e:
        logging.error(f"[RemoveNode] check_can_remove error: {e}")
        return jsonify({'can_remove': False, 'error': safe_error(e, 'Failed to check node removal'), 'blockers': [safe_error(e, 'Failed to check node removal')]}), 200


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/cluster-membership', methods=['DELETE'])
@require_auth(perms=['cluster.admin'])
def remove_node_from_cluster(cluster_id, node_name):
    """Remove a node from the Proxmox cluster"""
    # LW: Feb 2026 - Runs pvecm delnode on a remaining online node, then SSHs into the
    # removed node to clean up stale configs (authkey, corosync.conf, lock files)
    # MK: IP must be resolved BEFORE delnode or we might wipe the wrong node!
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr

    # MK Apr 2026 — Validate node_name strictly. URL-routed param flows into
    # `pvecm delnode {node_name}` via SSH (line ~2617). Without validation, a
    # request like .../nodes/pve1;curl%20attacker/cluster-membership becomes a
    # shell-injection chain even though the route is gated to cluster.admin.
    # PVE/Debian node names follow RFC-1035-ish DNS rules: letter-led, then
    # letters/digits/hyphens, max ~63 chars. Reject anything else.
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9.\-]{0,62}$', node_name or ''):
        return jsonify({'success': False, 'error': 'Invalid node name'}), 400

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    paramiko = get_paramiko()
    if not paramiko:
        return jsonify({'error': 'SSH not available. Install paramiko: pip install paramiko'}), 500
    
    mgr = cluster_managers[cluster_id]
    data = request.get_json() or {}
    
    if not data.get('confirm'):
        return jsonify({'success': False, 'error': 'Confirmation required'}), 400

    # MK Dec 2026 - a node of an OCFS2 domain leaves the domain first: taken out of the
    # Proxmox VE cluster alone, every member's o2cb still counts it and its slot stays taken
    from pegaprox.core import ocfs2_members
    _member = ocfs2_members.membership_refusal(cluster_id, node_name)
    if _member:
        return jsonify({'success': False, 'error': _member[1], 'code': 'OCFS2_DOMAIN_MEMBER'}), _member[0]

    # #941 - pvecm delnode goes over SSH, and with SSH switched off the stored key used
    # to log in here all the same
    _blocked = ssh_blocked_for(mgr)
    if _blocked:
        return jsonify({'success': False, 'code': _blocked,
                        'error': 'Removing a node runs pvecm delnode over SSH, which is not '
                                 'available for this cluster'}), 409
    
    # LW: Feb 2026 - Maintenance is recommended but not strictly required
    # pvecm delnode runs on another node, not on the target
    in_maintenance = node_name in mgr.nodes_in_maintenance
    if not in_maintenance:
        logging.warning(f"[RemoveNode] {node_name} not in maintenance mode - proceeding anyway")
    
    try:
        # Get cluster credentials for SSH - same pattern as HA
        cluster_config = mgr.config
        ssh_user = node_login(cluster_config)
        ssh_key_content = getattr(cluster_config, 'ssh_key', '') or ''
        # JB Nov 2026 - both logins below went to 22 whatever the cluster had set
        ssh_port = getattr(cluster_config, 'ssh_port', 22) or 22
        
        # Find an online node to execute the removal from
        host, port = mgr.host, mgr.api_port
        nodes_url = f"https://{host}:{port}/api2/json/nodes"
        nodes_resp = mgr._create_session().get(nodes_url, timeout=10)
        nodes = nodes_resp.json().get('data', []) if nodes_resp.status_code == 200 else []
        
        online_node = None
        online_node_ip = None
        online_as = None   # whose port and password go with online_node_ip
        
        for node in nodes:
            if node.get('node') != node_name and node.get('status') == 'online':
                online_node = node.get('node')
                online_node_ip = mgr._get_node_ip(online_node)
                # its own SSH port goes with its own address, not with the cluster host
                online_as = online_node if online_node_ip else None
                online_port = ssh_port_of(cluster_config, online_node, online_node_ip) if online_node_ip else ssh_port
                # plain address for paramiko and the pin, an IPv6 one may come bracketed
                online_node_ip = bare_host(online_node_ip or cluster_config.host)
                break
        
        if not online_node:
            return jsonify({'success': False, 'error': 'No online node found to execute removal'}), 500
        
        # MK: Feb 2026 - CRITICAL: Resolve the target node's IP BEFORE removal
        # After pvecm delnode, the node is gone from cluster config and _get_node_ip
        # would return wrong/stale data, potentially wiping another node's config!
        removed_node_ip = mgr._get_node_ip(node_name) if hasattr(mgr, '_get_node_ip') else None
        removed_node_ip = bare_host(removed_node_ip) or None
        removed_port = ssh_port_of(cluster_config, node_name, removed_node_ip)
        logging.info(f"[RemoveNode] Pre-resolved IP for {node_name}: {removed_node_ip}")
        # its password too, while it is still a member (#1136)
        removed_node_password = ssh_password_to(mgr, removed_node_ip, node_name) if removed_node_ip else ''
        
        # Connect to an online node via SSH (its commands ask the transport guard, #625).
        # Each of the two nodes gets its own password where it has one (#1136)
        ssh_password = ssh_password_to(mgr, online_node_ip, online_as)
        ssh = secure_ssh_client(paramiko, cluster_id=cluster_id)
        
        # Try SSH key first, then password
        connected = False
        if ssh_key_content:
            try:
                import io
                key_file = io.StringIO(ssh_key_content)
                pkey = None
                for key_class in [paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey, getattr(paramiko, 'DSSKey', None)]:
                    if key_class is None:
                        continue
                    try:
                        key_file.seek(0)
                        pkey = key_class.from_private_key(key_file)
                        break
                    except:
                        continue
                if pkey:
                    ssh.connect(online_node_ip, port=online_port, username=ssh_user, pkey=pkey, timeout=30)
                    connected = True
            except Exception as key_err:
                logging.debug(f"[RemoveNode] SSH key auth failed: {key_err}")
        
        if not connected and ssh_password:
            ssh.connect(online_node_ip, port=online_port, username=ssh_user, password=ssh_password, timeout=30)
            connected = True
        
        if not connected:
            return jsonify({'success': False, 'error': 'Could not authenticate via SSH. Configure SSH key or password.'}), 500
        persist_host_keys(ssh)

        # Execute pvecm delnode command. MK Apr 2026: shlex.quote belt-and-braces
        # — node_name is already regex-validated at the top of the function,
        # but the second layer keeps things safe if the regex ever loosens.
        cmd = f'pvecm delnode {shlex.quote(node_name)}'
        stdin, stdout, stderr = ssh.exec_command(cmd, timeout=60)
        
        exit_code = stdout.channel.recv_exit_status()
        stdout_text = _read_capped(stdout)
        stderr_text = _read_capped(stderr)
        
        ssh.close()
        
        if exit_code != 0:
            error_msg = stderr_text or stdout_text or 'Unknown error'
            return jsonify({'success': False, 'error': f'Failed to remove node: {error_msg}'}), 500
        
        # NS: Feb 2026 - SSH into the REMOVED node and clean up old cluster config
        # pvecm delnode only updates the remaining nodes' config, the removed node
        # still has stale corosync/authkey/pve config that blocks future joins
        # IMPORTANT: removed_node_ip was resolved BEFORE pvecm delnode (see above)
        # LW: Lock files (.pmxcfs.lockfile) are the #1 reason pve-cluster won't start after cleanup
        cleanup_result = {'success': False, 'message': 'Skipped - could not determine node IP'}
        
        if removed_node_ip:
            try:
                logging.info(f"[RemoveNode] Cleaning up cluster config on removed node {node_name} ({removed_node_ip})")
                ssh_cleanup = secure_ssh_client(paramiko, cluster_id=cluster_id)
                
                # Try to connect to the removed node
                cleanup_connected = False
                ssh_password = removed_node_password
                if ssh_key_content:
                    try:
                        import io
                        key_file = io.StringIO(ssh_key_content)
                        pkey = None
                        for key_class in [paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey, getattr(paramiko, 'DSSKey', None)]:
                            if key_class is None:
                                continue
                            try:
                                key_file.seek(0)
                                pkey = key_class.from_private_key(key_file)
                                break
                            except:
                                continue
                        if pkey:
                            # no persist here: this connects to a node being REMOVED —
                            # pinning its key would wrongly reject-on-change if the node
                            # is later reinstalled and re-added.
                            ssh_cleanup.connect(removed_node_ip, port=removed_port, username=ssh_user, pkey=pkey, timeout=15)
                            cleanup_connected = True
                    except:
                        pass
                if not cleanup_connected and ssh_password:
                    try:
                        ssh_cleanup.connect(removed_node_ip, port=removed_port, username=ssh_user, password=ssh_password, timeout=15)
                        cleanup_connected = True
                    except:
                        pass
                
                if cleanup_connected:
                    # SAFETY CHECK: Verify we're on the correct node before wiping config!
                    stdin, stdout, stderr = ssh_cleanup.exec_command('hostname', timeout=10)
                    actual_hostname = _read_capped(stdout).strip()
                    
                    # LW: Case-insensitive compare - Proxmox uses lowercase node names
                    # but hostname might be "Pve1" while node_name is "pve1"
                    if actual_hostname.lower() != node_name.lower():
                        cleanup_result = {'success': False, 'message': f'Hostname mismatch! Expected {node_name} but got {actual_hostname} - cleanup ABORTED to protect wrong node'}
                        logging.error(f"[RemoveNode] CRITICAL: Hostname mismatch on {removed_node_ip}! Expected '{node_name}', got '{actual_hostname}'. Cleanup aborted!")
                        ssh_cleanup.close()
                    else:
                        # MK: Feb 2026 - Use invoke_shell for cleanup because:
                        # /etc/pve/ is a FUSE mount (pmxcfs). exec_command can't properly
                        # background pmxcfs -l. invoke_shell handles this correctly.
                        channel = ssh_cleanup.invoke_shell()
                        time.sleep(0.5)
                        if channel.recv_ready():
                            channel.recv(4096)  # clear prompt
                        
                        cleanup_commands = [
                            'systemctl stop pve-cluster corosync 2>/dev/null',
                            'sleep 1',
                            'killall -9 pmxcfs 2>/dev/null',
                            'sleep 1',
                            'rm -f /var/lock/pve-cluster.lck /var/lock/pvecm.lock /var/lib/pve-cluster/.pmxcfs.lockfile',
                            'pmxcfs -l &',
                            'sleep 3',
                            'rm -f /etc/corosync/authkey',
                            'rm -f /etc/corosync/corosync.conf', 
                            'rm -f /etc/pve/corosync.conf',
                            'killall -9 pmxcfs 2>/dev/null',
                            'sleep 1',
                            'rm -f /var/lock/pve-cluster.lck /var/lock/pvecm.lock /var/lib/pve-cluster/.pmxcfs.lockfile',
                            'systemctl start pve-cluster',
                            'echo CLEANUP_DONE',
                        ]
                        
                        for cmd in cleanup_commands:
                            channel.send(cmd + '\n')
                            time.sleep(0.5)
                        
                        # Wait for completion
                        time.sleep(5)
                        cleanup_output = ''
                        for _ in range(20):
                            if channel.recv_ready():
                                cleanup_output += channel.recv(4096).decode('utf-8', errors='ignore')
                            if 'CLEANUP_DONE' in cleanup_output:
                                break
                            time.sleep(0.5)
                        
                        channel.close()
                        ssh_cleanup.close()
                        
                        logging.info(f"[RemoveNode] Cleanup output on {node_name}: {cleanup_output[-500:]}")
                        
                        if 'CLEANUP_DONE' in cleanup_output:
                            cleanup_result = {'success': True, 'message': 'Old cluster config cleaned up'}
                            logging.info(f"[RemoveNode] Cleanup on {node_name} successful")
                        else:
                            cleanup_result = {'success': False, 'message': f'Cleanup uncertain - check node manually. Output: {cleanup_output[-200:]}'}
                            logging.warning(f"[RemoveNode] Cleanup on {node_name} uncertain")
                else:
                    cleanup_result = {'success': False, 'message': 'Could not SSH into removed node for cleanup'}
                    logging.warning(f"[RemoveNode] Could not connect to {removed_node_ip} for cleanup")
            except Exception as cleanup_ex:
                cleanup_result = {'success': False, 'message': str(cleanup_ex)}
                logging.warning(f"[RemoveNode] Cleanup error on {node_name}: {cleanup_ex}")
        
        # Clean up maintenance task
        if node_name in mgr.nodes_in_maintenance:
            del mgr.nodes_in_maintenance[node_name]

        # MK Oct 2026 (#1136) - the stored login of the node goes with it
        try:
            from pegaprox.core import node_creds
            if node_creds.forget(cluster_id, node_name):
                log_audit(getattr(request, 'session', {}).get('user', 'system'),
                          'cluster.node_credential_removed',
                          f"Dropped the stored login of node {node_name}: removed from the cluster",
                          cluster=mgr.config.name)
        except Exception as e:
            logging.warning(f"[RemoveNode] could not drop the stored login of {node_name}: {e}")
        
        # MK: Clean up excluded_nodes - remove the deleted node
        excluded = getattr(mgr.config, 'excluded_nodes', []) or []
        if node_name in excluded:
            excluded.remove(node_name)
            mgr.config.excluded_nodes = excluded
            logging.info(f"Removed {node_name} from excluded_nodes")
        
        # MK: Clean up fallback_hosts - remove IPs of deleted node
        # NS: Feb 2026 - Use pre-resolved IP (removed_node_ip) instead of _get_node_ip()
        # because _get_node_ip() queries Proxmox API which no longer knows this node after pvecm delnode!
        fallback = getattr(mgr.config, 'fallback_hosts', []) or []
        # either spelling: an IPv6 entry saved before may still carry its brackets
        _gone = [h for h in fallback if removed_node_ip and bare_host(h) == removed_node_ip]
        if _gone:
            for h in _gone:
                fallback.remove(h)
            mgr.config.fallback_hosts = fallback
            logging.info(f"Removed {removed_node_ip} from fallback_hosts")
        
        # NS: Feb 2026 - Clean up HA node status for removed node
        if hasattr(mgr, 'ha_node_status') and node_name in mgr.ha_node_status:
            with mgr.ha_lock:
                del mgr.ha_node_status[node_name]
            logging.info(f"[RemoveNode] Cleaned up HA tracking for {node_name}")
        
        # Clean up HA recovery state
        if hasattr(mgr, 'ha_recovery_in_progress'):
            mgr.ha_recovery_in_progress.pop(node_name, None)
        
        # Save changes to database
        save_config()
        
        # NS: Feb 2026 - Full fallback rediscovery in background
        # This ensures the fallback list is fully accurate after removal
        def _post_remove_update():
            """Background: rediscover fallback hosts after node removal"""
            time.sleep(5)  # Wait for cluster to settle
            try:
                mgr.connect_to_proxmox()
                if hasattr(mgr, '_auto_discover_fallback_hosts'):
                    mgr.config.fallback_hosts = []  # Clear and rediscover
                    mgr._auto_discover_fallback_hosts()
                    logging.info(f"[RemoveNode] Rediscovered fallback hosts: {mgr.config.fallback_hosts}")
                    save_config()
                if hasattr(mgr, 'ha_enabled') and mgr.ha_enabled and hasattr(mgr, '_ha_update_fallback_hosts'):
                    mgr._ha_update_fallback_hosts()
            except Exception as e:
                logging.warning(f"[RemoveNode] Post-remove update error (non-critical): {e}")
        
        threading.Thread(target=_post_remove_update, daemon=True).start()
        
        # Log the action
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'cluster.node_removed', f"Node {node_name} removed from cluster", cluster=mgr.config.name)
        
        # Broadcast the change
        broadcast_action('node_removed', 'cluster', node_name, {}, cluster_id, user)
        
        return jsonify({
            'success': True,
            'message': f'Node {node_name} has been removed from the cluster',
            'cleanup': cleanup_result
        })
        
    except paramiko.AuthenticationException:
        return jsonify({'success': False, 'error': 'SSH authentication failed. Check cluster credentials.',
                        'code': 'UPSTREAM_AUTH'}), 502
    except Exception as e:
        logging.error(f"Error removing node from cluster: {e}")
        return jsonify({'success': False, 'error': safe_error(e, 'Failed to remove node from cluster')}), 500


# Node Action API (reboot/shutdown)
@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/action/<action>', methods=['POST'])
@require_auth(perms=['node.reboot'])
def node_action_api(cluster_id, node_name, action):
    """Perform action on node (reboot, shutdown) - requires maintenance mode"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    if action not in ['reboot', 'shutdown']:
        return jsonify({'error': f'Invalid action: {action}. Valid: reboot, shutdown'}), 400
    # NS Jan 2027 - the route is node.reboot's, and switching a node off is node.power's: a role
    # allowed to reboot, with node.power denied, shut nodes down that stay off until someone
    # is at the BMC
    if action == 'shutdown' and not has_permission(_request_caller(), 'node.power'):
        return jsonify({'error': 'Shutting the node down needs the node.power permission',
                        'code': 'MISSING_PERMISSION', 'required': 'node.power'}), 403
    
    paramiko = get_paramiko()
    if not paramiko:
        return jsonify({'error': 'SSH not available. Install paramiko: pip install paramiko'}), 500
    
    mgr = cluster_managers[cluster_id]
    
    # check node is in maintenance
    if node_name not in mgr.nodes_in_maintenance:
        return jsonify({'error': f'Node {node_name} not in maintenance mode'}), 400
    
    maintenance_task = mgr.nodes_in_maintenance[node_name]
    if maintenance_task.status not in ['completed', 'completed_with_errors']:
        return jsonify({'error': 'Evacuation still in progress'}), 400

    # MK Dec 2026 - the same gate as before a rolling update's reboot: the OCFS2 domain can spare
    # the node, its next kernel runs OCFS2, a mount still there is left on the way
    from pegaprox.core import ocfs2_maint
    held = ocfs2_maint.reboot_refusal(mgr, node_name)
    if held:
        return jsonify({'error': held['message'], 'code': 'OCFS2_REBOOT_HELD', 'reason': held['code']}), 409
    
    user = getattr(request, 'session', {}).get('user', 'system')
    
    try:
        node_ip = mgr._get_node_ip(node_name)
        if not node_ip:
            return jsonify({'error': f'Could not determine IP for {node_name}'}), 500
        
        ssh = mgr._ssh_connect(node_ip, node=node_name)
        if not ssh:
            if not getattr(mgr.config, 'ssh_key', ''):
                return jsonify({'error': 'SSH connection failed'}), 500
            return jsonify({'error': 'SSH connection failed.'}), 500
        
        try:
            # Check if we're already root (common on Proxmox), past a banner of ~/.bashrc
            stdin, stdout, stderr = ssh.exec_command('id -u', timeout=15)
            uid = login_uid(_read_capped(stdout))
            is_root = (uid == '0')
            
            # Always use PTY for reliable execution. The channel of a transport is no
            # exec of the guarded client: the shutdown asks the guard itself (#625)
            transport = ssh.get_transport()
            ha_transport.guard_ssh(node_ip, 'shutdown', cluster_id=cluster_id)
            channel = transport.open_session()
            channel.get_pty()
            channel.settimeout(10)
            
            # Use shutdown commands which are more reliable
            if is_root:
                if action == 'reboot':
                    channel.exec_command('shutdown -r now')
                else:
                    channel.exec_command('shutdown -h now')
            else:
                if action == 'reboot':
                    channel.exec_command('sudo shutdown -r now')
                else:
                    channel.exec_command('sudo shutdown -h now')
            
            # Wait briefly for command to be sent
            time.sleep(2)
            
            # Try to read any output
            try:
                output = channel.recv(1024).decode()
                logging.info(f"Node {action} output: {output}")
            except:
                pass
            
            channel.close()
            ssh.close()
            
            # Audit log
            log_audit(user, f'node.{action}', f"Node {node_name} {action} initiated")
            
            # Broadcast to all clients
            broadcast_action(f'node_{action}', 'node', node_name, {}, cluster_id, user)
            
            return jsonify({
                'success': True,
                'message': f'Node {node_name} {action} initiated'
            })
            
        except Exception as e:
            ssh.close()
            logging.error(f"Error executing {action} on {node_name}: {e}")
            return jsonify({'error': safe_error(e, 'Failed to execute node action')}), 500

    except Exception as e:
        logging.error(f"Node action error: {e}")
        return jsonify({'error': safe_error(e, 'Node action failed')}), 500


# Node Update API Routes
@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/update', methods=['POST'])
@require_auth(perms=['node.update'])
def start_node_update(cluster_id, node_name):
    """Start updating a node (must be in maintenance mode unless force=true)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK Nov 2026 - English with a code the UI translates; this route answered in German
    paramiko = get_paramiko()
    if not paramiko:
        return jsonify({'error': 'SSH is not available on this server (the paramiko module is missing)',
                        'code': 'SSH_UNAVAILABLE'}), 500
    
    mgr = cluster_managers[cluster_id]
    data = request.json or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected a JSON object', 'code': 'INVALID_FIELD'}), 400
    # a missing reboot stays a reboot, as API clients know it. "false" as a string was a
    # reboot as well (and "false" for force a forced update), so both are read as booleans
    reboot = _checkbox(data.get('reboot', True))
    force = _checkbox(data.get('force', False))
    for field, value in (('reboot', reboot), ('force', force)):
        if value is None:
            return jsonify({'error': f'{field} is true or false', 'code': 'INVALID_FIELD', 'field': field}), 400
    # NS Oct 2026 - rebooting after the update is node.reboot, as on the rolling-update and
    # schedule routes; an update without one stays on node.update (#1072)
    if reboot:
        from pegaprox.utils.rbac import has_permission
        if not has_permission(build_authz_user(request.session.get('user', ''), request.session),
                              'node.reboot'):
            return jsonify({'error': 'Rebooting the node needs the node.reboot permission',
                            'code': 'MISSING_PERMISSION', 'required': 'node.reboot'}), 403
    if is_incus(mgr):
        # MK Dec 2026 - phase 3a (#542): an Incus member over SSH (core/incus_ssh.py), and only
        # a member: the name is the URL's and goes to nothing else
        refused = incus_member_refusal(mgr, node_name)
        if refused:
            return refused
        if not callable(getattr(mgr, 'start_node_update', None)):
            return incus_missing()

    # check maintenance mode (unless force)
    if not force:
        if node_name not in mgr.nodes_in_maintenance:
            return jsonify({'error': f'Node {node_name} is not in maintenance mode',
                            'code': 'NOT_IN_MAINTENANCE', 'node': node_name}), 400
        
        maintenance_task = mgr.nodes_in_maintenance[node_name]
        if maintenance_task.status not in ['completed', 'completed_with_errors']:
            return jsonify({'error': f'The evacuation of {node_name} has not finished',
                            'code': 'EVACUATION_RUNNING', 'node': node_name}), 400
    
    task = mgr.start_node_update(node_name, reboot, force)
    
    if task:
        usr = getattr(request, 'session', {}).get('user', 'system')
        mode = "(forced)" if force else "(maintenance)"
        log_audit(usr, 'node.update_started', f"Node {node_name} update started {mode}", cluster=mgr.config.name)
        return jsonify({
            'success': True,
            'message': f'Update started for {node_name}',
            'task': task.to_dict()
        })
    else:
        return jsonify({'error': f'The update of {node_name} could not be started',
                        'code': 'UPDATE_NOT_STARTED', 'node': node_name}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/update', methods=['GET'])
@require_auth(perms=['node.view'])
def get_update_status(cluster_id, node_name):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK Nov 2026 - the apt output of a node, as /node-progress: the caller's own nodes only
    _nerr = require_guest_node(cluster_id, node_name)
    if _nerr:
        return _nerr
    mgr = cluster_managers[cluster_id]
    if is_incus(mgr) and not callable(getattr(mgr, 'get_update_status', None)):
        return incus_missing()
    status = mgr.get_update_status(node_name)
    
    return jsonify(status if status else {'is_updating': False})


@bp.route('/api/clusters/<cluster_id>/node-progress', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_node_progress(cluster_id):
    """The maintenance and the update of every node that has one

    {nodes: {name: {maintenance_mode, maintenance_task, maintenance_acknowledged,
    is_updating, update_task}}}, the fields /metrics puts on a node. Both run in the
    process of the instance that started them: a member that forwards reads this on
    the leader and lays it over the /metrics it reads itself."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    # an ESXi cluster keeps a set here, and runs neither
    in_maintenance = getattr(mgr, 'nodes_in_maintenance', None)
    updating = getattr(mgr, 'nodes_updating', None)
    nodes = {}
    for name, task in (list(in_maintenance.items()) if isinstance(in_maintenance, dict) else []):
        nodes[name] = {'maintenance_mode': True, 'maintenance_task': task.to_dict(),
                       'maintenance_acknowledged': bool(task.acknowledged),
                       'is_updating': False, 'update_task': None}
    for name, task in (list(updating.items()) if isinstance(updating, dict) else []):
        entry = nodes.setdefault(name, {'maintenance_mode': False, 'maintenance_task': None,
                                        'maintenance_acknowledged': False})
        entry.update(is_updating=True, update_task=task.to_dict())
    # a confined caller gets the progress of the nodes their guests run on, not which
    # guests are in it (helpers)
    return jsonify({'nodes': node_map_for_caller(cluster_id, nodes)})


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/update', methods=['DELETE'])
@require_auth(perms=['node.update'])
def clear_update_status_api(cluster_id, node_name):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    if is_incus(mgr) and not callable(getattr(mgr, 'clear_update_status', None)):
        return incus_missing()
    success = mgr.clear_update_status(node_name)
    
    if success:
        return jsonify({'message': f'Update status cleared for {node_name}'})
    return jsonify({'error': f'No completed update found for {node_name}'}), 400


# VM Control API Routes
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/<action>', methods=['POST'])
@require_auth()
def vm_action_api(cluster_id, node, vm_type, vmid, action):
    """Perform action on VM (start, stop, shutdown, reboot, reset, suspend, resume)
    
    NS: Updated Dec 2025 - Now checks VM-specific ACLs
    A stop aborts a shutdown of the guest that still runs first (Proxmox VE 8.2 and newer;
    not for an HA resource, whose stop goes through PVE's HA stack).
    On an Incus cluster data is the id of the Incus operation, the task of the action;
    suspend and resume pause a VM and freeze a container. A guest that is not in a state
    for the action answers 409, an unknown one 404 (core/incus_guests.py vm_action).
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    logging.info(f"[VM-ACTION] Received: {action} on {vm_type}/{vmid} at {node}, cluster={cluster_id}")
    
    # check cluster access
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    valid_actions = ['start', 'stop', 'shutdown', 'reboot', 'reset', 'suspend', 'resume']
    if action not in valid_actions:
        return jsonify({'error': f'Invalid action. Valid actions: {valid_actions}'}), 400
    
    # check permission for action - now uses VM ACLs
    user = build_authz_user(request.session.get('user', ''), request.session)
    
    # NS: xapi.vm.power covers all power actions for XCP-ng clusters
    manager = cluster_managers[cluster_id]
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        required_perm = 'xapi.vm.power'
    else:
        perm_map = {
            'start': 'vm.start',
            'stop': 'vm.stop',
            'shutdown': 'vm.stop',
            'reboot': 'vm.restart',
            'reset': 'vm.restart',
            'suspend': 'vm.stop',
            'resume': 'vm.start'
        }
        required_perm = perm_map.get(action, 'vm.start')
    
    # LW: Use VM-specific ACL check instead of general permission
    # MK: Added vm_type for pool permission check
    if not user_can_access_vm(user, cluster_id, vmid, required_perm, vm_type):
        logging.warning(f"[VM-ACTION] Permission denied for {request.session['user']}: {required_perm} on VM {vmid}")
        return jsonify({'error': f'Permission denied: {required_perm}'}), 403
    
    # Check for force parameter (for force stop) - handle empty body gracefully
    force = False
    sr_confirm = False
    try:
        if request.is_json and request.data:
            data = request.get_json(silent=True) or {}
            force = data.get('force', False)
            sr_confirm = data.get('sr_confirm') is True
            logging.info(f"[VM-ACTION] Force parameter: {_sl(force)}, raw data: {request.data}")
    except Exception as e:
        logging.warning(f"[VM-ACTION] Error parsing body: {e}")

    # MK Dec 2026 (#806) - the copy a failover left at the source is not started from here
    # while the guest runs on the target; a detached copy or a replica only when confirmed
    if action in ('start', 'resume'):
        from pegaprox.background.sr_fence import start_refusals
        refused = start_refusals(cluster_id, [vmid], confirmed=sr_confirm).get(int(vmid))
        if refused:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.start_refused', f"{vm_type.upper()} {vmid} on {node}: {refused[1]}",
                      cluster=getattr(getattr(manager, 'config', None), 'name', cluster_id))
            return jsonify({'error': refused[1], 'code': refused[0]}), 409
        if sr_confirm:
            usr = getattr(request, 'session', {}).get('user', 'system')
            log_audit(usr, 'vm.start_confirmed', f"{vm_type.upper()} {vmid} on {node}: started though site "
                      f"recovery marks it as a replica or a detached copy",
                      cluster=getattr(getattr(manager, 'config', None), 'name', cluster_id))
    
    logging.info(f"[VM-ACTION] Executing {action} with force={force}")
    manager = cluster_managers[cluster_id]
    try:
        result = manager.vm_action(node, vmid, vm_type, action, force=force)
    except Exception as e:
        logging.error(f"[VM-ACTION] Unhandled error: {action} on {vm_type}/{vmid}: {e}", exc_info=True)
        return jsonify({'error': f'{action} failed'}), 500

    if result['success']:
        # Audit log
        usr = getattr(request, 'session', {}).get('user', 'system')
        upid = result.get('data')
        if action == 'start':
            # MK Dec 2026 - Proxmox VE answers with the task, whether the guest comes up stands in
            # it (the VM start guard of the OCFS2 datastores refuses there, after its wait). Said
            # as asked for here; a start that fails is audited once its task ended (start_tasks)
            log_audit(usr, 'vm.start_requested', f"{vm_type.upper()} {vmid} on {node} - start requested",
                      cluster=manager.config.name)
            from pegaprox.core import start_tasks
            start_tasks.follow(manager, cluster_id, node, vmid, vm_type, upid, usr)
        else:
            action_map = {'stop': 'vm.stopped', 'shutdown': 'vm.stopped', 'reboot': 'vm.restarted',
                          'reset': 'vm.restarted', 'suspend': 'vm.suspended', 'resume': 'vm.resumed'}
            log_audit(usr, action_map.get(action, f'vm.{action}'), f"{vm_type.upper()} {vmid} on {node} - {action}" + (" (force)" if force else ""), cluster=manager.config.name)

        # Broadcast action to all clients for real-time updates
        broadcast_action(action, vm_type, str(vmid), {'node': node, 'force': force}, cluster_id, usr)

        # NS: Push immediate resource update for faster UI feedback
        push_immediate_update(cluster_id, delay=0.5)

        # NS: Register which PegaProx user initiated this task
        if upid:
            register_task_user(upid, usr, cluster_id)

        return jsonify({'message': f'{action} successful for VM {vmid}', 'data': result.get('data')})
    else:
        # Return 400 for client errors (like LXC reset), 500 for server errors. MK Dec 2026 - an
        # Incus guest that is unknown, gone or not in a state for the action says so (#542)
        error_msg = result.get('error', 'Unknown error')
        status_code = result.get('http_status') or (400 if 'not supported' in error_msg.lower() else 500)
        return jsonify({'error': error_msg}), status_code


# MK Oct 2026 - every guest of a node in one call: start them, shut them down or move
# them away, through the node endpoints Proxmox has for that. Each guest is asked about
# on its own as in vm_action_api above, and only those go into the list Proxmox gets, so
# a caller confined to some guests of the node acts on those and on nothing else.
_NODE_GUEST_ACTIONS = {
    # action: (permission per guest, audit action, verb for the messages)
    'startall': ('vm.start', 'node.guests_started', 'start'),
    'stopall': ('vm.stop', 'node.guests_stopped', 'shut down'),
    'migrateall': ('vm.migrate', 'node.guests_migrated', 'migrate'),
}
_NODE_GUESTS_MAX = 5000
_VMID_TEXT_RE = re.compile(r'[0-9]{1,9}')


def _vmid_list(value):
    """The VMIDs of a body as ints, or None when one is no VMID"""
    out = []
    for v in value:
        if isinstance(v, bool):
            return None
        if isinstance(v, int):
            n = v
        elif isinstance(v, str) and _VMID_TEXT_RE.fullmatch(v):
            n = int(v)
        else:
            return None
        if not 1 <= n <= 999999999:
            return None
        out.append(n)
    return out


def _affinity_held(cluster_id, vmids, target):
    """{vmid: rule name} of the guests an enforced affinity rule keeps off `target`. Only
    the guests a rule names are looked at: each look reads the cluster's guest list again"""
    from pegaprox.api.history import check_affinity_violation, load_affinity_rules
    ruled = set()
    for rule in (load_affinity_rules() or {}).get('rules', []):
        if rule.get('cluster_id') == cluster_id and rule.get('enabled', True):
            ruled.update(str(v) for v in (rule.get('vm_ids') or rule.get('vms') or []))
    held = {}
    for vmid in [v for v in vmids if str(v) in ruled]:
        aff = check_affinity_violation(cluster_id, vmid, target)
        if aff.get('violation') and aff.get('enforce'):
            held[vmid] = aff.get('rule')
    return held


def _node_guest_skip(action, guest):
    """Why a guest the caller named stays out of the action, None when it takes part"""
    if action == 'startall':
        if str(guest.get('template', '')).lower() in ('1', 'true'):
            return 'template'
        if guest.get('status') == 'running':
            return 'already running'
    elif action == 'stopall' and guest.get('status') != 'running':
        return 'not running'
    return None


@bp.route('/api/clusters/<cluster_id>/nodes/<node_name>/guests/<action>', methods=['POST'])
@require_auth()
def node_guests_action_api(cluster_id, node_name, action):
    """Start, shut down or migrate the guests of one node in one go

    action is startall, stopall or migrateall. Body:
    - vms: the VMIDs to act on. Without it, every guest of the node the caller may act on
      that fits the action (the stopped ones for startall, the running ones for stopall)
    - target: (migrateall, required) the node they move to
    - maxworkers: (migrateall) migrations at the same time, 1-16, default 1
    - with_local_disks: (migrateall) move local disks along

    Answers {success, task, vms, skipped: [{vmid, reason}]}: skipped are guests named in
    vms that do not fit the action. 403 when the caller may act on none of the guests,
    400 when a VMID named is not on the node or out of the caller's reach.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    if action not in _NODE_GUEST_ACTIONS:
        return jsonify({'error': f"Invalid action. Valid actions: {', '.join(_NODE_GUEST_ACTIONS)}"}), 400
    perm, audit_action, verb = _NODE_GUEST_ACTIONS[action]
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'Only Proxmox clusters act on all guests of a node'}), 400
    from pegaprox.utils.sanitization import validate_hostname
    if not validate_hostname(node_name):
        return jsonify({'error': 'Invalid node name'}), 400

    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'JSON object required'}), 400
    wanted = data.get('vms')
    if wanted is not None:
        if not isinstance(wanted, list) or len(wanted) > _NODE_GUESTS_MAX:
            return jsonify({'error': f'vms is a list of at most {_NODE_GUESTS_MAX} VMIDs'}), 400
        wanted = _vmid_list(wanted)
        if wanted is None:
            return jsonify({'error': 'vms holds something that is no VMID'}), 400
        wanted = set(wanted)

    user = build_authz_user(request.session.get('user', ''), request.session)
    target, maxworkers, with_local_disks = None, 1, False
    if action == 'migrateall':
        target = data.get('target')
        if not isinstance(target, str) or not validate_hostname(target):
            return jsonify({'error': 'Target node is required'}), 400
        if target == node_name:
            return jsonify({'error': 'The target is the node itself'}), 400
        # MK Nov 2026 - the target rule of the single and the bulk move: a confined caller moves
        # guests onto a node their guests run on. Asked before the node lookup below, whose
        # answers would tell such a caller which nodes exist and which are online
        _nerr = require_guest_node(cluster_id, target, user=user, max_age=0)
        if _nerr:
            return _nerr
        maxworkers = data.get('maxworkers', 1)
        if isinstance(maxworkers, bool) or not isinstance(maxworkers, int) or not 1 <= maxworkers <= 16:
            return jsonify({'error': 'maxworkers is a number from 1 to 16'}), 400
        with_local_disks = data.get('with_local_disks', False)
        if not isinstance(with_local_disks, bool):
            return jsonify({'error': 'with_local_disks is true or false'}), 400
        nodes = mgr.get_node_status() or {}
        if target not in nodes:
            return jsonify({'error': f'{target} is no node of this cluster'}), 400
        tinfo = nodes.get(target) or {}
        if tinfo.get('offline') or tinfo.get('status', 'online') != 'online':
            return jsonify({'error': f'{target} is not online'}), 400

    on_node = {}
    for g in (mgr.get_vm_resources(max_age=2) or []):
        if g.get('node') != node_name or g.get('type') not in ('qemu', 'lxc'):
            continue
        try:
            on_node[int(g.get('vmid'))] = g
        except (TypeError, ValueError):
            continue
    allowed = {vmid: g for vmid, g in on_node.items()
               if (wanted is None or vmid in wanted)
               and user_can_access_vm(user, cluster_id, vmid, perm, g.get('type'))}
    if not allowed:
        return jsonify({'error': f'Permission denied: {perm}'}), 403
    if wanted is not None:
        # one answer for a guest elsewhere and one out of reach: which is which stays unsaid
        refused = sorted(wanted - set(allowed))
        if refused:
            return jsonify({'error': f"Not on {node_name} or out of reach: "
                                     f"{', '.join(str(v) for v in refused[:20])}"}), 400

    act, skipped = [], []
    for vmid in sorted(allowed):
        why = _node_guest_skip(action, allowed[vmid])
        if why is None:
            act.append(vmid)
        elif wanted is not None:
            skipped.append({'vmid': vmid, 'reason': why})

    if action == 'startall' and act:
        # MK Dec 2026 (#806) - never the copies a failover left at the source, nor a detached
        # copy or a replica: those are started one by one, confirmed
        from pegaprox.background.sr_fence import start_refusals
        for vmid, (code, why) in start_refusals(cluster_id, act).items():
            act.remove(vmid)
            skipped.append({'vmid': vmid, 'reason': why, 'code': code})

    if action == 'migrateall' and act:
        # an enforced affinity rule holds a guest back, as in bulk_migrate_api
        for vmid, rule in _affinity_held(cluster_id, act, target).items():
            act.remove(vmid)
            skipped.append({'vmid': vmid, 'reason': f"affinity rule '{rule}'"})

    if not act:
        return jsonify({'error': f'No guest on {node_name} to {verb}', 'skipped': skipped}), 400

    try:
        result = mgr.node_guests_action(node_name, action, act, target=target,
                                        maxworkers=maxworkers, with_local_disks=with_local_disks)
    except Exception as e:
        logging.error(f"[NODE-GUESTS] {action} on {node_name}: {e}", exc_info=True)
        return jsonify({'error': f'{verb} failed'}), 500
    if not result.get('success'):
        return jsonify({'error': parse_pve_error(result.get('error'), f'{verb} failed')}), 500

    usr = request.session.get('user', 'system')
    ids = ', '.join(str(v) for v in act[:50]) + (' ...' if len(act) > 50 else '')
    # a start is asked for here: Proxmox VE starts each guest in a task of its own, and a guest
    # that does not come up is said once the node's task ended (start_tasks)
    said = f"Node {node_name}: start requested for {len(act)} guest(s)" if action == 'startall' else \
        f"Node {node_name}: {verb} {len(act)} guest(s)" + (f" to {target}" if target else '')
    log_audit(usr, audit_action, f"{said} ({ids})", cluster=mgr.config.name)
    task = result.get('task')
    if task:
        register_task_user(task, usr, cluster_id)
    if action == 'startall':
        from pegaprox.core import start_tasks
        start_tasks.follow_node(mgr, cluster_id, node_name, task, usr,
                                {v: allowed[v].get('type') for v in act})
    broadcast_action(action, 'node', node_name, {'vms': act, 'target': target}, cluster_id, usr)
    push_immediate_update(cluster_id, delay=1.0)
    return jsonify({'success': True, 'task': task, 'vms': act, 'skipped': skipped})


@bp.route('/api/clusters/<cluster_id>/nextid', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_next_vmid_api(cluster_id):
    # check cluster access
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    result = mgr.get_next_vmid()

    if not result['success']:
        return jsonify({'error': result['error']}), 500

    # NS Sep 2026 — when the caller's tenant has a VMID range, hand back the next free id INSIDE
    # it rather than PVE's global next. Without this the range would only ever be a rejection at
    # create time: the dialog pre-fills from here, so a user would be offered an id their own
    # tenant is then not allowed to use. Falls straight back to PVE's answer when no range is set
    # (every install that has not configured one) or when the range is full.
    try:
        from pegaprox.utils.rbac import tenant_vmid_range, quota_tenant
        from pegaprox.api.helpers import acting_user
        # MK Jan 2027 - the tenant the caller acts in (rbac.quota_tenant), not the stored one
        _start, _end = tenant_vmid_range(quota_tenant(acting_user() or {}))
        if _start:
            # the ESXi migration picks its automatic VMID with the same helper (#1339)
            from pegaprox.core.target_vmid import free_ids
            _free = next(free_ids(mgr.get_vm_resources() or [], _start, _end), None)
            if _free is not None:
                return jsonify({'vmid': _free, 'range': [_start, _end]})
            return jsonify({'vmid': result['vmid'], 'range': [_start, _end],
                            'range_exhausted': True})
    except Exception as _re:
        logging.debug(f"[vmid-range] nextid fallback to cluster-wide: {_re}")

    return jsonify({'vmid': result['vmid']})


_RESIZE_RE = re.compile(r'(\+)?(\d+(?:\.\d+)?)([KMGT]?)', re.I)
# a replication job makes its replica at its first run, on its schedule (a weekly one too)
_REPLICA_HOLD_TTL = 8 * 86400


def _int_or(v, default):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _node_cores(manager, node):
    """CPU threads of a node from the status the manager keeps, None when it has none"""
    try:
        st = (manager.get_node_status() or {}).get(node) or {}
        n = (st.get('cpuinfo') or {}).get('cpus') or st.get('maxcpu')
        return int(n) if n and int(n) > 0 else None
    except Exception:
        return None


def _imported_size_gb(manager, node, value):
    """GB of the image a new disk is filled from (import-from=STORAGE:VOLUME), as its
    storage lists it; None when it cannot be told (a path, no answer). The OCFS2 fill check
    reads it the same way"""
    from pegaprox.core.manager import import_image_bytes
    from pegaprox.utils.rbac import property_string, GIB
    _, opts = property_string(value, 'file')
    size = import_image_bytes(manager, node, opts.get('import-from') or '')
    return size / GIB if size else None


def _new_volumes_gb(manager, node, values):
    """GB the new volumes of these config or create values allocate, as the tenant quota
    counts them: a disk filled from an image at the size its storage lists for the image,
    more than any quota (QUOTA_UNKNOWN) when that cannot be read. The config change and the
    create count with this one. MK Dec 2026"""
    from pegaprox.utils.rbac import drive_new_gb, QUOTA_UNKNOWN
    total = 0.0
    for k, v in values.items():
        gb = drive_new_gb(k, v)
        if gb >= QUOTA_UNKNOWN:
            gb = _imported_size_gb(manager, node, v) or QUOTA_UNKNOWN
        total += gb
    return total


def _config_growth(manager, node, vm_type, vmid, updates):
    """What a config change adds to a guest: more cores, more memory, new volumes
    ('storage:32' allocates 32 GB). None when it touches none of them, so the guest's
    config is read only when there is something to compare.

    MK Oct 2026 - in every spelling Proxmox VE takes: a drive or mount point with its
    file=/volume= key written out, memory as 'current=N', a disk filled from an image
    (import-from: the image's size, more than any quota when that is unknown), and a
    container whose core limit is deleted, which then runs on every core of its node. The
    current values are the guest's own config (its raw keys), not the defaults."""
    from pegaprox.utils.rbac import memory_mb, raw_guest_config, QUOTA_UNKNOWN
    if is_incus(manager):
        # MK Dec 2026 - limits.cpu, limits.memory and the root size, as Incus keys them
        return incus_method(manager, 'config_growth')(node, vmid, vm_type, updates)
    new_gb = _new_volumes_gb(manager, node, updates)
    deleted = {p.strip() for p in str(updates.get('delete') or '').split(',') if p.strip()}
    cpu = {'cores', 'sockets'} & (set(updates) | deleted)
    mem = 'memory' in updates or 'memory' in deleted
    if not (cpu or mem or new_gb):
        return None
    got = manager.get_vm_config(node, vmid, vm_type) or {}
    if not isinstance(got, dict) or got.get('success') is False:
        # without the guest's config only the new volumes are known
        return {'disk_gb': new_gb} if new_gb else None
    cur = raw_guest_config(got)
    adds = {'disk_gb': new_gb}
    if cpu and vm_type == 'qemu':
        cores, sockets = _int_or(cur.get('cores'), 1), _int_or(cur.get('sockets'), 1)
        new_cores = 1 if 'cores' in deleted else _int_or(updates.get('cores', cores), cores)
        new_sockets = 1 if 'sockets' in deleted else _int_or(updates.get('sockets', sockets), sockets)
        adds['cores'] = new_cores * new_sockets - cores * sockets
    elif cpu:
        # a container without cores is not limited: all of its node's
        unlimited = _node_cores(manager, node) or QUOTA_UNKNOWN
        cores = _int_or(cur.get('cores'), 0) or unlimited
        if 'cores' in deleted:
            new = unlimited
        else:
            new = _int_or(updates.get('cores'), cores) if 'cores' in updates else cores
        adds['cores'] = new - cores
    if mem:
        old = memory_mb(cur.get('memory'), 512)
        new = 512 if 'memory' in deleted else memory_mb(updates.get('memory'), old)
        adds['memory_gb'] = (new - old) / 1024.0
    return adds


def _rollback_growth(manager, node, vm_type, vmid, snapname):
    """What a rollback adds: the snapshot's config (Proxmox VE keeps it with the snapshot)
    against the guest's config now. None when either cannot be read."""
    from urllib.parse import quote
    from pegaprox.utils.rbac import config_footprint
    if vm_type not in ('qemu', 'lxc'):
        return None
    if is_incus(manager):
        return incus_method(manager, 'rollback_growth')(node, vmid, vm_type, snapname)
    r = manager._api_get(f"https://{manager.host}:{manager.api_port}/api2/json/nodes/{node}/{vm_type}/"
                         f"{vmid}/snapshot/{quote(str(snapname), safe='')}/config", timeout=15)
    snap = r.json().get('data') if r.status_code == 200 else None
    got = manager.get_vm_config(node, vmid, vm_type) or {}
    if not isinstance(snap, dict) or not isinstance(got, dict) or got.get('success') is False:
        return None
    node_cores = _node_cores(manager, node) if vm_type == 'lxc' else None
    then = config_footprint(snap, vm_type, node_cores)
    now = config_footprint(got, vm_type, node_cores)
    return {k: then[k] - now[k] for k in ('cores', 'memory_gb', 'disk_gb')}


def _xcp_rollback_growth(manager, node, vm_type, vmid, snapname):
    """MK Jan 2027 - the same for XCP-ng: VM.revert gives the guest the vCPUs, memory and
    disks its snapshot holds in a XAPI record of its own, set here against what the quota
    counts for the guest now. A snapshot that is there and could not be measured counts as
    more than any quota, as an image of unknown size does. None where the guest has no
    snapshot of that name: the rollback finds none either."""
    from pegaprox.utils.rbac import guest_footprint, QUOTA_UNKNOWN
    dims = ('cores', 'memory_gb', 'disk_gb')
    snap = manager.get_snapshot_size(node, vmid, vm_type, snapname)
    if not isinstance(snap, dict):
        return None
    if snap.get('success') is not True:
        return dict.fromkeys(dims, QUOTA_UNKNOWN) if snap.get('found') is True else None
    then = guest_footprint(snap)
    # no size to be had for the guest as it is: the whole snapshot counts as growth
    now = guest_size(manager, node, vm_type, vmid)
    return {k: then[k] - now.get(k, 0) for k in dims}


def rollback_growth(manager, node, vm_type, vmid, snapname):
    """What a rollback to `snapname` adds to the tenant quota, on any cluster type (the route
    and the client portal ask the same)"""
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        return _xcp_rollback_growth(manager, node, vm_type, vmid, snapname)
    return _rollback_growth(manager, node, vm_type, vmid, snapname)


def _xcp_config_growth(manager, node, vm_type, vmid, updates):
    """The same for XCP-ng, whose config change takes vcpus and memory (read as
    xcpng.update_vm_config reads them), against the guest's XAPI record"""
    from pegaprox.core.xcpng import xapi_memory_bytes
    if 'vcpus' not in updates and 'memory' not in updates:
        return None
    got = manager.get_vm_config(node, vmid, vm_type) or {}
    cur = (got.get('config') or {}) if isinstance(got, dict) else {}
    adds = {}
    if 'vcpus' in updates:
        new = _int_or(updates.get('vcpus'), None)
        if new is not None:
            adds['cores'] = max(1, new) - _int_or(cur.get('vcpus'), 0)
    if 'memory' in updates:
        new = xapi_memory_bytes(updates.get('memory'))
        if new is not None:
            adds['memory_gb'] = (new - _int_or(cur.get('memory'), 0)) / 1024.0 ** 3
    return adds or None


def _resize_growth(manager, node, vm_type, vmid, disk, size):
    """GB a disk resize adds: '+10G' adds ten, '50G' what lies above the disk's size now.
    On XCP-ng as XAPI reads it (xcpng.xapi_resize_bytes): no unit below 4096 is GB, a '+'
    changes nothing, and the size is always the new total."""
    from pegaprox.utils.rbac import size_to_gb, QUOTA_SIZE_RE, raw_guest_config, GIB
    if is_incus(manager):
        return incus_method(manager, 'resize_growth')(node, vmid, vm_type, disk, size)
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        from pegaprox.core.xcpng import xapi_resize_bytes
        want = xapi_resize_bytes(size)
        if want is None:
            return None             # XAPI refuses it too
        got = manager.get_vm_config(node, vmid, vm_type) or {}
        disks = ((got.get('config') or {}).get('disks') or []) if isinstance(got, dict) else []
        have = next((d for d in disks if isinstance(d, dict)
                     and str(disk) in (str(d.get('id', '')), str(d.get('uuid', '')))), None)
        # a disk whose size is not known grows by all of it at most
        return {'disk_gb': (want - float((have or {}).get('size') or 0)) / GIB}
    m = _RESIZE_RE.fullmatch(str(size).strip())
    if not m:
        return None                 # Proxmox refuses what it cannot read
    gb = size_to_gb(m.group(2), m.group(3))
    if m.group(1):
        return {'disk_gb': gb}
    got = manager.get_vm_config(node, vmid, vm_type) or {}
    have = QUOTA_SIZE_RE.search(str(raw_guest_config(got).get(disk) or ''))
    if not have:
        return None                 # no size to grow from in the config: open, as the quota is
    return {'disk_gb': gb - size_to_gb(have.group(1), have.group(2))}


def _incus_clone(cluster_id, manager, user, node, vm_type, vmid, data):
    """The Incus arm of the clone route. The new guest gets its vmid from PegaProx once Incus
    made it (by its uuid), so a newid in the body is refused, as a tenant VMID range is: the
    ids of the map cannot keep to one. The tenant quota counts the source's size and a guest.
    MK Dec 2026 (#542)"""
    refused = _incus_new_guest_refusal(data, 'newid')
    if refused:
        return refused
    from pegaprox.utils.sanitization import validate_hostname
    _tn = data.get('target_node')
    if _tn and not (isinstance(_tn, str) and validate_hostname(_tn)):
        return jsonify({'error': 'Invalid target node'}), 400
    kw = {k: data.get(k) for k in ('name', 'target_node', 'target_storage', 'description')}
    kw['full'] = data.get('full', True)
    return _incus_write(cluster_id, manager, user, 'clone_vm', (node, vmid, vm_type, None), kw=kw,
                        what=f'clone of {vm_type} {vmid}',
                        grow=lambda: dict(guest_size(manager, node, vm_type, vmid), vms=1),
                        hold={'cluster_id': cluster_id, 'vmid': None}, held_while_running=True,
                        audit=('vm.cloned', f"{vm_type.upper()} {vmid} clone started"
                                            + (f" as '{_sl(str(data.get('name')))[:63]}'" if data.get('name') else "")),
                        ok=lambda r: {'message': f'Clone of {vmid} started', 'newid': None,
                                      'data': r.get('data') or r.get('task')})


def _incus_new_guest_refusal(config, field):
    """Why a create or clone body cannot go to an Incus cluster as it is, None when it can:
    a VM ID is PegaProx's to hand out there (400), and a tenant with a VMID range cannot be
    kept to it (403 TENANT_VMID_RANGE, 503 when the range cannot be read)."""
    if config.get(field) not in (None, ''):
        return jsonify({'error': f'{field}: an Incus guest gets its VM ID from PegaProx once it exists',
                        'code': 'INCUS_NO_VMID', 'field': field}), 400
    from pegaprox.utils.rbac import tenant_vmid_range, quota_tenant, TenantRangeUnknown
    from pegaprox.api.helpers import acting_user
    try:
        me = acting_user() or {}
        start, end = tenant_vmid_range(quota_tenant(me))
    except TenantRangeUnknown:
        start = None
    except Exception as e:
        logging.error(f"[vmid-range] Incus create: the range could not be read: {e}")
        start = None
    if start is None:
        return jsonify({'error': 'Cannot verify the tenant VMID range right now - check the server logs',
                        'code': 'TENANT_VMID_RANGE', 'field': field}), 503
    if start:
        return jsonify({'error': f'Your tenant keeps its guests to the VM IDs {start}-{end}, which an Incus '
                                 f'cluster cannot keep to', 'code': 'TENANT_VMID_RANGE', 'field': field}), 403
    return None


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/clone', methods=['POST'])
@require_auth()   # vm.clone is the per-VM check's, see create_snapshot_api
def clone_vm_api(cluster_id, node, vm_type, vmid):
    """Clone a VM or container"""
    # tenant check
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK: Check pool permission for vm.clone
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.clone', vm_type):
        return jsonify({'error': 'Permission denied: vm.clone'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.clone')
    if denied: return denied

    manager = cluster_managers[cluster_id]
    data = request.json or {}
    method = data.get('method', 'copy')
    if method not in ('copy', 'reflink'):
        return jsonify({'error': "method: 'copy' or 'reflink'"}), 400
    if method == 'reflink':
        # MK Dec 2026 - a fast clone runs a step as root on a node of the OCFS2 domain: never for
        # a caller confined to part of the cluster, never through another site
        if request.session.get('fed_relay'):
            return jsonify({'error': 'A fast clone is started at the site that leads the cluster',
                            'code': 'relayed'}), 403
        _cerr = require_unconfined(cluster_id, user=user)
        if _cerr:
            return _cerr
    if is_incus(manager):
        return _incus_clone(cluster_id, manager, user, node, vm_type, vmid, data)
    # MK Nov 2026 - on Proxmox VE the target node goes into the Cloud-Init config path below:
    # a node name only (XCP-ng takes no target and its host names may hold spaces)
    from pegaprox.utils.sanitization import validate_hostname
    _tn = data.get('target_node')
    if _tn and getattr(manager, 'cluster_type', 'proxmox') not in ('xcpng', 'esxi') \
            and not (isinstance(_tn, str) and validate_hostname(_tn)):
        return jsonify({'error': 'Invalid target node'}), 400

    # NS Oct 2026 - a clone is a new guest, so it keeps to what a restore into a new VMID
    # asks: the tenant's VMID range for a VMID the caller names, and for a caller confined
    # here a node one of their own guests lives on (#1081)
    newid = data.get('newid')
    from pegaprox.utils.rbac import acts_as_admin
    if not acts_as_admin(user):
        from pegaprox.utils.rbac import check_tenant_vmid, quota_tenant
        from pegaprox.api.pbs import _authz_restore_node
        if newid:
            _rok, _rmsg = check_tenant_vmid(quota_tenant(user), newid)
            if not _rok:
                return jsonify({'error': _rmsg}), 403
        elif getattr(manager, 'cluster_type', 'proxmox') == 'proxmox':
            # MK Dec 2026 - without newid the clone took Proxmox VE's next ID below, wherever the
            # tenant's range was: one with a range gets the lowest free ID of it, as a create does.
            # XCP-ng picks its own ID whatever we pass, so the quota hold keeps its next ID there
            newid, _nopick = _range_vmid_for(manager, cluster_id, quota_tenant(user),
                                             'newid', hold=True)
            if _nopick:
                return _nopick
        _nerr = _authz_restore_node(cluster_id, data.get('target_node') or node, user)
        if _nerr:
            _let_go_picks()
            return _nerr

    # MK Oct 2026 - a clone is a new guest the size of its source: the tenant quota counts it,
    # and holds it until the new guest shows on the cluster
    _qerr, _qwarn = tenant_quota_gate(user, f'clone of {vm_type} {vmid}',
                                      lambda: dict(guest_size(manager, node, vm_type, vmid), vms=1),
                                      cluster=manager.config.name,
                                      hold={'cluster_id': cluster_id, 'vmid': newid})
    if _qerr:
        _let_go_picks()
        return _qerr

    if not newid:
        # Get next available VMID
        next_result = manager.get_next_vmid()
        if next_result['success']:
            newid = next_result['vmid']
            quota_hold_alive(vmids=[newid])
        else:
            return jsonify({'error': 'Could not get next VMID'}), 500

    if method == 'reflink':
        from pegaprox.core import ocfs2_clone
        from pegaprox.utils.audit import get_client_ip
        if not str(newid).isdigit() or not 1 <= int(newid) <= 999999999:
            return jsonify({'error': 'newid: a VM id'}), 400
        # the Cloud-Init keys go into the create of the new VM, not onto it afterwards
        try:
            job = ocfs2_clone.start(cluster_id, manager, node, vmid, int(newid), name=data.get('name'),
                                    description=data.get('description'), target_node=data.get('target_node'),
                                    target_storage=data.get('target_storage'),
                                    ci={k: data[k] for k in ocfs2_clone.CI_KEYS if data.get(k)},
                                    user=request.session.get('user', ''), ip=get_client_ip())
        except ocfs2_clone.CloneRefused as e:
            _let_go_picks()
            return jsonify({'error': e.message, 'code': e.code}), e.status
        # vm.cloned is written by the job once the clone exists: a job that fails made none
        push_immediate_update(cluster_id, delay=0.5)
        return jsonify({'success': True, 'method': 'reflink', 'newid': int(newid), 'job_id': job['id'],
                        **({'quota_warning': _qwarn} if _qwarn else {})}), 202

    result = manager.clone_vm(
        node=node,
        vmid=vmid,
        vm_type=vm_type,
        newid=int(newid),
        name=data.get('name'),
        full=data.get('full', True),
        target_node=data.get('target_node'),
        target_storage=data.get('target_storage'),
        description=data.get('description')
    )
    
    if result['success']:
        # #194: apply Cloud-Init config to cloned QEMU VM (before first boot)
        _ci_warn = ''
        if vm_type == 'qemu':
            ci_params = {}
            for ci_key in ('ciuser', 'cipassword', 'sshkeys', 'ipconfig0', 'ipconfig1', 'nameserver', 'searchdomain'):
                if data.get(ci_key):
                    ci_params[ci_key] = data[ci_key]
            if ci_params and getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
                # NS Nov 2026 - an XCP-ng clone has no task id and no config endpoint to put these on
                _ci_warn = 'The clone was started, but Cloud-Init settings are applied on Proxmox clusters only.'
            elif ci_params:
                _ci_why = ''
                try:
                    upid = result.get('data')
                    if upid and not manager._wait_for_task(node, upid, timeout=600):
                        _ci_why = 'the clone task did not finish'
                    else:
                        clone_node = data.get('target_node') or node
                        ci_url = f"https://{manager.host}:{manager.api_port}/api2/json/nodes/{clone_node}/qemu/{newid}/config"
                        # JB Nov 2026 - all of it goes in this one request, so a refusal loses user, password, keys and
                        # address together, and the guest comes up without them while the clone reads as a success
                        ci_resp = manager._api_post(ci_url, data=ci_params)
                        if ci_resp.status_code != 200:
                            _ci_why = parse_pve_error(ci_resp.text, f'HTTP {ci_resp.status_code}')
                        else:
                            logging.info(f"[CLONE] Applied Cloud-Init config to VM {newid}: {list(ci_params.keys())}")
                except Exception as e:
                    # an exception names hosts and ports: the log gets it, the caller a fixed text
                    _ci_why = safe_error(e, 'an internal error occurred')
                if _ci_why:
                    logging.warning(f"[CLONE] Cloud-Init config failed for {newid}: {_ci_why}")
                    _ci_warn = f"The clone was started, but its Cloud-Init settings were not applied: {_ci_why}"

        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'vm.cloned', f"{vm_type.upper()} {vmid} cloned to {newid}" + (f" as '{data.get('name')}'" if data.get('name') else ""), cluster=manager.config.name)

        # NS: Register PegaProx user for this task
        upid = result.get('data')
        if upid:
            register_task_user(upid, user, cluster_id)

        # NS: Push immediate update for live UI
        push_immediate_update(cluster_id, delay=0.5)

        return jsonify({
            'message': f'Clone started: {vmid} -> {newid}',
            'newid': newid,
            'data': result.get('data'),
            **({'quota_warning': _qwarn} if _qwarn else {}),
            **({'cloudinit_warning': _ci_warn} if _ci_warn else {}),
        })
    else:
        _let_go_picks()
        return _manager_failed(result)


# MK Sep 2026 (#959) - the console answer carries the datacenter keymap so the
# browser can stop emulating a US keyboard when the cluster is not running one. /cluster/options
# is a value nobody touches twice in a year, and the console path has its own latency history
# (#713/#777/#782), so it gets a short TTL instead of a round trip per console open.
_DC_KEYMAP_TTL = 300
_dc_keymap_cache = {}


def _datacenter_keymap(cluster_id, manager):
    """Configured VNC keymap of the datacenter, '' when none is set.

    The per-VM `keyboard` option is deliberately not consulted: PVE deprecates it in favour
    of this one, and reading it would cost another round trip on the console path. A VM that
    overrides it just stays on the old US behaviour - no worse than before.
    """
    if getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return ''
    hit = _dc_keymap_cache.get(cluster_id)
    if hit and (time.time() - hit[0]) < _DC_KEYMAP_TTL:
        return hit[1]
    try:
        url = f"https://{manager.host}:{manager.api_port}/api2/json/cluster/options"
        resp = manager._create_session().get(url, timeout=4)
        if resp.status_code != 200:
            return ''
        keymap = (resp.json().get('data') or {}).get('keyboard') or ''
    except Exception as exc:
        # not worth failing a console over; the browser falls back to what it did before
        logging.debug(f"[VNC] keymap lookup failed for {_sl(str(cluster_id))}: {_sl(str(exc))}")
        return ''
    _dc_keymap_cache[cluster_id] = (time.time(), keymap)
    return keymap


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/console', methods=['GET'])
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/vnc', methods=['GET'])
@require_auth()
def get_console_ticket(cluster_id, node, vm_type, vmid):
    """Get VNC console ticket for VM - NS: Now uses VM ACLs"""
    # #625 - the vncproxy call below starts a console on the node
    refused = standby_console_refusal()
    if refused:
        return refused
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # NS Oct 2026 (#1101) - every console reads its caller by the account's own row:
    # the whole-table read behind build_authz_user answers {} when it fails
    user = resolve_authz_user(request.session)
    if not user:
        return jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401

    mgr = cluster_managers[cluster_id]
    console_perm = 'xapi.vm.view' if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng' else 'vm.console'
    if not user_can_access_vm(user, cluster_id, vmid, console_perm, vm_type):
        return jsonify({'error': f'Permission denied: {console_perm}'}), 403

    result = mgr.get_vnc_ticket(node, vmid, vm_type)

    if result.get('success'):
        # NS: log who opened the console
        usr = request.session.get('user', 'unknown')
        log_audit(usr, 'vm.console', f'VNC console opened: {vm_type}/{vmid} on {node}', cluster=mgr.config.name)

        # NS Jul 2026 — tag the vncproxy task with the PegaProx user who opened it,
        # so the taskbar shows YOUR user (not the shared PVE credential). Every other
        # task-creating action registers; the console path was the one that never did.
        if result.get('upid'):
            register_task_user(result['upid'], usr, cluster_id)

        # MK Apr 2026 — Stable VNC Mode (D). Frontend opt-in via ?stable=1.
        # Returns an additional AES-256-GCM session key + handle the WS handler
        # picks up on connect. Inner-encryption layer survives TLS-inspection
        # middleboxes that re-encrypt the outer TLS and modify binary RFB bytes.
        if request.args.get('stable') == '1':
            try:
                from pegaprox.utils import vnc_crypto
                import base64 as _b64
                import secrets as _secrets
                key = vnc_crypto.generate_session_key()
                sid = _secrets.token_urlsafe(16)
                vnc_crypto.stash_session_key(sid, key)
                result['stable'] = {
                    'session_id': sid,
                    'key_b64': _b64.b64encode(key).decode('ascii'),
                    'frame_format': 'aes256-gcm-seq32-iv96',
                    'protocol_version': 1,
                }
            except Exception as _enc_err:
                logging.warning(f"[VNC] stable-mode key generation failed (falling back to plain): {_enc_err}")

        # #959 - which keyboard the guest side thinks it has. The paste helper in the
        # browser needs it to decide whether its US shift emulation still applies.
        result['keymap'] = _datacenter_keymap(cluster_id, mgr)

        return jsonify(result)
    return jsonify({'error': result.get('error', 'Failed')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/spice', methods=['GET'])
@require_auth()
def get_spice_console(cluster_id, node, vm_type, vmid):
    """MK Aug 2026 — SPICE console as a downloadable virt-viewer .vv file (like PVE's
    own web UI): opens in remote-viewer, full SPICE (audio / USB / multi-monitor).
    Same authz as the VNC console (vm.console + per-VM ACL). remote-viewer tunnels the
    SPICE stream through the PVE host's pveproxy, so it works behind a single public IP."""
    # #625 - once the .vv file is out, remote-viewer talks to the node and PegaProx is
    # not in the path any more, so this route is the only place to say no
    refused = standby_console_refusal()
    if refused:
        return refused
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    if vm_type != 'qemu':
        return jsonify({'error': 'SPICE is only available for QEMU VMs'}), 400

    user = resolve_authz_user(request.session)
    if not user:
        return jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401
    mgr = cluster_managers[cluster_id]
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.console', vm_type):
        return jsonify({'error': 'Permission denied: vm.console'}), 403

    result = mgr.get_spice_ticket(node, vmid, vm_type)
    if not result.get('success'):
        e = str(result.get('error', 'Failed'))
        # PVE returns 'no spice port' when the VM's display isn't SPICE (vga != qxl/virtio-gl)
        if 'no spice port' in e.lower():
            return jsonify({'error': 'This VM has no SPICE display — set its Display to SPICE (qxl) first.'}), 409
        return jsonify({'error': e}), 500

    data = result.get('data') or {}
    # Assemble the [virt-viewer] .vv. PVE's spiceproxy keys already map 1:1 to the
    # virt-viewer connection fields; the multi-line 'ca' PEM has to be single-line with
    # escaped newlines so the INI parser keeps it intact.
    lines = ['[virt-viewer]']
    if 'type' not in data:
        lines.append('type=spice')
    for k, v in data.items():
        if v is None:
            continue
        val = str(v)
        if k == 'ca':
            val = val.replace('\r\n', '\n').replace('\n', '\\n')
        lines.append(f'{k}={val}')
    vv = '\n'.join(lines) + '\n'

    log_audit(request.session.get('user', 'unknown'), 'vm.console',
              f'SPICE console opened: {vm_type}/{vmid} on {node}', cluster=mgr.config.name)
    resp = Response(vv, mimetype='application/x-virt-viewer')
    resp.headers['Content-Disposition'] = f'attachment; filename="spice-{cluster_id}-{vmid}.vv"'
    resp.headers['Cache-Control'] = 'no-store'
    return resp


# NS Jun 2026 — framebuffer grab for the "Console Available" tile preview.
# Uses QEMU `screendump` over qm monitor (NOT vncproxy) — a vncproxy shows up
# as a "console opened" task in the PVE log on every grab, which spammed the
# log; screendump is invisible there. Needs node exec (API /execute or SSH);
# on API-token-only clusters without SSH it just fails and the tile shows the
# icon. Cached so re-renders don't re-run qm monitor.
_vm_screenshot_cache = {}          # {f"{cid}:{vmid}": (mono_ts, png_bytes)}
_vm_screenshot_lock = threading.Lock()
_VM_SCREENSHOT_TTL = 60.0
# MK Sep 2026 — a screenshot that fails used to cache nothing, so every tile poll
# redid the whole SSH-screendump-then-RFB dance. Each attempt holds one slot of the
# bounded request pool for as long as it takes to time out, and a wall of tiles for
# guests that can't be grabbed will sit on all of them — which is what starves the
# console and the SSE stream. Remember the failure too, just for less long.
_VM_SCREENSHOT_FAIL_TTL = 120.0


def _vnc_tunnel_wanted(mgr):
    """vnc_tunnel is set and SSH to the nodes may go out. The tunnel is an SSH login like
    any other - with SSH switched off (#941) it logged in with the stored key regardless,
    from every tile poll. Without it the console goes direct, as when the tunnel fails.
    MK Dec 2026 - never behind a reverse proxy: the tunnel's SSH login would go to the
    proxy host, which is no node; the console goes through the proxy like the API."""
    if via_proxy_of(mgr.config):
        return False
    return bool(getattr(mgr.config, 'vnc_tunnel', False)) and not ssh_blocked_for(mgr)


# NS Jun 2026 — RFB fallback for the console tile. screendump (qm monitor) is the
# primary grab, but it comes back empty/black for some guests — the big one being
# Windows on the virtio-gpu / QXL driver, where the HMP dump just doesn't render.
# In that case pull ONE frame straight off the vncproxy (RFB), which works no matter
# the guest GPU because it's QEMU's own VNC server. shared=1 so we don't kick an open
# console. Costs a single "console opened" line in the PVE log, hence fallback-only.
def _screenshot_via_rfb(mgr, node, vm_type, vmid, max_width=480, timeout=10):
    import urllib.request, urllib.parse, json as _json, ssl as _ssl
    import websocket as ws_client
    from pegaprox.utils import vnc_grab
    host, port = mgr.host, mgr.api_port

    ssl_ctx = _ssl.create_default_context()
    # NS Jul 2026 (CodeAnt) — gate TLS verify on the per-cluster ssl_verify flag
    # (default off: PVE ships self-signed; honoured when the admin enables it).
    _verify_tls = bool(getattr(mgr, '_ssl_verify', False))
    if not _verify_tls:
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = _ssl.CERT_NONE

    # NS Sep 2026 — this used to mint its own ticket with a raw urllib call against
    # mgr.auth_host. Two things wrong with that. auth_host is the REGISTERED node, which
    # stops answering the moment a cluster fails over — every other call follows
    # current_host and keeps working, so screenshots broke on their own and stayed broken.
    # And a bare urlopen sidesteps the pooled session, so each tile refresh opened fresh
    # TLS connections to :8006 outside urllib3's pool — the connection churn that took
    # consoles down in #713.
    #
    # mint_console_auth_ticket walks reachable candidates now, and the vncproxy POST goes
    # through the manager's pooled, already-authenticated session.
    pve_ticket, csrf_token = mgr.mint_console_auth_ticket(with_csrf=True)
    if not pve_ticket:
        # no password on the cluster (API-token-only), or every node refused. Either way
        # the websocket leg below needs a PVEAuthCookie, so stop here with something the
        # caller can log instead of burning the timeout on a handshake that cannot work.
        raise IOError("no PVE session ticket available for this cluster (API-token-only?)")

    # The vncproxy POST must go out as the SAME identity that will open the websocket —
    # PVE ties the PVEVNC ticket to the requester. On a cluster configured with an API
    # token the pooled session sends Authorization, PVE honours the token, and the
    # cookie-authenticated websocket is then a different user: "invalid PVEVNC ticket".
    # Setting Authorization to None drops it for this one request while keeping the
    # pooled connection, so we stay inside urllib3's pool.
    vnc_url = f"https://{host}:{port}/api2/json/nodes/{node}/{vm_type}/{vmid}/vncproxy"
    vnc_resp = mgr._create_session().post(
        vnc_url, data={'websocket': '1'}, timeout=10,
        headers={'Authorization': None,
                 'Cookie': f'PVEAuthCookie={pve_ticket}',
                 'CSRFPreventionToken': csrf_token or ''},
    )
    if vnc_resp.status_code != 200:
        raise IOError(f"vncproxy refused: HTTP {vnc_resp.status_code}")
    vnc_data = vnc_resp.json().get('data') or {}
    vnc_ticket = vnc_data['ticket']
    vnc_port = vnc_data['port']

    # optional SSH tunnel for clusters where the API port isn't directly reachable
    # MK Sep 2026 (#956) - was a literal 8006 and broke the screenshot tile for any
    # cluster reachable on a forwarded port, the same way the console did.
    _api_port = getattr(mgr, 'api_port', 8006) or 8006
    tunnel_endpoint = None
    target_host, target_port = host, _api_port
    try:
        if _vnc_tunnel_wanted(mgr):
            from pegaprox.utils import vnc_tunnel as _vt
            _ssh_user = node_login(mgr.config)
            _ssh_port = getattr(mgr.config, 'ssh_port', 22) or 22
            tunnel_endpoint = _vt.acquire(
                cluster_id=getattr(mgr, 'id', ''), pve_host=host,
                ssh_user=_ssh_user, ssh_port=_ssh_port,
                ssh_key_content=getattr(mgr.config, 'ssh_key', '') or '',
                ssh_password=ssh_password_to(mgr, host),
                target_host='127.0.0.1', target_port=_api_port,
            )
            target_host, target_port = '127.0.0.1', tunnel_endpoint.local_port
    except Exception as te:
        logging.warning(f"[Screenshot] RFB tunnel setup failed ({te}) — direct")
        tunnel_endpoint = None
        target_host, target_port = host, _api_port

    encoded_ticket = url_quote(vnc_ticket, safe='')
    pve_ws_path = f"/api2/json/nodes/{node}/{vm_type}/{vmid}/vncwebsocket?port={vnc_port}&vncticket={encoded_ticket}"
    pve_ws_url = f"wss://{target_host}:{target_port}{pve_ws_path}"
    pve_ws = None
    try:
        pve_ws = ws_client.create_connection(
            pve_ws_url,
            sslopt=_pve_ws_sslopt(_verify_tls, host, target_host),
            header={"Cookie": f"PVEAuthCookie={pve_ticket}"},
            host=f"{host}:{port}",
            redirect_limit=0,
            timeout=timeout,
        )
        _refuse_ws_redirect(pve_ws)
        img = vnc_grab.grab_frame(pve_ws, vnc_ticket, timeout=timeout)
    finally:
        try:
            if pve_ws: pve_ws.close()
        except Exception:
            pass
        try:
            if tunnel_endpoint: tunnel_endpoint.stop()
        except Exception:
            pass

    # same blank-guard as screendump — a genuinely-off display shouldn't render a black tile
    ex = img.getextrema()
    if max(hi for _lo, hi in ex) <= 10:
        raise IOError("blank framebuffer (display likely off)")
    return vnc_grab.to_png_thumbnail(img, max_width=max_width)


def grab_vm_frame(mgr, node, vm_type, vmid, max_width=480):
    """One PNG of a guest's display: screendump first, one RFB frame when that gives nothing.
    Raises when neither does. The console tile and the boot screenshots of a DR test
    failover (background/sr_boot_shots.py) both take theirs here. MK Oct 2026"""
    from pegaprox.utils import vnc_grab
    try:
        return vnc_grab.screendump_to_png(mgr, node, vmid, max_width=max_width, timeout=20)
    except Exception as e:
        # screendump came back empty/blank, or can't run (API-token-only / no SSH).
        # The common one is Windows on virtio-gpu/QXL - qm monitor screendump renders
        # nothing there, so the tile only ever showed the icon. Fall back to a one-off
        # RFB frame off the vncproxy (guest-GPU-independent) before giving up.
        logging.info(f"[Screenshot] screendump failed {vm_type}/{vmid}@{node}: {e} - trying RFB")
    try:
        return _screenshot_via_rfb(mgr, node, vm_type, vmid, max_width=max_width, timeout=10)
    except Exception as e2:
        logging.info(f"[Screenshot] RFB fallback also failed {vm_type}/{vmid}@{node}: {e2}")
        raise


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/screenshot', methods=['GET'])
@require_auth()
def get_vm_screenshot(cluster_id, node, vm_type, vmid):
    # #625 - a screendump runs qm monitor on the node, the fallback opens a vncproxy
    refused = standby_console_refusal()
    if refused:
        return refused
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    if vm_type != 'qemu':
        # LXC consoles are a terminal, not a framebuffer — nothing to screenshot
        return jsonify({'error': 'screenshot only available for qemu'}), 400

    user = resolve_authz_user(request.session)
    if not user:
        return jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401
    mgr = cluster_managers[cluster_id]
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'screenshot only available on proxmox'}), 400
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.console', vm_type):
        return jsonify({'error': 'Permission denied: vm.console'}), 403
    # MK Nov 2026 (#1224) - the screendump runs on <node> over SSH with the cluster's key
    # or password: a node of this cluster, never an address from the URL
    try:
        _member = node in (mgr.nodes or {})
    except Exception:
        _member = False
    if not _member:
        return jsonify({'error': 'Node not found in this cluster'}), 404

    cache_key = f"{cluster_id}:{vmid}"
    now = time.monotonic()
    if request.args.get('fresh') != '1':
        with _vm_screenshot_lock:
            hit = _vm_screenshot_cache.get(cache_key)
        # a remembered failure short-circuits before we touch the cluster at all
        if hit and hit[1] is None and (now - hit[0]) < _VM_SCREENSHOT_FAIL_TTL:
            return jsonify({'error': 'screenshot unavailable', 'cached': True}), 502
        if hit and hit[1] is not None and (now - hit[0]) < _VM_SCREENSHOT_TTL:
            resp = current_app.response_class(hit[1], mimetype='image/png')
            resp.headers['Cache-Control'] = 'private, max-age=60'
            resp.headers['X-Screenshot-Cache'] = 'hit'
            return resp

    # screendump via qm monitor — no vncproxy, so no "console opened" PVE task
    try:
        png = grab_vm_frame(mgr, node, vm_type, vmid, max_width=480)
    except Exception as e2:
        with _vm_screenshot_lock:
            _vm_screenshot_cache[cache_key] = (time.monotonic(), None)
        return jsonify({'error': f'screenshot unavailable: {e2}'}), 502

    with _vm_screenshot_lock:
        _vm_screenshot_cache[cache_key] = (time.monotonic(), png)
        # keep the cache from growing unbounded on big estates
        if len(_vm_screenshot_cache) > 512:
            oldest = sorted(_vm_screenshot_cache.items(), key=lambda kv: kv[1][0])[:128]
            for k, _ in oldest:
                _vm_screenshot_cache.pop(k, None)

    resp = current_app.response_class(png, mimetype='image/png')
    resp.headers['Cache-Control'] = 'private, max-age=60'
    resp.headers['X-Screenshot-Cache'] = 'miss'
    return resp


# MK Apr 2026 — HTTP-polling fallback for the VNC proxy. Used when the WS
# leg between browser and PegaProx is killed by a security middlebox (rare
# but real: CrowdStrike with WS DPI on, Zscaler strict mode). Same auth, same
# Stable-Mode crypto, same SSH tunnel for the second leg — only the transport
# changes from "one persistent WSS" to "many short HTTPS POSTs". Higher latency,
# but goes through anything that allows plain HTTPS.
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/vnc-poll', methods=['POST'])
@require_auth()
def vnc_poll(cluster_id, node, vm_type, vmid):
    """Action-dispatched HTTP-polling endpoint for VNC.

    Body shapes:
      {action: 'open',  enc_session?: '...'}    -> {ok, poll_id, ...}
      {action: 'send',  poll_id, data_b64}      -> {ok, sent}
      {action: 'recv',  poll_id, max_wait?}     -> {ok, chunks_b64, closed}
      {action: 'close', poll_id}                -> {ok}

    An open counts on the console budgets of the console sockets: 429 (code
    ACCOUNT_CONSOLES_FULL) when the account holds PEGAPROX_MAX_CONSOLES_PER_USER consoles,
    503 (code CONSOLES_FULL) when the instance holds PEGAPROX_MAX_CONSOLES, each with the
    reason and the close_code a console socket gets.
    """
    from pegaprox.utils import vnc_polling as _poll
    body = request.get_json(silent=True) or {}
    action = body.get('action')

    # All actions need cluster + perm checks
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    user = resolve_authz_user(request.session)
    if not user:
        return jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401
    mgr = cluster_managers[cluster_id]
    console_perm = 'xapi.vm.view' if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng' else 'vm.console'
    if not user_can_access_vm(user, cluster_id, vmid, console_perm, vm_type):
        return jsonify({'error': f'Permission denied: {console_perm}'}), 403

    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': 'invalid vm_type'}), 400

    # ───── action: open ─────
    if action == 'open':
        # MK Dec 2026 - on the budgets of the console sockets, before PVE is asked for anything:
        # the open made a PVE console that no limit counted, so an account at its console limit
        # opened as many more as it liked this way. Every way it ends lets go of its place
        from flask import after_this_request
        from pegaprox.utils.realtime import hold_console, release_websocket
        from pegaprox.utils.auth import request_credential
        poll_id = _poll.new_poll_id()
        ended, opened = [], []

        def _ended_from_outside():
            # its session ended, or its next console needs the place
            ended.append(True)
            _poll.end_later(poll_id)
        _sid, _tok = request_credential()
        console_key, room = hold_console(user.get('username') or request.session.get('user', ''),
                                         _ended_from_outside, sid=_sid, token_id=_tok)
        if console_key is None:
            reason, close_code = _console_full(room)
            return jsonify({'error': reason, 'code': 'CONSOLES_FULL' if room is False else 'ACCOUNT_CONSOLES_FULL',
                            'close_code': close_code}), 503 if room is False else 429

        @after_this_request
        def _let_go_unless_opened(response):
            # a session that opened lets go when it ends (VncPollSession.stop)
            if not opened:
                release_websocket(console_key)
            return response

        # acquire PVE auth + vncproxy ticket (mirrors the WS handler flow)
        import urllib.request, urllib.parse, json as _json, ssl as _ssl
        import websocket as ws_client
        import base64 as _b64
        host, port = mgr.host, mgr.api_port

        ssl_ctx = _ssl.create_default_context()
        # NS Jul 2026 (CodeAnt) — gate TLS verify on the per-cluster ssl_verify flag
        # (default off: PVE ships self-signed; honoured when the admin enables it).
        _verify_tls = bool(getattr(mgr, '_ssl_verify', False))
        if not _verify_tls:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = _ssl.CERT_NONE
        from pegaprox.core.manager import pve_opener
        opener = pve_opener(ssl_ctx)

        # #955 - a token cluster has no password to log in with, see _console_uses_token
        _token_auth = _console_uses_token(mgr)
        pve_ticket = csrf_token = None
        _reuse_manager_auth = _token_auth
        try:
            if not _token_auth:
                login_data = urllib.parse.urlencode({
                    'username': mgr.config.user,
                    'password': mgr.config.pass_,
                }).encode('utf-8')
                login_req = urllib.request.Request(
                    f"https://{mgr.auth_host}:{port}/api2/json/access/ticket", data=login_data, method='POST'
                )
                with opener.open(login_req, timeout=10) as r:
                    login_result = _json.loads(r.read().decode('utf-8'))
                pve_ticket = login_result['data']['ticket']
                csrf_token = login_result['data']['CSRFPreventionToken']

            # MK Apr 2026 (#352 follow-up) — same single-vncproxy fix applies
            # to the polling endpoint. If JS provides pve_port + pve_ticket in
            # the open body, reuse them so noVNC's RFB password matches PVE's.
            pve_port_q = body.get('pve_port')
            pve_ticket_q = body.get('pve_ticket')
            _ppt_ok, _ppt_port = _safe_vnc_passthrough(pve_port_q, pve_ticket_q)
            if pve_port_q and pve_ticket_q and _ppt_ok:
                vnc_ticket = pve_ticket_q
                vnc_port = _ppt_port
                _reuse_manager_auth = True
            elif _token_auth:
                vnc_ticket, vnc_port = _vncproxy_via_manager(mgr, node, vm_type, vmid)
            else:
                vnc_url = f"https://{host}:{port}/api2/json/nodes/{node}/{vm_type}/{vmid}/vncproxy"
                vnc_req = urllib.request.Request(vnc_url, data=urllib.parse.urlencode({'websocket': '1'}).encode('utf-8'), method='POST')
                vnc_req.add_header('Cookie', f'PVEAuthCookie={pve_ticket}')
                vnc_req.add_header('CSRFPreventionToken', csrf_token)
                with opener.open(vnc_req, timeout=10) as r:
                    vnc_result = _json.loads(r.read().decode('utf-8'))
                vnc_ticket = vnc_result['data']['ticket']
                vnc_port = vnc_result['data']['port']
        except Exception as e:
            return jsonify({'error': f'pve auth/proxy failed: {e}'}), 502

        encoded_ticket = url_quote(vnc_ticket, safe='')
        pve_ws_path = f"/api2/json/nodes/{node}/{vm_type}/{vmid}/vncwebsocket?port={vnc_port}&vncticket={encoded_ticket}"

        # Optional SSH tunnel (same path as WS handler)
        tunnel_endpoint = None
        target_host = host
        target_port = port          # MK Sep 2026 (#956): the cluster's API port
        try:
            if _vnc_tunnel_wanted(mgr):
                from pegaprox.utils import vnc_tunnel as _vt
                _ssh_user = node_login(mgr.config)
                _ssh_port = getattr(mgr.config, 'ssh_port', 22) or 22
                tunnel_endpoint = _vt.acquire(
                    cluster_id=cluster_id, pve_host=host,
                    ssh_user=_ssh_user, ssh_port=_ssh_port,
                    ssh_key_content=getattr(mgr.config, 'ssh_key', '') or '',
                    ssh_password=ssh_password_to(mgr, host),
                    target_host='127.0.0.1', target_port=port,
                )
                target_host = '127.0.0.1'
                target_port = tunnel_endpoint.local_port
                logging.info(f"[VncPoll] tunnel routed via 127.0.0.1:{target_port} → SSH → {host}:{port}")
        except Exception as te:
            logging.warning(f"[VncPoll] tunnel setup failed ({te}) — direct WSS to PVE")
            tunnel_endpoint = None
            target_host = host
            target_port = port

        pve_ws_url = f"wss://{target_host}:{target_port}{pve_ws_path}"
        try:
            pve_ws = ws_client.create_connection(
                pve_ws_url,
                sslopt=_pve_ws_sslopt(_verify_tls, host, target_host),
                header=_pve_console_ws_auth(mgr, pve_ticket,
                                            reuse_manager_auth=_reuse_manager_auth),
                host=f"{host}:{port}",          # the node, also through the tunnel
                redirect_limit=0,
                timeout=VNC_PVE_CONNECT_TIMEOUT,
            )
            _refuse_ws_redirect(pve_ws)
            _apply_vnc_socket_options(pve_ws.sock)
        except Exception as e:
            try:
                if tunnel_endpoint: tunnel_endpoint.stop()
            except Exception: pass
            return jsonify({'error': f'pve ws connect failed: {e}'}), 502

        # Optional Stable-Mode crypto
        crypto_session = None
        enc_sid = body.get('enc_session')
        if enc_sid:
            try:
                from pegaprox.utils import vnc_crypto as _vc
                key = _vc.claim_session_key(enc_sid)
                if key:
                    crypto_session = _vc.VncCryptoSession(key)
            except Exception as ce:
                logging.warning(f"[VncPoll] crypto setup failed ({ce}) — plain mode")

        sess = _poll.VncPollSession(
            poll_id=poll_id,
            pve_ws=pve_ws,
            tunnel_endpoint=tunnel_endpoint,
            crypto_session=crypto_session,
            cluster_id=cluster_id,
            vm_type=vm_type,
            vmid=vmid,
            host=host,
        )
        sess.console_key = console_key
        opened.append(sess)
        _poll.register(sess)
        if ended:
            # ended from outside while PVE was asked
            _poll.drop(poll_id)
            return jsonify({'error': 'The console was ended while it opened: its session ended, or a newer '
                                     'console of it took its place'}), 409
        log_audit(request.session.get('user', 'unknown'), 'vm.console',
                  f'VNC poll session opened: {vm_type}/{vmid} on {node}', cluster=mgr.config.name)
        logging.info(f"[VncPoll] open id={sess.poll_id[:8]} {vm_type}/{vmid}@{node} crypto={'on' if crypto_session else 'off'} tunnel={'on' if tunnel_endpoint else 'off'}")
        return jsonify({
            'ok': True,
            'poll_id': sess.poll_id,
            'transport': 'http-polling',
            'recv_max_wait': _poll.RECV_LONG_POLL_DEFAULT,
        })

    # All other actions require an existing poll_id
    poll_id = body.get('poll_id') or ''
    sess = _poll.get(poll_id)
    if not sess:
        return jsonify({'error': 'unknown or expired poll session'}), 404
    if sess.cluster_id != cluster_id or sess.vm_type != vm_type or sess.vmid != vmid:
        return jsonify({'error': 'poll session does not match resource'}), 403

    if action == 'send':
        try:
            n = sess.send(body.get('data_b64', ''))
        except Exception as e:
            return jsonify({'error': f'send failed: {e}', 'closed': sess.closed}), 502
        return jsonify({'ok': True, 'sent': n})

    if action == 'recv':
        max_wait = float(body.get('max_wait', 5.0) or 5.0)
        chunks = sess.recv(max_wait=max_wait)
        import base64 as _b64
        return jsonify({
            'ok': True,
            'chunks_b64': [_b64.b64encode(c).decode('ascii') for c in chunks],
            'closed': sess.closed,
        })

    if action == 'close':
        _poll.drop(poll_id)
        return jsonify({'ok': True})

    return jsonify({'error': f'unknown action {action!r}'}), 400


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/shell', methods=['POST'])
@require_auth(perms=['node.shell'])
def get_node_shell_ticket(cluster_id, node):
    """Get shell ticket for node - requires node.shell permission"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # a root shell on a node: not for a caller who reaches this cluster only through a VM
    # ACL or a pool grant, the same rule as the node shell socket
    from pegaprox.api.helpers import require_unconfined
    denied = require_unconfined(cluster_id)
    if denied:
        return denied
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    result = mgr.get_node_shell_ticket(node)
    
    # audit - shell access is sensitive
    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'node.shell_access', f"Shell access requested for node {node}", cluster=mgr.config.name)
    
    if result['success']:
        return jsonify(result)
    else:
        return jsonify({'error': result['error']}), 500


def _get_vm_config_response(cluster_id, node, vm_type, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied

    mgr = cluster_managers[cluster_id]
    try:
        result = mgr.get_vm_config(node, vmid, vm_type)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        logging.warning(f"[API] Cluster {cluster_id} unreachable for vm config: {e}")
        return jsonify({'error': 'Cluster temporarily unreachable', 'offline': True}), 503

    if result['success']:
        config = result['config']
        if isinstance(config, dict) and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox':
            # MK Oct 2026 - a config opened here is a fresh entry for the search index
            # MK Dec 2026 (#1404) - with the state status/current gave right after it: an
            # entry without one is no stopped guest's list for the disks export
            current = config.get('status')
            state = current.get('status') if isinstance(current, dict) else None
            guest_index.ingest(cluster_id, vm_type, vmid, config.get('raw'),
                               state if isinstance(state, str) and state else None, node)
        if isinstance(config, dict) and not config.get('tags') and not config.get('tag'):
            raw = config.get('raw') if isinstance(config.get('raw'), dict) else {}
            general = config.get('general') if isinstance(config.get('general'), dict) else {}
            vm_tags = raw.get('tags') or general.get('tags')
            if vm_tags:
                config['tags'] = vm_tags
        return jsonify(config)
    else:
        # an Incus guest that is unknown, gone or of another type says so (404, 400)
        return jsonify({'error': result['error']}), result.get('http_status') or 500


def _resolve_vm_location(mgr, vmid, requested_node=None, requested_type=None):
    """Find the current node/type for a VMID so shorthand VM routes can work."""
    requested_node = (requested_node or '').strip() or None
    requested_type = (requested_type or '').strip() or None
    if requested_type == 'ct':
        requested_type = 'lxc'

    try:
        if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng':
            resources = mgr.get_vms() or []
        else:
            resources = mgr.get_vm_resources() or []
    except Exception as e:
        logging.warning(f"[API] Failed to resolve VM {vmid} location: {e}")
        return None, None, jsonify({'error': safe_error(e, 'Failed to resolve VM location')}), 500

    matches = []
    for item in resources:
        if str(item.get('vmid')) != str(vmid):
            continue
        item_type = item.get('type') or 'qemu'
        item_node = item.get('node') or requested_node
        if requested_type and item_type != requested_type:
            continue
        if requested_node and item_node != requested_node:
            continue
        matches.append((item_node, item_type))

    if not matches:
        return None, None, jsonify({'error': f'VM {vmid} not found'}), 404

    unique = []
    for match in matches:
        if match not in unique:
            unique.append(match)

    if len(unique) > 1:
        return None, None, jsonify({
            'error': f'VM {vmid} is ambiguous; use /vms/<node>/<type>/{vmid}/config',
            'matches': [{'node': node, 'type': vm_type} for node, vm_type in unique],
        }), 409

    node, vm_type = unique[0]
    if not node:
        node = requested_node or 'xcpng'
    return node, vm_type, None, None


# VM Config API Routes
@bp.route('/api/clusters/<cluster_id>/vms/<int:vmid>/config', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_config_by_id_api(cluster_id, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    node, vm_type, error_body, status = _resolve_vm_location(
        mgr,
        vmid,
        requested_node=request.args.get('node'),
        requested_type=request.args.get('type') or request.args.get('vm_type'),
    )
    if error_body is not None:
        return error_body, status

    return _get_vm_config_response(cluster_id, node, vm_type, vmid)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/config', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_config_api(cluster_id, node, vm_type, vmid):
    return _get_vm_config_response(cluster_id, node, vm_type, vmid)


# PVE masks it in its own answer; masked here too, whatever the version sends
_PENDING_MASKED = ('cipassword',)

# the config keys of the qemu-server and pve-container schemas whose value is a secret:
# the cloud-init password, the root password a container is created with, and a container's
# environment (an OCI image reads its passwords from there, MK Jan 2027)
_SECRET_CONFIG_KEYS = frozenset({'cipassword', 'password', 'env'})


def _subclusters_said(result):
    # which new disks the node made on an OCFS2 datastore, and which PVE allocated instead
    got = (result or {}).get('ocfs2_subclusters')
    return {'ocfs2_subclusters': got} if got else {}


def _manager_failed(result, **more):
    """The answer to a manager call that did not go through: a full OCFS2 datastore is a 409
    with its code, as on every other route the fill lock refuses; one that says its status
    (http_status, the Incus manager's: 403 a refused caller, 409 a changed guest) gets that,
    with its code; anything else stays a 500."""
    from pegaprox.core import ocfs2_fill
    if result.get('code') == ocfs2_fill.LOCK_CODE:
        return jsonify({'error': result['error'], 'code': ocfs2_fill.LOCK_CODE, **more}), 409
    if result.get('http_status') is not None:
        return incus_failed(result, **more)
    return jsonify({'error': result['error'], **more}), 500


# MK Dec 2026 - Incus support, phase 2 (#542). The Incus arm of a guest route that writes runs
# after the route's own access and permission checks and before anything of Proxmox VE: the
# manager method gets the PVE arguments and the caller of the identity checked here
# (incus_policy.caller_of), and refuses the write without one. The tenant quota counts what
# the manager says the write adds. A method the manager does not have yet is NOT_ON_INCUS.

def _incus_write(cluster_id, manager, user, method, args, *, what, audit, kw=None, grow=None, hold=None,
                 ok=None, held_while_running=False, carry=()):
    """The response of the Incus arm of a write route.

    method, args, kw: the manager method and what it is called with, caller= on top
    what:  the write in words ('config change of qemu 101'), for the quota and the log
    audit: (action, text) of the audit line once Incus took it, or result -> (action, text)
    grow:  (manager method, args) that says what the write adds to the tenant, or the adds
           themselves; hold: the quota hold as tenant_quota_gate takes it
    ok:    result -> body on success; {'message', 'task'} by default
    held_while_running: the quota hold of a new guest, which has no vmid yet, lasts as long
           as its task runs and then until the guest is counted (_incus_new_guest_alive)
    carry: keys of a refusal that its answer carries as well (the backups a pool move
           would delete)"""
    try:
        call = incus_method(manager, method)
        adds = grow
        if isinstance(grow, tuple):
            _grow_fn = incus_method(manager, grow[0])
            adds = lambda: _grow_fn(*grow[1])
    except IncusMissing:
        return incus_missing()
    qwarn = None
    if adds is not None:
        qerr, qwarn = tenant_quota_gate(user, what, adds, cluster=manager.config.name, hold=hold)
        if qerr:
            return qerr
    try:
        result = call(*args, **dict(kw or {}), caller=incus_caller(user, cluster_id))
    except Exception as e:
        from pegaprox.core.federation import LeaseRefused
        from pegaprox.core.ha import NoLease
        if isinstance(e, (NoLease, LeaseRefused)):
            # refused at the exit, nothing went out: the app answers it as every write refused
            # there (503 HA_NO_LEASE, 409 FED_NO_LEASE), and that answer drops the quota hold
            raise
        from pegaprox.core.incus_client import scrub
        logging.error(f"[INCUS] {what} on {_sl(cluster_id)} failed: {scrub(f'{type(e).__name__}: {e}')[:300]}")
        return jsonify({'error': f'The {what} failed, see the server log'}), 500
    if not isinstance(result, dict) or not result.get('success'):
        return incus_failed(result, **({k: result[k] for k in carry if k in result}
                                        if isinstance(result, dict) else {}))
    usr = getattr(request, 'session', {}).get('user', 'system')
    action, text = audit(result) if callable(audit) else audit
    log_audit(usr, action, text, cluster=manager.config.name)
    task = result.get('task') or (result.get('data') if isinstance(result.get('data'), str) else None)
    if task:
        register_task_user(task, usr, cluster_id)
        if held_while_running and callable(getattr(manager, 'new_task_outcome', None)):
            from pegaprox.utils.rbac import quota_hold_update
            for tok in getattr(g, 'quota_holds', []):
                quota_hold_update(tok, alive=_incus_new_guest_alive(manager, task, tok))
    push_immediate_update(cluster_id, delay=0.5)
    body = ok(result) if ok else {'message': result.get('message') or f'{what[:1].upper()}{what[1:]} started',
                                  'task': task}
    if qwarn:
        body['quota_warning'] = qwarn
    return jsonify(body)


def _incus_new_guest_alive(manager, task, tok):
    """alive() of the quota hold `tok` of a new Incus guest: while its task runs, and after
    it made the guest until the list the quota counts shows it (the hold takes its vmid
    then, as a create of Proxmox VE has it from the start). A task that failed, or one no
    longer kept, ends it. MK Dec 2026 - the hold went with the task, and a create in the
    seconds before the next instance pass counted neither"""
    from pegaprox.utils.rbac import quota_hold_update

    def alive():
        status, vmid = manager.new_task_outcome(task)
        if status == 'OK' and vmid is not None:
            quota_hold_update(tok, vmids=[vmid])
        return status in ('running', 'OK')
    return alive


# what of an Incus config may hold a secret: cloud-init data (a chpasswd, a key), its older
# user.* spelling and the environment of a container's processes
def _incus_secret_key(key):
    # MK Dec 2026 - the rule of a config read (incus_guests.masked_key): every user.* value,
    # the systemd credentials and the SMBIOS strings of a VM too, not a list of its own
    from pegaprox.core.incus_guests import masked_key
    return masked_key(key)


def _config_changes_text(updates, shown=5, secret=None):
    """The first keys of a config change as key=value for its audit line. The trail is
    read with cluster.view, so a secret key is named with *** for its value; secret(key)
    says which are, on top of _SECRET_CONFIG_KEYS."""
    return ', '.join(f"{k}={'***' if str(k).lower() in _SECRET_CONFIG_KEYS or (secret and secret(k)) else v}"
                     for k, v in list(updates.items())[:shown])


@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/pending', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_pending_api(cluster_id, node, vmid):
    """What of a VM's config waits for its next start, as PVE itself reports it. Read only:
    the keys with a pending value or a pending delete, nothing else."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', 'qemu')
    if denied:
        return denied
    if not _PVE_NODE_RE.fullmatch(node or ''):
        return jsonify({'error': 'Invalid node name'}), 400
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    if getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'The pending list is a Proxmox VE setting'}), 400

    url = f"https://{manager.host}:{manager.api_port}/api2/json/nodes/{node}/qemu/{vmid}/pending"
    try:
        resp = manager._create_session().get(url, timeout=10)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        logging.warning(f"[API] Cluster {cluster_id} unreachable for the pending list: {e}")
        return jsonify({'error': 'Cluster temporarily unreachable', 'offline': True}), 503
    if resp.status_code != 200:
        if resp.status_code in (401, 403):
            return upstream_failure(resp.status_code, parse_pve_error(resp.text))
        return jsonify({'error': parse_pve_error(resp.text, 'Could not read the pending changes'),
                        'upstream_status': resp.status_code}), 502

    rows = []
    for item in resp.json().get('data') or []:
        if not isinstance(item, dict) or not item.get('key'):
            continue
        has_pending = 'pending' in item
        try:
            delete = int(item.get('delete') or 0)
        except (TypeError, ValueError):
            delete = 0
        if not has_pending and not delete:
            continue
        row = {'key': str(item['key'])}
        if 'value' in item:
            row['value'] = item['value']
        if has_pending:
            row['pending'] = item['pending']
        if delete:
            # 2 is PVE's forced delete
            row['delete'] = 2 if delete == 2 else 1
        if row['key'] in _PENDING_MASKED:
            for k in ('value', 'pending'):
                if k in row:
                    row[k] = '**********'
        rows.append(row)
    return jsonify({'pending': rows})


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/lock', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_lock_status_api(cluster_id, node, vm_type, vmid):
    """Get lock status of a VM/CT"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    
    try:
        result = mgr.get_vm_lock_status(node, vmid, vm_type)
        
        if result.get('success'):
            return jsonify({
                'locked': result.get('locked', False),
                'lock_reason': result.get('lock_reason'),
                'lock_description': result.get('lock_description'),
                'unlock_command': f"qm unlock {vmid}" if vm_type == 'qemu' else f"pct unlock {vmid}"
            })
        else:
            # MK: Return not-locked instead of error for better UX
            # The VM config might not be accessible but that doesn't mean it's locked
            # NS Nov 2026 - read:false says so, the views show the lock as unknown then
            logging.warning(f"Could not get lock status for {vm_type}/{vmid}: {result.get('error')}")
            return jsonify({
                'locked': False,
                'lock_reason': None,
                'lock_description': None,
                'unlock_command': None,
                'note': 'Could not determine lock status',
                'read': False
            })
    except Exception as e:
        logging.error(f"Error getting lock status for {vm_type}/{vmid}: {e}")
        return jsonify({
            'locked': False,
            'lock_reason': None,
            'lock_description': None,
            'unlock_command': None,
            'read': False
        })


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/unlock', methods=['POST'])
@require_auth(perms=['vm.config'])
def unlock_vm_api(cluster_id, node, vm_type, vmid):
    """Unlock a VM/CT - use with caution!"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    # MK Dec 2026 - unlock_vm drops the lock as root (skiplock on a root@pam login, else qm or pct
    # unlock over SSH), a key the config route keeps from a caller confined to some guests. On
    # XCP-ng it only reports the running operations
    if (getattr(mgr, 'cluster_type', 'proxmox') != 'xcpng'
            and caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id)):
        return _confined_root_refusal('removing the lock of a guest')
    result = mgr.unlock_vm(node, vmid, vm_type)
    
    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'vm.unlock', f"Unlocked {vm_type}/{vmid} on {node} (was: {result.get('lock_reason', 'unknown')})", cluster=mgr.config.name)
        return jsonify({
            'message': result['message'],
            'was_locked': result.get('was_locked', False),
            'lock_reason': result.get('lock_reason')
        })
    else:
        return jsonify({'error': result['error']}), 500


# NS: Issue #50 - Guest Agent info (hostname, OS, kernel)
# MK May 2026 — additive enrichment for the monitoring panel: kernel_version,
# interfaces[] (with MAC + per-NIC IPs), filesystems[], users[], guest_time_ns.
# All existing fields stay unchanged — old UI consumers render exactly as before.
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/guest-info', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_guest_info_api(cluster_id, node, vm_type, vmid):
    """Get QEMU Guest Agent info (hostname, OS, kernel, NICs, filesystems, users, clock)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # MK Dec 2026 - an Incus guest says it in its instance state, a container as well as a
    # VM with the incus-agent (#542)
    if getattr(cluster_managers[cluster_id], 'cluster_type', None) == 'incus':
        got = cluster_managers[cluster_id].get_guest_info(node, vmid, vm_type)
        if not got.pop('success', False):
            return jsonify({'error': got.get('error')}), got.get('http_status') or 502
        return jsonify(got)

    # MK Jun 2026 (#560 @j0c00) — LXCs have no guest agent, but PVE still exposes the
    # container's live IPs via /lxc/<vmid>/interfaces (_fetch_lxc_ips, #300) and the OS
    # type + hostname via config. Surface them so the detail view shows OS + IP like the
    # PVE UI does, instead of a bare "LXC Container" with no address.
    if vm_type == 'lxc':
        res = {'agent_running': False, 'is_lxc': True, 'hostname': None,
               'os_pretty_name': None, 'os_id': None, 'os_version': None,
               'os_kernel': None, 'ip_addresses': [], 'interfaces': []}
        try:
            mgr = cluster_managers[cluster_id]
            seen = set(); clean = []
            for ip in (mgr._fetch_lxc_ips(node, vmid) or []):
                if not ip or ip in seen:
                    continue
                seen.add(ip)
                # skip loopback / link-local / the docker bridge noise
                if ip.startswith(('127.', '::1', '169.254.', 'fe80', '172.17.')):
                    continue
                clean.append(ip)
            res['ip_addresses'] = clean
            cfg = mgr.get_vm_config(node, vmid, 'lxc')
            if cfg.get('success'):
                gen = cfg['config'].get('general', {}) or {}
                res['hostname'] = gen.get('hostname')
                _ost = gen.get('ostype')
                if _ost:
                    res['os_pretty_name'] = str(_ost).capitalize()
        except Exception as e:
            logging.debug(f"[lxc-info] {vm_type}/{vmid}: {e}")
        return jsonify(res)

    if vm_type != 'qemu':
        return jsonify({'agent_running': False}), 200

    mgr = cluster_managers[cluster_id]
    result = {'agent_running': False, 'hostname': None, 'os_pretty_name': None,
              'os_id': None, 'os_version': None, 'os_kernel': None, 'os_machine': None,
              'ip_addresses': [],
              'kernel_version': None,
              'interfaces': [],
              'users': [],
              'filesystems': [],
              'guest_time_ns': None}

    try:
        session = mgr._create_session()
        base = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/qemu/{vmid}/agent"

        try:
            resp = session.get(f"{base}/get-host-name", timeout=8)
            if resp.status_code == 200:
                data = resp.json().get('data', {}).get('result', {})
                result['hostname'] = data.get('host-name')
                result['agent_running'] = True
            elif resp.status_code == 500 and 'not running' in (resp.text or '').lower():
                # short-circuit: agent down, skip the 5 follow-up calls
                return jsonify(result)
        except Exception:
            pass

        try:
            resp = session.get(f"{base}/get-osinfo", timeout=8)
            if resp.status_code == 200:
                data = resp.json().get('data', {}).get('result', {})
                result['os_pretty_name'] = data.get('pretty-name')
                result['os_id'] = data.get('id')
                result['os_version'] = data.get('version-id') or data.get('version')
                result['os_kernel'] = data.get('kernel-release')
                result['os_machine'] = data.get('machine')
                result['kernel_version'] = data.get('kernel-version')
                result['agent_running'] = True
        except Exception:
            pass

        # NS: #159 - reuse centralized IP fetch method
        try:
            ips = mgr._fetch_qemu_ips(node, vmid)
            result['ip_addresses'] = ips
            if ips:
                result['agent_running'] = True
        except Exception:
            pass

        # MK: per-NIC detail (name + MAC + IPs from inside the guest)
        try:
            resp = session.get(f"{base}/network-get-interfaces", timeout=8)
            if resp.status_code == 200:
                nics = resp.json().get('data', {}).get('result', []) or []
                ifaces = []
                for nic in nics:
                    nic_ips = [{'address': ip.get('ip-address'),
                                'family': ip.get('ip-address-type'),
                                'prefix': ip.get('prefix')}
                               for ip in (nic.get('ip-addresses') or [])]
                    ifaces.append({
                        'name': nic.get('name'),
                        'mac': nic.get('hardware-address'),
                        'ips': nic_ips,
                    })
                result['interfaces'] = ifaces
        except Exception:
            pass

        # MK: filesystems with real fill — same data as /guest-fsinfo, mirrored
        # here so the detail panel does one round-trip instead of two.
        try:
            resp = session.get(f"{base}/get-fsinfo", timeout=8)
            if resp.status_code == 200:
                fsraw = resp.json().get('data', {}).get('result', []) or []
                fslist = []
                for fs in fsraw:
                    total = fs.get('total-bytes'); used = fs.get('used-bytes')
                    mt = fs.get('mountpoint')
                    if not mt:
                        continue
                    pct = round((used / total) * 100, 1) if (isinstance(total,(int,float)) and total > 0 and isinstance(used,(int,float))) else None
                    fslist.append({
                        'name': fs.get('name'),
                        'mountpoint': mt,
                        'type': fs.get('type'),
                        'used_bytes': used,
                        'total_bytes': total,
                        'used_pct': pct,
                    })
                result['filesystems'] = fslist
        except Exception:
            pass

        # MK: logged-in users — "who's on this VM right now"
        try:
            resp = session.get(f"{base}/get-users", timeout=8)
            if resp.status_code == 200:
                ur = resp.json().get('data', {}).get('result', []) or []
                if isinstance(ur, list):
                    result['users'] = [{'user': u.get('user'),
                                        'domain': u.get('domain'),
                                        'login_time': u.get('login-time')}
                                       for u in ur]
        except Exception:
            pass

        # MK: guest clock vs host (ns since epoch) — ntp sanity check
        try:
            resp = session.get(f"{base}/get-time", timeout=8)
            if resp.status_code == 200:
                t = resp.json().get('data', {}).get('result')
                if isinstance(t, (int, float)):
                    result['guest_time_ns'] = t
        except Exception:
            pass

    except Exception as e:
        result['error'] = str(e)

    return jsonify(result)


# MK #334 — surface the guest agent's fsinfo so scripts can monitor mountpoint
# usage without having to call both PegaProx + Proxmox. Returns [] + agent_running=False
# when the agent isn't installed / the VM isn't running — callers treat it as "no data".
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/guest-fsinfo', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_guest_fsinfo_api(cluster_id, node, vm_type, vmid):
    """Proxy for qemu-agent get-fsinfo — list mounted filesystems with used/total bytes."""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # LXC doesn't speak qemu-agent — no-op response keeps the frontend uniform
    if vm_type != 'qemu':
        return jsonify({'agent_running': False, 'filesystems': [], 'reason': 'lxc_not_supported'}), 200

    mgr = cluster_managers[cluster_id]
    payload = {'agent_running': False, 'filesystems': [], 'reason': None}

    try:
        session = mgr._create_session()
        url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/qemu/{vmid}/agent/get-fsinfo"
        resp = session.get(url, timeout=10)
        if resp.status_code == 200:
            data = (resp.json().get('data') or {}).get('result') or []
            out = []
            for fs in data:
                total = fs.get('total-bytes')
                used = fs.get('used-bytes')
                mount = fs.get('mountpoint')
                if not mount:
                    continue
                pct = None
                if isinstance(total, (int, float)) and total > 0 and isinstance(used, (int, float)):
                    pct = round((used / total) * 100, 1)
                out.append({
                    'name': fs.get('name'),
                    'mountpoint': mount,
                    'type': fs.get('type'),
                    'used_bytes': used,
                    'total_bytes': total,
                    'used_pct': pct,
                })
            payload['agent_running'] = True
            payload['filesystems'] = out
        elif resp.status_code == 500:
            # Proxmox returns 500 with "QEMU guest agent is not running" in body
            body = (resp.text or '').lower()
            if 'not running' in body or 'not installed' in body:
                payload['reason'] = 'agent_not_running'
            else:
                payload['reason'] = f'proxmox_{resp.status_code}'
        else:
            payload['reason'] = f'proxmox_{resp.status_code}'
    except Exception as e:
        payload['reason'] = f'error: {e}'

    return jsonify(payload)


# NS May 2026 — read a file from a running VM via the qemu-guest-agent.
# PVE 9.2 added optional `count`, `offset`, `decode` (base64) params so you
# can stream large files in chunks without dragging the whole thing through
# memory. We pass them through; older PVE silently ignores extras.
# NS Oct 2026 (#1059) - the agent reads ANY file in the guest as root (/etc/shadow, keys),
# so this is not a viewer's right. PVE 8 asks VM.Monitor (PVEVMAdmin), PVE 9
# VM.GuestAgent.FileRead (PVEVMUser and up), no auditor role has either. vm.config is
# the match here: user, tenant_admin and tenant_operator hold it, the viewer roles do not.
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/guest-file-read', methods=['POST'])
@require_auth(perms=['vm.config'])
def get_vm_guest_file_read_api(cluster_id, node, vm_type, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied
    if vm_type != 'qemu':
        return jsonify({'error': 'Guest-agent file-read is QEMU-only'}), 400

    mgr = cluster_managers[cluster_id]
    body = request.json or {}
    file_path = body.get('file')
    if not file_path:
        return jsonify({'error': 'file path required'}), 400

    params = {'file': file_path}
    # 9.2 optional params — accept ints + a base64 toggle
    for k in ('count', 'offset'):
        if k in body and body[k] not in (None, ''):
            try:
                params[k] = int(body[k])
            except (TypeError, ValueError):
                return jsonify({'error': f'{k} must be an integer'}), 400
    if body.get('decode'):
        # PVE expects '1' / '0', accept boolean or string
        params['decode'] = 1 if body['decode'] in (True, 1, '1', 'true') else 0

    try:
        url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/qemu/{vmid}/agent/file-read"
        # MK Nov 2026 - file-read is a GET on PVE; the POST this sent was answered with
        # "Method 'POST .../agent/file-read' not implemented" on every call (seen on 9.2)
        resp = mgr._api_get(url, params=params)
        if resp.status_code == 200:
            data = (resp.json().get('data') or {})
            return jsonify({
                'content': data.get('content'),
                'truncated': bool(data.get('truncated', False)),
                'bytes_read': data.get('bytes-read') or data.get('content-size'),
            })
        return upstream_failure(resp.status_code, resp.text or f'HTTP {resp.status_code}')
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/rrd/<timeframe>', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_rrd_api(cluster_id, node, vm_type, vmid, timeframe):
    """Get VM RRD metrics data for graphs
    
    Timeframes: hour, day, week, month, year
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    valid_timeframes = ['hour', 'day', 'week', 'month', 'year']
    if timeframe not in valid_timeframes:
        return jsonify({'error': f'Invalid timeframe. Valid: {valid_timeframes}'}), 400
    
    mgr = cluster_managers[cluster_id]
    result = mgr.get_vm_rrd(node, vmid, vm_type, timeframe)
    
    if result['success']:
        return jsonify(result['data'])
    else:
        # an Incus guest that is unknown or of another type says so (404, 400)
        return jsonify({'error': result['error']}), result.get('http_status') or 500


# MK Oct 2026 - the guest twin of nodes/<node>/metrics-history: CPU and memory of a picked
# range from the snapshots PegaProx stores every 5 minutes, where the RRD presets have only
# a few points in it. Keyed by vmid in the snapshots, so a guest that moved keeps its line.
@bp.route('/api/clusters/<cluster_id>/vms/<int:vmid>/metrics-history', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_metrics_history_api(cluster_id, vmid):
    """CPU and memory of a guest over a picked time range, from PegaProx's stored metrics

    Query params:
    - from, to: unix seconds, a year apart at most; cut to what is stored

    filled lists the timestamps of the points PegaProx filled from the RRD of Proxmox VE
    after it could not poll the cluster (5-minute averages); absent when there are none.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view')
    if denied: return denied
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    from pegaprox.background.metrics import history_range, load_metrics_range, history_series
    start, end, why = history_range(request.args)
    if why:
        return jsonify({'error': why}), 400
    key = str(vmid)

    # MK Dec 2026 - a guest filled from the RRD carries no mark of its own (the guest columns
    # have no room for one), the cluster it was filled with does
    def _guest(clusters):
        cd = clusters.get(cluster_id) or {}
        g = (cd.get('vms') or {}).get(key)
        return dict(g, filled=cd['filled']) if isinstance(g, dict) and cd.get('filled') else g
    out = history_series(load_metrics_range(start, end, _guest, cluster_id=cluster_id, parts=('vms', 'head')),
                         {'cpu': 'cpu', 'memory': 'mem'})
    out.update({'vmid': vmid, 'from': int(start), 'to': int(end)})
    return jsonify(out)


# MK Oct 2026 - rng0 is a property string PVE parses as pve-qm-rng: the source is one of
# three host files, max_bytes and period are any integer to PVE. QEMU then refuses to start
# the VM on a negative limit or a period of 0, so both are held to what QEMU takes here.
_RNG_SOURCES = ('/dev/urandom', '/dev/random', '/dev/hwrng')
_RNG_LIMITS = {'max_bytes': (0, 2 ** 63 - 1), 'period': (1, 2 ** 32 - 1)}
_RNG_NUMBER_RE = re.compile(r'[0-9]{1,20}')


def _rng_value(value):
    """'[source=]<file>[,max_bytes=N][,period=N]' -> (the value to send, None) or
    (None, why not). Parsed the way PVE parses it (empty parts skipped, the bare value is
    the source, each key once), sent back in one spelling."""
    if not isinstance(value, str):
        return None, 'rng0 must be a string'
    found = {}
    for part in value.split(','):
        if not part.strip():
            continue
        key, sep, val = part.partition('=')
        if not sep:
            key, val = 'source', part
        if key != 'source' and key not in _RNG_LIMITS:
            return None, f'rng0 has no option {key!r}'
        if key in found:
            return None, f'rng0 sets {key} twice'
        found[key] = val
    if found.get('source') not in _RNG_SOURCES:
        return None, 'rng0 needs a source: ' + ', '.join(_RNG_SOURCES)
    out = ['source=' + found['source']]
    for key, (low, high) in _RNG_LIMITS.items():
        if key not in found:
            continue
        if not _RNG_NUMBER_RE.fullmatch(found[key]) or not low <= int(found[key]) <= high:
            return None, f'rng0 {key} must be a whole number from {low} to {high}'
        out.append(f'{key}={int(found[key])}')
    return ','.join(out), None


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/config', methods=['PUT'])
# the per-VM check below asks the role and the guest's grants alike (see create_snapshot_api)
@require_auth()
def update_vm_config_api(cluster_id, node, vm_type, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]

    # MK: Check pool permission for vm.config (+ xapi.vm.config for XCP-ng)
    user = build_authz_user(request.session.get('user', ''), request.session)

    # NS Oct 2026 - an XCP-ng guest is checked per VM as well, not only by the pool-wide
    # xapi.vm.config, or a caller confined to some guests edited every one (#1110)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.config', vm_type):
        return jsonify({'error': 'Permission denied: vm.config'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.config')
    if denied: return denied

    config_updates = request.json or {}
    if not isinstance(config_updates, dict):
        return jsonify({'error': 'Expected an object of config keys'}), 400
    if is_incus(manager):
        # MK Dec 2026 (#542) - the keys are Incus ones, incus_policy decides which this caller sets
        return _incus_write(cluster_id, manager, user, 'update_vm_config', (node, vmid, vm_type, config_updates),
                            what=f'config change of {vm_type} {vmid}',
                            grow=('config_growth', (node, vmid, vm_type, config_updates)),
                            hold={'cluster_id': cluster_id, 'vmid': vmid, 'grow': True},
                            audit=('vm.config_changed', f"{vm_type.upper()} {vmid} config updated: " +
                                   _config_changes_text(config_updates, secret=_incus_secret_key)))

    # MK Dec 2026 (#806) - the copy a failover left at the source keeps onboot off and its NICs
    # down; anything else about it may be edited
    _unfence = _undoes_the_fence(config_updates)
    if _unfence:
        refused = _held_copy_refusal(cluster_id, vmid, f"Changing {', '.join(_unfence)}")
        if refused:
            return refused

    if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng':
        for key in [k for k in config_updates if re.fullmatch(r'rng[0-9]+', str(k))]:
            if vm_type != 'qemu':
                return jsonify({'error': 'A container has no VirtIO RNG'}), 400
            if key != 'rng0':
                return jsonify({'error': 'Proxmox has one VirtIO RNG per VM, rng0'}), 400
            value, why = _rng_value(config_updates[key])
            if why:
                return jsonify({'error': f'Invalid VirtIO RNG: {why}'}), 400
            config_updates[key] = value

    refused = _virtiofs_refusal(manager, cluster_id, node, vmid, vm_type, config_updates)
    if refused:
        return refused

    if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng':
        # NS Oct 2026 - a list goes out as the same key twice, and which one PVE keeps is not
        # the one checked below. Every PVE config value is a string or a number (#1102)
        if any(isinstance(v, (list, dict)) for v in config_updates.values()):
            return jsonify({'error': 'Config values are strings or numbers'}), 400
        # and a drive with its volume written twice gets the one the checks below do not read
        twice = _volume_named_twice(config_updates)
        if twice:
            return jsonify({'error': f'{twice} names its volume more than once'}), 400
        # a cluster connected with root@pam's own password takes QEMU args, a hookscript or
        # a host device from us where PVE refuses every token (#1102)
        if caller_is_scoped(user, cluster_id):
            root_key = _root_only_config_key(manager, node, vmid, vm_type, config_updates)
            if root_key:
                return _confined_root_refusal(f'setting {root_key}')
            pinned = _pin_out_of_reach(manager, cluster_id, node, vmid, vm_type, user, config_updates)
            if pinned:
                return pinned
            foreign = _foreign_volume(manager, cluster_id, node, vmid, vm_type, user, config_updates)
            if foreign:
                return foreign

    # MK Oct 2026 - more cores, memory or a new volume grow the tenant like a create does
    _grow = (_xcp_config_growth if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng'
             else _config_growth)
    _qerr, _qwarn = tenant_quota_gate(
        user, f'config change of {vm_type} {vmid}',
        lambda: _grow(manager, node, vm_type, vmid, config_updates),
        cluster=manager.config.name, hold={'cluster_id': cluster_id, 'vmid': vmid, 'grow': True})
    if _qerr:
        return _qerr

    result = manager.update_vm_config(node, vmid, vm_type, config_updates)

    if result['success']:
        # NS: Broadcast VM config change via SSE for live UI updates
        try:
            updated_config = manager.get_vm_config(node, vmid, vm_type)
            # XCP-ng returns flat dict, Proxmox wraps in {'success': ..., 'config': ...}
            if isinstance(updated_config, dict):
                cfg = updated_config.get('config', updated_config)
                broadcast_sse('vm_config', {
                    'vmid': vmid, 'node': node,
                    'vm_type': vm_type, 'config': cfg
                }, cluster_id)
        except Exception as e:
            logging.debug(f"Failed to broadcast vm_config SSE: {e}")

        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        # NS Jan 2027 - an XCP-ng pool says which keys it set: the line names those, so keys it
        # ignores cannot push a rename out of the first five
        changes = _config_changes_text(_applied_keys(result, config_updates))
        log_audit(user, 'vm.config_changed', f"{vm_type.upper()} {vmid} config updated: {changes}", cluster=manager.config.name)
        return jsonify({'message': result['message'], **({'quota_warning': _qwarn} if _qwarn else {}),
                        **_subclusters_said(result)})
    else:
        if result.get('applied'):
            # an XCP-ng pool is written key by key: a request it turned down halfway has
            # changed the guest all the same, and that goes into the trail
            log_audit(getattr(request, 'session', {}).get('user', 'system'), 'vm.config_changed',
                      f"{vm_type.upper()} {vmid} config partly updated: "
                      f"{_config_changes_text(_applied_keys(result, config_updates))}",
                      cluster=manager.config.name)
        return _manager_failed(result, **_subclusters_said(result))


def _applied_keys(result, updates):
    """The keys of updates the manager says it set, all of them when it does not say."""
    applied = result.get('applied')
    if not isinstance(applied, list):
        return updates
    return {k: updates[k] for k in applied if k in updates}


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/sanitize-boot-order', methods=['POST'])
@require_auth(perms=['vm.config'])
def sanitize_boot_order_api(cluster_id, node, vm_type, vmid):
    """Sanitize boot order by removing non-existent devices.
    
    NS: Feb 2026 - Fixes 'invalid bootorder: device does not exist' errors.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.config', vm_type):
        return jsonify({'error': 'Permission denied: vm.config'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.config')
    if denied: return denied

    manager = cluster_managers[cluster_id]
    result = manager.sanitize_boot_order(node, vmid, vm_type)
    
    if result['success']:
        if result.get('changed'):
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'vm.boot_order_sanitized', f"{vm_type.upper()} {vmid} boot order sanitized", cluster=manager.config.name)
        return jsonify(result)
    else:
        return jsonify({'error': result['error']}), 500


# =====================================================
# PCI / USB / SERIAL PASSTHROUGH API
# =====================================================

@bp.route('/api/clusters/<cluster_id>/nodes/<node>/hardware/pci', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_pci_devices(cluster_id, node):
    """Get available PCI devices on a node for passthrough"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    # the hardware dialog of the caller's own guest reads the node it runs on
    _nerr = require_guest_node(cluster_id, node)
    if _nerr:
        return _nerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/nodes/{node}/hardware/pci"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            devices = response.json().get('data', [])
            # Enhance device info with friendly names
            for device in devices:
                device['display_name'] = f"{device.get('vendor_name', 'Unknown')} {device.get('device_name', device.get('id', 'Unknown'))}"
                device['passthrough_capable'] = device.get('iommugroup', -1) >= 0
            return jsonify(devices)
        # MK Nov 2026 - was 200 [], a node without PCI devices
        return pve_read_failed(response.status_code, response.text, f'the PCI devices of node {node}')
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        logging.warning(f"[API] Cluster {cluster_id} unreachable for the PCI devices: {e}")
        return pve_unreachable(f'the PCI devices of node {node}')
    except Exception as e:
        logging.error(f"Error getting PCI devices: {e}")
        return jsonify({'error': safe_error(e, 'Failed to get PCI devices')}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/hardware/usb', methods=['GET'])
@require_auth(perms=['node.view'])
def get_node_usb_devices(cluster_id, node):
    """Get available USB devices on a node for passthrough"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _nerr = require_guest_node(cluster_id, node)
    if _nerr:
        return _nerr
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/nodes/{node}/hardware/usb"
        response = manager._create_session().get(url, timeout=10)
        
        if response.status_code == 200:
            devices = response.json().get('data', [])
            # Add display name
            for device in devices:
                vendor = device.get('manufacturer', device.get('vendid', 'Unknown'))
                product = device.get('product', device.get('prodid', 'Unknown'))
                device['display_name'] = f"{vendor} - {product}"
            return jsonify(devices)
        return jsonify([])
    except Exception as e:
        logging.error(f"Error getting USB devices: {e}")
        return jsonify({'error': safe_error(e, 'Failed to get USB devices')}), 500


# MK May 2026 — Recover the QEMU --args after the user changed disk bus type
# (scsi0 → sata0 etc.) via the Proxmox UI. The static sector-size args we wrote
# at V2P-migration time reference the original bus, so QEMU refuses to start
# ("there is no device 'scsi0' defined"). This endpoint reads the current VM
# config, regenerates the matching -set device.<bus><idx>.{logical,physical}_block_size
# from the actual disk attachments, and writes them back via `qm set --args`.
# No node-side artifacts (deliberately not a hookscript), one-shot recovery.
@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/fix-args', methods=['POST'])
@require_auth(perms=['vm.config'])
def fix_vm_qemu_args(cluster_id, node, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', 'qemu')
    if denied: return denied
    # MK Dec 2026 - it writes args as root over SSH whatever the cluster login is, replacing the
    # ones an admin set: a key the config route keeps from a caller confined to some guests
    if caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id):
        return _confined_root_refusal('rewriting the QEMU args of a guest')
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    try:
        from pegaprox.core.v2p import _rebuild_sector_args
        changed, new_args, problem = _rebuild_sector_args(manager, node, vmid)
        if problem:
            return jsonify({'ok': False, 'error': problem, 'args': new_args}), 400
        log_audit(request.session.get('user', 'admin'), 'vm.fix_args',
                  f'vmid={vmid} node={node} cluster={cluster_id} changed={changed}')
        return jsonify({
            'ok': True,
            'changed': changed,
            'args': new_args,
            'message': 'args updated' if changed else 'args already match current disks'
        })
    except Exception as e:
        return jsonify({'ok': False, 'error': safe_error(e)}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/passthrough', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_vm_passthrough_devices(cluster_id, node, vmid):
    """Get current passthrough devices configured for a VM"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', 'qemu')
    if denied: return denied

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    try:
        host, port = manager.host, manager.api_port
        url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/config"
        r = manager._create_session().get(url, timeout=10)
        
        if r.status_code != 200:
            return jsonify({'error': 'Failed: VM config'}), 500
        
        config = r.json().get('data', {})
        
        # extract passthrough devices
        passthrough = {
            'pci': [],
            'usb': [],
            'serial': []
        }
        
        for key, value in config.items():
            # PCI devices
            if key.startswith('hostpci'):
                slot = key.replace('hostpci', '')
                passthrough['pci'].append({
                    'slot': slot,
                    'key': key,
                    'value': value,
                    'parsed': _parse_pci_config(value)
                })
            
            # USB devices
            if key.startswith('usb') and key[3:].isdigit():
                slot = key.replace('usb', '')
                passthrough['usb'].append({
                    'slot': slot,
                    'key': key,
                    'value': value,
                    'parsed': _parse_usb_config(value)
                })
            
            # Serial ports
            if key.startswith('serial'):
                slot = key.replace('serial', '')
                passthrough['serial'].append({
                    'slot': slot,
                    'key': key,
                    'value': value
                })
        
        return jsonify(passthrough)
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to get passthrough devices')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/passthrough/pci', methods=['POST'])
@require_auth(perms=['vm.config'])
def add_pci_passthrough(cluster_id, node, vmid):
    """Add a PCI device passthrough to a VM: a cluster resource mapping (mapping) or a raw device (device_id)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', 'qemu')
    if denied: return denied
    if not _PVE_NODE_RE.fullmatch(node or ''):
        return jsonify({'error': 'Invalid node name'}), 400

    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    data = request.get_json(silent=True) or {}
    device_id = data.get('device_id')
    mapping = data.get('mapping')
    # both go into a property string as they are, so a comma would add options of its
    # own (romfile= is one PVE keeps for root@pam)
    if mapping:
        if not isinstance(mapping, str) or not _MAPPING_ID_RE.fullmatch(mapping):
            return jsonify({'error': 'Invalid mapping id'}), 400
    elif device_id:
        if not isinstance(device_id, str) or not _PCI_ID_RE.fullmatch(device_id):
            return jsonify({'error': 'Invalid PCI device id'}), 400
    else:
        return jsonify({'error': 'device_id or mapping required'}), 400

    priv = None
    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        covered = None
        if mapping:
            known, read_err = _read_mappings(manager, 'pci')
            if known is None:
                return jsonify({'error': read_err}), 502
            entry = next((m for m in known if m['id'] == mapping), None)
            if entry is None:
                return jsonify({'error': f'No PCI mapping "{mapping}" in this cluster'}), 404
            covered = entry['nodes']
        else:
            # a raw address is root@pam's only (check_hostpci_perm in qemu-server)
            access = manager.pve_root_access()
            if not access['root']:
                return _root_refusal(access, 'attach a raw PCI device - use a resource mapping instead')
            session, priv, refused = _session_as_root(manager, cluster_id, access, 'raw PCI passthrough')
            if refused:
                return refused

        # Find next available hostpci slot
        config_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/config"
        config_response = manager._create_session().get(config_url, timeout=10)
        config = config_response.json().get('data', {}) if config_response.status_code == 200 else {}

        # Find free slot (0-15)
        used_slots = [int(k[7:]) for k in config.keys() if re.fullmatch(r'hostpci\d+', k)]
        next_slot = 0
        while next_slot in used_slots and next_slot < 16:
            next_slot += 1

        if next_slot >= 16:
            return jsonify({'error': 'No free PCI slots available'}), 400

        # Build PCI passthrough config
        pci_config = f'mapping={mapping}' if mapping else device_id
        if data.get('pcie'):
            pci_config += ',pcie=1'
        if data.get('rombar') is False:
            pci_config += ',rombar=0'
        if data.get('x-vga'):
            pci_config += ',x-vga=1'

        # Update VM config
        update_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/config"
        update_data = {f'hostpci{next_slot}': pci_config}
        response = session.put(update_url, data=update_data, timeout=15)

        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            what = f'mapped PCI device {mapping}' if mapping else f'PCI device {device_id}'
            log_audit(user, 'vm.pci_added', f"VM {vmid}: Added {what} at slot {next_slot}", cluster=manager.config.name)
            out = {'message': f'PCI device added at hostpci{next_slot}', 'slot': next_slot}
            if mapping:
                out.update(mapping=mapping, nodes=covered, covers_node=node in covered)
            return jsonify(out)
        else:
            return jsonify({'error': parse_pve_error(response.text)}), 500

    except Exception as e:
        logging.error(f"Error adding PCI passthrough: {e}")
        return jsonify({'error': safe_error(e, 'Failed to add PCI passthrough')}), 500
    finally:
        if priv is not None:
            try: priv.close()
            except Exception: pass


@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/passthrough/usb', methods=['POST'])
@require_auth(perms=['vm.config'])
def add_usb_passthrough(cluster_id, node, vmid):
    """Add a USB device passthrough to a VM: a cluster resource mapping (mapping), vendorid+productid or hostbus+hostport"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', 'qemu')
    if denied: return denied
    if not _PVE_NODE_RE.fullmatch(node or ''):
        return jsonify({'error': 'Invalid node name'}), 400
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    data = request.get_json(silent=True) or {}

    # USB can be specified by a mapping, by vendor:product ID or by host bus/port
    mapping = data.get('mapping')
    vendor_id = data.get('vendorid')
    product_id = data.get('productid')
    host_bus = data.get('hostbus')
    host_port = data.get('hostport')

    if mapping:
        if not isinstance(mapping, str) or not _MAPPING_ID_RE.fullmatch(mapping):
            return jsonify({'error': 'Invalid mapping id'}), 400
    elif vendor_id and product_id:
        if not all(isinstance(v, str) and re.fullmatch(r'[0-9a-fA-F]{4}', v) for v in (vendor_id, product_id)):
            return jsonify({'error': 'vendorid and productid are four hex digits each'}), 400
    elif host_bus and host_port:
        if not (re.fullmatch(r'[0-9]{1,3}', str(host_bus)) and re.fullmatch(r'[0-9]{1,3}(\.[0-9]{1,3})*', str(host_port))):
            return jsonify({'error': 'Invalid hostbus or hostport'}), 400
    else:
        return jsonify({'error': 'Either mapping, vendorid+productid or hostbus+hostport required'}), 400

    priv = None
    try:
        host, port = manager.host, manager.api_port
        session = manager._create_session()
        covered = None
        if mapping:
            known, read_err = _read_mappings(manager, 'usb')
            if known is None:
                return jsonify({'error': read_err}), 502
            entry = next((m for m in known if m['id'] == mapping), None)
            if entry is None:
                return jsonify({'error': f'No USB mapping "{mapping}" in this cluster'}), 404
            covered = entry['nodes']
        else:
            # host= is root@pam's only (check_usb_perm in qemu-server)
            access = manager.pve_root_access()
            if not access['root']:
                return _root_refusal(access, 'attach a raw USB device - use a resource mapping instead')
            session, priv, refused = _session_as_root(manager, cluster_id, access, 'raw USB passthrough')
            if refused:
                return refused

        # Find next available usb slot
        config_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/config"
        config_response = manager._create_session().get(config_url, timeout=10)
        config = config_response.json().get('data', {}) if config_response.status_code == 200 else {}

        # Find free slot (0-4)
        used_slots = [int(k.replace('usb', '')) for k in config.keys() if k.startswith('usb') and k[3:].isdigit()]
        next_slot = 0
        while next_slot in used_slots and next_slot < 5:
            next_slot += 1

        if next_slot >= 5:
            return jsonify({'error': 'No free USB slots available (max 5)'}), 400

        # Build USB config
        if mapping:
            usb_config = f"mapping={mapping}"
        elif vendor_id and product_id:
            usb_config = f"host={vendor_id}:{product_id}"
        else:
            usb_config = f"host={host_bus}-{host_port}"

        if data.get('usb3'):
            usb_config += ',usb3=1'

        # Update VM config
        update_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/config"
        update_data = {f'usb{next_slot}': usb_config}
        response = session.put(update_url, data=update_data, timeout=15)

        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            what = f'mapped USB device {mapping}' if mapping else 'USB device'
            log_audit(user, 'vm.usb_added', f"VM {vmid}: Added {what} at slot {next_slot}", cluster=manager.config.name)
            out = {'message': f'USB device added at usb{next_slot}', 'slot': next_slot}
            if mapping:
                out.update(mapping=mapping, nodes=covered, covers_node=node in covered)
            return jsonify(out)
        else:
            return jsonify({'error': parse_pve_error(response.text)}), 500

    except Exception as e:
        logging.error(f"Error adding USB passthrough: {e}")
        return jsonify({'error': safe_error(e, 'Failed to add USB passthrough')}), 500
    finally:
        if priv is not None:
            try: priv.close()
            except Exception: pass


@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/passthrough/serial', methods=['POST'])
@require_auth(perms=['vm.config'])
def add_serial_port(cluster_id, node, vmid):
    """Add a serial port to a VM"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', 'qemu')
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error

    data = request.json or {}
    serial_type = data.get('type', 'socket')  # socket, pty, or /dev/xxx
    if serial_type != 'socket' and caller_is_scoped(
            build_authz_user(request.session.get('user', ''), request.session), cluster_id):
        return _confined_root_refusal('passing a serial device of the host')
    
    try:
        host, port = manager.host, manager.api_port
        
        # Find next available serial slot
        config_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/config"
        config_response = manager._create_session().get(config_url, timeout=10)
        config = config_response.json().get('data', {}) if config_response.status_code == 200 else {}
        
        # Find free slot (0-3)
        used_slots = [int(k.replace('serial', '')) for k in config.keys() if k.startswith('serial')]
        next_slot = 0
        while next_slot in used_slots and next_slot < 4:
            next_slot += 1
        
        if next_slot >= 4:
            return jsonify({'error': 'No free serial slots available (max 4)'}), 400
        
        # Update VM config
        update_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/config"
        update_data = {f'serial{next_slot}': serial_type}
        response = manager._create_session().put(update_url, data=update_data, timeout=15)
        
        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, 'vm.serial_added', f"VM {vmid}: Added serial port at slot {next_slot}", cluster=manager.config.name)
            return jsonify({'message': f'Serial port added at serial{next_slot}', 'slot': next_slot})
        else:
            return jsonify({'error': parse_pve_error(response.text)}), 500
            
    except Exception as e:
        logging.error(f"Error adding serial port: {e}")
        return jsonify({'error': safe_error(e, 'Failed to add serial port')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/passthrough/<device_type>/<key>', methods=['DELETE'])
@require_auth(perms=['vm.config'])
def remove_passthrough_device(cluster_id, node, vmid, device_type, key):
    """Remove a passthrough device from a VM"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', 'qemu')
    if denied: return denied
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    
    # Validate device type and key
    valid_prefixes = {'pci': 'hostpci', 'usb': 'usb', 'serial': 'serial'}
    if device_type not in valid_prefixes:
        return jsonify({'error': 'Invalid device type'}), 400

    # Key should be like hostpci0, usb1, serial0
    expected_prefix = valid_prefixes[device_type]
    if not re.fullmatch(rf'{expected_prefix}\d+', key):
        return jsonify({'error': f'Invalid key for {device_type}'}), 400
    if not _PVE_NODE_RE.fullmatch(node or ''):
        return jsonify({'error': 'Invalid node name'}), 400

    priv = None
    try:
        host, port = manager.host, manager.api_port
        update_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/config"
        session = manager._create_session()
        # MK Oct 2026 - PVE checks the removed value like a new one: a raw PCI/USB device
        # goes away as root@pam only. A mapped one or a serial port needs nothing more.
        if device_type in ('pci', 'usb'):
            current = session.get(update_url, timeout=10)
            value = (current.json().get('data') or {}).get(key) if current.status_code == 200 else None
            if value and _passthrough_is_raw(device_type, value):
                access = manager.pve_root_access()
                if not access['root']:
                    return _root_refusal(access, f'remove a raw {device_type.upper()} device')
                session, priv, refused = _session_as_root(manager, cluster_id, access,
                                                          f'raw {device_type.upper()} passthrough')
                if refused:
                    return refused

        # Delete by setting to empty/delete
        update_data = {'delete': key}
        response = session.put(update_url, data=update_data, timeout=15)

        if response.status_code == 200:
            user = getattr(request, 'session', {}).get('user', 'system')
            log_audit(user, f'vm.{device_type}_removed', f"VM {vmid}: Removed {key}", cluster=manager.config.name)
            return jsonify({'message': f'Device {key} removed'})
        else:
            return jsonify({'error': parse_pve_error(response.text)}), 500

    except Exception as e:
        logging.error(f"Error removing passthrough device: {e}")
        return jsonify({'error': safe_error(e, 'Failed to remove passthrough device')}), 500
    finally:
        if priv is not None:
            try: priv.close()
            except Exception: pass


def _parse_pci_config(config_str):
    """Parse PCI passthrough config string"""
    result = {'device': None, 'mapping': None, 'options': {}}
    if not config_str:
        return result

    parts = config_str.split(',')
    # the device is the default key, so it may come bare or as host=; a mapped one
    # names its mapping instead
    first = parts[0]
    if '=' not in first:
        result['device'] = first
        parts = parts[1:]

    for part in parts:
        if '=' in part:
            key, value = part.split('=', 1)
            if key == 'host':
                result['device'] = value
            elif key == 'mapping':
                result['mapping'] = value
            else:
                result['options'][key] = value

    return result


def _parse_usb_config(config_str):
    """Parse USB passthrough config string"""
    result = {'host': None, 'mapping': None, 'options': {}}
    if not config_str:
        return result

    parts = config_str.split(',')
    for i, part in enumerate(parts):
        if '=' in part:
            key, value = part.split('=', 1)
            if key == 'host':
                result['host'] = value
            elif key == 'mapping':
                result['mapping'] = value
            else:
                result['options'][key] = value
        elif i == 0 and part:
            # host is the default key, as the device is for PCI
            result['host'] = part

    return result


# MK Oct 2026 - passthrough through cluster resource mappings, and the changes PVE keeps
# for root@pam. A raw hostpci/usb address passes check_hostpci_perm / check_usb_perm as
# root@pam only, which an API token never is (the clusters most often connected here:
# a token, or the one we minted at the first password login, #110). A mapping needs
# Mapping.Use on /mapping/<kind>/<id> and VM.Config.HWType, a token can hold both.
_PVE_NODE_RE = re.compile(r'^[a-zA-Z][a-zA-Z0-9.\-]{0,62}$')
# pve-configid
_MAPPING_ID_RE = re.compile(r'^[a-zA-Z][a-zA-Z0-9_\-]{1,63}$')
# [domain:]bus:dev[.fn], several joined by ';' (pve-qm-hostpci)
_PCI_ID_RE = re.compile(r'^(?:[0-9a-fA-F]{4,}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}(?:\.[0-7])?'
                        r'(?:;(?:[0-9a-fA-F]{4,}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}(?:\.[0-7])?)*$')


def _passthrough_is_raw(device_type, value):
    """Whether a hostpci/usb value names a host device rather than a mapping. USB's
    host=spice is no device of the host and open to everyone."""
    # a host address next to a mapping is still a host address
    if device_type == 'pci':
        parsed = _parse_pci_config(value)
        return bool(parsed['device']) or not parsed['mapping']
    parsed = _parse_usb_config(value)
    host = (parsed['host'] or '').lower()
    if host:
        return host != 'spice'
    return not parsed['mapping']


def _root_refusal(access, what):
    """403 for a change only root@pam may make on Proxmox, with why this connection is
    not root@pam. The UI words it from code and reason."""
    why = {
        'token': 'This cluster is connected with an API token, and Proxmox accepts none for this.',
        'not_root': 'This cluster is connected as a user other than root@pam.',
        'no_password': 'No root@pam password is stored for this cluster.',
    }.get(access.get('reason'), '')
    return jsonify({'error': f'Proxmox lets only root@pam {what}. {why}'.strip(),
                    'code': 'PVE_ROOT_REQUIRED', 'reason': access.get('reason')}), 403


def _session_as_root(manager, cluster_id, access, what):
    """(session, owned, refusal) for a root@pam change: the cluster session when it is
    root@pam's own password login, else a session on a fresh root@pam ticket, which the
    caller closes (owned). refusal is the response to return instead.

    NS Oct 2026 - on either session PVE checks nothing more about the change, so the
    answer for a caller confined to some guests of the cluster comes from here (#1102)."""
    if caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id):
        return None, None, _confined_root_refusal(what)
    if not access.get('fresh_ticket'):
        return manager._create_session(), None, None
    priv, err = manager.create_privileged_session(what)
    if err:
        return None, None, (jsonify({'error': err, 'code': 'PVE_ROOT_LOGIN_FAILED'}), 502)
    return priv, priv, None


# What else of a guest config Proxmox keeps for root@pam: every QEMU key without a privilege
# of its own (check_vm_modify_config_perm), a raw device or a romfile, a serial port that is
# no socket, a drive on a path of the host; for a container device passthrough, the
# hookscript, bind and device mount points and the feature flags (check_ct_modify_config_perm).
# A token is refused all of it, a cluster connected with root@pam's own password is not.
_QEMU_ROOT_KEYS = ('args', 'hookscript', 'lock', 'affinity', 'hugepages', 'keephugepages',
                   'ivshmem', 'arch', 'amd-sev', 'intel-tdx', 'vmgenid', 'spice_enhancements',
                   'skiplock')
_QEMU_DRIVE_KEY_RE = re.compile(r'(?:ide|sata|scsi|virtio|unused)[0-9]+|efidisk0|tpmstate0|cdrom')
_LXC_VOLUME_KEY_RE = re.compile(r'rootfs|mp[0-9]+|unused[0-9]+')


def _drive_volumes(value):
    """(key, volume) for every volume a drive or mount point string names. PVE takes a part
    without '=' as the volume wherever it stands, not only first, file= and volume= are the
    same key to it, and import-from= is what a new disk gets copied from. MK Nov 2026"""
    out = []
    for part in str(value if value is not None else '').split(','):
        key, sep, val = part.partition('=')
        if not sep:
            if part.strip():
                out.append(('volume', part.strip()))
        elif key.strip().lower() in ('file', 'volume', 'import-from'):
            out.append((key.strip().lower(), val.strip()))
    return out


def _on_host_path(value):
    """Whether a drive or mount point names a path of the host rather than a volume"""
    return any(vol.startswith('/') for _key, vol in _drive_volumes(value))


def _volume_named_twice(values):
    """The first drive or mount point key of `values` whose value names its volume more than
    once (bare, file=, volume=; import-from is the source, not the volume), else None.
    MK Jan 2027 - PVE keeps a volume= written after a bare or file= volume, while the quota,
    the create's storage check and the OCFS2 fill check read the first one: 'vm-100-disk-0,
    volume=local-lvm:500' counted an existing disk and got a new 500 GB one. No client of
    ours writes a volume twice."""
    for key, value in (values or {}).items():
        key = str(key)
        if not (_QEMU_DRIVE_KEY_RE.fullmatch(key) or _LXC_VOLUME_KEY_RE.fullmatch(key)):
            continue
        if len([v for how, v in _drive_volumes(value) if how != 'import-from']) > 1:
            return key
    return None


# a new volume (store:size, a bare size for the default storage, store:cloudinit), and the
# shared content a drive may name: an ISO, or an import image as the source of a new disk
_NEW_VOLUME_RE = re.compile(r'(?:[^:\s,/]+:)?(?:[0-9]+(?:\.[0-9]+)?|cloudinit)')
_ISO_VOLUME_RE = re.compile(r'[^:\s,/]+:iso/[^/\s]+')
_IMPORT_VOLUME_RE = re.compile(r'[^:\s,/]+:import/[^/\s]+')
_VMID_SEG = r'[1-9][0-9]*'


def _volume_owner(volid):
    """The guest a volume id belongs to, read the way PVE reads it, else None.

    vm-/base-/subvol-<id>-... at the root of a block storage, a linked clone
    base-99-disk-0/vm-100-disk-1 by the name it ends in, <id>/<file> on a directory storage
    and its linked clone 99/base-99-disk-0.qcow2/100/<file> by the second number. Anything
    else (a raw LUN, a name of the admin's choosing, a path with dots) has no owner here.
    Stricter than the attribution of delete_datastore_content on purpose: that one lets an
    unattributed volume through, this one refuses it."""
    m = re.fullmatch(r'[^:\s,/]+:(\S+)', str(volid or ''))
    if not m:
        return None
    parts = m.group(1).split('/')
    if any(p in ('', '.', '..') for p in parts):
        return None
    name = re.compile(r'(?:vm|base|subvol|basevol)-(' + _VMID_SEG + r')-[^/\s]+')
    if len(parts) == 1:
        hit = name.fullmatch(parts[0])
        return int(hit.group(1)) if hit else None
    if len(parts) == 2:
        if re.fullmatch(_VMID_SEG, parts[0]):
            return int(parts[0])
        if re.fullmatch(r'(?:base|basevol)-[0-9]+-[^/\s]+', parts[0]):
            hit = name.fullmatch(parts[1])
            return int(hit.group(1)) if hit else None
        return None
    if (len(parts) == 4 and re.fullmatch(_VMID_SEG, parts[0]) and re.fullmatch(_VMID_SEG, parts[2])
            and parts[1].startswith('base-')):
        return int(parts[2])
    return None


def _as_cd(key, value):
    """Whether a QEMU drive is a CD-ROM: the cdrom key, or media=cdrom in its options"""
    if key == 'cdrom':
        return True
    return any(k.strip().lower() == 'media' and v.strip().lower() == 'cdrom'
               for k, sep, v in (p.partition('=') for p in str(value or '').split(',')) if sep)


def _foreign_volume(manager, cluster_id, node, vmid, vm_type, user, updates):
    """The refusal for a drive or mount point that names a volume of a guest this confined
    caller cannot configure, else None.

    PegaProx talks to PVE on its own account, which may use every volume of every guest, so
    PVE's own check (Datastore.Allocate on the storage) never stops a tenant from attaching
    another tenant's disk to their own guest, or copying it with import-from, and reading or
    overwriting it from there. Allowed: a new volume, an empty or host CD drive, an ISO, an
    import image as a copy source, a volume of this guest or of another guest the caller may
    configure, and a volume the guest has in its config already (a disk an admin shared with
    it, a raw LUN). Anything else is refused, an owner we cannot read included. MK Nov 2026"""
    key_re = _QEMU_DRIVE_KEY_RE if vm_type == 'qemu' else _LXC_VOLUME_KEY_RE
    current = None
    for key, value in updates.items():
        key = str(key)
        if not (key_re.fullmatch(key) or (vm_type == 'qemu' and key == 'vmstate')):
            continue
        for how, vol in _drive_volumes(value):
            if not vol or vol.startswith('/') or vol == 'none' or _NEW_VOLUME_RE.fullmatch(vol):
                continue        # a host path is the root-only check's
            # an ISO only as a CD, read-only: as a disk the guest writes into what everyone installs from
            if vm_type == 'qemu' and (vol == 'cdrom' or (_ISO_VOLUME_RE.fullmatch(vol) and _as_cd(key, value))):
                continue
            if how == 'import-from' and _IMPORT_VOLUME_RE.fullmatch(vol):
                continue
            owner = _volume_owner(vol)
            if owner is not None and (owner == int(vmid)
                                      or user_can_access_vm(user, cluster_id, owner, 'vm.config')):
                continue
            if current is None:
                try:
                    res = manager.get_vm_config(node, vmid, vm_type) or {}
                except Exception as e:
                    res = {'success': False, 'error': str(e)}
                if not res.get('success'):
                    logging.error(f"[CONFIG] cannot read {vm_type}/{vmid} to check {key}: {res.get('error')}")
                    return jsonify({'error': f'Cannot read the config of {vmid} to check {key} - '
                                             'check the server logs'}), 503
                cfg = res.get('config') or {}
                raw = cfg.get('raw') if isinstance(cfg.get('raw'), dict) else cfg
                current = {v for k, val in raw.items()
                           if key_re.fullmatch(str(k)) or (vm_type == 'qemu' and k == 'vmstate')
                           for _h, v in _drive_volumes(val)}
            if vol in current:
                continue
            whose = f'belongs to guest {owner}' if owner is not None else 'is no volume of a guest of yours'
            return jsonify({'error': f'Access denied: {vol} in {key} {whose}',
                            'code': 'FOREIGN_VOLUME'}), 403
    return None


def _tag_pins(tags):
    """The node names of the plb_pin_<node> tags in a PVE tag string, lower-cased as the
    balancer reads them (manager._derive_proxlb_tag_rules)."""
    pins = set()
    for t in re.split(r'[;,\s]+', str(tags or '')):
        t = t.strip().lower()
        if t.startswith('plb_pin_') and len(t) > len('plb_pin_'):
            pins.add(t[len('plb_pin_'):])
    return pins


def _pin_out_of_reach(manager, cluster_id, node, vmid, vm_type, user, updates):
    """The refusal for a confined caller's plb_pin_<node> tag on a node none of their guests
    run on, else None. With the ProxLB pins set to migrate, the balancer moves the guest onto
    its pin: the same placement as a move, and kept to the same nodes. A pin the guest has
    already (set by an administrator) is no new placement and stays. MK Nov 2026"""
    pins = _tag_pins(updates.get('tags')) if 'tags' in updates else set()
    if not pins:
        return None
    try:
        mine = caller_guest_nodes(cluster_id, max_age=0, user=user)
    except Exception as e:
        logging.error(f"[CONFIG] cannot read the caller's guests on {cluster_id}: {e}")
        return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
    if mine is None:
        return None
    new = pins - {n.lower() for n in mine}
    if new:
        try:
            cur = (manager.get_vm_config(node, vmid, vm_type) or {}).get('config') or {}
            raw = cur.get('raw') if isinstance(cur.get('raw'), dict) else {}
            new -= _tag_pins(cur.get('tags') or raw.get('tags'))
        except Exception as e:
            logging.debug(f"[CONFIG] tags of {vm_type}/{vmid} unread, every pin counts as new: {e}")
    if not new:
        return None
    return jsonify({'error': f"Access denied: a pin onto {', '.join(sorted(new))} - none of your "
                             f"guests run on that node", 'code': 'PIN_OUT_OF_REACH'}), 403


def _root_only_config_key(manager, node, vmid, vm_type, updates):
    """The first key of a config change only root@pam may make on Proxmox, else None"""
    # PVE splits these lists on commas, semicolons and spaces alike; revert drops a pending
    # change the way delete drops a set one
    deleted = [k for name in ('delete', 'revert') for k in _config_key_list(updates.get(name))]
    if vm_type == 'qemu':
        for key in list(updates) + deleted:
            if key in _QEMU_ROOT_KEYS or re.fullmatch(r'parallel[0-9]+', str(key)):
                return key
        for key, value in updates.items():
            key, value = str(key), str(value)
            if re.fullmatch(r'hostpci[0-9]+', key):
                if _passthrough_is_raw('pci', value) or 'romfile' in _parse_pci_config(value)['options']:
                    return key
            elif re.fullmatch(r'usb[0-9]+', key):
                if _passthrough_is_raw('usb', value):
                    return key
            elif re.fullmatch(r'serial[0-9]+', key):
                if value != 'socket':
                    return key
            elif _QEMU_DRIVE_KEY_RE.fullmatch(key) and _on_host_path(value):
                return key
        return None
    for key in list(updates) + deleted:
        if key == 'hookscript' or re.fullmatch(r'dev[0-9]+', str(key)):
            return key
    for key, value in updates.items():
        if _LXC_VOLUME_KEY_RE.fullmatch(str(key)) and _on_host_path(value):
            return key
    if 'features' in updates or 'features' in deleted:
        rows, _resp = _lxc_pending(manager, node, vmid)
        if rows is None:
            return 'features'
        current, _effective, unprivileged, _digest = _lxc_feature_state(rows)
        old = _parse_lxc_features(current)
        new = {} if 'features' in deleted else _parse_lxc_features(updates.get('features'))
        if not unprivileged or any(k != 'nesting' for k in set(old) | set(new)
                                   if old.get(k, '') != new.get(k, '')):
            return 'features'
    return None


def _property_fields(text):
    """'node=pve1,path=0000:01:00.0,description="a, b"' -> dict. Values PVE quoted may
    hold commas."""
    out, key, buf, quoted, i = {}, None, [], False, 0
    text = str(text or '')
    while i <= len(text):
        ch = text[i] if i < len(text) else ','
        if quoted:
            if ch == '\\' and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 1
            elif ch == '"':
                quoted = False
            else:
                buf.append(ch)
        elif ch == '"':
            quoted = True
        elif ch == '=' and key is None:
            key, buf = ''.join(buf).strip(), []
        elif ch == ',':
            if key is not None:
                out[key] = ''.join(buf).strip()
            key, buf = None, []
        else:
            buf.append(ch)
        i += 1
    return out


def _read_mappings(manager, kind, check_node=None):
    """The cluster's PCI, USB or directory resource mappings, as ([...], None) or (None, error).

    Each with the nodes it has a device (a directory) on: a guest that uses it starts and
    migrates there only. check_node asks PVE to check that node's devices against the mapping
    (it answers from that node); a node that does not answer gets the plain list. One
    request, two when the node is down - on opening the dialog, never in a loop."""
    base = f"https://{manager.host}:{manager.api_port}/api2/json/cluster/mapping/{kind}"
    session = manager._create_session()
    resp = None
    if check_node:
        try:
            resp = session.get(base, params={'check-node': check_node}, timeout=6)
        except Exception:
            resp = None
        if resp is not None and resp.status_code != 200:
            resp = None
    if resp is None:
        resp = session.get(base, timeout=10)
    if resp.status_code != 200:
        what = 'directory' if kind == 'dir' else kind.upper()
        return None, f'Could not read the {what} resource mappings: {parse_pve_error(resp.text)}'
    out = []
    for row in resp.json().get('data') or []:
        if not isinstance(row, dict) or not row.get('id'):
            continue
        entries = []
        for item in row.get('map') or []:
            f = _property_fields(item)
            entries.append({'node': f.get('node', ''), 'path': f.get('path', ''),
                            'id': f.get('id', ''), 'description': f.get('description', '')})
        nodes = sorted({e['node'] for e in entries if e['node']})
        checks = [{'severity': c.get('severity', ''), 'message': str(c.get('message', ''))[:300]}
                  for c in (row.get('checks') or []) if isinstance(c, dict)]
        out.append({'id': str(row['id']), 'description': str(row.get('description') or ''),
                    'nodes': nodes, 'entries': entries,
                    'on_node': (check_node in nodes) if check_node else None,
                    'mdev': bool(row.get('mdev')),
                    'live_migration': bool(row.get('live-migration-capable')),
                    'checks': checks, 'digest': str(row.get('digest') or '')})
    out.sort(key=lambda m: m['id'].lower())
    return out, None


def _mappings_on_nodes(mappings, nodes):
    """The mappings of _read_mappings that have a device on one of `nodes`, with the entries
    and nodes of those only. New dicts."""
    out = []
    for m in mappings:
        entries = [e for e in m['entries'] if e['node'] in nodes]
        if entries:
            out.append(dict(m, entries=entries, nodes=[n for n in m['nodes'] if n in nodes]))
    return out


@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/passthrough/mappings', methods=['GET'])
@require_auth(perms=['vm.config'])
def get_vm_passthrough_mappings(cluster_id, node, vmid):
    """The PCI, USB or directory mappings a VM can be given (?kind=pci|usb|dir), the nodes each covers, and whether this connection may attach raw devices (pci, usb) or share another directory (dir)"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', 'qemu')
    if denied: return denied
    kind = request.args.get('kind', 'pci')
    if kind not in ('pci', 'usb', 'dir'):
        return jsonify({'error': 'kind is pci, usb or dir'}), 400
    if not _PVE_NODE_RE.fullmatch(node or ''):
        return jsonify({'error': 'Invalid node name'}), 400
    manager, error = get_connected_manager(cluster_id)
    if error:
        return error
    if getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'Resource mappings are a Proxmox VE feature'}), 400
    try:
        if kind == 'dir':
            return _vm_dir_mappings(manager, cluster_id, node, vmid)
        # a caller confined to some guests gets the mappings on the nodes those run on, with the
        # devices of those nodes only, and PVE checks no other node for them
        try:
            mine = caller_guest_nodes(cluster_id)
        except Exception as e:
            logging.error(f"[MAPPING] cannot read the caller's guests on {_sl(cluster_id)}: {e}")
            return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
        mappings, read_err = _read_mappings(manager, kind, check_node=node if mine is None or node in mine else None)
        if mappings is None:
            return jsonify({'error': read_err}), 502
        if mine is not None:
            mappings = _mappings_on_nodes(mappings, mine)
        access = manager.pve_root_access()
        return jsonify({'kind': kind, 'node': node, 'mappings': mappings,
                        'raw_allowed': access['root'], 'access': access})
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to read resource mappings')}), 500


# MK Oct 2026 - virtiofs, a directory of the host shared with a VM (PVE 8.4+). virtiofsN
# names a cluster directory mapping and is a property string PVE parses as pve-qm-virtiofs
# (qemu-server PVE/QemuServer/Virtiofs.pm):
#     [dirid=]<mapping-id>[,cache=<auto|always|metadata|never>][,direct-io=<1|0>]
#     [,expose-acl=<1|0>][,expose-xattr=<1|0>]
# PVE checks the format and Mapping.Use, which the connection here holds for every id. A
# mapping that does not exist and ACLs on a Windows guest are stored all the same, and the
# VM then does not start; both stop here with the reason.
_VIRTIOFS_KEY_RE = re.compile(r'virtiofs[0-9]')
_VIRTIOFS_CACHE = ('auto', 'always', 'metadata', 'never')
_VIRTIOFS_FLAGS = ('direct-io', 'expose-acl', 'expose-xattr')
_DIR_MAPPING_MIN_PVE = (8, 4)


def _pve_bool(text):
    """'1' or '0' for what PVE::JSONSchema::parse_boolean reads, else None"""
    if not text.isascii():
        return None
    low = text.lower()
    if low in ('1', 'on', 'yes', 'true'):
        return '1'
    if low in ('0', 'off', 'no', 'false'):
        return '0'
    return None


def _virtiofs_value(value):
    """'[dirid=]<id>[,cache=..][,direct-io=..][,expose-acl=..][,expose-xattr=..]' -> (the
    value to send, {dirid, options}, None) or (None, None, why not). Parsed the way PVE
    parses it (empty parts skipped, the bare value is the mapping id, each key once) and
    sent back in one spelling: the id first, the options as given, booleans as 1 or 0."""
    if not isinstance(value, str):
        return None, None, 'must be a string'
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None, None, 'must be one line without control characters'
    found = {}
    for part in value.split(','):
        if not part.strip():
            continue
        key, sep, val = part.partition('=')
        if not sep:
            key, val = 'dirid', part
        elif not key or not val:
            return None, None, f'has a part without a key or a value: {part[:40]!r}'
        if key not in ('dirid', 'cache') + _VIRTIOFS_FLAGS:
            return None, None, f'has no option {key[:40]!r}'
        if key in found:
            return None, None, f'sets {key} twice'
        found[key] = val
    dirid = found.get('dirid')
    if not dirid:
        return None, None, 'needs a directory mapping'
    if not _MAPPING_ID_RE.fullmatch(dirid):
        return None, None, f'names no valid mapping id: {dirid[:70]!r}'
    out = [dirid]
    if 'cache' in found:
        if found['cache'] not in _VIRTIOFS_CACHE:
            return None, None, 'cache is one of ' + ', '.join(_VIRTIOFS_CACHE)
        out.append(f"cache={found['cache']}")
    for flag in _VIRTIOFS_FLAGS:
        if flag in found:
            on = _pve_bool(found[flag])
            if on is None:
                return None, None, f'{flag} is 1 or 0'
            found[flag] = on
            out.append(f'{flag}={on}')
    return ','.join(out), found, None


def _virtiofs_dirid(value):
    """The mapping id of a stored virtiofsN value, '' when it has none"""
    for part in str(value or '').split(','):
        key, sep, val = part.partition('=')
        if not sep and part.strip():
            return part
        if sep and key == 'dirid':
            return val
    return ''


def _pve_windows(ostype):
    """qemu-server's windows_version(): whether PVE treats the guest as Windows"""
    ostype = str(ostype or '')
    return ostype in ('wxp', 'w2k', 'w2k3', 'w2k8', 'wvista') or bool(re.fullmatch(r'win[0-9]+', ostype))


def _dir_mappings_missing(manager):
    """True when the cluster runs a Proxmox VE older than 8.4, which has no directory
    mappings and no virtiofs. An unknown version is tried."""
    ver = manager.get_pve_version_tuple()
    return isinstance(ver, tuple) and ver < _DIR_MAPPING_MIN_PVE


def _vm_raw_config(manager, node, vmid):
    res = manager.get_vm_config(node, vmid, 'qemu')
    if isinstance(res, dict) and res.get('success'):
        raw = (res.get('config') or {}).get('raw')
        if isinstance(raw, dict):
            return raw
    return None


def _vm_virtiofs_dirids(raw):
    return {_virtiofs_dirid(v) for k, v in raw.items() if _VIRTIOFS_KEY_RE.fullmatch(str(k))} - {''}


def _vm_dir_mappings(manager, cluster_id, node, vmid):
    """The directory mappings for a virtiofs device of a VM, checked on its node. A caller
    confined to some guests of the cluster gets only those the VM already has: a mapping
    reaches a directory of the host, and which one a guest gets is a call for the whole
    cluster (the config route holds the same line)."""
    if _dir_mappings_missing(manager):
        return jsonify({'kind': 'dir', 'node': node, 'supported': False, 'min_version': '8.4',
                        'mappings': [], 'may_add': False})
    mappings, read_err = _read_mappings(manager, 'dir', check_node=node)
    if mappings is None:
        return jsonify({'error': read_err}), 502
    confined = caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
    if confined:
        raw = _vm_raw_config(manager, node, vmid)
        if raw is None:
            return jsonify({'error': 'Could not read the VM config'}), 502
        mine = _vm_virtiofs_dirids(raw)
        mappings = [m for m in mappings if m['id'] in mine]
    for m in mappings:
        m.pop('digest', None)
    return jsonify({'kind': 'dir', 'node': node, 'supported': True, 'mappings': mappings,
                    'may_add': not confined})


def _virtiofs_refusal(manager, cluster_id, node, vmid, vm_type, config_updates):
    """None when every virtiofsN of a config change may go to PVE (each is rewritten in
    one spelling then), else the response that says why not."""
    keys = [k for k in config_updates if str(k).startswith('virtiofs')]
    if not keys:
        return None
    if getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify({'error': 'virtiofs is a Proxmox VE feature'}), 400
    if vm_type != 'qemu':
        return jsonify({'error': 'A container has no virtiofs - a mount point shares a host directory with it'}), 400
    parsed = {}
    for key in keys:
        if not _VIRTIOFS_KEY_RE.fullmatch(str(key)):
            return jsonify({'error': f'Proxmox has virtiofs0 to virtiofs9, not {str(key)[:40]}'}), 400
        value, opts, why = _virtiofs_value(config_updates[key])
        if why:
            return jsonify({'error': f'Invalid virtiofs: {key} {why}'}), 400
        parsed[key] = (value, opts)
    if _dir_mappings_missing(manager):
        return jsonify({'error': 'virtiofs needs Proxmox VE 8.4 or newer'}), 400

    acl = any(opts.get('expose-acl') == '1' for _v, opts in parsed.values())
    confined = caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
    raw = None
    if confined or (acl and 'ostype' not in config_updates):
        raw = _vm_raw_config(manager, node, vmid)
        if raw is None:
            return jsonify({'error': 'Could not read the VM config to check the virtiofs device'}), 502
    if confined:
        mine = _vm_virtiofs_dirids(raw)
        if any(opts['dirid'] not in mine for _v, opts in parsed.values()):
            return jsonify({'error': 'Sharing another host directory with a VM is a change for the whole '
                                     'cluster, which this account cannot make',
                            'code': 'VIRTIOFS_CLUSTER_WIDE'}), 403

    known, read_err = _read_mappings(manager, 'dir')
    if known is None:
        return jsonify({'error': read_err}), 502
    ids = {m['id'] for m in known}
    for key, (_v, opts) in parsed.items():
        if opts['dirid'] not in ids:
            return jsonify({'error': f"Invalid virtiofs: {key} names no directory mapping of this "
                                     f"cluster ({opts['dirid']})"}), 400
    if acl:
        ostype = config_updates['ostype'] if 'ostype' in config_updates else raw.get('ostype')
        if _pve_windows(ostype):
            return jsonify({'error': 'Invalid virtiofs: a Windows VM cannot mount the share with '
                                     'expose-acl, switch ACLs off'}), 400
    for key, (value, _o) in parsed.items():
        config_updates[key] = value
    return None


# MK Oct 2026 - LXC feature flags after creation. pve-container keeps every flag of a
# privileged container, and every flag but nesting of an unprivileged one, for root@pam
# (check_ct_modify_config_perm); nesting alone wants VM.Allocate. It compares the new
# string with the current one value by value, so a flag nobody touched keeps its exact
# text here. Flags this editor does not know (force_rw_sys, other mount types) stay.
_LXC_FEATURE_FLAGS = ('nesting', 'keyctl', 'fuse', 'mknod')
_LXC_FEATURE_MOUNTS = ('nfs', 'cifs')


def _parse_lxc_features(value):
    """'nesting=1,mount=nfs;cifs' -> {'nesting': '1', 'mount': 'nfs;cifs'}, in order"""
    out = {}
    for part in str(value or '').split(','):
        k, sep, v = part.strip().partition('=')
        if k.strip():
            out[k.strip()] = v.strip() if sep else ''
    return out


def _feature_on(value):
    return str(value or '').strip().lower() in ('1', 'true', 'yes', 'on')


def _mount_types(value):
    return [m for m in re.split(r'[;\s]+', str(value or '')) if m]


def _lxc_feature_view(parsed):
    flags = {f: _feature_on(parsed.get(f)) for f in _LXC_FEATURE_FLAGS}
    types = _mount_types(parsed.get('mount'))
    flags['mount'] = {m: m in types for m in _LXC_FEATURE_MOUNTS}
    kept = [f'{k}={v}' if v != '' else k for k, v in parsed.items()
            if k not in _LXC_FEATURE_FLAGS and k != 'mount']
    kept += [f'mount={m}' for m in types if m not in _LXC_FEATURE_MOUNTS]
    return flags, kept


def _lxc_features_after(base, wanted):
    """The features dict after `wanted` ({flag: bool, 'mount': {fstype: bool}}) on top of
    `base`. Only what changes is rewritten."""
    new = dict(base)
    for flag in _LXC_FEATURE_FLAGS:
        if flag in wanted and _feature_on(base.get(flag)) != wanted[flag]:
            if wanted[flag]:
                new[flag] = '1'
            else:
                new.pop(flag, None)
    if 'mount' in wanted:
        types = _mount_types(base.get('mount'))
        after = list(types)
        for fstype in _LXC_FEATURE_MOUNTS:
            if fstype in wanted['mount'] and (fstype in after) != wanted['mount'][fstype]:
                after = after + [fstype] if wanted['mount'][fstype] else [t for t in after if t != fstype]
        if after != types:
            if after:
                new['mount'] = ';'.join(after)
            else:
                new.pop('mount', None)
    return new


def _format_lxc_features(parsed):
    return ','.join(f'{k}={v}' if v != '' else k for k, v in parsed.items())


def _lxc_root_only_features(value, unprivileged):
    """The flags of a features string that pve-container lets only root@pam write on a
    container it creates (no old features to compare with): every one of a privileged
    container, all but nesting of an unprivileged one. 'keyctl=0' counts, PVE looks at the
    keys. A remote migration creates the replica that way, with an API token (#457)."""
    return [k if v in ('', '1') else f'{k}={v}' for k, v in _parse_lxc_features(value).items()
            if not unprivileged or k != 'nesting']


def _lxc_pending(manager, node, vmid):
    """{key: {'value', 'pending', 'delete'}} of a container: the running config and what
    waits for its next start, in one request."""
    url = f"https://{manager.host}:{manager.api_port}/api2/json/nodes/{node}/lxc/{vmid}/pending"
    resp = manager._create_session().get(url, timeout=10)
    if resp.status_code != 200:
        return None, resp
    rows = {}
    for item in resp.json().get('data') or []:
        if isinstance(item, dict) and item.get('key'):
            rows[item['key']] = item
    return rows, resp


def _lxc_feature_state(rows):
    """current: what runs now. effective: what the container gets at its next start."""
    item = rows.get('features') or {}
    current = str(item.get('value') or '')
    if 'pending' in item:
        effective = str(item.get('pending') or '')
    elif item.get('delete'):
        effective = ''
    else:
        effective = current
    # PVE asks the running value too; it cannot change after creation anyway
    unprivileged = _feature_on((rows.get('unprivileged') or {}).get('value'))
    digest = str((rows.get('digest') or {}).get('value') or '')
    return current, effective, unprivileged, digest


def _lxc_features_manager(cluster_id, node):
    if not _PVE_NODE_RE.fullmatch(node or ''):
        return None, (jsonify({'error': 'Invalid node name'}), 400)
    manager, error = get_connected_manager(cluster_id)
    if error:
        return None, error
    if getattr(manager, 'cluster_type', 'proxmox') != 'proxmox':
        return None, (jsonify({'error': 'Container features are a Proxmox VE setting'}), 400)
    return manager, None


@bp.route('/api/clusters/<cluster_id>/vms/<node>/lxc/<int:vmid>/features', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_lxc_features(cluster_id, node, vmid):
    """The feature flags of a container (nesting, keyctl, fuse, mknod, NFS/CIFS mounts), what waits for its next start, and whether this cluster connection may change them"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', 'lxc')
    if denied:
        return denied
    manager, err = _lxc_features_manager(cluster_id, node)
    if err:
        return err
    try:
        rows, resp = _lxc_pending(manager, node, vmid)
        if rows is None:
            return jsonify({'error': parse_pve_error(resp.text, 'Could not read the container config')}), 502
        current, effective, unprivileged, _digest = _lxc_feature_state(rows)
        flags, kept = _lxc_feature_view(_parse_lxc_features(effective))
        running_flags, _ = _lxc_feature_view(_parse_lxc_features(current))
        return jsonify({'features': flags, 'current': running_flags, 'kept': kept,
                        'raw': effective, 'pending': effective != current,
                        'unprivileged': unprivileged, 'access': manager.pve_root_access()})
    except Exception as e:
        return jsonify({'error': safe_error(e, 'Failed to read container features')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/lxc/<int:vmid>/features', methods=['PUT'])
@require_auth(perms=['vm.config'])
def set_lxc_features(cluster_id, node, vmid):
    """Change the feature flags of a container: {nesting, keyctl, fuse, mknod: bool, mount: {nfs, cifs: bool}}, each optional. A running container gets them at its next start."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', 'lxc')
    if denied:
        return denied
    manager, err = _lxc_features_manager(cluster_id, node)
    if err:
        return err
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'JSON object expected'}), 400
    wanted = {}
    for key, value in data.items():
        if key in _LXC_FEATURE_FLAGS and isinstance(value, bool):
            wanted[key] = value
        elif key == 'mount' and isinstance(value, dict) and all(
                k in _LXC_FEATURE_MOUNTS and isinstance(v, bool) for k, v in value.items()):
            wanted['mount'] = dict(value)
        else:
            return jsonify({'error': f'Unknown or invalid feature: {str(key)[:40]}'}), 400

    priv = None
    try:
        rows, resp = _lxc_pending(manager, node, vmid)
        if rows is None:
            return jsonify({'error': parse_pve_error(resp.text, 'Could not read the container config')}), 502
        current, effective, unprivileged, digest = _lxc_feature_state(rows)
        old = _parse_lxc_features(current)
        base = _parse_lxc_features(effective)
        new = _lxc_features_after(base, wanted)
        new_text = _format_lxc_features(new)
        if new == base:
            return jsonify({'success': True, 'changed': False, 'features': effective,
                            'pending': effective != current})
        # what PVE will compare: the running value against the one sent
        changed = sorted(k for k in set(old) | set(new) if old.get(k, '') != new.get(k, ''))
        needs_root = bool(changed) and (not unprivileged or any(k != 'nesting' for k in changed))
        access = manager.pve_root_access()
        session = manager._create_session()
        if needs_root:
            if not access['root']:
                what = ('change the feature flags of a privileged container' if not unprivileged
                        else 'change feature flags other than nesting')
                return _root_refusal(access, what)
            session, priv, refused = _session_as_root(manager, cluster_id, access, 'LXC feature flags')
            if refused:
                return refused
        body = {'features': new_text} if new_text else {'delete': 'features'}
        if digest:
            body['digest'] = digest
        url = f"https://{manager.host}:{manager.api_port}/api2/json/nodes/{node}/lxc/{vmid}/config"
        put = session.put(url, data=body, timeout=15)
        if put.status_code != 200:
            return jsonify({'error': parse_pve_error(put.text, 'Proxmox refused the change')}), 502
        user = getattr(request, 'session', {}).get('user', 'system')
        via = ' (through a root@pam login)' if needs_root and access.get('fresh_ticket') else ''
        log_audit(user, 'vm.features_changed',
                  f"CT {vmid}: features '{effective or '-'}' -> '{new_text or '-'}'{via}",
                  cluster=manager.config.name)
        # read back what PVE stored: a running container keeps it pending until it starts again
        pending = None
        try:
            after, _r = _lxc_pending(manager, node, vmid)
            if after is not None:
                now_current, now_effective, _u, _d = _lxc_feature_state(after)
                pending = now_effective != now_current
        except Exception:
            pending = None
        return jsonify({'success': True, 'changed': True, 'features': new_text,
                        'pending': pending, 'root_login': bool(needs_root and access.get('fresh_ticket'))})
    except Exception as e:
        logging.error(f"Error changing container features: {e}")
        return jsonify({'error': safe_error(e, 'Failed to change container features')}), 500
    finally:
        if priv is not None:
            try: priv.close()
            except Exception: pass


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/resize', methods=['PUT'])
# the per-VM check of the disk, CD-ROM and NIC routes below asks the role and the guest's
# grants alike (see create_snapshot_api)
@require_auth()
def resize_vm_disk_api(cluster_id, node, vm_type, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied

    manager = cluster_managers[cluster_id]
    data = request.json or {}
    disk = data.get('disk')
    size = data.get('size')
    
    if not disk or not size:
        return jsonify({'error': 'disk and size required'}), 400
    if is_incus(manager):
        return _incus_write(cluster_id, manager, build_authz_user(request.session.get('user', ''), request.session),
                            'resize_vm_disk', (node, vmid, vm_type, disk, size),
                            what=f'disk resize of {vm_type} {vmid}',
                            grow=('resize_growth', (node, vmid, vm_type, disk, size)),
                            hold={'cluster_id': cluster_id, 'vmid': vmid, 'grow': True},
                            audit=('vm.disk_resized', f"{vm_type.upper()} {vmid} disk {_sl(disk)} resized to {_sl(size)}"))
    
    # MK Oct 2026 - a bigger disk is more of the tenant's disk quota
    _qerr, _qwarn = tenant_quota_gate(
        build_authz_user(request.session.get('user', ''), request.session),
        f'disk resize of {vm_type} {vmid}',
        lambda: _resize_growth(manager, node, vm_type, vmid, disk, size), cluster=manager.config.name,
        hold={'cluster_id': cluster_id, 'vmid': vmid, 'grow': True})
    if _qerr:
        return _qerr

    result = manager.resize_vm_disk(node, vmid, vm_type, disk, size)
    
    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'vm.disk_resized', f"{vm_type.upper()} {vmid} disk {disk} resized to {size}", cluster=manager.config.name)
        return jsonify({'message': result['message'], **({'quota_warning': _qwarn} if _qwarn else {})})
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/storage', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_storage_list_api(cluster_id, node):
    """Get available storage on a node

    Each Proxmox VE storage carries 'formats' ({supported, default}). With ?content=images,
    rootdir, iso, vztmpl, backup, snippets or import only the storages a new volume of that
    content can go to are listed: enabled, active and holding it. Another content is a 400.
    A list Proxmox VE did not give is a 502, never an empty list: the dialogs say no storage
    takes the volume only when one was read and none does.
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    # MK Nov 2026 - the disk, clone and restore dialogs read the node of the caller's own
    # guest; another node's storages are not theirs to list. MK Dec 2026 - an Incus member a
    # tenant may create on is (the create wizard, incus_create_members)
    _nerr = require_guest_node(cluster_id, node)
    if _nerr and node not in incus_create_members(cluster_id):
        return _nerr
    
    manager = cluster_managers[cluster_id]
    # MK Dec 2026 - ?content=images|rootdir|...: only the storages a new volume of that content
    # can go to (enabled, active, holding it), each with the formats it takes, as PVE's create
    # dialogs pick them
    content = request.args.get('content') or None
    from pegaprox.core.manager import STORAGE_CONTENT_TYPES
    if content and content not in STORAGE_CONTENT_TYPES:
        return jsonify({'error': f"content must be one of: {', '.join(STORAGE_CONTENT_TYPES)}"}), 400
    if is_incus(manager):
        # MK Dec 2026 (#542) - the pools of the member with their formats; unread is no 'none'
        got, bad = _incus_read(manager, 'get_storage_list', (node,), f'the storages of {node}',
                               kw={'content': content, 'formats': True})
        return bad or jsonify(got)
    if getattr(manager, 'cluster_type', 'proxmox') == 'proxmox':
        # MK Dec 2026 - strict: an answer that is no list read as "no storage here", and the
        # create wizard said so with no Retry
        storage = manager.get_storage_list(node, content=content, formats=True, strict=True)
        if storage is None:
            return jsonify({'error': f'The storages of {node} could not be read from Proxmox VE'}), 502
    else:
        storage = manager.get_storage_list(node)
    return jsonify(storage)


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/networks', methods=['GET'])
@require_auth(perms=['node.view'])
def get_network_list_api(cluster_id, node):
    """Get available networks on a node"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    # the NIC, create and migrate dialogs read the node of the caller's own guest, with the
    # SDN vnets merged in that these dialogs offer; an Incus member a tenant may create on
    # as well (incus_create_members)
    _nerr = require_guest_node(cluster_id, node)
    if _nerr and node not in incus_create_members(cluster_id):
        return _nerr
    
    manager = cluster_managers[cluster_id]
    if is_incus(manager):
        got, bad = _incus_read(manager, 'get_network_list', (node,), f'the networks of {node}')
        return bad or jsonify(got)
    networks = manager.get_network_list(node)
    return jsonify(networks)


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/isos', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_iso_list_api(cluster_id, node):
    """Get available ISO images on a node"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    # an Incus member a tenant may create on as well (incus_create_members): the ISO of a new VM
    _nerr = require_guest_node(cluster_id, node)
    if _nerr and node not in incus_create_members(cluster_id):
        return _nerr
    
    manager = cluster_managers[cluster_id]
    storage = request.args.get('storage')
    if is_incus(manager):
        got, bad = _incus_read(manager, 'get_iso_list', (node, storage), f'the ISO images of {node}')
        if bad:
            return bad
        # the ISOs of the projects the caller's guests are in, as for the storage content
        try:
            _projects = _incus_caller_projects(cluster_id, manager)
        except Exception as e:
            logging.error(f"[iso] cannot read the caller's guests on {_sl(cluster_id)}: {e}")
            return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
        if _projects is not None:
            got = [r for r in got if isinstance(r, dict) and (r.get('project') or 'default') in _projects]
        return jsonify(got)
    isos = manager.get_iso_list(node, storage)
    return jsonify(isos)


# NS Oct 2026 - manager.add_disk and set_cdrom write these fields into the drive string and
# its key as they come. A comma adds options, another key name changes another setting: both
# are config changes the config route answers for (#1102), so here each field is one value.
_STORAGE_ID_RE = re.compile(r'[A-Za-z][A-Za-z0-9._-]*')
_DISK_SIZE_RE = re.compile(r'[0-9]+(?:\.[0-9]+)?[Gg]?')
_DISK_WORD_RE = re.compile(r'[a-z0-9_]*')
_QEMU_DISK_KEY_RE = re.compile(r'(?:ide|sata|scsi|virtio)[0-9]{1,2}')
_CDROM_KEY_RE = re.compile(r'(?:ide|sata|scsi)[0-9]{1,2}')


def _add_disk_problem(vm_type, cfg):
    """Why an add-disk body cannot go into a drive string as it is, else None"""
    if 'storage' in cfg and not (isinstance(cfg['storage'], str)
                                 and _STORAGE_ID_RE.fullmatch(cfg['storage'])):
        return 'Invalid storage id'
    if 'size' in cfg and (isinstance(cfg['size'], bool)
                          or not _DISK_SIZE_RE.fullmatch(str(cfg['size']))):
        return 'Disk size is a number of GB'
    if vm_type != 'qemu':
        return None
    if 'disk_id' in cfg and not (isinstance(cfg['disk_id'], str)
                                 and _QEMU_DISK_KEY_RE.fullmatch(cfg['disk_id'])):
        return 'disk_id names a drive: ide, sata, scsi or virtio and its number'
    for key in ('cache', 'format'):
        if cfg.get(key) and not (isinstance(cfg[key], str) and _DISK_WORD_RE.fullmatch(cfg[key])):
            return f'Invalid {key}'
    return None


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/disks', methods=['POST'])
@require_auth()
def add_disk_api(cluster_id, node, vm_type, vmid):
    """Add a disk to VM or container"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    disk_config = request.json or {}
    if not isinstance(disk_config, dict):
        return jsonify({'error': 'Expected an object'}), 400
    if is_incus(manager):
        # a new volume counts at its size, an existing one attached as the manager says
        return _incus_write(cluster_id, manager, build_authz_user(request.session.get('user', ''), request.session),
                            'add_disk', (node, vmid, vm_type, disk_config), what=f'new disk on {vm_type} {vmid}',
                            grow=('add_disk_growth', (node, vmid, vm_type, disk_config)),
                            hold={'cluster_id': cluster_id, 'vmid': vmid, 'grow': True},
                            audit=('vm.disk_added', f"{vm_type.upper()} {vmid} - disk added: "
                                                    f"{_sl(str(disk_config.get('volume') or disk_config.get('name') or ''))[:80]} "
                                                    f"on {_sl(str(disk_config.get('storage') or ''))[:64]}"))
    if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng':
        why = _add_disk_problem(vm_type, disk_config)
        if why:
            return jsonify({'error': why}), 400

    # a new disk is new disk quota (MK Oct 2026); manager.add_disk takes 32 GB when none is
    # given. The size is read the way the manager reads it, XCP-ng's included, so the quota
    # counts what is created
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        from pegaprox.core.xcpng import xapi_add_disk_gb
        _new_gb = xapi_add_disk_gb(disk_config.get('size', 32))
        if _new_gb is None or _new_gb < 1:
            return jsonify({'error': 'Disk size is a number of GB'}), 400
    else:
        _new_gb = float(str(disk_config.get('size', '32')).replace('G', '').replace('g', '') or 0)
    _qerr, _qwarn = tenant_quota_gate(
        build_authz_user(request.session.get('user', ''), request.session),
        f'new disk on {vm_type} {vmid}', {'disk_gb': _new_gb},
        cluster=manager.config.name, hold={'cluster_id': cluster_id, 'vmid': vmid, 'grow': True})
    if _qerr:
        return _qerr

    result = manager.add_disk(node, vmid, vm_type, disk_config)
    
    if result['success']:
        # NS: Broadcast VM config change via SSE for live UI updates
        try:
            updated_config = manager.get_vm_config(node, vmid, vm_type)
            if updated_config.get('success'):
                broadcast_sse('vm_config', {
                    'vmid': vmid,
                    'node': node,
                    'vm_type': vm_type,
                    'config': updated_config.get('config', {})
                }, cluster_id)
        except Exception as e:
            logging.debug(f"Failed to broadcast vm_config SSE: {e}")
        
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'vm.disk_added', f"{vm_type.upper()} {vmid} - disk added: {disk_config.get('size', 'unknown')}GB on {disk_config.get('storage', 'default')}", cluster=manager.config.name)
        return jsonify({'message': result['message'], **({'quota_warning': _qwarn} if _qwarn else {}),
                        **_subclusters_said(result)})
    else:
        return _manager_failed(result, **_subclusters_said(result))


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/disks/<disk_id>', methods=['DELETE'])
@require_auth()
def remove_disk_api(cluster_id, node, vm_type, vmid, disk_id):
    """Remove disk from VM - boot order cleanup is now handled in remove_disk method"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    if is_incus(manager):
        _dd = request.args.get('delete_data', 'false').lower() == 'true'
        return _incus_write(cluster_id, manager, build_authz_user(request.session.get('user', ''), request.session),
                            'remove_disk', (node, vmid, vm_type, disk_id, _dd), what=f'disk removal from {vm_type} {vmid}',
                            # the volume is named deleted only where the manager deleted it
                            audit=lambda r: ('vm.disk_removed', f"{vm_type.upper()} {vmid} - disk {_sl(disk_id)} removed"
                                             + (" (data deleted)" if r.get('volume_deleted') is True
                                                else " (data kept)" if _dd else "")),
                            ok=lambda r: {'message': r.get('message') or 'Disk removed', 'task': r.get('task'),
                                          **({'volume_deleted': r['volume_deleted']} if 'volume_deleted' in r else {})})
    # MK Dec 2026 - the id goes out as PVE's delete list, where any other key (args, a
    # hookscript, the lock) went too, past the root-only check of the config route
    if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng':
        key_re = _QEMU_DRIVE_KEY_RE if vm_type == 'qemu' else _LXC_VOLUME_KEY_RE
        if not key_re.fullmatch(disk_id):
            return jsonify({'error': 'The disk id names a drive or mount point of the guest'}), 400
    delete_data = request.args.get('delete_data', 'false').lower() == 'true'

    result = manager.remove_disk(node, vmid, vm_type, disk_id, delete_data)
    
    if result['success']:
        # NS: Broadcast VM config change via SSE for live UI updates
        try:
            updated_config = manager.get_vm_config(node, vmid, vm_type)
            if updated_config.get('success'):
                broadcast_sse('vm_config', {
                    'vmid': vmid,
                    'node': node,
                    'vm_type': vm_type,
                    'config': updated_config.get('config', {})
                }, cluster_id)
        except Exception as e:
            logging.debug(f"Failed to broadcast vm_config SSE: {e}")
        
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'vm.disk_removed', f"{vm_type.upper()} {vmid} - disk {disk_id} removed" + (" (data deleted)" if delete_data else ""), cluster=manager.config.name)
        return jsonify({'message': result['message']})
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/disks/<disk_id>/move', methods=['POST'])
@require_auth()
def move_disk_api(cluster_id, node, vm_type, vmid, disk_id):
    """Move a disk of a guest to another storage.

    Proxmox VE: {storage, delete} (delete, true by default: the source volume is freed once
    copied). Incus, the root disk to another pool of its member, cold: {storage, restart,
    drop_backups}. A running guest moves only with restart true (shut down, moved, started
    again; without it 409 INCUS_RUNNING), a stopped one without it. Incus deletes the guest's
    backups with the move, so drop_backups lists the names of those that may go, as the
    dialog showed them: a guest with a backup the list does not name is refused (409
    INCUS_HAS_BACKUPS, with the names in backups), and true is refused (400). Incus keeps no
    copy, so delete false is refused there."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied

    manager = cluster_managers[cluster_id]
    data = request.json or {}
    if is_incus(manager):
        return _incus_move_disk(cluster_id, manager, vmid, vm_type, disk_id, data)
    target_storage = data.get('storage')
    delete_original = data.get('delete', True)

    if not target_storage:
        return jsonify({'error': 'Target storage required'}), 400

    # MK Nov 2026 - PVE frees the source after the copy whoever owns it, so a disk an admin
    # shared into a confined caller's guest would be gone from the guest it belongs to
    if (delete_original and getattr(manager, 'cluster_type', 'proxmox') != 'xcpng'
            and caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session), cluster_id)):
        try:
            res = manager.get_vm_config(node, vmid, vm_type) or {}
        except Exception as e:
            res = {'success': False, 'error': str(e)}
        if not res.get('success'):
            logging.error(f"[DISK] cannot read {vm_type}/{vmid} before moving {disk_id}: {res.get('error')}")
            return jsonify({'error': f'Cannot read the config of {vmid} - check the server logs'}), 503
        cfg = res.get('config') or {}
        raw = cfg.get('raw') if isinstance(cfg.get('raw'), dict) else cfg
        vols = [v for how, v in _drive_volumes(raw.get(disk_id)) if how != 'import-from']
        if vols and _volume_owner(vols[0]) != int(vmid):
            return jsonify({'error': f'{vols[0]} is no volume of {vmid}: move it with delete off, '
                                     'the original stays where it is', 'code': 'FOREIGN_VOLUME'}), 403

    result = manager.move_disk(node, vmid, vm_type, disk_id, target_storage, delete_original)
    
    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'vm.disk_moved', f"{vm_type.upper()} {vmid} - disk {disk_id} moved to {target_storage}", cluster=manager.config.name)
        
        # NS: Register PegaProx user for this task
        upid = result.get('task') or result.get('upid')
        if upid:
            register_task_user(upid, user, cluster_id)
        
        return jsonify({'message': result['message'], 'task': result.get('task')})
    else:
        return _manager_failed(result)


# MK Dec 2026 - Incus support, phase 4a (#542). Move Disk of an Incus guest moves its root
# disk to another pool, cold (core/incus_migrate.move_root_pool): a running guest only with
# restart (stopped, moved, started). Incus keeps no copy, and the move deletes the guest's
# backups, so a guest with backups moves only once drop_backups names each of them (the names
# the dialog showed). A custom volume moves on its own (the volume move of the storage view).
def _incus_move_disk(cluster_id, manager, vmid, vm_type, disk_id, data):
    """POST .../disks/<disk>/move of an Incus guest, after vm.config on it."""
    from pegaprox.core.incus_client import valid_name
    from pegaprox.core.incus_policy import DROP_RULE, drop_names, valid_device_name
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected an object'}), 400
    pool = data.get('storage')
    if not pool:
        return jsonify({'error': 'Target storage required'}), 400
    if not valid_name(pool):
        return jsonify({'error': 'storage is the name of the pool the disk moves to', 'code': 'INVALID_FIELD',
                        'field': 'storage'}), 400
    if not valid_device_name(disk_id):
        return jsonify({'error': 'The disk is the name of a disk device of the guest'}), 400
    restart = data.get('restart', False)
    if not isinstance(restart, bool):
        return jsonify({'error': 'restart is true or false'}), 400
    # MK Dec 2026 - the names the caller was shown, not a flag: one made after that read is not among them
    drop = drop_names(data.get('drop_backups'))
    if drop is None:
        return jsonify({'error': DROP_RULE, 'code': 'INVALID_FIELD', 'field': 'drop_backups'}), 400
    if data.get('delete', True) is not True:
        return jsonify({'error': 'An Incus pool move keeps no copy of the disk: delete is always on',
                        'code': 'INCUS_MOVE_KEEPS_NO_COPY'}), 400
    user = build_authz_user(request.session.get('user', ''), request.session)
    # the move stops and starts the guest and rewrites where its disk lives: not a confined caller's
    refused = require_unconfined(cluster_id, user)
    if refused:
        return refused
    if restart and not user_can_access_vm(user, cluster_id, vmid, 'vm.stop', vm_type):
        return jsonify({'error': 'Permission denied: vm.stop (a move with restart shuts the guest down)'}), 403
    if drop:
        # the move deletes them: the gate of the backup delete (delete_vm_backup) goes first
        denied = _role_or_grant(user, cluster_id, vmid, 'backup.delete', 'vm.backup', vm_type)
        if denied:
            return denied
        if not user_can_access_vm(user, cluster_id, vmid, 'vm.backup', vm_type):
            return jsonify({'error': 'Permission denied: vm.backup (drop_backups deletes the backups of the '
                                     'guest)'}), 403
    from pegaprox.api.xhm import xhm_source_busy, XHM_SOURCE_BUSY
    busy = xhm_source_busy(cluster_id, vmid)
    if busy:
        # its temporary backup would go with the move
        return jsonify({'error': f'Guest {vmid} is moving to another cluster (migration {busy}): move its '
                                 'disk once that has ended', 'code': XHM_SOURCE_BUSY, 'migration_id': busy}), 409

    def ok(result):
        body = {'message': result.get('message') or f'Disk move of {vm_type} {vmid} started',
                'task': result.get('task') or (result.get('data') if isinstance(result.get('data'), str) else None)}
        # MK Dec 2026 - stop_task too: after a slow shutdown the task is the shutdown's
        body.update({k: result[k] for k in ('warnings', 'backups_dropped', 'stop_task') if k in result})
        return body
    how = (' (restart)' if restart else '') + (' (its backups dropped)' if drop else '')
    # asked again by the manager once the move counts as pending for a migration (pool_move_running)
    return _incus_write(cluster_id, manager, user, 'move_root_pool', (vmid, vm_type, pool),
                        kw={'restart': restart, 'drop_backups': drop, 'disk': disk_id,
                            'busy': lambda: xhm_source_busy(cluster_id, vmid)},
                        what=f'disk move of {vm_type} {vmid}', carry=('backups', 'migration_id'),
                        audit=('vm.disk_moved', f"{vm_type.upper()} {vmid} - disk {disk_id} moved to {pool}{how}"),
                        ok=ok)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/qemu/<int:vmid>/cdrom', methods=['PUT'])
@require_auth()
def set_cdrom_api(cluster_id, node, vmid):
    """Set or eject CD-ROM"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', 'qemu')
    if denied: return denied
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    data = request.json or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'Expected an object'}), 400
    iso_path = data.get('iso')  # None to eject
    drive = data.get('drive', 'ide2')
    if is_incus(manager):
        # an ISO volume as 'pool/volume', the drive the device name; the policy checks both
        return _incus_write(cluster_id, manager, build_authz_user(request.session.get('user', ''), request.session),
                            'set_cdrom', (node, vmid, iso_path, drive), what=f'CD-ROM change of qemu {vmid}',
                            audit=('vm.cdrom_changed', f"QEMU {vmid} - {_sl(str(drive))[:40]}: "
                                                       + (f"{_sl(str(iso_path))[:120]} inserted" if iso_path else 'ejected')))
    if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng':
        if not (isinstance(drive, str) and _CDROM_KEY_RE.fullmatch(drive)):
            return jsonify({'error': 'drive names a CD-ROM drive: ide, sata or scsi and its number'}), 400
        if iso_path and not (isinstance(iso_path, str) and ',' not in iso_path):
            return jsonify({'error': 'iso is one volume id'}), 400
        _cd_user = build_authz_user(request.session.get('user', ''), request.session)
        if iso_path and caller_is_scoped(_cd_user, cluster_id):
            root_key = _root_only_config_key(manager, node, vmid, 'qemu',
                                             {drive: f'{iso_path},media=cdrom'})
            if root_key:
                return _confined_root_refusal('mounting a file of the host')
            # the ISO field takes any volume id, another tenant's disk as well
            foreign = _foreign_volume(manager, cluster_id, node, vmid, 'qemu', _cd_user,
                                      {drive: f'{iso_path},media=cdrom'})
            if foreign:
                return foreign
    elif iso_path and caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session),
                                       cluster_id):
        # MK Nov 2026 - XAPI puts any VDI into a CD drive, another tenant's disk as well
        if manager.vdi_on_iso_sr(str(iso_path)) is not True:
            return jsonify({'error': 'Access denied: that is no ISO of an ISO storage',
                            'code': 'FOREIGN_VOLUME'}), 403

    result = manager.set_cdrom(node, vmid, iso_path, drive)
    
    if result['success']:
        # MK Dec 2026 - a CD-ROM change is a config change, audited as its siblings are
        log_audit(request.session.get('user', 'system'), 'vm.cdrom_changed',
                  f"QEMU {vmid} - {drive}: " + (f"{iso_path} inserted" if iso_path else 'ejected'),
                  cluster=getattr(getattr(manager, 'config', None), 'name', cluster_id))
        # NS: Broadcast VM config change via SSE for live UI updates
        try:
            updated_config = manager.get_vm_config(node, vmid, 'qemu')
            if updated_config.get('success'):
                broadcast_sse('vm_config', {
                    'vmid': vmid,
                    'node': node,
                    'vm_type': 'qemu',
                    'config': updated_config.get('config', {})
                }, cluster_id)
        except Exception as e:
            logging.debug(f"Failed to broadcast vm_config SSE: {e}")
        
        return jsonify({'message': result['message']})
    else:
        return jsonify({'error': result['error']}), 500


# MK Dec 2026 - manager.add_network and update_network write net_id as the config key and each
# field into the netN string as they come, the way add_disk did before #1102. Another key set
# any other setting of the guest past every check of the config route (a drive with the volume
# of another guest, memory past the tenant quota, QEMU args on a root@pam login), a comma added
# options. So the key names a NIC and each field is one value. XCP-ng names its VIFs 0, 1, ...
_NIC_KEY_RE = re.compile(r'net(?:[12]?[0-9]|3[01])')
_NIC_NAME_RE = re.compile(r'[-_.A-Za-z0-9]+')       # pve-bridge-id, and an LXC NIC name
_NIC_MAC_RE = re.compile(r'[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}')
_NIC_ADDR_RE = re.compile(r'[0-9A-Za-z.:/]+')
_NIC_INT_RE = re.compile(r'[0-9]{1,5}')
_NIC_RATE_RE = re.compile(r'[0-9]+(?:\.[0-9]*)?|\.[0-9]+')
# the fields each kind writes into its string, as manager.add_network reads them
_NIC_FIELDS = {
    'qemu': {'model': _NIC_NAME_RE, 'macaddr': _NIC_MAC_RE, 'bridge': _NIC_NAME_RE, 'tag': _NIC_INT_RE,
             'rate': _NIC_RATE_RE, 'queues': _NIC_INT_RE, 'mtu': _NIC_INT_RE},
    'lxc': {'name': _NIC_NAME_RE, 'bridge': _NIC_NAME_RE, 'hwaddr': _NIC_MAC_RE, 'ip': _NIC_ADDR_RE,
            'gw': _NIC_ADDR_RE, 'ip6': _NIC_ADDR_RE, 'gw6': _NIC_ADDR_RE, 'tag': _NIC_INT_RE,
            'rate': _NIC_RATE_RE, 'mtu': _NIC_INT_RE},
}


def _nic_key_problem(net_id):
    if not (isinstance(net_id, str) and _NIC_KEY_RE.fullmatch(net_id)):
        return 'The interface id names a NIC: net0 to net31'
    return None


def _nic_problem(vm_type, cfg, net_id):
    """Why a NIC body cannot go into the key net_id and its string as it is, else None"""
    if not isinstance(cfg, dict):
        return 'Expected an object'
    why = _nic_key_problem(net_id)
    if why:
        return why
    for field, shape in _NIC_FIELDS['qemu' if vm_type == 'qemu' else 'lxc'].items():
        value = cfg.get(field)
        # an empty field is left out of the string, the model is not: it goes first either way
        if not value and not (field == 'model' and field in cfg):
            continue
        if isinstance(value, bool) or not isinstance(value, (str, int, float)) or not shape.fullmatch(str(value)):
            return f'Invalid {field}'
    return None


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/networks', methods=['POST'])
@require_auth()
def add_network_api(cluster_id, node, vm_type, vmid):
    """Add a network interface"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    net_config = request.json or {}
    if is_incus(manager):
        if not isinstance(net_config, dict):
            return jsonify({'error': 'Expected an object'}), 400
        return _incus_write(cluster_id, manager, build_authz_user(request.session.get('user', ''), request.session),
                            'add_network', (node, vmid, vm_type, net_config), what=f'new NIC on {vm_type} {vmid}',
                            audit=('vm.network_added', f"{vm_type.upper()} {vmid} - network added: "
                                                       f"network={_sl(str(net_config.get('network') or net_config.get('bridge') or ''))[:64]}"))
    if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng':
        why = _nic_problem(vm_type, net_config,
                           net_config.get('net_id', 'net1') if isinstance(net_config, dict) else None)
        if why:
            return jsonify({'error': why}), 400
    # MK Dec 2026 (#806) - a NIC of the copy a failover left at the source is added down
    if vm_type == 'qemu' and not (isinstance(net_config, dict) and net_config.get('link_down')):
        refused = _held_copy_refusal(cluster_id, vmid, 'Adding a NIC that is not down')
        if refused:
            return refused

    result = manager.add_network(node, vmid, vm_type, net_config)
    
    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'vm.network_added', f"{vm_type.upper()} {vmid} - network added: bridge={net_config.get('bridge', 'default')}", cluster=manager.config.name)
        return jsonify({'message': result['message']})
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/networks/<net_id>', methods=['PUT'])
@require_auth()
def update_network_api(cluster_id, node, vm_type, vmid, net_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    net_config = request.json or {}
    if is_incus(manager):
        if not isinstance(net_config, dict):
            return jsonify({'error': 'Expected an object'}), 400
        return _incus_write(cluster_id, manager, build_authz_user(request.session.get('user', ''), request.session),
                            'update_network', (node, vmid, vm_type, net_id, net_config),
                            what=f'NIC change of {vm_type} {vmid}',
                            audit=('vm.network_updated', f"{vm_type.upper()} {vmid} - network {_sl(net_id)} updated"))
    if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng':
        why = _nic_problem(vm_type, net_config, net_id)
        if why:
            return jsonify({'error': why}), 400
    # MK Dec 2026 (#806) - and stays down on an edit
    if vm_type == 'qemu' and not (isinstance(net_config, dict) and net_config.get('link_down')):
        refused = _held_copy_refusal(cluster_id, vmid, f'Changing {net_id} without link_down')
        if refused:
            return refused

    result = manager.update_network(node, vmid, vm_type, net_id, net_config)
    
    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'vm.network_updated', f"{vm_type.upper()} {vmid} - network {net_id} updated", cluster=manager.config.name)
        return jsonify({'message': result['message']})
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/networks/<net_id>', methods=['DELETE'])
@require_auth()
def remove_network_api(cluster_id, node, vm_type, vmid, net_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    if is_incus(manager):
        return _incus_write(cluster_id, manager, build_authz_user(request.session.get('user', ''), request.session),
                            'remove_network', (node, vmid, vm_type, net_id), what=f'NIC removal from {vm_type} {vmid}',
                            audit=('vm.network_removed', f"{vm_type.upper()} {vmid} - network {_sl(net_id)} removed"))
    # the id goes out as the delete list: another key there drops another setting
    why = _nic_key_problem(net_id) if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng' else None
    if why:
        return jsonify({'error': why}), 400

    result = manager.remove_network(node, vmid, vm_type, net_id)
    
    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'vm.network_removed', f"{vm_type.upper()} {vmid} - network {net_id} removed", cluster=manager.config.name)
        return jsonify({'message': result['message']})
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/networks/<net_id>/link', methods=['PUT'])
@require_auth()
def toggle_network_link_api(cluster_id, node, vm_type, vmid, net_id):
    """Toggle network link_down state - simulates cable unplug
    
    NS: This is a hot-pluggable operation for QEMU VMs (no reboot needed)
    LW: Very useful for testing network failover scenarios
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.config', vm_type)
    if denied: return denied
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # Only QEMU supports link_down toggle
    if vm_type != 'qemu':
        return jsonify({'error': 'Network disconnect only supported for QEMU VMs'}), 400
    
    manager = cluster_managers[cluster_id]
    why = _nic_key_problem(net_id) if getattr(manager, 'cluster_type', 'proxmox') != 'xcpng' else None
    if why:
        return jsonify({'error': why}), 400
    data = request.json or {}
    link_down = data.get('link_down', False)

    # MK Dec 2026 (#806) - the NICs of the copy a failover left at the source stay down
    if not link_down:
        refused = _held_copy_refusal(cluster_id, vmid, f'Connecting {net_id}')
        if refused:
            return refused

    result = manager.toggle_network_link(node, vmid, net_id, link_down)
    
    if result['success']:
        user = getattr(request, 'session', {}).get('user', 'system')
        action = 'disconnected' if link_down else 'connected'
        log_audit(user, 'vm.network_link_toggle', f"QEMU {vmid} - network {net_id} {action}", cluster=manager.config.name)
        return jsonify({'message': result['message']})
    else:
        return jsonify({'error': result['error']}), 500


# ==================== SNAPSHOT API ROUTES ====================

@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/snapshot-capability', methods=['GET'])
@require_auth(perms=['vm.view'])
def check_snapshot_capability_api(cluster_id, node, vm_type, vmid):
    """Check if VM/CT can create snapshots and why not"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]
    if is_incus(manager):
        got, bad = _incus_read(manager, 'check_snapshot_capability', (node, vmid, vm_type),
                               f'the snapshot capability of {vmid}')
        return bad or jsonify(got)
    result = manager.check_snapshot_capability(node, vmid, vm_type)
    return jsonify(result)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/snapshots', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_snapshots_api(cluster_id, node, vm_type, vmid):
    """Get list of snapshots for a VM/CT"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied
    
    manager = cluster_managers[cluster_id]
    if is_incus(manager):
        got, bad = _incus_read(manager, 'get_snapshots', (node, vmid, vm_type), f'the snapshots of {vmid}')
        return bad or jsonify(got)
    snapshots = manager.get_snapshots(node, vmid, vm_type)
    return jsonify(snapshots)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/snapshots', methods=['POST'])
# MK Dec 2026 - no role permission in front of the per-VM check of the snapshot, config, clone
# and delete routes: it asks the role and the guest's ACL row and pool grant alike, as on the
# power routes. A role permission in front kept a grant carrying it from ever being asked.
@require_auth()
def create_snapshot_api(cluster_id, node, vm_type, vmid):
    # tenant check
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK: Check pool permission for vm.snapshot
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.snapshot', vm_type):
        return jsonify({'error': 'Permission denied: vm.snapshot'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.snapshot')
    if denied: return denied

    mgr = cluster_managers[cluster_id]
    data = request.json or {}

    snapname = data.get('snapname', f'snap_{int(time.time())}')
    description = data.get('description', '')
    vmstate = data.get('vmstate', False)
    if is_incus(mgr):
        # a stateful one needs migration.stateful on the guest, Incus says so itself. The
        # manager checks expires_at (expiry_of) before anything goes out
        return _incus_write(cluster_id, mgr, user, 'create_snapshot', (node, vmid, vm_type, snapname, description, vmstate),
                            kw={'expires_at': data.get('expires_at')},
                            what=f'snapshot of {vm_type} {vmid}',
                            audit=('snapshot.created', f"{vm_type.upper()} {vmid} - snapshot '{_sl(str(snapname))[:64]}' created"
                                                       + (" (with RAM)" if vmstate else "")),
                            ok=lambda r: {'message': f'Snapshot {snapname} created', 'task': r.get('task')})
    
    result = mgr.create_snapshot(node, vmid, vm_type, snapname, description, vmstate)
    
    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'snapshot.created', f"{vm_type.upper()} {vmid} - snapshot '{snapname}' created" + (" (with RAM)" if vmstate else ""), cluster=mgr.config.name)
        body = {'message': f'Snapshot {snapname} created', 'task': result.get('task')}
        # MK Dec 2026 - a snapshot inside a qcow2 on OCFS2 makes its image grow at the end again
        try:
            from pegaprox.core import ocfs2_datapath
            warn = ocfs2_datapath.snapshot_warning(mgr, cluster_id, node, vmid, vm_type)
        except Exception as e:
            logging.debug(f"snapshot warning of {vmid} skipped: {type(e).__name__}")
            warn = None
        # MK Dec 2026 - with its code and params, which the UI says in the language of the page
        if isinstance(warn, dict):
            body.update({k: warn[k] for k in ('warning', 'warning_code', 'warning_params') if k in warn})
        elif warn:
            body['warning'] = warn
        return jsonify(body)
    else:
        return _manager_failed(result)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/snapshots/<snapname>', methods=['DELETE'])
@require_auth()
def delete_snapshot_api(cluster_id, node, vm_type, vmid, snapname):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK: Check pool permission for vm.snapshot
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.snapshot', vm_type):
        return jsonify({'error': 'Permission denied: vm.snapshot'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.snapshot')
    if denied: return denied

    mgr = cluster_managers[cluster_id]
    if is_incus(mgr):
        return _incus_write(cluster_id, mgr, user, 'delete_snapshot', (node, vmid, vm_type, snapname),
                            what=f'snapshot delete of {vm_type} {vmid}',
                            audit=('snapshot.deleted', f"{vm_type.upper()} {vmid} - snapshot '{_sl(snapname)}' deleted"),
                            ok=lambda r: {'message': 'Snapshot deleted', 'task': r.get('task')})
    result = mgr.delete_snapshot(node, vmid, vm_type, snapname)
    
    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'snapshot.deleted', f"{vm_type.upper()} {vmid} - snapshot '{snapname}' deleted", cluster=mgr.config.name)
        return jsonify({'message': f'Snapshot deleted', 'task': result.get('task')})
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/snapshots/<snapname>/rollback', methods=['POST'])
@require_auth()
def rollback_snapshot_api(cluster_id, node, vm_type, vmid, snapname):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK: Check pool permission for vm.snapshot
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.snapshot', vm_type):
        return jsonify({'error': 'Permission denied: vm.snapshot'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.snapshot')
    if denied: return denied
    # MK Dec 2026 (#806) - a rollback of the copy a failover left at the source brings back the
    # snapshot's onboot and NICs, resumes a snapshot with RAM, and loses what the copy holds
    # of the time before the failover
    refused = _held_copy_refusal(cluster_id, vmid, f"Rollback to '{snapname}'")
    if refused:
        return refused

    mgr = cluster_managers[cluster_id]
    if is_incus(mgr):
        return _incus_write(cluster_id, mgr, user, 'rollback_snapshot', (node, vmid, vm_type, snapname),
                            what=f"rollback of {vm_type} {vmid} to '{_sl(snapname)}'",
                            grow=('rollback_growth', (node, vmid, vm_type, snapname)),
                            hold={'cluster_id': cluster_id, 'vmid': vmid, 'grow': True},
                            audit=('snapshot.restored', f"{vm_type.upper()} {vmid} - rolled back to snapshot '{_sl(snapname)}'"),
                            ok=lambda r: {'message': f'Rollback to {snapname} started', 'task': r.get('task')})

    # MK Oct 2026 - a rollback brings the snapshot's config back: cores, memory and disks
    # taken from the guest since come back with it, past the tenant quota as on a resize.
    # MK Jan 2027 - on an XCP-ng pool too, measured from the snapshot's own XAPI record
    _qerr, _qwarn = tenant_quota_gate(
        user, f"rollback of {vm_type} {vmid} to '{snapname}'",
        lambda: rollback_growth(mgr, node, vm_type, vmid, snapname),
        cluster=mgr.config.name, hold={'cluster_id': cluster_id, 'vmid': vmid, 'grow': True})
    if _qerr:
        return _qerr

    result = mgr.rollback_snapshot(node, vmid, vm_type, snapname)

    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'snapshot.restored', f"{vm_type.upper()} {vmid} - rolled back to snapshot '{snapname}'", cluster=mgr.config.name)
        return jsonify({'message': f'Rollback to {snapname} started', 'task': result.get('task'),
                        **({'quota_warning': _qwarn} if _qwarn else {})})
    else:
        return jsonify({'error': result['error']}), 500


# LW May 2026 — snapshot config + diff endpoints. Backs the Snapshot Comparison
# UI: pick two snapshots of the same VM, see config-level diff.
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/snapshots/<snapname>/config', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_snapshot_config_api(cluster_id, node, vm_type, vmid, snapname):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied
    mgr = cluster_managers[cluster_id]
    if not mgr.is_connected:
        return jsonify({'error': 'Cluster offline'}), 503
    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': 'Invalid vm_type'}), 400
    # sec (audit): <snapname> is a URL segment, so Flask's converter rules out '/' but not a
    # dot-segment — '..' walks up to the guest's own config endpoint. Read-only here, but the
    # same shape as the delete twin, so answer it the same way.
    if not validate_snapshot_name(snapname):
        return jsonify({'error': 'Invalid snapshot name'}), 400
    try:
        url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot/{snapname}/config"
        r = mgr._api_get(url)
        if r is None or r.status_code != 200:
            return jsonify({'error': f'Failed to fetch snapshot config (status {getattr(r, "status_code", "?")})'}), 502
        return jsonify(r.json().get('data', {}) or {})
    except Exception as e:
        return jsonify({'error': safe_error(e)}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/snapshots/diff', methods=['GET'])
@require_auth(perms=['vm.view'])
def diff_snapshots_api(cluster_id, node, vm_type, vmid):
    """Compare two snapshot configs. Query: ?a=<snapA>&b=<snapB>"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    denied = _require_vm_access(cluster_id, vmid, 'vm.view', vm_type)
    if denied: return denied
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    a = (request.args.get('a') or '').strip()
    b = (request.args.get('b') or '').strip()
    if not a or not b:
        return jsonify({'error': 'Both ?a and ?b query params are required'}), 400
    # disallow path-traversal-ish stuff
    # sec (audit): the '/' check missed dot-segments, which is the half that actually walks
    # out of the guest. 'current' is PVE's synthetic name for the running config and is
    # answered by a different URL below, so let it through.
    for s in (a, b):
        if s.lower() != 'current' and not validate_snapshot_name(s):
            return jsonify({'error': 'Invalid snapshot name'}), 400

    mgr = cluster_managers[cluster_id]
    if not mgr.is_connected:
        return jsonify({'error': 'Cluster offline'}), 503
    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': 'Invalid vm_type'}), 400

    def _fetch(snap):
        # 'current' is a synthetic name in PVE — request via ?current=1 endpoint
        if snap.lower() == 'current':
            url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/config?current=1"
        else:
            url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot/{snap}/config"
        r = mgr._api_get(url)
        if r is None or r.status_code != 200:
            return None, f'fetch failed for {snap} (status {getattr(r, "status_code", "?")})'
        return r.json().get('data') or {}, None

    cfg_a, err_a = _fetch(a)
    if err_a:
        return jsonify({'error': err_a}), 502
    cfg_b, err_b = _fetch(b)
    if err_b:
        return jsonify({'error': err_b}), 502

    keys = sorted(set(cfg_a.keys()) | set(cfg_b.keys()))
    diffs = []
    for k in keys:
        va = cfg_a.get(k)
        vb = cfg_b.get(k)
        if va == vb:
            kind = 'same'
        elif k not in cfg_a:
            kind = 'added'
        elif k not in cfg_b:
            kind = 'removed'
        else:
            kind = 'changed'
        diffs.append({'key': k, 'a': va, 'b': vb, 'kind': kind})

    summary = {
        'added':   sum(1 for d in diffs if d['kind'] == 'added'),
        'removed': sum(1 for d in diffs if d['kind'] == 'removed'),
        'changed': sum(1 for d in diffs if d['kind'] == 'changed'),
        'same':    sum(1 for d in diffs if d['kind'] == 'same'),
    }
    return jsonify({
        'a': a, 'b': b,
        'config_a': cfg_a, 'config_b': cfg_b,
        'diffs': diffs,
        'summary': summary,
    })


# ==================== EFFICIENT (LVM COW) SNAPSHOT API ====================
# NS: Feb 2026 - Space-efficient snapshot endpoints

@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/efficient-snapshots', methods=['GET'])
@require_auth(perms=['vm.snapshot'])
def get_efficient_snapshots_api(cluster_id, node, vm_type, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.snapshot', vm_type):
        return jsonify({'error': 'Permission denied: vm.snapshot'}), 403

    mgr = cluster_managers[cluster_id]
    # #625 - a refresh measures the COW volumes over SSH, extends one that runs full and
    # writes the result into a synced table. A standby shows what the active recorded.
    refresh = request.args.get('refresh', 'false').lower() == 'true' and not ha.is_standby()
    snapshots = mgr.get_efficient_snapshots(cluster_id, vmid, refresh_usage=refresh)
    return jsonify(snapshots)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/efficient-snapshots', methods=['POST'])
@require_auth(perms=['vm.snapshot'])
def create_efficient_snapshot_api(cluster_id, node, vm_type, vmid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.snapshot', vm_type):
        return jsonify({'error': 'Permission denied: vm.snapshot'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.snapshot')
    if denied: return denied

    mgr = cluster_managers[cluster_id]
    data = request.json or {}

    snapname = data.get('snapname', f'snap_{int(time.time())}')
    description = data.get('description', '')
    snap_size_gb = data.get('snap_size_gb')

    result = mgr.create_efficient_snapshot(node, vmid, vm_type, snapname, description, snap_size_gb)

    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        savings = result.get('space_savings', {})
        log_audit(usr, 'snapshot.efficient_created',
                  f"{vm_type.upper()} {vmid} - efficient snapshot '{snapname}' created "
                  f"({savings.get('efficient_size_gb', 0):.1f} GB vs {savings.get('normal_size_gb', 0):.1f} GB normal, "
                  f"{savings.get('savings_percent', 0)}% savings)",
                  cluster=mgr.config.name)
        return jsonify({
            'message': f'Space-efficient snapshot {snapname} created',
            'snap_id': result['snap_id'],
            'space_savings': result['space_savings']
        })
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/efficient-snapshots/<snap_id>', methods=['DELETE'])
@require_auth(perms=['vm.snapshot'])
def delete_efficient_snapshot_api(cluster_id, node, vm_type, vmid, snap_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.snapshot', vm_type):
        return jsonify({'error': 'Permission denied: vm.snapshot'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.snapshot')
    if denied: return denied

    snap = _own_efficient_snapshot(cluster_id, vmid, snap_id)
    if not snap:
        return jsonify({'error': 'Snapshot not found'}), 404
    mgr = cluster_managers[cluster_id]
    result = mgr.delete_efficient_snapshot(snap.get('node') or node, vmid, snap_id)

    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'snapshot.efficient_deleted',
                  f"{vm_type.upper()} {vmid} - efficient snapshot deleted",
                  cluster=mgr.config.name)
        return jsonify({'message': 'Space-efficient snapshot deleted'})
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/efficient-snapshots/<snap_id>/rollback', methods=['POST'])
@require_auth(perms=['vm.snapshot'])
def rollback_efficient_snapshot_api(cluster_id, node, vm_type, vmid, snap_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.snapshot', vm_type):
        return jsonify({'error': 'Permission denied: vm.snapshot'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.snapshot')
    if denied: return denied

    snap = _own_efficient_snapshot(cluster_id, vmid, snap_id)
    if not snap:
        return jsonify({'error': 'Snapshot not found'}), 404
    # MK Dec 2026 (#806) - as the plain rollback above
    refused = _held_copy_refusal(cluster_id, vmid, 'Rollback')
    if refused:
        return refused
    mgr = cluster_managers[cluster_id]
    result = mgr.rollback_efficient_snapshot(snap.get('node') or node, vmid, vm_type, snap_id)

    if result['success']:
        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'snapshot.efficient_rollback',
                  f"{vm_type.upper()} {vmid} - efficient snapshot rollback started",
                  cluster=mgr.config.name)
        return jsonify({'message': result.get('message', 'Rollback started')})
    else:
        return jsonify({'error': result['error']}), 500


def _own_efficient_snapshot(cluster_id, vmid, snap_id):
    """The record of an efficient snapshot of this guest, else None. MK Nov 2026 - the id
    alone named a snapshot of any guest, merged or removed on the node in the URL"""
    try:
        snap = get_db().get_efficient_snapshot(snap_id)
    except Exception as e:
        logging.error(f"[SNAP] cannot read efficient snapshot {snap_id}: {e}")
        return None
    if not snap or snap.get('cluster_id') != cluster_id or str(snap.get('vmid')) != str(vmid):
        return None
    return snap


# ==================== SNAPSHOT OVERVIEW API @gyptazy ====================

@bp.route('/api/snapshots/overview', methods=['GET', 'POST'])
@require_auth(perms=['vm.view'])
def snapshots_overview():
    """Get overview of old snapshots across all clusters or a specific cluster
    
    Returns snapshots older than specified date, sorted by age
    
    LW: Added cluster_id filter - when provided, only shows snapshots from that cluster
    """
    from pegaprox.utils.concurrent import run_concurrent
    user = request.session.get('user', '')
    # sec (private disclosure Sep 2026 — audit H1): the old gate read user_data.get('clusters', []),
    # a key the auth user record NEVER carries (only tenant rows do) → it was always [] → the
    # `and user_clusters` short-circuited → NO cluster gate ran and this scanned every VM on every
    # cluster cross-tenant for any vm.view holder. Resolve reachable clusters properly and scope each
    # cluster's VM list per-VM, same as /resources + search. build_authz_user floors scoped tokens.
    user_data = build_authz_user(user, request.session)
    data = request.get_json(silent=True) or {}
    # NS: don't filter by date unless user explicitly sets one — old default hid today's snapshots
    date_filter = data.get("date")
    filter_limit = data.get("limit", 200)
    filter_cluster = data.get("cluster_id")
    accessible_clusters = get_user_clusters(user_data)  # None = admin / all

    cutoff_date = None
    if date_filter:
        try:
            cutoff_date = datetime.strptime(date_filter, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    all_vms = []
    for cluster_id, mgr in list(cluster_managers.items()):
        if not mgr.is_connected:
            continue
        if filter_cluster and cluster_id != filter_cluster:
            continue
        if accessible_clusters is not None and cluster_id not in accessible_clusters:
            continue
        try:
            for r in scope_vm_rows(cluster_id, mgr.get_vm_resources()):
                vmid = r.get('vmid')
                node = r.get('node')
                if vmid and node:
                    all_vms.append((cluster_id, node, vmid, r.get('name', ''), r.get('type', 'qemu')))
        except Exception as e:
            logging.warning(f"[Snapshots] Failed to list VMs for {cluster_id}: {e}")

    # MK: fetch snapshots in parallel instead of sequential — huge speedup
    def _fetch_snap(args):
        cid, node, vmid, vm_name, vm_type = args
        try:
            mgr = cluster_managers.get(cid)
            if not mgr:
                return []
            raw = mgr.get_snapshots(node, vmid, vm_type)
            results = []
            now = datetime.now(timezone.utc)
            for snap in raw:
                snap_name = snap.get('name')
                snap_ts = snap.get('snaptime')
                if not snap_name or not snap_ts or snap_name == 'current':
                    continue
                snap_dt = datetime.fromtimestamp(snap_ts, tz=timezone.utc)
                if cutoff_date and snap_dt >= cutoff_date:
                    continue
                age_s = int((now - snap_dt).total_seconds())
                age = f"{age_s // 60} min" if age_s < 3600 else f"{age_s // 3600} h" if age_s < 86400 else f"{age_s // 86400} days"
                results.append({
                    "vmid": vmid, "vm_name": vm_name, "vm_type": vm_type, "node": node,
                    "snapshot_name": snap_name, "snapshot_date": snap_dt.strftime('%Y-%m-%d %H:%M'),
                    # MK Sep 2026 (#939) — hand over the raw epoch as well. Formatting the
                    # time server-side in UTC and printing that string meant this overview
                    # disagreed with the per-VM snapshot list, which renders browser-local;
                    # in CEST the same snapshot showed two different times depending on
                    # which page you opened. snapshot_date stays for older frontends and
                    # because the table sorts on it.
                    "snapshot_ts": int(snap_ts),
                    "age": age, "cluster_id": cid
                })
            return results
        except Exception:
            return []

    tasks = [lambda a=vm: _fetch_snap(a) for vm in all_vms]
    parallel_results = run_concurrent(tasks, timeout=25.0)

    snapshots = []
    for batch in parallel_results:
        if batch:
            snapshots.extend(batch)

    snapshots.sort(key=lambda s: s["snapshot_date"], reverse=False)
    snapshots = snapshots[:filter_limit]

    return jsonify({"snapshots": snapshots})


@bp.route('/api/snapshots/delete', methods=['POST'])
@require_auth(perms=['vm.view', 'vm.snapshot'])
def snapshots_overview_delete():
    """Delete multiple snapshots at once
    
    Bulk delete for snapshot cleanup
    """
    user = request.session.get('user', '')
    # sec (audit): this is the bulk-delete twin of snapshots_overview, whose READ side was the
    # first HIGH of this campaign. Two defects, both still here: the identity came from the raw
    # stored record (no effective_role, so an admin-owned scoped token got the admin bypass in
    # user_can_access_vm below), and `user_data.get('clusters', [])` reads a key the record does
    # not have — always [], so the cluster guard short-circuited to no guard at all.
    user_data = build_authz_user(user, request.session)
    data = request.get_json(silent=True) or {}
    snapshots = data.get('snapshots', [])
    from pegaprox.utils.sanitization import validate_hostname
    from pegaprox.utils.rbac import acts_as_admin
    is_admin = acts_as_admin(user_data)
    user_clusters = get_user_clusters(user_data)   # None => all clusters
    
    deleted_count = 0
    errors = []
    # MK Nov 2026 (#1347) - what passes the checks is deleted below, per guest one snapshot after
    # the other: sent all at once, the second delete of a guest died on the lock of the first in
    # PVE, and its accepted task counted as deleted here
    guests = {}

    for snapshot in snapshots:
        try:
            cluster_id = snapshot.get('cluster_id')
            node = snapshot.get('node')
            vmid = snapshot.get('vmid')
            snapname = snapshot.get('snapshot_name')
            vm_type = snapshot.get('vm_type', 'qemu')
            
            if cluster_id not in cluster_managers:
                errors.append(f"Cluster {cluster_id} not found")
                continue
                
            mgr = cluster_managers[cluster_id]
            
            if not mgr.is_connected:
                errors.append(f"Cluster {cluster_id} not connected")
                continue

            # MK Nov 2026 - node, guest type, VMID and snapshot name all go into the path of
            # the delete, and the checks below ask about the VMID alone
            if getattr(mgr, 'cluster_type', 'proxmox') not in ('xcpng', 'esxi') and not (
                    isinstance(node, str) and validate_hostname(node) and vm_type in ('qemu', 'lxc')
                    and str(vmid).isdigit() and validate_snapshot_name(snapname)):
                errors.append('Invalid node, guest type, VMID or snapshot name')
                continue

            if not is_admin and user_clusters is not None and cluster_id not in user_clusters:
                errors.append(f"No access to cluster {cluster_id}")
                continue

            # MK Feb 2026 - VM-level ACL check for snapshot delete
            if not user_can_access_vm(user_data, cluster_id, vmid, 'vm.snapshot', vm_type):
                errors.append(f"Permission denied: vm.snapshot for VM {vmid}")
                continue
            _missing = xapi_permission_missing(cluster_id, user_data, 'vm.snapshot')
            if _missing:
                errors.append(f"Permission denied: {_missing} for VM {vmid}")
                continue

            guests.setdefault((cluster_id, str(vmid)), []).append(
                {'mgr': mgr, 'cluster_id': cluster_id, 'node': node, 'vmid': vmid, 'vm_type': vm_type, 'name': snapname})

        except Exception as e:
            errors.append(f"Error deleting snapshot: {e}")
            logging.debug(f"Snapshot deletion failed: {e}")

    from pegaprox.api.snapshots import delete_per_guest
    # MK Nov 2026 - a delete Proxmox took and we did not see end (its task still ran when the
    # request had to answer, or could not be read) is neither deleted nor failed. Before #1347
    # every delete Proxmox took went to the audit log, and one PegaProx started still does. A
    # DELETE Proxmox did not answer may or may not have started: audited as sent, and answered
    # under 'started' too (state 'unanswered'), its guest held back the same way
    started = []
    for job in delete_per_guest(list(guests.values()), user):
        if job['state'] == 'gone':
            deleted_count += 1
            log_audit(user, 'snapshot.deleted', f"{str(job['vm_type']).upper()} {job['vmid']} - snapshot '{job['name']}' deleted",
                      cluster=job['mgr'].config.name, cluster_id=job['cluster_id'])
        elif job['state'] == 'unanswered':
            log_audit(user, 'snapshot.delete_sent',
                      f"{str(job['vm_type']).upper()} {job['vmid']} - snapshot '{job['name']}' delete sent, "
                      "no answer from Proxmox: it may or may not have started",
                      cluster=job['mgr'].config.name, cluster_id=job['cluster_id'])
            started.append({'cluster_id': job['cluster_id'], 'node': job['node'], 'vmid': job['vmid'],
                            'vm_type': job['vm_type'], 'snapshot_name': job['name'],
                            'state': 'unanswered', 'task': None, 'why': job['why']})
        elif job['state'] in ('busy', 'unread'):
            running = job['state'] == 'busy'
            log_audit(user, 'snapshot.delete_started',
                      f"{str(job['vm_type']).upper()} {job['vmid']} - snapshot '{job['name']}' delete started, "
                      + ('still running in Proxmox' if running else 'result not read')
                      + (f" ({job['task']})" if job.get('task') else ''),
                      cluster=job['mgr'].config.name, cluster_id=job['cluster_id'])
            started.append({'cluster_id': job['cluster_id'], 'node': job['node'], 'vmid': job['vmid'],
                            'vm_type': job['vm_type'], 'snapshot_name': job['name'],
                            'state': 'running' if running else 'unread', 'task': job.get('task'), 'why': job['why']})
        elif job['state'] == 'error':
            errors.append(f"Error deleting snapshot: {job['why']}")
            logging.debug(f"Snapshot deletion failed: {job['why']}")
        else:
            errors.append(f"Failed to delete {job['name']} of VM {job['vmid']}: {job['why']}")
            if job['state'] == 'failed' and job.get('task'):
                # MK Nov 2026 - Proxmox ran this delete and its task ended with an error. It may
                # have removed some disk snapshots already (snapstate 'delete'), so it is audited
                # too; a DELETE Proxmox refused outright started nothing
                log_audit(user, 'snapshot.delete_failed',
                          f"{str(job['vm_type']).upper()} {job['vmid']} - snapshot '{job['name']}' delete failed in Proxmox: "
                          + job['why'] + ('' if job['task'] in job['why'] else f" ({job['task']})"),
                          cluster=job['mgr'].config.name, cluster_id=job['cluster_id'])

    if deleted_count > 0 or started:
        # 202 when none was seen gone yet: Proxmox has the rest, or may have, the UI tells it from a failure
        unanswered = sum(1 for s in started if s['state'] == 'unanswered')
        return jsonify({
            'success': True,
            'message': f'{deleted_count} snapshot(s) deleted'
                       + (f', {len(started) - unanswered} delete(s) started in Proxmox and not seen to end'
                          if len(started) > unanswered else '')
                       + (f', {unanswered} delete(s) sent with no answer from Proxmox, they may or may not have started'
                          if unanswered else ''),
            'deleted': deleted_count,
            'started': started,
            'errors': errors if errors else None
        }), (200 if deleted_count else 202)
    else:
        return jsonify({
            'success': False,
            'error': 'No snapshots deleted',
            'errors': errors
        }), 500


# ==================== REPLICATION API ROUTES ====================

@bp.route('/api/clusters/<cluster_id>/replication', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_replication_jobs_api(cluster_id):
    """Get all replication jobs"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    vmid = request.args.get('vmid', type=int)
    jobs = manager.get_replication_jobs(vmid)
    # sec (private disclosure Sep 2026 — audit LOW): confine to the caller's VMs (the ?vmid= filter
    # alone let a scoped caller name a foreign vmid). Replication jobs key the VM as 'guest'.
    jobs = scope_vm_rows(cluster_id, jobs, vmid_key='guest')
    return jsonify(jobs)


@bp.route('/api/clusters/<cluster_id>/replication', methods=['POST'])
@require_auth(perms=['cluster.config'])
def create_replication_job_api(cluster_id):
    """Create a replication job"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    
    vmid = data.get('vmid')
    target_node = data.get('target')
    schedule = data.get('schedule', '*/15')
    rate = data.get('rate')
    comment = data.get('comment', '')
    
    if not vmid or not target_node:
        return jsonify({'error': 'vmid and target are required'}), 400
    # sec (audit): the GET sibling was scoped this round (scope_vm_rows, vmid_key='guest') but the
    # write took the vmid on trust — a scoped caller could replicate a co-tenant's disks to a node
    # of their choosing. There IS a per-object notion here, so gate on the VM, not confinement.
    _rauth = build_authz_user(request.session.get('user', ''), request.session)
    try:
        if not user_can_access_vm(_rauth, cluster_id, int(vmid), 'vm.config'):
            return jsonify({'error': 'Access denied to this VM'}), 403
    except (TypeError, ValueError):
        return jsonify({'error': 'vmid must be a number'}), 400

    result = manager.create_replication_job(vmid, target_node, schedule, rate, comment)
    
    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'replication.created', f"VM {vmid} replication to {target_node} (schedule: {schedule})", cluster=manager.config.name)
        return jsonify({'message': 'Replication job created', 'job_id': result.get('job_id')})
    else:
        return jsonify({'error': result['error']}), 500


def _replication_job_authorized(cluster_id, job_id, perm='vm.config'):
    """sec (audit): a PVE replication job id is '<vmid>-<jobnum>' — manager.create_replication_job
    mints it that way and run_replication_now derives the guest back out the same way. The create
    sibling gained a per-VM gate last round; delete and run-now still took the id on trust, and
    a delete with the default keep=False also destroys the replicated disks on the target."""
    from pegaprox.utils.rbac import user_can_access_vm as _ucav
    _u = build_authz_user(request.session.get('user', ''), request.session)
    _head = str(job_id or '').split('-', 1)[0]
    if not _head.isdigit():
        return False
    return _ucav(_u, cluster_id, int(_head), perm)


@bp.route('/api/clusters/<cluster_id>/replication/<job_id>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def delete_replication_job_api(cluster_id, job_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if not _replication_job_authorized(cluster_id, job_id):
        return jsonify({'error': 'Access denied to this replication job'}), 403
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    data = request.json or {}
    keep = data.get('keep', False)
    force = data.get('force', False)
    
    result = manager.delete_replication_job(job_id, keep, force)
    
    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'replication.deleted', f"Replication job {job_id} deleted", cluster=manager.config.name)
        return jsonify({'message': f'Replication Job deleted'})
    else:
        return jsonify({'error': result['error']}), 500


@bp.route('/api/clusters/<cluster_id>/replication/<job_id>/run', methods=['POST'])
@require_auth(perms=['cluster.config'])
def run_replication_now_api(cluster_id, job_id):
    """Trigger immediate replication"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if not _replication_job_authorized(cluster_id, job_id):
        return jsonify({'error': 'Access denied to this replication job'}), 403
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    result = manager.run_replication_now(job_id)
    
    if result['success']:
        # Audit log
        user = getattr(request, 'session', {}).get('user', 'system')
        log_audit(user, 'replication.triggered', f"Replication job {job_id} manually triggered", cluster=manager.config.name)
        return jsonify({'message': 'Replication started'})
    else:
        return jsonify({'error': result['error']}), 500


# ==================== CROSS-CLUSTER REPLICATION ====================
# NS: Mar 2026 - same-cluster snapshot replication for non-ZFS storage (#103)
# Proxmox native replication needs ZFS, this works with any storage backend
# Flow: snapshot -> clone to target storage -> migrate clone to target node -> cleanup
def _safe_vnc_passthrough(port_raw, ticket_raw):
    """#352 single-vncproxy passthrough: the browser hands back the port+ticket of
    the vncproxy IT opened so noVNC's RFB password matches. Validate before those
    values steer a wss:// authority / Cookie (sec-review): port must be a plain
    1-65535 integer, ticket a single-line opaque token. (ok, int_port)."""
    try:
        p = int(str(port_raw).strip())
    except (TypeError, ValueError):
        return (False, None)
    if not (1 <= p <= 65535):
        return (False, None)
    t = str(ticket_raw or '')
    if not t or len(t) > 4096 or any(c in t for c in '\r\n\x00'):
        return (False, None)
    return (True, p)


def _pve_console_ws_path(node, vm_type, vmid, vnc_port, vnc_ticket):
    """Path of PVE's vncwebsocket endpoint for one guest.

    The API port and the VNC port are two different things, and only ONE of them
    belongs in the URL authority. The VNC port goes in the query string; the
    authority has to be the port pveproxy answers on. Getting that backwards is
    what #945 and #956 both are: one handler reassigned its `port` variable to
    the vncproxy port before building the URL and then dialled that, another
    hardcoded 8006 and ignored a cluster reachable on a different API port.
    Building the path here keeps the two apart for every caller. MK Sep 2026
    """
    kind = 'qemu' if vm_type == 'qemu' else 'lxc'
    return (f"/api2/json/nodes/{node}/{kind}/{vmid}/vncwebsocket"
            f"?port={vnc_port}&vncticket={url_quote(str(vnc_ticket), safe='')}")


def _pve_console_ws_auth(manager, fresh_ticket=None, reuse_manager_auth=False):
    """Headers for the upgrade to PVE's vncwebsocket.

    PVE binds a vncproxy ticket to whoever asked for it. When we reuse the ticket
    the browser already obtained through /console (#352 passthrough), the asker
    was the manager's own auth context, so the upgrade has to present THAT: the
    API token if the cluster authenticates with one, otherwise the manager's
    stored access cookie. Presenting a freshly minted login cookie instead is
    what produces "permission denied - invalid PVEVNC ticket" on PVE 9.1+ and is
    the second half of #945; on a token-only cluster there is no fresh login to
    mint in the first place, which is #955.

    Without passthrough we issued the vncproxy call ourselves with fresh_ticket,
    so that is the right cookie to send. MK Sep 2026

    No Host here: websocket-client writes its own from the URL or its host option, and a
    second one is a duplicate header pveproxy refuses with 400. JB Nov 2026 (#1329)
    That came with libpve-http-server-perl 6.0.6 (PVE 9, end of Oct 2026), which refuses a
    repeated Cookie or Content-Length too; older ones joined the two values. MK Nov 2026
    """
    headers = {}
    if reuse_manager_auth:
        if getattr(manager, '_using_api_token', False) and getattr(manager, '_api_token', None):
            headers['Authorization'] = f"PVEAPIToken={manager._api_token}"
            return headers
        if getattr(manager, '_ticket', None):
            headers['Cookie'] = f"PVEAuthCookie={manager._ticket}"
            return headers
    if fresh_ticket:
        headers['Cookie'] = f"PVEAuthCookie={fresh_ticket}"
    return headers


def _refuse_ws_redirect(pve_ws):
    """Fail an upgrade to PVE that was answered with a redirect.

    websocket-client follows up to three of them, plain ws:// included, and sends the
    same headers again, the session cookie or the API token. The upgrades pass
    redirect_limit=0, and then a 3xx comes back as a socket that looks connected, so
    it is closed here and raised like any refused upgrade. pveproxy sends none."""
    status = getattr(pve_ws, 'status', None)
    if status in (301, 302, 303, 307, 308):
        import websocket as _wsc
        try:
            pve_ws.close()
        except Exception:
            pass
        raise _wsc.WebSocketBadStatusException(
            f'Proxmox VE answered the console upgrade with a redirect (HTTP {status}), '
            f'which PegaProx does not follow', status)
    return pve_ws


def _console_uses_token(manager):
    """True when the cluster talks to PVE with an API token.

    config.user is then the token id and config.pass_ its secret, so the password
    login the console handlers start with can only earn a 401 (#955). They skip it
    and ask for the vncproxy through the manager's own session instead, which sends
    the token, so the ticket is bound to the same identity the upgrade presents.
    A token id in config.user counts even before the manager has connected.
    MK Oct 2026
    """
    if getattr(manager, '_using_api_token', False) and getattr(manager, '_api_token', None):
        return True
    return '!' in str(getattr(getattr(manager, 'config', None), 'user', '') or '')


def _vncproxy_via_manager(manager, node, vm_type, vmid):
    """(ticket, port) of a vncproxy issued through the manager's own session."""
    res = manager.get_vnc_ticket(node, vmid, 'qemu' if vm_type == 'qemu' else 'lxc') or {}
    if not res.get('success'):
        raise IOError(f"vncproxy refused: {res.get('error') or 'no answer'}")
    return res['ticket'], res['port']


def _resolve_vm_node(mgr, vmid, vm_type='qemu'):
    """Authoritatively locate which node a VMID lives on by probing each node's
    status endpoint directly. /cluster/resources is fed by pmxcfs and lags by
    several seconds — right after a migrate it can still point at the old node,
    which is fatal for a destructive op (we'd delete the wrong/empty side and
    leave the real replica behind). Returns (node, info_dict) or (None, None).
    MK Jun 2026 (#552)."""
    try:
        nresp = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes")
        nodes = [n.get('node') for n in nresp.json().get('data', [])] if nresp.status_code == 200 else []
    except Exception:
        nodes = []
    for node in nodes:
        if not node:
            continue
        try:
            r = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/status/current")
            if r.status_code == 200:
                info = r.json().get('data', {}) or {}
                info['node'] = node
                return (node, info)
        except Exception:
            continue
    return (None, None)


def _free_local_target_vmid(mgr, tgt_vmid, src_vmid, vm_type, target_node, job_id=None, made=None):
    """For a pinned local-replication target VMID: if a VM already sits on it,
    remove it ONLY when it is EXACTLY this job's prior replica — the name PegaProx
    writes is `repl-<src>-<target_node>` (clone_label), so match that exactly rather
    than a loose prefix. Refuse to touch anything else so we never clobber an
    unrelated VM. Returns (ok, error_message). #552 (exact-match hardening sec-review)

    MK Dec 2026 - a replica carries the source's name since its identity is restored
    (#646), and the job's tag: one with this job's tag (job_id) is the job's too, else
    every second run of a pinned job refused its own replica.

    Name and tag are written with vm.config, so neither proves the job made the guest:
    one who may only configure the guest on the ID could tag it and have the run delete
    it. made is the VM ID the job cloned its replica to (replica_vmid); a guest on any
    other ID than that is left alone, whatever it is called or tagged.
    """
    try:
        node, existing = _resolve_vm_node(mgr, tgt_vmid, vm_type)
        if not existing:
            return (True, '')  # free, go ahead

        vname = existing.get('name', '') or ''
        try:
            made = int(made) if made not in (None, '') else None
        except (TypeError, ValueError):
            made = None
        if made != tgt_vmid:
            return (False, (f'Target VMID {tgt_vmid} is in use by "{vname or "unknown"}", which this job did not '
                            f'create. Pick a free VMID or remove that VM first.'))
        if vname != f'repl-{src_vmid}-{target_node}' and not (
                job_id and _is_replica_of_job(mgr, node, tgt_vmid, vm_type, job_id)):
            return (False, (f'Target VMID {tgt_vmid} is in use by "{vname or "unknown"}" which is not a '
                            f'replica of VM {src_vmid}. Pick a free VMID or remove that VM first.'))
        # the clone that follows takes the VMID anew (PVE 9.3 next-id)
        refused = _next_id_refusal(mgr, tgt_vmid)
        if refused:
            return (False, refused)

        # MK Dec 2026 - a replica that runs is in use: brought up after its source failed, it is
        # the guest now. The run leaves it, as the cross-cluster runs do, and says how to go on
        if existing.get('status') == 'running':
            return (False, (f'The replica on target VMID {tgt_vmid} is running, so it may be in use. Stop it '
                            f'to have the next run replace it, or give the job another target VMID.'))
        del_resp = mgr._api_delete(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{tgt_vmid}",
                                   params={'purge': 1, 'destroy-unreferenced-disks': 1})
        if del_resp.status_code != 200:
            return (False, f'Could not remove old replica {tgt_vmid}: {del_resp.text[:200]}')
        del_task = del_resp.json().get('data')
        if del_task:
            ok, detail = _wait_for_task(mgr, del_task, timeout=600)
            if not ok:
                return (False, f'Delete of old replica {tgt_vmid} failed: {detail}')
        logging.info(f"[REPL] Freed pinned target VMID {tgt_vmid} (old replica '{vname}' removed)")
        return (True, '')
    except Exception as e:
        return (False, f'Error freeing target VMID {tgt_vmid}: {e}')


def _replica_quota_refusal(job, source_mgr, source_node, replaced=()):
    """(why, on_replaced) of the tenant quota for the replica this run makes: why is '' when
    it has room, else the run ends with it and makes nothing.

    MK Jan 2027 - the quota was asked once, when the job was made, for the guest as it was
    then. A run copies the guest as it is now: grown since, or with its last replica renamed
    so the run keeps it, the replica went past a blocking quota a clone of the same guest was
    refused by. So each run asks, for whoever it acts for (run_by, the caller of a run by
    hand, else the job's creator as that account stands now), measured on the node the run
    found the guest on. The job's replica this run deletes or overwrites (replaced: VM IDs on
    the target, or a callable giving them) is credited with what the quota counts for it.
    block refuses, warn writes tenant.quota_warning, a check that fails lets the run through,
    as tenant_quota_gate does. What is let in is held under the job's key until the run ends
    (_update_repl_status). on_replaced is not None where the replica gets past a blocking
    quota only with the credit: it may then be made only once the replaced replica is gone,
    and on_replaced, called then, holds the whole replica from there."""
    from pegaprox.utils import rbac
    job_id, vmid = job['id'], int(job['vmid'])
    vm_type = job.get('vm_type', 'qemu') or 'qemu'
    target_cid, key = job.get('target_cluster') or job['source_cluster'], ('xcrepl', job_id)

    def verdict(tid, a, counted=None):
        return rbac.quota_verdict(tid, add_vms=a.get('vms', 0), add_cores=a.get('cores', 0),
                                  add_mem_gb=a.get('memory_gb', 0), add_disk_gb=a.get('disk_gb', 0),
                                  counted=counted)
    try:
        user = job.get('run_by')
        if not user:
            from pegaprox.api.schedules import _creator
            user = _creator(job)
        if not user:
            return '', None
        tid = rbac.quota_tenant(user)
        if not rbac.tenant_has_quota(tid):
            return '', None
        with rbac.quota_tenant_lock(tid):
            whole = rbac.landing_adds(tid, target_cid, guest_size(source_mgr, source_node, vm_type, vmid))
            if not whole:
                return '', None
            # what the job held so far (the promise of its create, an earlier run) is this run's
            # question now, and not counted beside it
            rbac.quota_release_key(key)
            adds, seen = whole, {}
            v = verdict(tid, whole, seen)
            blocks = v is not None and v.get('enforce') == 'block'
            if v is not None:
                rows = seen.get(target_cid) or {}
                was = [rows[int(old)] for old in (replaced() if callable(replaced) else replaced)
                       if int(old) in rows]
                if was:
                    adds = dict(whole, vms=whole.get('vms', 0) - len(was))
                    for dim in ('cores', 'memory_gb', 'disk_gb'):
                        adds[dim] = adds.get(dim, 0) - sum(float(fp.get(dim) or 0) for fp in was)
                    v = verdict(tid, adds)
            if v is not None:
                msg = (f"Tenant quota exceeded ({', '.join(v['violations'])}) - usage {v['usage']} "
                       f"vs quota {v['quota']}")
                if v.get('enforce') == 'block':
                    return f'Replica not made: {msg}', None
                log_audit((user or {}).get('username') or 'system', 'tenant.quota_warning',
                          f"replication of {vm_type} {vmid} (job {job_id}): {msg}", cluster_id=target_cid)
            rbac.quota_hold(tid, target_cid, adds, key=key, ttl=_REPLICA_HOLD_TTL)
    except Exception as e:
        logging.debug(f"[quota] replication job {job_id} pre-flight skipped: {e}")
        return '', None
    if adds is whole or not blocks:
        return '', None

    def on_replaced():
        with rbac.quota_tenant_lock(tid):
            rbac.quota_release_key(key)
            rbac.quota_hold(tid, target_cid, whole, key=key, ttl=_REPLICA_HOLD_TTL)
    return '', on_replaced


def _earlier_local_replicas(mgr, rows, job_id, vmid, vm_type, target_node, identity, skip=None):
    """[(vmid, node, running)] of the replicas earlier runs of a local job left, out of rows
    (the guests of /cluster/resources).

    #646 - replicas carry the source's restored name, so identify them by our job tag (like
    the cross-cluster path), keeping the legacy repl-<vmid>-<node> name so replicas from older
    builds still get reaped. Scale guard: only pay for the per-VM tag lookup on a VM that
    actually shares the restored source name (the source itself shares it too - the tag check
    excludes it, so we never delete the source)."""
    src_name = identity.get('name') or identity.get('hostname') or ''
    found = []
    for v in rows or []:
        vname = v.get('name', '')
        vid = int(v.get('vmid', 0))
        if vid == skip:
            continue  # the replica we just created
        old_node = v.get('node', target_node)
        _legacy = (vname == f'repl-{vmid}-{target_node}')
        if not _legacy and not (src_name and vname == src_name):
            continue  # not a candidate - skip the config fetch
        if not (_legacy or _is_replica_of_job(mgr, old_node, vid, vm_type, job_id)):
            continue  # same name but not OUR replica (e.g. the source) - leave it
        found.append((vid, old_node, v.get('status') == 'running'))
    return found


def _remove_replicas_ahead(mgr, replicas, vm_type, keep=0):
    """'' once each of `replicas` ((vmid, node, running) of _earlier_local_replicas) but the
    one on `keep` is gone, else why the run makes nothing. The replica on a pinned VMID is
    left to _free_local_target_vmid, which removes it ahead of the clone as it always did.
    One that runs is a guest in use and stays, as there; a delete PVE refuses (a protected
    guest) or whose task fails ends the run as well. MK Jan 2027"""
    left = [(v, n, r) for v, n, r in replicas if v != keep]
    for vid, node, running in left:
        if running:
            return _running_replica_error(vid, node)
    for vid, node, _running in left:
        resp = mgr._api_delete(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vid}",
                               params={'purge': 1, 'destroy-unreferenced-disks': 1})
        if resp.status_code != 200:
            return (f'Replica not made: the tenant quota has room for it only in the place of the '
                    f'earlier replica VM {vid}, which could not be removed: {str(resp.text)[:200]}')
        task = resp.json().get('data')
        if task:
            ok, detail = _wait_for_task(mgr, task, timeout=600)
            if not ok:
                return (f'Replica not made: the tenant quota has room for it only in the place of the '
                        f'earlier replica VM {vid}, whose removal failed: {detail}')
        logging.info(f"[REPL] Removed earlier replica VM {vid} ahead of the new one")
    return ''


def _execute_local_replication(job):
    """Run snapshot-based replication within the same cluster (no ZFS needed)."""
    db = get_db()
    job_id = job['id']
    vmid = int(job['vmid'])
    vm_type = job.get('vm_type', 'qemu') or 'qemu'
    cluster_id = job['source_cluster']
    target_node = job.get('target_node', '')
    target_storage = job.get('target_storage', '') or 'local-lvm'

    mgr = cluster_managers.get(cluster_id)
    if not mgr:
        _update_repl_status(db, job_id, 'error', 'Cluster not found')
        return

    if not mgr.is_connected:
        _update_repl_status(db, job_id, 'error', 'Cluster not connected')
        return

    snap_name = f"repl-{job_id}-{int(time.time())}"
    clone_vmid = None
    source_node = None

    try:
        # 1. find source node
        res = mgr._api_get(
            f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/resources",
            params={'type': 'vm'}
        )
        if res.status_code == 200:
            for r in res.json().get('data', []):
                if int(r.get('vmid', 0)) == vmid:
                    source_node = r.get('node')
                    break

        if not source_node:
            _update_repl_status(db, job_id, 'error', f'VM {vmid} not found')
            return

        if not target_node:
            _update_repl_status(db, job_id, 'error', 'No target node configured')
            return

        logging.info(f"[REPL] Job {job_id}: replicating {vm_type}/{vmid} from {source_node} to {target_node}")

        # MK Aug 2026 (#646 @ripperrd) — capture the source's identity (per-NIC MAC + hostname/name) BEFORE the
        # clone. PVE's clone assigns fresh MACs; a DR replica wants the ORIGINAL MAC so it comes up
        # on the network exactly as the source did. Restored on the replica after clone+migrate
        # below (same as the cross-cluster path already does).
        _identity = _capture_vm_identity(mgr, source_node, vmid, vm_type)

        # MK Jan 2027 - the tenant quota for the replica at the guest's size now, the job's
        # earlier replicas that this run removes credited
        earlier = []

        def _credited():
            earlier[:] = _earlier_local_replicas(mgr, res.json().get('data', []), job_id, vmid, vm_type,
                                                 target_node, _identity)
            return [v for v, _n, _r in earlier]
        why, _in_their_place = _replica_quota_refusal(job, mgr, source_node, _credited)
        if not why and _in_their_place:
            # a replica that fits only in the place of the earlier ones comes after them, as on
            # a run across clusters: one that stays ends the run before anything is made.
            # Removed after the new one, a delete PVE refused (a protected guest) was not seen,
            # and the next run credited the old replicas and the new one, a guest more each run
            why = _remove_replicas_ahead(mgr, earlier, vm_type, keep=int(job.get('target_vmid') or 0))
            if not why:
                _in_their_place()
        if why:
            _update_repl_status(db, job_id, 'error', why)
            return

        # 2. create snapshot
        snap_url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{source_node}/{vm_type}/{vmid}/snapshot"
        snap_resp = mgr._api_post(snap_url, data={
            'snapname': snap_name,
            'description': f'Snapshot replication {job_id}'
        })
        if snap_resp.status_code != 200:
            _update_repl_status(db, job_id, 'error', f'Snapshot failed: {snap_resp.text}')
            return

        snap_task = snap_resp.json().get('data')
        snap_ok, snap_detail = _wait_for_task(mgr, snap_task)
        if not snap_ok:
            _update_repl_status(db, job_id, 'error', f'Snapshot failed: {snap_detail}')
            return

        # 3. pick the replica VMID
        # #552 - if the operator pinned a target VMID, reuse it every run (so the
        # replica keeps a stable ID) instead of leaking a fresh nextid each time.
        # A pinned ID means last run's replica is sitting on it -> clear it first,
        # but only if it's actually one of ours (name-matched, never a foreign VM).
        tgt_vmid = int(job.get('target_vmid') or 0)
        if tgt_vmid:
            freed, free_err = _free_local_target_vmid(mgr, tgt_vmid, vmid, vm_type, target_node, job_id,
                                                      job.get('replica_vmid'))
            if not freed:
                _cleanup_snapshot(mgr, source_node, vmid, vm_type, snap_name)
                _update_repl_status(db, job_id, 'error', free_err)
                return
            clone_vmid = tgt_vmid
        else:
            clone_vmid = _next_clone_vmid(mgr, cluster_id)
            if clone_vmid is None:
                _cleanup_snapshot(mgr, source_node, vmid, vm_type, snap_name)
                _update_repl_status(db, job_id, 'error', 'Could not get next VMID')
                return

        # 4. clone — check storage type for snapshot compatibility (#192)
        clone_url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{source_node}/{vm_type}/{vmid}/clone"
        # MK: verified against PVE storage plugins (copy+snap feature matrix)
        # rbd DOES support snap clone. lvm only supports qcow2 snap clone (VMs are raw).
        # zfs (iSCSI) and zfspool (local) both lack snap support. LXC uses rsync, not affected.
        _no_snap_clone_types = {'zfspool', 'zfs', 'lvm', 'iscsi', 'iscsidirect'}
        use_snap_clone = True
        try:
            stor_resp = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/storage")
            if stor_resp.status_code == 200:
                stor_types = {s['storage']: s.get('type', '') for s in stor_resp.json().get('data', [])}
                vm_stor = mgr._get_vm_storage(source_node, vmid, vm_type)
                if vm_type == 'qemu' and vm_stor and stor_types.get(vm_stor) in _no_snap_clone_types:
                    use_snap_clone = False
                    logging.info(f"[REPL] Storage '{vm_stor}' is {stor_types.get(vm_stor)} — direct clone (#192)")
        except:
            pass

        # MK May 2026 (#448) — same hostname-vs-name fix as the xcrepl path.
        clone_data = {
            'newid': clone_vmid,
            'full': 1,
        }
        clone_label = f'repl-{vmid}-{target_node}'
        if vm_type == 'lxc':
            clone_data['hostname'] = clone_label
        else:
            clone_data['name'] = clone_label
        if use_snap_clone:
            clone_data['snapname'] = snap_name
        # #641 (@ripperrd): only pin the clone onto target_storage when this clone
        # IS the final replica — a same-node run. On a cross-node job the clone is
        # just an intermediate on the SOURCE node, and target_storage names a storage
        # on the destination (or the 'local-lvm' fallback) that may not exist here;
        # leave it on the source volume's own storage and let the migrate step below
        # re-home it (it already passes targetstorage=target_storage).
        if target_storage and source_node == target_node:
            clone_data['storage'] = target_storage

        clone_resp = mgr._api_post(clone_url, data=clone_data)
        if clone_resp.status_code != 200:
            _cleanup_snapshot(mgr, source_node, vmid, vm_type, snap_name)
            _update_repl_status(db, job_id, 'error', f'Clone failed: {clone_resp.text}')
            return

        clone_task = clone_resp.json().get('data')
        clone_ok, clone_detail = _wait_for_task(mgr, clone_task, timeout=1800)
        if not clone_ok:
            if str(clone_detail).startswith('timed out'):
                # MK Jan 2027 - the clone may still come: the quota holds it until it shows,
                # as it holds any clone, and the end of the run does not give it back
                from pegaprox.utils.rbac import quota_hold_as_guests
                quota_hold_as_guests(('xcrepl', job_id), [clone_vmid], new_key=('xcrepl-clone', job_id))
            _cleanup_snapshot(mgr, source_node, vmid, vm_type, snap_name)
            _update_repl_status(db, job_id, 'error', f'Clone failed: {clone_detail}')
            return

        logging.info(f"[REPL] Job {job_id}: clone {clone_vmid} created")
        # the guest on the pinned ID is the job's own now, and the next run may replace it
        replica_noted = not tgt_vmid or _note_local_replica(db, job_id, clone_vmid)

        # 5. migrate clone to target node (if on different node)
        if source_node != target_node:
            mig_result = mgr.migrate_vm_manual(
                node=source_node, vmid=clone_vmid, vm_type=vm_type,
                target_node=target_node, online=False,
                options={'targetstorage': target_storage} if target_storage else {}
            )
            if not mig_result.get('success'):
                # cleanup clone + snap
                _cleanup_clone_and_snap(mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                _update_repl_status(db, job_id, 'error', f'Migration failed: {mig_result.get("error")}')
                return

            mig_task = mig_result.get('task')
            if mig_task:
                mig_ok, mig_detail = _wait_for_task(mgr, mig_task, timeout=3600)
                if not mig_ok:
                    _cleanup_clone_and_snap(mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                    _update_repl_status(db, job_id, 'error', f'Migration failed: {mig_detail}')
                    return

        logging.info(f"[REPL] Job {job_id}: clone migrated to {target_node}")

        # #646 — restore the source's MAC + hostname/name onto the replica, force onboot=0 so a host
        # reboot can't bring it up next to the still-running source (MAC/hostname/IP collision), and
        # tag it so the cleanup below can find it by tag now that it no longer carries the repl-* name.
        try:
            _restore_vm_identity(mgr, target_node, clone_vmid, vm_type, _identity, force_onboot_off=True)
            # the result is deliberately not fatal here: unlike the cross-cluster paths, an
            # untagged replica in-cluster only costs us the cleanup below finding it, so old
            # replicas pile up instead of the job refusing to run. _tag_as_replica logs it.
            _tag_as_replica(mgr, target_node, clone_vmid, vm_type, job_id)
        except Exception as _ident_e:
            logging.warning(f"[REPL] Job {job_id}: identity/onboot restore failed on replica {clone_vmid}: {_ident_e}")

        # 6. delete previous replica(s) of THIS job — but not the one we just created
        try:
            all_vms = mgr._api_get(
                f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/resources",
                params={'type': 'vm'}
            )
            if all_vms.status_code == 200:
                # the ones the quota check above credited, by the same rule
                for vid, old_node, _running in _earlier_local_replicas(
                        mgr, all_vms.json().get('data', []), job_id, vmid, vm_type, target_node,
                        _identity, skip=clone_vmid):
                    try:
                        # stop if running
                        if _running:
                            mgr._api_post(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{old_node}/{vm_type}/{vid}/status/stop", data={})
                            time.sleep(5)
                        del_resp = mgr._api_delete(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{old_node}/{vm_type}/{vid}")
                        # MK Jan 2027 - the manager answers a refused delete, it does not raise
                        if getattr(del_resp, 'status_code', None) != 200:
                            logging.warning(f"[REPL] Could not delete old replica {vid}: "
                                            f"HTTP {getattr(del_resp, 'status_code', '?')} "
                                            f"{str(getattr(del_resp, 'text', ''))[:200]}")
                            continue
                        del_task = del_resp.json().get('data')
                        if del_task:
                            del_ok, del_detail = _wait_for_task(mgr, del_task, timeout=600)
                            if not del_ok:
                                logging.warning(f"[REPL] Could not delete old replica {vid}: {del_detail}")
                                continue
                        logging.info(f"[REPL] Deleted old replica VM {vid}")
                    except Exception as del_e:
                        logging.warning(f"[REPL] Could not delete old replica {vid}: {del_e}")
        except Exception:
            pass

        # 7. cleanup snapshot on source
        _cleanup_snapshot(mgr, source_node, vmid, vm_type, snap_name)
        # MK Dec 2026 - a replica the job did not note as its own is no run that went through:
        # the next run and a teardown refuse it, by the stored ID and nothing else. Asked once
        # more, else the run says so and the replica stays for the operator to look at
        if not replica_noted and not _note_local_replica(db, job_id, clone_vmid):
            _update_repl_status(db, job_id, 'error',
                                f'The replica VM {clone_vmid} was made, but PegaProx could not store it as '
                                f'this job\'s: the next run will not replace it. Remove VM {clone_vmid} '
                                f'on {target_node} once you have checked it, then run the job again')
            return
        _update_repl_status(db, job_id, 'ok', '')
        logging.info(f"[REPL] Job {job_id}: replication complete")

    except Exception as e:
        logging.error(f"[REPL] Job {job_id}: error: {e}")
        _update_repl_status(db, job_id, 'error', str(e))
        if clone_vmid:
            try:
                _cleanup_clone_and_snap(mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
            except Exception:
                pass


# MK: Feb 2026 - snapshot-based replication between clusters
# Proxmox native replication only works intra-cluster, so for DR across
# separate clusters we use snapshot + clone + remote-migrate approach.

# MK May 2026 (#456 @DarmokNoob) — net interface MAC tokens vary by VM type:
# LXC uses `hwaddr=<mac>`, QEMU uses `<model>=<mac>` where model is virtio/e1000/etc.
_QEMU_NIC_MODELS = ('virtio', 'e1000', 'e1000-82540em', 'e1000-82544gc', 'e1000-82545em',
                    'e1000e', 'i82551', 'i82557b', 'i82559er', 'ne2k_isa', 'ne2k_pci',
                    'pcnet', 'rtl8139', 'vmxnet3')


def _extract_nic_mac(nic_value):
    """Return the MAC from a PVE net interface config string (or None)."""
    if not isinstance(nic_value, str):
        return None
    for part in nic_value.split(','):
        if '=' not in part:
            continue
        key, val = part.split('=', 1)
        if key == 'hwaddr':
            return val
        if key in _QEMU_NIC_MODELS:
            return val
    return None


def _swap_nic_mac(nic_value, new_mac):
    """Rewrite a PVE net interface config to use new_mac, preserving every other token."""
    if not isinstance(nic_value, str) or not new_mac:
        return nic_value
    parts = []
    replaced = False
    for part in nic_value.split(','):
        if '=' not in part:
            parts.append(part)
            continue
        key, val = part.split('=', 1)
        if key == 'hwaddr':
            parts.append(f'hwaddr={new_mac}')
            replaced = True
        elif key in _QEMU_NIC_MODELS:
            parts.append(f'{key}={new_mac}')
            replaced = True
        else:
            parts.append(part)
    return ','.join(parts) if replaced else nic_value


def _capture_vm_identity(mgr, node, vmid, vm_type):
    """Pull hostname/name + per-NIC MAC from a VM's config so the xcrepl flow can
    restore them on the target replica after clone+migrate destroyed both."""
    out = {'hostname': None, 'name': None, 'nets': {}, 'onboot': None}
    try:
        cfg_url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/config"
        resp = mgr._api_get(cfg_url)
        if resp.status_code != 200:
            logging.debug(f"[XCREPL] _capture_vm_identity: GET {cfg_url} -> {resp.status_code}")
            return out
        cfg = resp.json().get('data', {})
        # MK Dec 2026 (#806) - kept on the job (source_onboot): the replica itself is made
        # with onboot 0, the copy a failover makes authoritative gets this back
        out['onboot'] = _onboot_of(cfg)
        if vm_type == 'lxc':
            out['hostname'] = cfg.get('hostname')
        else:
            out['name'] = cfg.get('name')
        for k, v in cfg.items():
            if k.startswith('net') and k[3:].isdigit():
                mac = _extract_nic_mac(v)
                if mac:
                    out['nets'][k] = mac
    except Exception as e:
        logging.debug(f"[XCREPL] _capture_vm_identity error: {e}")
    return out


def _onboot_of(cfg):
    """onboot of a guest config as 0/1; PVE leaves it out when it is off."""
    try:
        return 1 if int(str((cfg or {}).get('onboot', 0) or 0).strip() or 0) else 0
    except (TypeError, ValueError):
        return 0


def _record_source_boot(db, job, source_mgr, vmid, vm_type, onboot):
    """MK Dec 2026 (#806) - what the source guest's onboot and PVE HA resource were at this
    run, on the job row: a failover gives the authoritative copy the source's onboot (the
    replica is kept at 0), and a failback can restore HA at home from it when the guest's own
    record is gone. One read of the HA resources; a read that fails leaves what is known."""
    ha_rec = None
    try:
        sid = f"{'ct' if vm_type == 'lxc' else 'vm'}:{int(vmid)}"
        r = source_mgr._api_get(f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/cluster/ha/resources")
        if getattr(r, 'status_code', 0) == 200:
            data = r.json().get('data')
            if isinstance(data, list):
                entry = next((x for x in data if isinstance(x, dict) and x.get('sid') == sid), None)
                ha_rec = '' if entry is None else json.dumps(
                    {k: entry.get(k) for k in ('sid', 'state', 'group', 'max_restart', 'max_relocate', 'comment')
                     if entry.get(k) not in (None, '')})
    except Exception as e:
        logging.debug(f"[XCREPL] Job {job.get('id')}: HA resources of the source not read: {e}")
    if onboot not in (0, 1):
        onboot = None
    try:
        if ha_rec is None:
            db.execute('UPDATE cross_cluster_replications SET source_onboot = COALESCE(?, source_onboot) '
                       'WHERE id = ?', (onboot, job['id']))
        else:
            db.execute('UPDATE cross_cluster_replications SET source_onboot = COALESCE(?, source_onboot), '
                       'source_ha = ? WHERE id = ?', (onboot, ha_rec, job['id']))
    except Exception as e:
        logging.debug(f"[XCREPL] Job {job.get('id')}: source boot settings not recorded: {e}")


def _restore_vm_identity(mgr, node, vmid, vm_type, identity, force_onboot_off=False):
    """Apply the source's hostname/name + per-NIC MAC to a freshly-migrated replica.

    Reads the target's current net config so we preserve bridge / firewall / VLAN-tag /
    rate-limit tokens that the migration set — only the MAC token gets swapped back to
    the source value.

    MK Aug 2026 (#646 @ripperrd) — force_onboot_off pins the replica to onboot=0. A DR replica that keeps
    the source's MAC/hostname must NOT auto-start after a host reboot, or it comes up alongside
    the still-running source and collides on MAC/hostname/IP.
    """
    identity = identity or {}
    cfg_url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/config"
    payload = {}
    if force_onboot_off:
        payload['onboot'] = 0

    if vm_type == 'lxc' and identity.get('hostname'):
        payload['hostname'] = identity['hostname']
    elif vm_type == 'qemu' and identity.get('name'):
        payload['name'] = identity['name']

    if identity.get('nets'):
        try:
            cur_resp = mgr._api_get(cfg_url)
            if cur_resp.status_code == 200:
                cur_cfg = cur_resp.json().get('data', {})
                for netname, src_mac in identity['nets'].items():
                    cur_val = cur_cfg.get(netname)
                    if cur_val:
                        rebuilt = _swap_nic_mac(cur_val, src_mac)
                        if rebuilt != cur_val:
                            payload[netname] = rebuilt
        except Exception as e:
            logging.debug(f"[XCREPL] could not read target config for MAC restore: {e}")

    if not payload:
        return

    put_resp = mgr._api_put(cfg_url, data=payload)
    if put_resp.status_code == 200:
        logging.info(f"[XCREPL] Restored identity on {vm_type}/{vmid}: "
                     f"{'hostname' if vm_type == 'lxc' else 'name'}={payload.get('hostname') or payload.get('name')}, "
                     f"{sum(1 for k in payload if k.startswith('net'))} NIC(s) MAC-swapped")
    else:
        logging.warning(f"[XCREPL] Identity PUT returned {put_resp.status_code}: {put_resp.text[:200]}")


# MK May 2026 (#413 @blackshocks) — Replica safety gate. The earlier xcrepl flow
# deleted any VM on the target that happened to share the source VMID, on the
# assumption that the VMID-collision had to be a previous run of this same job.
# Real-world scenario: two freshly-paired clusters where the target already had
# an UNRELATED VM at the same VMID — the delete destroyed user data.
#
# Replicas are now tagged with a job-specific marker after a successful migration,
# and the safety gate refuses to delete anything that isn't tagged for THIS job.
# That also prevents cross-job blast: two unrelated xcrepl jobs colliding on the
# same target VMID won't nuke each other's replicas.
PEGAPROX_REPLICA_TAG = 'pegaprox-replica'


def _job_tag(job_id):
    return f'xcrepl-job-{job_id}'


def _read_target_tag_list(mgr, node, vmid, vm_type):
    """Tags in the order PVE stores them, or None if the config fetch failed.

    MK Sep 2026 (#799) — _tag_as_replica appends to this list and writes it back,
    and leaving the operator's own tags alone includes not reshuffling them, so the
    merge works on the ordered form rather than on the set below.
    """
    try:
        cfg_url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/config"
        resp = mgr._api_get(cfg_url)
        if resp.status_code != 200:
            return None
        cfg = resp.json().get('data', {})
        tags_raw = cfg.get('tags', '') or ''
        # PVE separates tags by ';' for both LXC and QEMU.
        return [t.strip() for t in tags_raw.split(';') if t.strip()]
    except Exception:
        return None


def _read_target_tags(mgr, node, vmid, vm_type):
    """Return the set of tags on a VM, or None if config fetch failed."""
    tags = _read_target_tag_list(mgr, node, vmid, vm_type)
    return None if tags is None else set(tags)


def _is_replica_of_job(mgr, node, vmid, vm_type, job_id):
    """True iff the target VM is tagged as a replica of THIS specific xcrepl job."""
    tags = _read_target_tags(mgr, node, vmid, vm_type)
    if tags is None:
        return False
    return _job_tag(job_id) in tags


def _tag_as_replica(mgr, node, vmid, vm_type, job_id, attempts=3):
    """Mark the freshly-migrated replica with the job-specific + general
    pegaprox-replica tags. Preserves any pre-existing tags so users' own
    organisation tags stay intact. Returns (ok, detail).

    MK Sep 2026 (#799) — this was best-effort in every direction: a failed config
    read returned silently and a rejected PUT only logged a warning, while
    _is_replica_of_job, which READS the same tag on the next run, aborts the job
    outright. So the run that actually broke the pairing reported success, and the
    operator heard about it a day later through a message about a tag nobody had
    told them we failed to write.

    A 200 on the PUT is not proof either. PVE queues a config write behind the
    guest lock the migration has only just released, and the guard reads the config
    rather than our status code — so confirm it the way the guard will, by reading
    it back. Retry a couple of times first: the lock is the likely cause and it
    clears on its own, which makes this transient far more often than fatal.
    """
    cfg_url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/config"
    want = [PEGAPROX_REPLICA_TAG, _job_tag(job_id)]
    detail = 'no attempt made'
    for attempt in range(1, attempts + 1):
        try:
            existing = _read_target_tag_list(mgr, node, vmid, vm_type)
            if existing is None:
                detail = 'could not read the replica config'
            else:
                merged = list(existing)
                for t in want:
                    if t not in merged:
                        merged.append(t)
                if merged == existing:
                    return True, ''
                put = mgr._api_put(cfg_url, data={'tags': ';'.join(merged)})
                if put.status_code != 200:
                    detail = f'PVE rejected the tag write with HTTP {put.status_code}'
                else:
                    back = _read_target_tags(mgr, node, vmid, vm_type)
                    if back is not None and _job_tag(job_id) in back:
                        logging.info(f"[XCREPL] Tagged replica {vm_type}/{vmid} on {node} with {want}")
                        return True, ''
                    detail = 'PVE accepted the tag write but the tag was not on the guest afterwards'
        except Exception as e:
            detail = f'{type(e).__name__}: {e}'
        if attempt < attempts:
            time.sleep(2 * attempt)
    logging.error(f"[XCREPL] Job {job_id}: replica {vm_type}/{vmid} on {node} is NOT carrying "
                  f"{_job_tag(job_id)} after {attempts} attempts — {detail}")
    return False, detail


def _untagged_replica_error(job_id, vmid, node, detail):
    """The sentence the operator gets on the run that failed, not the one after it."""
    return (f"Replica {vmid} was created on {node} but could not be tagged "
            f"{_job_tag(job_id)} ({detail}). The next run refuses to replace an untagged "
            f"target, so tag it by hand or the job stays stuck here.")


def _running_replica_error(vmid, node):
    """A replica is kept stopped; one that runs is a guest in use, most likely failed over
    by a recovery plan whose mark the run did not see (a leader gone before it reached
    the members, #625). Nothing stops, purges or writes into it."""
    return (f"Target VM {vmid} on {node} is running. A replica is kept stopped, so this is a "
            f"guest in use there (failed over by a recovery plan?) - nothing was stopped, "
            f"removed or written. Fail it back, or stop it if it really is the replica, and run "
            f"the job again.")


def _next_id_refusal(mgr, vmid):
    """Why a replica removed at `vmid` could not come back under that VMID, or None.

    MK Nov 2026 - the datacenter option next-id of PVE 9.3 with 'enforce' refuses a new
    guest outside its lower/upper range, and with 'unique' also one whose VMID was used
    before (pve-guest-common GuestID.pm, "guest ID N was used before"). Removing the old
    replica records its VMID as used, so the copy that follows under it is refused and
    the target has no replica at all. Every caller removes a replica next, so options that
    cannot be read refuse as well (a Proxmox VE without the option answers them without
    it); the next run asks again."""
    name = getattr(getattr(mgr, 'config', None), 'name', None) or 'The cluster'
    try:
        r = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/options")
        unread = None if r.status_code == 200 else f'HTTP {r.status_code}'
        opts = (r.json().get('data') or {}) if unread is None else {}
    except Exception as e:
        unread = f'no answer ({type(e).__name__})'
    if unread is not None or not isinstance(opts, dict):
        logging.warning(f"[REPL] datacenter options of {name} unreadable ({unread or 'no object'}), "
                        f"replica {vmid} kept")
        return (f"The datacenter options of {name} could not be read ({unread or 'no object'}), so "
                f"whether its next-id setting lets a new guest take VMID {vmid} again is not known. "
                f"Nothing was removed - the next run tries again (the PegaProx account needs "
                f"Sys.Audit on /).")
    nid = opts.get('next-id')
    if isinstance(nid, str):
        # a property string where the option comes unparsed
        nid = dict(p.strip().split('=', 1) for p in nid.split(',') if '=' in p)
    if not isinstance(nid, dict):
        return None

    def on(key):
        return str(nid.get(key, '')).strip().lower() in ('1', 'true', 'yes', 'on')
    if not on('enforce'):
        return None
    try:
        lower, upper = int(nid.get('lower') or 100), int(nid.get('upper') or 1000000)
    except (TypeError, ValueError):
        lower, upper = 100, 1000000
    if not lower <= int(vmid) < upper:
        return (f"{name} enforces its datacenter option next-id: no new guest outside {lower} to "
                f"{upper - 1}, so a replica removed at VMID {vmid} could not be created again. Nothing "
                f"was removed - give the job a target VMID in that range.")
    if on('unique'):
        return (f"{name} enforces unique guest IDs (datacenter option next-id, 'unique' and "
                f"'enforce'): once the old replica is removed, VMID {vmid} counts as used and the new "
                f"replica could not be created under it. Nothing was removed - a replica that is "
                f"replaced on every run cannot keep its VMID there while 'enforce' is set.")
    return None


def _replace_refusal(source_mgr, source_node, vm_type, target_mgr, target_node, tgt_vmid):
    """Why a cross-cluster run must not remove the guest at tgt_vmid for its new copy, or
    None. The old replica goes before its successor arrives under the same VMID, so not
    while the migration could still be refused for the tunnel version (one that cannot be
    read counts), nor when the target lets no new guest take that VMID."""
    why = migration_tunnel.refusal(source_mgr, source_node, vm_type, target_mgr, target_node or None,
                                   strict=True)
    if why:
        return why + f" - the old replica {tgt_vmid} is kept, the next run tries again"
    return _next_id_refusal(target_mgr, tgt_vmid)


# ============================================================================
# #174 aderumier — incremental cross-cluster replication (RBD)
# ============================================================================

def _xcincr_node_ip(mgr, node, own=False):
    """Resolve a cluster node name to an IP for SSH (cluster/status), or None.

    `own`: for a member that node_endpoints gives an address of its own, that one, the
    address PegaProx reaches it at. Without it the address the node reports, which is
    what the transfer network check and the pin of a transfer address go by.

    MK Sep 2026 — this used to hand the name straight back when cluster/status did not
    list it. The name comes off the stored replication job, where it was supplied when
    the job was created, so an unresolvable one became the SSH destination itself and
    _ssh_connect offers THAT cluster's stored root credentials to it. Same contract as
    manager.member_node_ip, and for the same reason: None means refuse, never "use the
    name". A deployment that was relying on the node name resolving in DNS now fails
    the job with a message saying so instead of dialling a host we never verified.
    """
    try:
        r = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/status")
        if r.status_code == 200:
            for it in r.json().get('data', []):
                if it.get('type') == 'node' and it.get('name') == node and it.get('ip'):
                    if own:
                        configured = node_endpoint_of(getattr(mgr, 'config', None), node).get('host')
                        if configured:
                            return configured
                    return it['ip']
    except Exception:
        pass
    return None


def _close_each(*sessions):
    """Close each of the SSH sessions a replication run streams over, the next one also when
    one raised, then raise the first error. MK Dec 2026 - a failover cuts the transfer off
    with this (abort_run): a source close that raised left the target session writing, and
    the cut-off still said done."""
    first = None
    for s_ in sessions:
        if not s_:
            continue
        try:
            s_.close()
        except Exception as e:
            first = first or e
    if first is not None:
        raise first


def _xcincr_ssh(mgr, node, job_id):
    """SSH to a node for the byte relay, or None.

    MK Oct 2026 - at its address in the cluster's transfer network when PegaProx reaches
    it there and the host key it presents is the one pinned for its management address;
    else, and for the next ten minutes, at the management address as before."""
    mgmt_ip = _xcincr_node_ip(mgr, node)
    if not mgmt_ip:
        return None
    via = transfer_ssh_address(mgr, node, mgmt_ip)
    if via:
        failure = {}
        # No `node` here on purpose: a transfer address is the node's own address on the
        # transfer network and is dialled directly, so it answers on the cluster's SSH
        # port, not on whatever forwards the node's management address.
        client = mgr._ssh_connect(via, retries=1, connect_timeout=10, failure=failure,
                                  pinned_as=mgmt_ip)
        if client:
            logging.info(f"[XCINCR] Job {job_id}: {node} relays over its transfer address {via}")
            return client
        transfer_net.ssh_unusable(mgr, node, via)
        logging.warning(f"[XCINCR] Job {job_id}: transfer address {via} of {node} not used "
                        f"({failure.get('kind') or 'error'}: {failure.get('detail') or 'no connection'}) - "
                        f"relaying over its management address {mgmt_ip}")
    # a member reached at an address of its own (node_endpoints) is dialled there with
    # its own port, the address it reports with the cluster's (ssh_port_of)
    if node_endpoint_of(getattr(mgr, 'config', None), node).get('host'):
        mgmt_ip = _xcincr_node_ip(mgr, node, own=True)
    return mgr._ssh_connect(mgmt_ip, node=node) if mgmt_ip else None


def _xcincr_rbd_pool(ssh, storage):
    """Ceph pool backing an rbd storage (from `pvesm config`); falls back to the
    storage name."""
    import shlex
    from pegaprox.core.incremental_repl import _ssh_run
    out = _ssh_run(ssh, f"pvesm config {shlex.quote(storage)} 2>/dev/null | awk '/^[[:space:]]*pool /{{print $2}}'")
    p = (out or '').strip().split('\n')[0].strip()
    return p or storage


def _xcincr_zfs_pool(ssh, storage):
    """ZFS dataset root behind a zfspool storage (from `pvesm config`); a disk
    volume `vm-N-disk-M` lives at `<pool>/vm-N-disk-M`."""
    import shlex
    from pegaprox.core.incremental_repl import _ssh_run
    out = _ssh_run(ssh, f"pvesm config {shlex.quote(storage)} 2>/dev/null | awk '/^[[:space:]]*pool /{{print $2}}'")
    p = (out or '').strip().split('\n')[0].strip()
    return p or storage


def _xcincr_vm_entry(mgr, vmid):
    """(its cluster/resources entry or None, readable) of the guest with this VMID."""
    try:
        r = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/resources", params={'type': 'vm'})
        if r.status_code != 200:
            return None, False
        for x in r.json().get('data', []):
            if int(x.get('vmid', 0)) == int(vmid):
                return x, True
        return None, True
    except Exception:
        return None, False


def _xcincr_vm_node(mgr, vmid):
    """(node or None, readable): where the guest with this VMID lives. NS Oct 2026 - a list
    that could not be read is not an empty one (#1051): read as "nobody there" it sent a
    seed onto the VMID, and a seed replaces whatever disk carries that name."""
    entry, readable = _xcincr_vm_entry(mgr, vmid)
    return ((entry or {}).get('node') or None), readable


def _xcincr_vm_exists(mgr, vmid):
    """True / False, or None when the guest list cannot be read"""
    node, readable = _xcincr_vm_node(mgr, vmid)
    return bool(node) if readable else None


def _xcincr_replica_node(target_mgr, tgt_vmid, vm_type, job_id):
    """(node, None) of the guest at the target VMID when it is THIS job's replica, (None,
    None) when there is none, (None, error) when it is somebody else's, runs, or cannot be
    told. The gate of both the delta and the removal before a reseed."""
    entry, readable = _xcincr_vm_entry(target_mgr, tgt_vmid)
    if not readable:
        return None, (f"Cannot read the guests of the target cluster to check VMID {tgt_vmid} - "
                      f"refusing to write to it this run")
    node = (entry or {}).get('node') or None
    if not node:
        return None, None
    if entry.get('status') == 'running':
        return None, _running_replica_error(tgt_vmid, node)
    if not _is_replica_of_job(target_mgr, node, tgt_vmid, vm_type, job_id):
        return None, (f"Target VM {tgt_vmid} on {node} is not tagged as this job's replica "
                      f"({_job_tag(job_id)} missing) - refusing to overwrite. Pick a free target VMID "
                      f"or tag it if it really is a stranded replica.")
    return node, None


def _xcincr_remove_existing_replica(target_mgr, tgt_vmid, vm_type, job_id):
    """Before a (re)seed, tear down an existing target VM so its RBD images are
    freed and can be re-created. Same safety gate as the full path (#413): only
    remove a VM we can prove is THIS job's replica; refuse otherwise so a mis-set
    target VMID never nukes a bystander. Returns (ok, error)."""
    node, foreign = _xcincr_replica_node(target_mgr, tgt_vmid, vm_type, job_id)
    if foreign:
        return False, foreign
    if not node:
        return True, None   # nothing there
    # the replica VM is created anew under the VMID after the seed (PVE 9.3 next-id)
    refused = _next_id_refusal(target_mgr, tgt_vmid)
    if refused:
        return False, refused
    try:
        base = f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{tgt_vmid}"
        sr = target_mgr._api_post(f"{base}/status/stop", data={})
        if sr.status_code == 200 and sr.json().get('data'):
            _wait_for_task(target_mgr, sr.json().get('data'), timeout=60)
        dr = target_mgr._api_delete(base, params={'purge': 1, 'destroy-unreferenced-disks': 1})
        if dr.status_code == 200 and dr.json().get('data'):
            ok, det = _wait_for_task(target_mgr, dr.json().get('data'), timeout=600)
            if not ok:
                return False, f"delete of old replica {tgt_vmid} failed: {det}"
        elif dr.status_code != 200:
            return False, f"delete of old replica {tgt_vmid} failed: {dr.status_code} {dr.text[:150]}"
        return True, None
    except Exception as e:
        return False, f"could not remove old replica {tgt_vmid}: {e}"


# config keys copied verbatim onto the replica (identity/hardware that isn't a
# disk, net, or a runtime-only field). Disks + nets are rebuilt separately.
_XCINCR_COPY_KEYS = (
    'name', 'memory', 'balloon', 'cores', 'sockets', 'vcpus', 'cpu', 'cpulimit',
    'cpuunits', 'numa', 'ostype', 'bios', 'machine', 'agent', 'scsihw', 'vga',
    'tablet', 'kvm', 'hotplug', 'boot', 'bootdisk', 'onboot', 'protection',
    'rng0', 'tpmstate0', 'args', 'description',
)

# NS Oct 2026 - args is a QEMU command line the target node runs as root. The only args we
# write ourselves are the V2P sector-size ones, so a replica carries those and no other (#1058)
_SECTOR_ARG = r'-set device\.(?:scsi|sata|virtio|ide)[0-9]+\.(?:logical|physical)_block_size=512'
_SECTOR_ARGS_RE = re.compile(f'{_SECTOR_ARG}(?: {_SECTOR_ARG})*')


# MK Jan 2027 - what the replica gets only with its disks (_xcincr_adopt_staged): a boot
# order naming disks it has not got yet, and a protection that would keep the shell of a run
# that failed from being removed again
_XCINCR_WITH_DISKS = ('boot', 'bootdisk', 'protection')


def _build_incremental_replica_vm(target_mgr, target_node, tgt_vmid, src_cfg, replicated,
                                  target_storage, job):
    """Create the replica VM shell on the target, with the job's tags, and attach the disks
    in `replicated` by their volume ids, so PVE adopts them rather than reallocating. A
    rebuild makes it without disks: PVE refusing the create is the proof that nobody else
    holds the VMID, and the disks follow once it does (_xcincr_adopt_staged)."""
    payload = {'vmid': int(tgt_vmid), 'tags': f"{PEGAPROX_REPLICA_TAG};{_job_tag(job.get('id'))}"}
    for k in _XCINCR_COPY_KEYS:
        if k in _XCINCR_WITH_DISKS and not replicated:
            continue
        if k in src_cfg and src_cfg[k] not in (None, ''):
            if k == 'args' and not (isinstance(src_cfg[k], str)
                                    and _SECTOR_ARGS_RE.fullmatch(src_cfg[k].strip())):
                logging.warning(f"[XCINCR] job {job.get('id')}: the source's QEMU args are not "
                                f"carried to replica {tgt_vmid}")
                continue
            # NS Oct 2026 - root-only as well: TPM state on a device of the target host
            if k == 'tpmstate0' and _on_host_path(src_cfg[k]):
                logging.warning(f"[XCINCR] job {job.get('id')}: the source's TPM state is on a host "
                                f"path, not carried to replica {tgt_vmid}")
                continue
            payload[k] = src_cfg[k]
    # MK Dec 2026 (#806) - a replica that boots with its node comes up beside the source it
    # copies, so it is made with onboot 0 like the local and the full path make theirs; the
    # source's value is kept on the job for the failover
    payload['onboot'] = 0
    # net: keep the source model + MAC, remap the bridge to the job's target bridge
    tgt_bridge = (job.get('target_bridge') or 'vmbr0').split(',')[0].split(':')[-1] or 'vmbr0'
    for k, v in src_cfg.items():
        if k.startswith('net') and k[3:].isdigit() and isinstance(v, str):
            parts = [p for p in v.split(',') if not p.startswith('bridge=')]
            parts.append(f'bridge={tgt_bridge}')
            payload[k] = ','.join(parts)
    # disks: attach the seeded target volumes, preserving the source disk options
    for (key, tgt_image, _mode) in replicated:
        opts = ''
        srcv = src_cfg.get(key, '')
        if isinstance(srcv, str) and ',' in srcv:
            opts = ',' + srcv.split(',', 1)[1]      # size=..,cache=.., etc.
        payload[key] = f"{target_storage}:{tgt_image}{opts}"
    # create (idempotent-ish: if the VMID exists we reconfigure via the same call
    # path — a fresh seed removes the stale replica beforehand in the caller).
    url = f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes/{target_node}/qemu"
    r = target_mgr._api_post(url, data=payload)
    if r.status_code != 200:
        raise RuntimeError(f"replica VM create failed: {r.status_code} {r.text[:200]}")
    task = r.json().get('data')
    if task:
        ok, det = _wait_for_task(target_mgr, task, timeout=300)
        if not ok:
            raise RuntimeError(f"replica VM create task failed: {det}")


def _xcincr_staging_name(job_id, key):
    """The name a rebuilding run seeds a disk under. MK Jan 2027 - the seed removes and
    replaces what it finds under its target name, and the replica's VMID is nobody's while the
    copy runs: a guest that took it meanwhile lost its vm-<id>-* disk to the seed. This name
    is the job's own, a stale one from a run that broke off is safe to drop."""
    return f"xcincr-seed-{re.sub(r'[^A-Za-z0-9_-]', '', str(job_id))}-{key}"


def _xcincr_drop_staged(tgt_ssh, incr_type, staged):
    """Remove the seeds of a run under their own names (_xcincr_staging_name); best effort."""
    from pegaprox.core.incremental_repl import remove_staged
    for (_key, where, name, _final) in staged:
        try:
            ok, err = remove_staged(tgt_ssh, incr_type, where, name)
            if not ok:
                logging.warning(f"[XCINCR] seed {where}/{name} not removed: {err}")
        except Exception as e:
            logging.warning(f"[XCINCR] seed {where}/{name} not removed: {e}")


def _xcincr_adopt_staged(target_mgr, target_node, tgt_vmid, src_cfg, staged, target_storage,
                         tgt_ssh, incr_type):
    """Give the seeds their disk names under the VMID the run now holds (the shell
    _build_incremental_replica_vm made) and attach them, with the boot order and protection.
    None, or why not: then the shell, the renamed disks and the seeds are gone again, all of
    them this run's own. MK Jan 2027"""
    from pegaprox.core.incremental_repl import rename_staged
    renamed = []

    def undo(why):
        for (_key, where, name, final) in reversed(renamed):
            ok, err = rename_staged(tgt_ssh, incr_type, where, final, name)
            if not ok:
                logging.warning(f"[XCINCR] {where}/{final} not renamed back to {name}: {err}")
        try:
            dr = target_mgr._api_delete(f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes/"
                                        f"{target_node}/qemu/{tgt_vmid}", params={'purge': 1})
            if dr.status_code == 200 and dr.json().get('data'):
                _wait_for_task(target_mgr, dr.json().get('data'), timeout=300)
            elif dr.status_code != 200:
                why += f"; the empty replica {tgt_vmid} is still there, remove it ({dr.status_code})"
        except Exception as e:
            why += f"; the empty replica {tgt_vmid} is still there, remove it ({e})"
        _xcincr_drop_staged(tgt_ssh, incr_type, staged)
        return why

    data = {}
    for entry in staged:
        key, where, name, final = entry
        ok, err = rename_staged(tgt_ssh, incr_type, where, name, final)
        if not ok:
            return undo(f"disk {key}: the seed could not become {where}/{final}: {err}")
        renamed.append(entry)
        srcv = src_cfg.get(key, '')
        opts = ',' + srcv.split(',', 1)[1] if isinstance(srcv, str) and ',' in srcv else ''
        data[key] = f"{target_storage}:{final}{opts}"
    for k in _XCINCR_WITH_DISKS:
        if src_cfg.get(k) not in (None, ''):
            data[k] = src_cfg[k]
    if src_cfg.get('boot') in (None, ''):
        # PVE gave the diskless shell a boot order of its nets
        data['delete'] = 'boot'
    try:
        r = target_mgr._api_put(f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes/"
                                f"{target_node}/qemu/{tgt_vmid}/config", data=data)
        if r.status_code != 200:
            return undo(f"the disks of replica {tgt_vmid} could not be attached: {r.status_code} {r.text[:200]}")
    except Exception as e:
        return undo(f"the disks of replica {tgt_vmid} could not be attached: {e}")
    return None


def _replica_step(job):
    """MK Dec 2026 (#806) - a step of a replication run that writes to the job's replica
    (the old one stopped and purged, the delta streamed into its disks, the new one's
    identity and tags) goes only while no recovery plan has the guest failed over, asked
    again right before the step. The check at the run's start is minutes or hours old by
    then: a failover in between starts that replica, and the step stopped and purged the
    guest that counts, or tagged it a replica again. The guest's plan rows are claimed for
    the step, so a failover waits for it and one after it sees its mark.
    Use: with _replica_step(job) as why: ... ; why is None when the step may go."""
    import contextlib

    @contextlib.contextmanager
    def step():
        from pegaprox.background import sr_fence
        from pegaprox.background.site_recovery import replication_held_by
        from pegaprox.background.cross_cluster_replication import abort_asked
        got, why = [], None
        try:
            ids = sr_fence.job_rows(job)
        except Exception as e:
            ids, why = [], f'the recovery plans could not be read: {e}'
        for rid in ids:
            if why:
                break
            if sr_fence.claim(rid):
                got.append(rid)
            else:
                why = 'a Site Recovery run is acting on the guest; the replica is left alone this run'
        if why is None:
            try:
                held = replication_held_by(job, get_db())
            except Exception as e:
                held, why = None, f'the recovery plans could not be read: {e}'
            if held:
                why = (f"recovery plan '{_sl(held)}' failed the guest over while this run copied: its "
                       f"replica is the guest that counts now and is left alone")
            elif why is None and abort_asked(job.get('id')):
                why = 'a Site Recovery failover of the guest stopped this run'
        try:
            yield why
        finally:
            for rid in got:
                sr_fence.let_go(rid)
    return step()


def _replica_still_stopped(target_mgr, tgt_vmid):
    """Why the replica under tgt_vmid may not be replaced now, None when it is stopped or
    gone: read again inside the step, a start since the first look included."""
    try:
        res = target_mgr._api_get(f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/cluster/resources",
                                  params={'type': 'vm'})
        if res.status_code != 200:
            return f'the guests of the target cluster could not be read again (HTTP {res.status_code})'
        for r in res.json().get('data', []):
            if int(r.get('vmid', 0)) == int(tgt_vmid):
                return _running_replica_error(tgt_vmid, r.get('node')) if r.get('status') == 'running' else None
        return None
    except Exception as e:
        return f'the guests of the target cluster could not be read again: {e}'


def _execute_replication_incremental(job):
    """#174 aderumier — incremental cross-cluster replication for a VM whose disks
    are ALL Ceph RBD on both source and target. Ships only the snapshot delta via
    the PegaProx byte-relay (core/incremental_repl) instead of full-cloning +
    remote-migrating the whole disk every cycle.

    Returns True if it handled the job (success OR a reported failure), or False
    when the VM isn't eligible (some disk isn't rbd, target storage isn't rbd,
    LXC, missing creds…) so the caller falls back to the proven full path.
    """
    from pegaprox.core.incremental_repl import (rbd_replicate_disk, rbd_prune_snapshots,
                                                zfs_replicate_dataset, zfs_prune_snapshots)
    db = get_db()
    job_id = job['id']; vmid = int(job['vmid'])
    vm_type = job.get('vm_type', 'qemu') or 'qemu'
    if vm_type != 'qemu':
        return False
    source_cid = job['source_cluster']; target_cid = job['target_cluster']
    target_storage = (job.get('target_storage') or '').strip()
    target_node = job.get('target_node', '')
    tgt_vmid = int(job.get('target_vmid') or 0) or vmid
    last_snap = (job.get('last_snapshot') or '').strip()
    source_mgr = cluster_managers.get(source_cid); target_mgr = cluster_managers.get(target_cid)
    if not (source_mgr and target_mgr and source_mgr.is_connected and target_mgr.is_connected and target_storage):
        return False

    # locate source node
    source_node = None
    try:
        r = source_mgr._api_get(f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/cluster/resources", params={'type': 'vm'})
        if r.status_code == 200:
            for it in r.json().get('data', []):
                if int(it.get('vmid', 0)) == vmid:
                    source_node = it.get('node'); break
    except Exception:
        return False
    if not source_node:
        return False
    if not target_node:
        try:
            r = target_mgr._api_get(f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes")
            if r.status_code == 200:
                for n in r.json().get('data', []):
                    if n.get('status') == 'online':
                        target_node = n['node']; break
        except Exception:
            pass
    if not target_node:
        return False

    # source config -> disk list
    try:
        cfg_r = source_mgr._api_get(f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/nodes/{source_node}/qemu/{vmid}/config")
        cfg = cfg_r.json().get('data', {}) if cfg_r.status_code == 200 else {}
    except Exception:
        return False
    _pfx = ('scsi', 'virtio', 'sata', 'ide')
    disks = []
    for k, v in cfg.items():
        if not any(k.startswith(p) and k[len(p):].isdigit() for p in _pfx):
            continue
        if not isinstance(v, str) or ':' not in v or 'media=cdrom' in v:
            continue
        volspec = v.split(',')[0]
        storage, _, volume = volspec.partition(':')
        if storage and storage != 'none' and volume.startswith('vm-'):
            disks.append((k, storage, volume))
    if not disks:
        return False
    # MK Jan 2027 - a target volume is named after the source one with the guest's VMID
    # swapped for the replica's. A name without the guest's VMID (the disk of a clone put on
    # the guest) kept its name, and the seed removed and re-imported the target volume so
    # called, some other guest's disk. A name on two storages would land in one target
    # volume. The full path lets PVE name the copies.
    _own = re.compile(rf'vm-{vmid}-[A-Za-z0-9._-]+')
    _alien = [f'{k} ({v})' for k, _, v in disks if not _own.fullmatch(v)]
    if _alien or len({v for _, _, v in disks}) != len(disks):
        logging.info(f"[XCINCR] Job {job_id}: "
                     + (f"{_sl(', '.join(_alien))} not a volume of VM {vmid}" if _alien
                        else "one volume name on two disks") + " - full path")
        return False
    # the TPM state is a volume the relay does not copy, and the replica took its name as it
    # was: whatever the target keeps under that name
    _tpm = cfg.get('tpmstate0')
    if isinstance(_tpm, str) and _tpm.strip() and not _on_host_path(_tpm):
        logging.info(f"[XCINCR] Job {job_id}: TPM state is a volume - full path")
        return False

    def _tgt_vol(volume):
        return f"vm-{tgt_vmid}-" + volume[len(f"vm-{vmid}-"):]

    # eligibility: every source storage + the target storage must be rbd
    try:
        st = source_mgr._api_get(f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/storage")
        src_types = {s['storage']: s.get('type', '') for s in st.json().get('data', [])} if st.status_code == 200 else {}
        tt = target_mgr._api_get(f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/storage")
        tgt_types = {s['storage']: s.get('type', '') for s in tt.json().get('data', [])} if tt.status_code == 200 else {}
    except Exception:
        return False
    # every source disk must be ONE incremental-capable type (rbd or zfspool),
    # and the target storage must be that same type (can't diff rbd -> zfs).
    _INCR = {'rbd', 'zfspool'}
    src_disk_types = {src_types.get(s) for (_, s, _) in disks}
    if len(src_disk_types) != 1 or not src_disk_types.issubset(_INCR):
        logging.info(f"[XCINCR] Job {job_id}: disks not one incremental type {src_disk_types} — full path")
        return False
    incr_type = src_disk_types.pop()
    if tgt_types.get(target_storage) != incr_type:
        logging.info(f"[XCINCR] Job {job_id}: target storage {target_storage} "
                     f"({tgt_types.get(target_storage)}) != source type {incr_type} — full path")
        return False

    # --- we now OWN the job (return True even on failure) ---
    logging.info(f"[XCINCR] Job {job_id}: incremental {incr_type} repl VM {vmid}@{source_cid} -> {tgt_vmid}@{target_cid} "
                 f"({len(disks)} disk(s), base={last_snap or 'none/seed'})")
    src_ssh = tgt_ssh = None
    # MK Jan 2027 - the seeds of a rebuild that still have the job's names, dropped by a run
    # that breaks off with an exception too: full-size images, and only a later run of the
    # same job would remove them
    staged = []
    try:
        _src_ip = _xcincr_node_ip(source_mgr, source_node)
        _tgt_ip = _xcincr_node_ip(target_mgr, target_node)
        if not _src_ip or not _tgt_ip:
            _missing = source_node if not _src_ip else target_node
            _update_repl_status(db, job_id, 'error',
                                f'Node {_missing!r} is not listed as a member of its cluster - '
                                f'refusing to SSH to it')
            return True
        src_ssh = _xcincr_ssh(source_mgr, source_node, job_id)
        tgt_ssh = _xcincr_ssh(target_mgr, target_node, job_id)
        if not src_ssh or not tgt_ssh:
            _update_repl_status(db, job_id, 'error', 'SSH to source/target node failed (incremental needs SSH creds on both clusters)')
            return True
        identity = _capture_vm_identity(source_mgr, source_node, vmid, vm_type)
        new_snap = f"xcincr-{job_id}-{int(time.time())}"
        # MK Jan 2027 - the tenant quota for the replica at the guest's size now: a delta grows
        # the job's replica to it, a seed puts a new one in its place, so that one is credited
        why, _replica_gone = _replica_quota_refusal(
            job, source_mgr, source_node,
            lambda: [tgt_vmid] if _xcincr_replica_node(target_mgr, tgt_vmid, vm_type, job_id)[0] else [])
        if why:
            _update_repl_status(db, job_id, 'error', why); return True

        # 1. guest snapshot on the source (-> rbd @new_snap on every disk)
        sr = source_mgr._api_post(
            f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/nodes/{source_node}/qemu/{vmid}/snapshot",
            data={'snapname': new_snap, 'description': f'incremental replication {job_id}'})
        if sr.status_code != 200:
            _update_repl_status(db, job_id, 'error', f'snapshot failed: {sr.text[:200]}'); return True
        ok, det = _wait_for_task(source_mgr, sr.json().get('data'))
        if not ok:
            _update_repl_status(db, job_id, 'error', f'snapshot failed: {det}'); return True

        # MK Dec 2026 (#806) - a failover since the run began starts this replica: nothing
        # below writes to it then, asked again right here and before the tail. The transfer
        # itself is cut off by such a failover (abort_run): its SSH sessions are handed over
        # for that inside the check, so a failover either finds them or the run finds its mark
        with _replica_step(job) as _step_why:
            if _step_why:
                _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, new_snap)
                _update_repl_status(db, job_id, 'error', _step_why)
                return True
            from pegaprox.background.cross_cluster_replication import on_abort
            on_abort(job_id, lambda: _close_each(src_ssh, tgt_ssh))

            # 2. decide (re)build + remove a stale replica FIRST so its RBD images
            #    are freed and a seed can recreate them (a seed can't `rbd rm` an
            #    image that an existing replica VM still has open).
            exists = _xcincr_vm_exists(target_mgr, tgt_vmid)
            if exists is None:
                _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, new_snap)
                _update_repl_status(db, job_id, 'error', f'Cannot read the guests of the target '
                                    f'cluster to check VMID {tgt_vmid} - nothing was written')
                return True
            rebuild = (not last_snap) or (not exists)
            if rebuild and exists:
                ok_rm, rm_err = _xcincr_remove_existing_replica(target_mgr, tgt_vmid, vm_type, job_id)
                if not ok_rm:
                    _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, new_snap)
                    _update_repl_status(db, job_id, 'error', rm_err); return True
                if _replica_gone:
                    _replica_gone()
            elif not rebuild:
                # NS Oct 2026 - a delta goes onto the disks of whatever guest holds the VMID now,
                # and a target image without the base falls back to a seed, which removes it
                # first. Once the replica is gone and the id taken again that is somebody
                # else's guest, so it needs the same proof as the reseed above (#1051)
                tgt_node, foreign = _xcincr_replica_node(target_mgr, tgt_vmid, vm_type, job_id)
                if foreign or not tgt_node:
                    _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, new_snap)
                    _update_repl_status(db, job_id, 'error',
                                        foreign or f'Target VM {tgt_vmid} is gone - the next run seeds it again')
                    return True

        # 3. replicate each disk (seed when rebuilding, else the base..new delta)
        # MK Jan 2027 - a rebuild seeds under the job's own names and gives them the guest's
        # disk names only in the tail, once the create of the replica has proved nobody else
        # holds the VMID (_xcincr_adopt_staged). The old base goes first: a run that breaks off
        # after the create leaves a tagged shell the next run removes and seeds again, instead
        # of sending a delta onto it
        if rebuild and last_snap:
            db.execute("UPDATE cross_cluster_replications SET last_snapshot='' WHERE id=?", (job_id,))
            _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, last_snap)
            last_snap = ''
        base_for_disk = None if rebuild else (last_snap or None)
        _dlog = lambda m: logging.info(f"[XCINCR] {job_id}: {m}")
        replicated, total = [], 0
        for (key, storage, volume) in disks:
            tgt_vol = _tgt_vol(volume)
            tgt_name = _xcincr_staging_name(job_id, key) if rebuild else tgt_vol
            if incr_type == 'rbd':
                where = _xcincr_rbd_pool(tgt_ssh, target_storage)
                if rebuild:
                    # listed before the copy: one that raises halfway leaves part of it there
                    staged.append((key, where, tgt_name, tgt_vol))
                res = rbd_replicate_disk(src_ssh, tgt_ssh,
                                         _xcincr_rbd_pool(src_ssh, storage), volume,
                                         where, tgt_name,
                                         new_snap, base_snap=base_for_disk, log=_dlog)
            else:  # zfspool
                src_ds = f"{_xcincr_zfs_pool(src_ssh, storage)}/{volume}"
                where = _xcincr_zfs_pool(tgt_ssh, target_storage)
                if rebuild:
                    staged.append((key, where, tgt_name, tgt_vol))
                res = zfs_replicate_dataset(src_ssh, tgt_ssh, src_ds, f"{where}/{tgt_name}", new_snap,
                                            base_snap=base_for_disk, log=_dlog)
            if not res['ok']:
                if rebuild:
                    _xcincr_drop_staged(tgt_ssh, incr_type, staged)
                elif res.get('reseed'):
                    # a disk of the replica without the base is not removed in a delta run: the
                    # next run seeds the whole replica again, under its own names
                    db.execute("UPDATE cross_cluster_replications SET last_snapshot='' WHERE id=?", (job_id,))
                    _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, last_snap)
                _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, new_snap)
                _update_repl_status(db, job_id, 'error', f'disk {key} ({volume}) replicate failed: {res.get("error","")[:200]}')
                return True
            total += res['bytes']; replicated.append((key, tgt_vol, res['mode']))
        logging.info(f"[XCINCR] Job {job_id}: shipped {total/1e6:.1f} MB ({', '.join(m for _,_,m in replicated)})")

        with _replica_step(job) as _step_why:
            if _step_why:
                # the replica is the guest that counts now: no shell, tag or base from here
                if rebuild:
                    _xcincr_drop_staged(tgt_ssh, incr_type, staged)
                _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, new_snap)
                _update_repl_status(db, job_id, 'error', _step_why)
                return True
            # 4. build the replica VM shell on a (re)build, then give it the seeded disks
            tag_ok, tag_detail = True, ''
            if rebuild:
                try:
                    _build_incremental_replica_vm(target_mgr, target_node, tgt_vmid, cfg, [], target_storage, job)
                except Exception as e:
                    _xcincr_drop_staged(tgt_ssh, incr_type, staged)
                    _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, new_snap)
                    _update_repl_status(db, job_id, 'error', f'{e} - nothing was written under VMID {tgt_vmid}')
                    return True
                _why = _xcincr_adopt_staged(target_mgr, target_node, tgt_vmid, cfg, staged, target_storage,
                                            tgt_ssh, incr_type)
                # renamed to the disks of the replica, or dropped again with it
                staged = []
                if _why:
                    _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, new_snap)
                    _update_repl_status(db, job_id, 'error', _why)
                    return True
                try: _restore_vm_identity(target_mgr, target_node, tgt_vmid, vm_type, identity, force_onboot_off=True)
                except Exception as e: logging.warning(f"[XCINCR] {job_id}: identity: {e}")
                try: tag_ok, tag_detail = _tag_as_replica(target_mgr, target_node, tgt_vmid, vm_type, job_id)
                except Exception as e:
                    tag_ok, tag_detail = False, f'{type(e).__name__}: {e}'
                    logging.warning(f"[XCINCR] {job_id}: tag: {e}")

            # 4. advance the base: keep @new_snap (next diff base), drop the old one, prune strays
            db.execute("UPDATE cross_cluster_replications SET last_snapshot=? WHERE id=?", (new_snap, job_id))
            if last_snap:
                _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, last_snap)
            for (key, storage, volume) in disks:
                tgt_vol = _tgt_vol(volume)
                try:
                    if incr_type == 'rbd':
                        rbd_prune_snapshots(src_ssh, _xcincr_rbd_pool(src_ssh, storage), volume, {new_snap}, 'xcincr-')
                        rbd_prune_snapshots(tgt_ssh, _xcincr_rbd_pool(tgt_ssh, target_storage), tgt_vol, {new_snap}, 'xcincr-')
                    else:
                        zfs_prune_snapshots(src_ssh, f"{_xcincr_zfs_pool(src_ssh, storage)}/{volume}", {new_snap}, 'xcincr-')
                        zfs_prune_snapshots(tgt_ssh, f"{_xcincr_zfs_pool(tgt_ssh, target_storage)}/{tgt_vol}", {new_snap}, 'xcincr-')
                except Exception:
                    pass
            # MK Sep 2026 (#799) - the base advance above is what makes the next run an
            # incremental one, and that run's first move is the tag check. Reporting ok here
            # while the tag is missing means the job is already broken and says otherwise.
            if tag_ok:
                _update_repl_status(db, job_id, 'ok', '')
                _record_source_boot(db, job, source_mgr, vmid, vm_type, _onboot_of(cfg))
            else:
                _update_repl_status(db, job_id, 'error',
                                    _untagged_replica_error(job_id, tgt_vmid, target_node, tag_detail))
        logging.info(f"[XCINCR] Job {job_id}: done, base advanced to {new_snap}")
        return True
    except Exception as e:
        logging.error(f"[XCINCR] Job {job_id}: {e}")
        if staged:
            _xcincr_drop_staged(tgt_ssh, incr_type, staged)
        _update_repl_status(db, job_id, 'error', str(e))
        return True
    finally:
        from pegaprox.background.cross_cluster_replication import drop_on_abort
        drop_on_abort(job_id)
        for s in (src_ssh, tgt_ssh):
            try:
                if s: s.close()
            except Exception:
                pass


def _note_local_replica(db, job_id, vmid):
    """Store vmid as the replica a pinned local job cloned (replica_vmid). False when the
    database did not take it."""
    try:
        db.execute('UPDATE cross_cluster_replications SET replica_vmid = ? WHERE id = ?', (vmid, job_id))
        return True
    except Exception as e:
        logging.error(f"[REPL] Job {job_id}: could not note replica {vmid}, the next run will refuse it: {e}")
        return False


def _next_clone_vmid(mgr, cluster_id):
    """The next free VMID of the cluster for a replication run's clone, None when PVE does
    not say. MK Dec 2026 (#806) - never one a Site Recovery failback under way frees there:
    it deletes the stale copy of a guest and its move home takes the VMID a moment later,
    and PVE's next free id is exactly that one in between. The clone took it and the guest
    could not come home."""
    url = f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/nextid"
    # MK Dec 2026 - None, never a raise: the run has made its snapshot by now, and only a None
    # takes the way that removes it again (a raise left clone_vmid unset, which the cleanup
    # of the handlers goes by)
    try:
        resp = mgr._api_get(url)
        if resp.status_code != 200:
            return None
        first = int(resp.json().get('data'))
    except Exception as e:
        logging.warning(f"[XCREPL] next VMID of {cluster_id} not read: {type(e).__name__}: {e}")
        return None
    try:
        from pegaprox.background.sr_fence import being_freed
        freed = being_freed(cluster_id)
    except Exception as e:
        # MK Dec 2026 - unread is not "none": PVE's next id may be the one a failback frees right
        # now, so the run defers its clone, as for an id PVE did not say
        logging.warning(f"[XCREPL] failbacks under way of {cluster_id} not read, the clone waits for the next "
                        f"run: {e}")
        return None
    cand = first
    for _ in range(64):
        if cand not in freed:
            if cand == first:
                return cand
            try:
                r = mgr._api_get(url, params={'vmid': cand})
            except Exception as e:
                logging.warning(f"[XCREPL] VMID {cand} of {cluster_id} not asked: {type(e).__name__}: {e}")
                return None
            if r.status_code == 200:
                return cand
        cand += 1
    return None


def _execute_replication(job, paced=False):
    """
    Run a single cross-cluster replication cycle for one job. `paced`: a run of the
    scheduler, whose token is made as create_api_token(paced=True) makes it.

    Steps: snapshot source VM -> clone from snapshot -> remote-migrate clone
    to target cluster -> cleanup snapshot + clone on source.

    NS: This is basically the same flow as manual cross-cluster migration,
    but we snapshot first so the source VM stays untouched. The clone gets
    migrated and then deleted on the source side.

    #174 aderumier — if the job opted into incremental mode, try the RBD delta
    path first; it returns True when it handled the job and False when the VM
    isn't eligible (non-rbd disks etc.), in which case we fall through to this
    full clone+migrate flow.
    """
    # MK Oct 2026 - never while a recovery plan has the guest failed over: the replica on
    # the target is the running guest then, and this would replace it with the old source
    from pegaprox.background.site_recovery import replication_held_by
    _held = replication_held_by(job, get_db())
    if _held:
        logging.warning(f"[XCREPL] Job {job.get('id')}: VM {job.get('vmid')} is failed over by recovery "
                        f"plan '{_sl(_held)}' - not replicated until it is failed back")
        return
    if (job.get('mode') or 'full') == 'incremental':
        try:
            if _execute_replication_incremental(job):
                return
            logging.info(f"[XCREPL] Job {job.get('id')}: incremental not applicable — using full replication")
        except Exception as e:
            logging.error(f"[XCREPL] Job {job.get('id')}: incremental path crashed, falling back to full: {e}")
    db = get_db()
    job_id = job['id']
    vmid = int(job['vmid'])
    vm_type = job.get('vm_type', 'qemu') or 'qemu'
    source_cid = job['source_cluster']
    target_cid = job['target_cluster']
    target_storage = job.get('target_storage', '') or 'local-lvm'
    target_bridge = job.get('target_bridge', 'vmbr0') or 'vmbr0'
    target_node = job.get('target_node', '')
    # #552 - replica VMID is operator-pinned if set, else mirror the source VMID
    # (PVE remote-migrate still needs an explicit target-vmid either way).
    tgt_vmid = int(job.get('target_vmid') or 0) or vmid

    source_mgr = cluster_managers.get(source_cid)
    target_mgr = cluster_managers.get(target_cid)

    if not source_mgr or not target_mgr:
        _update_repl_status(db, job_id, 'error', 'Source or target cluster not found')
        return

    if not source_mgr.is_connected or not target_mgr.is_connected:
        _update_repl_status(db, job_id, 'error', 'Cluster not connected')
        return

    # NS: auto-detect target node if not configured
    if not target_node:
        try:
            nodes_resp = target_mgr._api_get(
                f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes"
            )
            if nodes_resp.status_code == 200:
                for n in nodes_resp.json().get('data', []):
                    if n.get('status') == 'online':
                        target_node = n['node']
                        break
        except Exception:
            pass
        if not target_node:
            _update_repl_status(db, job_id, 'error', 'No online node found on target cluster')
            return

    snap_name = f"xcrepl-{job_id}-{int(time.time())}"
    clone_vmid = None

    try:
        # 1. find which node the VM lives on
        source_node = None
        resources = source_mgr._api_get(
            f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/cluster/resources",
            params={'type': 'vm'}
        )
        if resources.status_code == 200:
            for r in resources.json().get('data', []):
                if int(r.get('vmid', 0)) == vmid:
                    source_node = r.get('node')
                    break

        if not source_node:
            _update_repl_status(db, job_id, 'error', f'VM {vmid} not found on source cluster')
            return

        # MK Nov 2026 - a PVE 9.3 source refuses an older target only once the old replica is
        # gone, and a next-id with 'enforce' may refuse its successor the VMID: both asked here,
        # before anything is made. A run that has to replace a replica asks as strictly as the
        # removal below, which asks again for what the clone's time can change
        replacing = _xcincr_vm_node(target_mgr, tgt_vmid)[0]
        if replacing:
            why = _replace_refusal(source_mgr, source_node, vm_type, target_mgr, target_node, tgt_vmid)
        else:
            why = migration_tunnel.refusal(source_mgr, source_node, vm_type, target_mgr, target_node or None)
        if why:
            _update_repl_status(db, job_id, 'error', why)
            logging.error(f"[XCREPL] Job {job_id}: ABORT - {why}")
            return
        # MK Dec 2026 - the replica lands whole on target_storage: not on an OCFS2 datastore at its fill limit
        from pegaprox.core import ocfs2_fill
        why = ocfs2_fill.remote_refusal(source_mgr, source_node, vmid, vm_type, target_cid, target_storage)
        if why:
            _update_repl_status(db, job_id, 'error', why)
            logging.error(f"[XCREPL] Job {job_id}: ABORT - {why}")
            return
        # MK Jan 2027 - the tenant quota for the replica at the guest's size now; the job's
        # replica on the target goes ahead of the new one below, so it is credited
        why, _replica_gone = _replica_quota_refusal(
            job, source_mgr, source_node,
            lambda: [tgt_vmid] if replacing and _is_replica_of_job(
                target_mgr, replacing, tgt_vmid, vm_type, job_id) else [])
        if why:
            _update_repl_status(db, job_id, 'error', why)
            logging.error(f"[XCREPL] Job {job_id}: ABORT - {why}")
            return

        logging.info(f"[XCREPL] Job {job_id}: replicating {vm_type}/{vmid} from {source_node} -> {target_node} ({target_cid})")

        # MK May 2026 (#456 @DarmokNoob) — capture source identity (hostname/name +
        # per-NIC hwaddr) BEFORE the clone overwrites the label and PVE re-rolls the MAC.
        # Replica is supposed to be a drop-in copy of the source for DR — the replica's
        # hostname + DHCP-MAC need to match or Site Recovery failover lands on the wrong
        # network identity.
        source_identity = _capture_vm_identity(source_mgr, source_node, vmid, vm_type)

        # 2. create snapshot
        snap_url = (
            f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/nodes/{source_node}"
            f"/{vm_type}/{vmid}/snapshot"
        )
        snap_descr = f'Cross-cluster replication {job_id}'
        snap_resp = source_mgr._api_post(snap_url, data={
            'snapname': snap_name,
            'description': snap_descr
        })
        if snap_resp.status_code != 200:
            _update_repl_status(db, job_id, 'error', f'Snapshot failed: {snap_resp.text}')
            return

        snap_task = snap_resp.json().get('data')
        snap_ok, snap_detail = _wait_for_task(source_mgr, snap_task)
        if not snap_ok:
            _update_repl_status(db, job_id, 'error', f'Snapshot failed: {snap_detail}')
            return

        logging.info(f"[XCREPL] Job {job_id}: snapshot '{snap_name}' created")

        # 3. get next free VMID for clone
        clone_vmid = _next_clone_vmid(source_mgr, source_cid)
        if clone_vmid is None:
            _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, snap_name)
            _update_repl_status(db, job_id, 'error', 'Could not get next VMID')
            return

        logging.debug(f"[XCREPL] Using clone VMID {clone_vmid}")

        # 4. clone — detect storage type first to choose correct strategy (#192)
        # ZFS and RBD don't support full clone from snapshot, must clone directly
        clone_url = (
            f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/nodes/{source_node}"
            f"/{vm_type}/{vmid}/clone"
        )
        # MK: Apr 2026 — check if storage supports full clone from snapshot
        # MK: verified against PVE storage plugins (copy+snap feature matrix)
        # rbd DOES support snap clone. lvm only supports qcow2 snap clone (VMs are raw).
        # zfs (iSCSI) and zfspool (local) both lack snap support. LXC uses rsync, not affected.
        _no_snap_clone_types = {'zfspool', 'zfs', 'lvm', 'iscsi', 'iscsidirect'}
        use_snap_clone = True
        try:
            stor_resp = source_mgr._api_get(f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/storage")
            if stor_resp.status_code == 200:
                stor_types = {s['storage']: s.get('type', '') for s in stor_resp.json().get('data', [])}
                # get the VM's primary storage
                vm_stor = source_mgr._get_vm_storage(source_node, vmid, vm_type)
                if vm_type == 'qemu' and vm_stor and stor_types.get(vm_stor) in _no_snap_clone_types:
                    use_snap_clone = False
                    logging.info(f"[XCREPL] Storage '{vm_stor}' is {stor_types.get(vm_stor)} — using direct clone without snapshot (#192)")
        except Exception as e:
            logging.debug(f"[XCREPL] Could not detect storage type: {e}")

        # MK May 2026 (#448 @DarmokNoob) — PVE clone schema differs by VM type:
        # QEMU (`/qemu/{vmid}/clone`) accepts `name=` for the clone label;
        # LXC  (`/lxc/{vmid}/clone`)  rejects `name=` as "property is not
        # defined in schema" and wants `hostname=` instead. Confirmed via
        # pvesh + curl by the reporter. Earlier this function always sent
        # `name`, so every cross-cluster LXC DR job 400'd at the clone step.
        clone_data = {
            'newid': clone_vmid,
            'full': 1,
        }
        clone_label = f'xcrepl-{vmid}-tmp'
        if vm_type == 'lxc':
            clone_data['hostname'] = clone_label
        else:
            clone_data['name'] = clone_label
        if use_snap_clone:
            clone_data['snapname'] = snap_name

        clone_resp = source_mgr._api_post(clone_url, data=clone_data)
        if clone_resp.status_code != 200:
            _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, snap_name)
            _update_repl_status(db, job_id, 'error', f'Clone failed: {clone_resp.text}')
            return

        clone_task = clone_resp.json().get('data')
        clone_ok, clone_detail = _wait_for_task(source_mgr, clone_task, timeout=1800)
        if not clone_ok:
            _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, snap_name)
            _update_repl_status(db, job_id, 'error', f'Clone failed: {clone_detail}')
            return

        logging.info(f"[XCREPL] Job {job_id}: clone {clone_vmid} created from snapshot")

        # 5. build storage mapping from clone's actual disks -> target storage
        # NS Mar 2026: PVE remote_migrate needs "source_stor:target_stor" format
        # when source and target storage names differ (#192)
        storage_mapping = target_storage  # fallback: plain name
        clone_cfg = {}
        try:
            cfg_url = f"https://{source_mgr.host}:{source_mgr.api_port}/api2/json/nodes/{source_node}/{vm_type}/{clone_vmid}/config"
            cfg_resp = source_mgr._api_get(cfg_url)
            if cfg_resp.status_code == 200:
                clone_cfg = cfg_resp.json().get('data', {})
                source_storages = set()
                for k, v in clone_cfg.items():
                    if k.startswith(('scsi', 'virtio', 'ide', 'sata', 'efidisk', 'tpmstate', 'rootfs', 'mp')) and isinstance(v, str) and ':' in v:
                        stor = v.split(':')[0]
                        if stor and stor != 'none':
                            source_storages.add(stor)
                if source_storages:
                    # map each source storage to the target
                    mappings = [f"{s}:{target_storage}" for s in source_storages]
                    storage_mapping = ','.join(mappings)
                    logging.info(f"[XCREPL] Job {job_id}: storage mapping: {storage_mapping}")
        except Exception as e:
            logging.warning(f"[XCREPL] Job {job_id}: could not build storage mapping, using plain: {e}")

        # remote-migrate clone to target cluster
        # same token/fingerprint flow as cross_cluster_lb.py
        token_name = f"xcrepl-{job_id}-{int(time.time()) % 100000}"
        token = target_mgr.create_api_token(token_name, expire=transfer_net.token_expiry(), paced=paced)
        if not token.get('success'):
            _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
            _update_repl_status(db, job_id, 'error', f'Token creation failed: {token.get("error")}')
            return

        handed = False
        clone_gone = False
        try:
            # the target node's transfer address when the target cluster has one (MK Oct 2026)
            xfer = transfer_net.migration_route(target_mgr, target_node or None)
            if xfer and xfer['host']:
                fp = {'success': True, 'host': xfer['host'], 'fingerprint': xfer['fingerprint']}
            else:
                fp = target_mgr.get_cluster_fingerprint()
            if not fp.get('success'):
                target_mgr.delete_api_token(token_name)
                _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                _update_repl_status(db, job_id, 'error', f'Fingerprint failed: {fp.get("error")}')
                return
            transfer_net.report_fallback(xfer, getattr(source_mgr, 'logger', None))
            logging.info(f"[XCREPL] Job {job_id}: target endpoint host {fp['host']}"
                         + (f" (transfer network {xfer['network']})" if xfer and xfer['host'] else ''))

            endpoint = transfer_net.endpoint(token, fp['host'], fp['fingerprint'], fp.get('port'))

            # NS Apr 2026: #321 - second+ replication run fails because VM exists on target.
            # A replication job's whole point is to REPLACE the old copy, so remove it here
            # before remote_migrate tries to create-from-empty (which errors on existing VMID).
            existing_target_node = None
            existing_running = False
            listed = False
            try:
                tgt_res = target_mgr._api_get(
                    f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/cluster/resources",
                    params={'type': 'vm'}
                )
                if tgt_res.status_code == 200:
                    for r in tgt_res.json().get('data', []):
                        if int(r.get('vmid', 0)) == tgt_vmid:
                            existing_target_node = r.get('node')
                            existing_running = r.get('status') == 'running'
                            break
                    listed = True
            except Exception as e:
                logging.warning(f"[XCREPL] Job {job_id}: target existence check failed: {e}")

            if not listed:
                # unread is not empty (#1051): a replica that runs cannot be told from none
                target_mgr.delete_api_token(token_name)
                _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                err_msg = (f"Cannot read the guests of the target cluster to check VMID {tgt_vmid} - "
                           f"nothing was written this run")
                _update_repl_status(db, job_id, 'error', err_msg)
                logging.error(f"[XCREPL] Job {job_id}: ABORT - {err_msg}")
                return

            if existing_target_node and existing_running:
                # never stopped and purged, tagged or not (#625)
                target_mgr.delete_api_token(token_name)
                _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                err_msg = _running_replica_error(tgt_vmid, existing_target_node)
                _update_repl_status(db, job_id, 'error', err_msg)
                logging.error(f"[XCREPL] Job {job_id}: ABORT - {err_msg}")
                return

            if existing_target_node:
                # MK May 2026 (#413 @blackshocks) — refuse to delete unless the existing
                # target VM is tagged as a replica of THIS job. Without this gate, freshly
                # paired clusters with an unrelated VM at the matching VMID lose data.
                if not _is_replica_of_job(target_mgr, existing_target_node, tgt_vmid, vm_type, job_id):
                    target_mgr.delete_api_token(token_name)
                    _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                    err_msg = (f"Target VM {tgt_vmid} on node {existing_target_node} is not tagged as a replica "
                               f"of this job ({_job_tag(job_id)} tag missing). Refusing to overwrite to "
                               f"prevent data loss. If this is a stranded replica from a previous run or "
                               f"manual clone, tag it with `{_job_tag(job_id)}` and re-run. If it is an "
                               f"unrelated VM, pick a different target VMID for the job.")
                    _update_repl_status(db, job_id, 'error', err_msg)
                    logging.error(f"[XCREPL] Job {job_id}: ABORT — {err_msg}")
                    return

                # once more: an upgrade or a changed next-id during the clone, or a replica the
                # first look could not see
                err_msg = _replace_refusal(source_mgr, source_node, vm_type, target_mgr, target_node, tgt_vmid)
                if err_msg:
                    target_mgr.delete_api_token(token_name)
                    _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                    _update_repl_status(db, job_id, 'error', err_msg)
                    logging.error(f"[XCREPL] Job {job_id}: ABORT - {err_msg}")
                    return

                logging.info(f"[XCREPL] Job {job_id}: VM {tgt_vmid} already on target node {existing_target_node}, removing old replica (tag verified)")
                # MK Dec 2026 (#806) - asked again inside the step: a failover since the run
                # began starts this replica, and it is no old copy to purge then
                with _replica_step(job) as _step_why:
                    if _step_why is None:
                        _step_why = _replica_still_stopped(target_mgr, tgt_vmid)
                    if _step_why:
                        target_mgr.delete_api_token(token_name)
                        _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                        _update_repl_status(db, job_id, 'error', _step_why)
                        logging.error(f"[XCREPL] Job {job_id}: ABORT - {_step_why}")
                        return
                    try:
                        # stop first so PVE lets us delete it (ignore errors if already stopped)
                        stop_url = (
                            f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes/{existing_target_node}"
                            f"/{vm_type}/{tgt_vmid}/status/stop"
                        )
                        try:
                            stop_resp = target_mgr._api_post(stop_url, data={})
                            if stop_resp.status_code == 200:
                                stop_task = stop_resp.json().get('data')
                                if stop_task:
                                    _wait_for_task(target_mgr, stop_task, timeout=60)
                        except Exception:
                            pass

                        # delete the VM and its disks (purge removes replication jobs, destroy removes unreferenced disks)
                        del_url = (
                            f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes/{existing_target_node}"
                            f"/{vm_type}/{tgt_vmid}"
                        )
                        del_resp = target_mgr._api_delete(del_url, params={'purge': 1, 'destroy-unreferenced-disks': 1})
                        if del_resp.status_code == 200:
                            del_task = del_resp.json().get('data')
                            if del_task:
                                del_ok, del_detail = _wait_for_task(target_mgr, del_task, timeout=600)
                                if not del_ok:
                                    raise RuntimeError(f"delete task failed: {del_detail}")
                            logging.info(f"[XCREPL] Job {job_id}: old replica {tgt_vmid} removed from target")
                            if _replica_gone:
                                _replica_gone()
                        else:
                            raise RuntimeError(f"delete request failed: {del_resp.status_code} {del_resp.text[:200]}")
                    except Exception as e:
                        logging.error(f"[XCREPL] Job {job_id}: could not remove old replica: {e}")
                        target_mgr.delete_api_token(token_name)
                        _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
                        _update_repl_status(db, job_id, 'error', f'Could not remove old replica on target: {e}')
                        return

            # migrate the clone (offline, delete source clone after)
            result = source_mgr.remote_migrate_vm(
                node=source_node, vmid=clone_vmid, vm_type=vm_type,
                target_endpoint=endpoint, target_storage=storage_mapping,
                target_bridge=target_bridge, target_vmid=tgt_vmid,
                online=False, delete_source=True,
            )

            if result.get('success'):
                mig_task = result.get('task')
                if mig_task:
                    # the task's own status by its UPID until it ends, however long a first full
                    # copy takes, and the token goes then: an hour's wait gave up on it, and the
                    # finally below took the token from the migration still copying. The job
                    # stays in flight meanwhile, so its next run does not start beside it. The
                    # settle and the delete after the end run on in the background
                    handed = True
                    end = transfer_net.drop_token_when_done(target_mgr, source_mgr, token_name, mig_task,
                                                            f'{vm_type}/{clone_vmid}', later=True)
                    mig_ok, mig_detail = (end[0] == 'ok', end[1]) if end else (
                        False, 'the end of the task could not be read, see the log of the source cluster')
                else:
                    mig_ok, mig_detail = False, 'no task UPID'
                if mig_ok:
                    # PVE removed the clone with the migration (delete=1)
                    clone_gone = True
                    logging.info(f"[XCREPL] Job {job_id}: migration complete")
                    # MK Dec 2026 (#806) - the new copy is what a failover during the copy may
                    # have started already: its identity, onboot and tags only while the guest
                    # is not failed over, asked again here
                    with _replica_step(job) as _step_why:
                        if _step_why:
                            logging.error(f"[XCREPL] Job {job_id}: {_step_why}")
                            _update_repl_status(db, job_id, 'error', _step_why)
                        else:
                            # MK May 2026 (#456) - restore source identity on the replica so
                            # DR failover lands on the right hostname + DHCP-MAC. Best-effort -
                            # don't fail the whole replication if this trips.
                            # MK Dec 2026 (#806) - and onboot 0: the clone came with the source's
                            try:
                                _restore_vm_identity(target_mgr, target_node, tgt_vmid, vm_type, source_identity,
                                                     force_onboot_off=True)
                            except Exception as e:
                                logging.warning(f"[XCREPL] Job {job_id}: identity restoration failed: {e}")
                            # MK May 2026 (#413) - tag the replica so the safety gate on the next
                            # run recognises it as ours and can cycle it without operator action.
                            try:
                                tag_ok, tag_detail = _tag_as_replica(target_mgr, target_node, tgt_vmid, vm_type, job_id)
                            except Exception as e:
                                tag_ok, tag_detail = False, f'{type(e).__name__}: {e}'
                                logging.warning(f"[XCREPL] Job {job_id}: replica-tag write failed: {e}")
                            if tag_ok:
                                _update_repl_status(db, job_id, 'ok', '')
                                _record_source_boot(db, job, source_mgr, vmid, vm_type, (source_identity or {}).get('onboot'))
                            else:
                                _update_repl_status(db, job_id, 'error',
                                                    _untagged_replica_error(job_id, tgt_vmid, target_node, tag_detail))
                else:
                    logging.error(f"[XCREPL] Job {job_id}: migration task failed: {mig_detail}")
                    # MK Oct 2026 - a container's feature flags show up in the log only (#457)
                    err_msg = (_root_only_features_refusal(source_mgr, source_node, mig_task, vmid, clone_cfg)
                               if vm_type == 'lxc' else None)
                    _update_repl_status(db, job_id, 'error', err_msg or f'Migration task failed: {mig_detail}')
            else:
                _update_repl_status(db, job_id, 'error', f'Migration failed: {result.get("error")}')

        except Exception as e:
            logging.error(f"[XCREPL] Job {job_id}: migration error: {e}")
            _update_repl_status(db, job_id, 'error', str(e))
        finally:
            # always clean up token - one the migration had went when its task ended
            if not handed:
                try:
                    target_mgr.delete_api_token(token_name)
                except Exception:
                    pass

        # 6. cleanup on source: PVE deletes the clone only with a migration that went through,
        # one that did not start, timed out or failed leaves it there (MK Nov 2026)
        if not clone_gone:
            # a clone from the snapshot carries the snapshot's description, a direct one the guest's
            _remove_failed_clone(source_mgr, source_node, clone_vmid, vm_type, clone_label,
                                 snap_descr if use_snap_clone else None, job_id)
        _cleanup_snapshot(source_mgr, source_node, vmid, vm_type, snap_name)

        # LW: handle retention - delete oldest replicas on target if over limit
        retention = int(job.get('retention', 3) or 3)
        _enforce_retention(target_mgr, tgt_vmid, vm_type, snap_name, retention)

    except Exception as e:
        logging.error(f"[XCREPL] Job {job_id}: unexpected error: {e}")
        _update_repl_status(db, job_id, 'error', str(e))
        # best-effort cleanup
        if clone_vmid:
            try:
                _cleanup_clone_and_snap(source_mgr, source_node, clone_vmid, vmid, vm_type, snap_name)
            except Exception:
                pass


def _update_repl_status(db, job_id, status, error=''):
    """Update job status in DB after a replication run."""
    try:
        stamp = datetime.now().isoformat()
        # MK Oct 2026 - last_ok_at is the last run that went through, what the RPO alert counts from
        db.execute(
            'UPDATE cross_cluster_replications SET last_run = ?, last_status = ?, last_error = ?, updated_at = ?, '
            'last_ok_at = CASE WHEN ? = \'ok\' THEN ? ELSE last_ok_at END WHERE id = ?',
            (stamp, status, error or '', stamp, status, stamp, job_id)
        )
    except Exception as e:
        logging.warning(f"[XCREPL] Could not update status for {job_id}: {e}")
    if status in ('ok', 'error'):
        # the replica is there now and counted as it is (MK Oct 2026). MK Jan 2027 - and a run
        # that failed made none, or one that is counted as well: its hold went only with the
        # next run of the job or after days, and the tenant's other requests met it meanwhile.
        # A clone the run stopped waiting for is held on its own until it shows
        from pegaprox.utils.rbac import quota_release_key
        quota_release_key(('xcrepl', job_id))
    # MK May 2026 (audit completeness) — emit terminal audit event so the bundle's
    # audit_log captures the outcome of every xcrepl run, not just `replication.triggered`.
    # Mirrors the gap that surfaced via #438 on the v2p side: started-only audit forces
    # log archaeology on every silent-failure investigation.
    try:
        if status == 'ok':
            log_audit('system', 'replication.completed', f'xcrepl job {job_id} succeeded')
        elif status == 'error':
            log_audit('system', 'replication.failed',
                      f'xcrepl job {job_id} failed: {error or "no detail"}')
    except Exception:
        pass


def _wait_for_task(mgr, task_upid, timeout=600, poll=5):
    """Poll Proxmox task status until it finishes or times out.
    MK: similar to the cleanup thread logic but blocking.
    Returns (success: bool, detail: str) — detail has PVE status or error info.
    """
    if not task_upid:
        return (False, 'no task UPID')
    elapsed = 0
    while elapsed < timeout:
        try:
            tasks = mgr.get_tasks(limit=100)
            for t in tasks:
                if t and t.get('upid') == task_upid:
                    st = t.get('status', '')
                    if st and st != 'running':
                        # Proxmox says 'WARNINGS: 2', not a bare 'WARNINGS'; the task did finish
                        ok = st == 'OK' or str(st).startswith('WARNINGS')
                        detail = st if ok else (t.get('exitstatus') or st)
                        return (ok, detail)
                    break
        except Exception:
            pass
        time.sleep(poll)
        elapsed += poll
    return (False, f'timed out after {timeout}s')


def _cleanup_snapshot(mgr, node, vmid, vm_type, snap_name):
    """Delete a snapshot, best-effort, with NFS/ESTALE recovery.

    MK May 2026 (#422 depedro-ai): On NetApp / NFS qcow2 storage, the underlying
    `qemu-img snapshot -d` can fail with ESTALE ("Stale file handle") even
    though PVE issued the DELETE successfully. When that happens, PVE leaves
    the VM in `lock = snapshot-delete` state and refuses *all* subsequent
    operations (shutdown, migrate, failover) with "VM is locked
    (snapshot-delete)" — which is exactly the silent-failure depedro-ai hit.

    Fix: always pass `force=1` so PVE removes the snapshot config entry even
    if the on-disk delete fails. Then, if the VM is still locked afterwards
    (defence in depth), explicitly unlock via the PVE API. xcrepl snapshots
    are ours from end to end — operator never cares about the orphan .qcow2
    internal slot that may be left on storage; what matters is the VM gets
    out of the locked state cleanly.
    """
    url = (
        f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}"
        f"/{vm_type}/{vmid}/snapshot/{snap_name}"
    )
    try:
        # `force=1` tells PVE: remove config entry even if qemu-img delete fails.
        # Without it, NFS ESTALE → VM stuck at lock=snapshot-delete indefinitely.
        mgr._api_delete(url, params={'force': 1})
        logging.debug(f"[XCREPL] Deleted snapshot {snap_name} on {vmid} (force=1)")
    except Exception as e:
        logging.warning(f"[XCREPL] Could not delete snapshot {snap_name}: {e}")

    # Defence in depth: explicitly check + clear the lock if still set.
    # `qm unlock` via the API is `POST /nodes/<node>/<type>/<vmid>/status/current`
    # with `lock=` body — actually no, that's setting. The right one is the
    # config endpoint with `delete=lock`. Use that.
    try:
        cfg_url = (
            f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}"
            f"/{vm_type}/{vmid}/config"
        )
        cfg_resp = mgr._api_get(cfg_url)
        if cfg_resp is not None and cfg_resp.status_code == 200:
            cfg = (cfg_resp.json() or {}).get('data', {}) or {}
            current_lock = cfg.get('lock')
            if current_lock == 'snapshot-delete':
                logging.warning(
                    f"[XCREPL] VM {vmid} still locked at 'snapshot-delete' after cleanup — "
                    f"clearing lock so subsequent operations don't silently fail (#422)"
                )
                # PUT /config with delete=lock removes the lock field
                from pegaprox.utils.audit import log_audit
                try:
                    mgr._api_put(cfg_url, data={'delete': 'lock'})
                    log_audit(user='system', action='vm.unlock_after_xcrepl',
                              details=f'vmid={vmid} lock=snapshot-delete cleared after cross-cluster replication cleanup',
                              ip_address='127.0.0.1')
                except Exception as unlock_err:
                    logging.warning(f"[XCREPL] Could not auto-unlock VM {vmid}: {unlock_err}")
    except Exception as e:
        logging.debug(f"[XCREPL] Lock-state recheck on {vmid} failed (non-fatal): {e}")


# a failed run's clone waits this long for a migration task of it that still runs
CLONE_TASK_WAIT = 600
CLONE_TASK_POLL = 10


def _remove_failed_clone(mgr, node, clone_vmid, vm_type, label, description, job_id):
    """Remove the temporary clone a replication run leaves on the source when its migration
    did not go through.

    Only that clone: the guest at clone_vmid on node must still carry the clone's label and,
    for a clone made from the run's snapshot, the snapshot's description (None: not checked).
    And not while a migration task of it runs there: one is waited for up to CLONE_TASK_WAIT,
    and a task list that cannot be read is no empty one. True when it was removed; a clone
    that stays is logged with the reason."""
    what = f"{vm_type}/{clone_vmid} '{label}' on {node}"
    left = f"[XCREPL] Job {job_id}: the temporary clone {what} is left on the source cluster"
    try:
        waited = 0
        while True:
            tasks = mgr.migration_tasks(node, clone_vmid, vm_type)
            if tasks is None:
                logging.warning(f"{left}: the task list of {node} could not be read, so a migration of it "
                                f"may still run - delete it there once none does")
                return False
            running = [t.get('upid') for t in tasks if not t.get('endtime')]
            if not running:
                break
            if waited >= CLONE_TASK_WAIT:
                logging.warning(f"{left}: its migration {running[0]} still runs after {waited}s - "
                                f"delete it there once that task has ended")
                return False
            time.sleep(CLONE_TASK_POLL)
            waited += CLONE_TASK_POLL

        url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{clone_vmid}"
        r = mgr._api_get(f"{url}/config")
        if r.status_code != 200:
            if 'does not exist' in f"{getattr(r, 'reason', '')} {r.text}":
                logging.info(f"[XCREPL] Job {job_id}: the temporary clone {what} is gone already")
            else:
                logging.warning(f"{left}: its config could not be read (HTTP {r.status_code})")
            return False
        cfg = r.json().get('data') or {}
        name = cfg.get('hostname' if vm_type == 'lxc' else 'name')
        if name != label or (description is not None
                             and str(cfg.get('description') or '').strip() != description):
            logging.warning(f"[XCREPL] Job {job_id}: VMID {clone_vmid} on {node} is not the temporary clone "
                            f"of this run any more (name '{name}'), it stays")
            return False
        r = mgr._api_delete(url, params={'purge': 1, 'destroy-unreferenced-disks': 1})
        if r.status_code != 200:
            logging.warning(f"{left}: the delete was refused (HTTP {r.status_code}: {(r.text or '')[:200]})")
            return False
        ok, detail = _wait_for_task(mgr, r.json().get('data'), timeout=600)
        if not ok:
            logging.warning(f"{left}: its delete did not go through ({detail})")
            return False
        logging.info(f"[XCREPL] Job {job_id}: removed the temporary clone {what} after the failed run")
        return True
    except Exception as e:
        logging.warning(f"{left}: {e}")
        return False


def _cleanup_clone_and_snap(mgr, node, clone_vmid, orig_vmid, vm_type, snap_name):
    """Remove leftover clone VM + snapshot after failure."""
    # delete clone
    try:
        url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{clone_vmid}"
        mgr._api_delete(url)
    except Exception:
        pass
    # delete snapshot
    _cleanup_snapshot(mgr, node, orig_vmid, vm_type, snap_name)


def _enforce_retention(target_mgr, vmid, vm_type, current_snap, retention):
    """
    Remove old xcrepl snapshots on target if we exceed retention count.
    NS: We only manage snapshots we created (prefixed with 'xcrepl-').
    """
    try:
        # find the target node for this VM
        resources = target_mgr._api_get(
            f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/cluster/resources",
            params={'type': 'vm'}
        )
        if resources.status_code != 200:
            return

        target_node = None
        for r in resources.json().get('data', []):
            if int(r.get('vmid', 0)) == vmid:
                target_node = r.get('node')
                break
        if not target_node:
            return

        snap_url = (
            f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes/{target_node}"
            f"/{vm_type}/{vmid}/snapshot"
        )
        snap_resp = target_mgr._api_get(snap_url)
        if snap_resp.status_code != 200:
            return

        xcrepl_snaps = [
            s for s in snap_resp.json().get('data', [])
            if s.get('name', '').startswith('xcrepl-') and s.get('name') != 'current'
        ]
        # sort by name (contains timestamp) so oldest first
        xcrepl_snaps.sort(key=lambda s: s.get('name', ''))

        while len(xcrepl_snaps) > retention:
            oldest = xcrepl_snaps.pop(0)
            try:
                del_url = (
                    f"https://{target_mgr.host}:{target_mgr.api_port}/api2/json/nodes/{target_node}"
                    f"/{vm_type}/{vmid}/snapshot/{oldest['name']}"
                )
                target_mgr._api_delete(del_url)
                logging.info(f"[XCREPL] Retention: deleted old snapshot {oldest['name']} on target")
            except Exception as e:
                logging.warning(f"[XCREPL] Retention cleanup failed for {oldest['name']}: {e}")
    except Exception as e:
        logging.debug(f"[XCREPL] Retention check skipped: {e}")


@bp.route('/api/cross-cluster-replications', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cross_cluster_replications():
    """List cross-cluster replication jobs, optionally filtered by vmid."""
    db = get_db()
    vmid = request.args.get('vmid', type=int)

    if vmid:
        rows = db.query('SELECT * FROM cross_cluster_replications WHERE vmid = ?', (vmid,))
    else:
        rows = db.query('SELECT * FROM cross_cluster_replications')

    # MK Jun 2026 (sec-review) — don't expose other tenants' job rows (ids, clusters,
    # target VMIDs). Filter to clusters the caller can actually reach; admins/untenanted
    # users get None (= everything), unchanged.
    from pegaprox.utils.rbac import get_user_clusters
    # MK Jan 2027 - the caller with its username and a token's role: the pool grants and VM
    # ACLs asked about below are stored under the name, and on the bare stored record a
    # caller held to a few guests was shown every job of the cluster
    user = _request_caller() or {}
    allowed = get_user_clusters(user)
    out = []
    for r in rows:
        d = dict(r)
        if allowed is None or d.get('source_cluster') in allowed or d.get('target_cluster') in allowed:
            out.append(d)
    # sec (audit): rows are per-VM, so cluster reach alone showed a scoped caller every
    # co-tenant's replication job. Each row names its own source cluster, so the confinement
    # question is asked per row rather than once for the request.
    out = [d for d in out
           if not caller_is_scoped(user, d.get('source_cluster') or '')
           or _xcrepl_row_visible(user, d)]
    return jsonify(_xcrepl_errors_as_seen(user, out))


def _xcrepl_row_visible(user, row):
    """A cross-cluster replication row names a guest; a confined caller only sees their own."""
    try:
        return user_can_access_vm(user, row.get('source_cluster') or '', int(row.get('vmid')), 'vm.view')
    except (TypeError, ValueError):
        return False


def _xcrepl_errors_as_seen(user, rows):
    """The rows with a tunnel refusal in last_error worded without nodes, unless the caller
    reaches both clusters of the job and is confined on neither.

    NS Jan 2027 - the refusal names the node the copy lands on and the version installed
    there. A row is listed to who reaches one of its clusters, and since #1218 an account
    confined on a cluster is shown only the nodes its guests run on. Asked once per cluster."""
    from pegaprox.api.helpers import user_reaches_cluster
    sees = {}

    def _sees(cid):
        if cid not in sees:
            sees[cid] = user_reaches_cluster(user, cid) and not caller_is_scoped(user, cid)
        return sees[cid]
    out = []
    for row in rows:
        if row.get('last_error') and not all(_sees(c) for c in (row.get('source_cluster'),
                                                                row.get('target_cluster')) if c):
            row = dict(row)
            row['last_error'] = migration_tunnel.unnamed(row['last_error'])
        out.append(row)
    return out


# MK Oct 2026 - a remote migration creates the replica on the target with an API token, and
# pve-container lets only root@pam set most feature flags (check_ct_modify_config_perm), so a
# container with mknod, keyctl, fuse, mount=nfs and the like never arrives (#457). Said when
# the job is made, and in plain words when a run fails for it.
XCREPL_ROOT_ONLY_FEATURES = 'LXC_ROOT_ONLY_FEATURES'
# the tunnel passes the target's refusal on, the source task logs it before 'migration aborted'
_ROOT_ONLY_FEATURES_RE = re.compile(r'changing feature flags\b.{0,60}?only allowed for root@pam')


def _xcrepl_feature_warning(mgr, vmid, node=''):
    """The warning for a cross-cluster job of a container that carries feature flags only
    root@pam may set, None when it has none or its config cannot be read. A job is made
    once, so this read happens there and in the dialog's preflight, never per run."""
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None
    try:
        for row in (mgr.get_vm_resources(max_age=30) or []):
            if str(row.get('vmid')) == str(vmid) and row.get('type') == 'lxc':
                node = row.get('node') or node
                break
    except Exception:
        pass
    if not _PVE_NODE_RE.fullmatch(str(node or '')):
        return None
    try:
        rows, _resp = _lxc_pending(mgr, node, int(vmid))
    except Exception as e:
        logging.debug(f"[XCREPL] features of CT {vmid} unreadable: {e}")
        return None
    if rows is None:
        return None
    current, effective, unprivileged, _digest = _lxc_feature_state(rows)
    # what a clone made now copies, and what the container has after its next start
    flags = list(dict.fromkeys(_lxc_root_only_features(current, unprivileged)
                               + _lxc_root_only_features(effective, unprivileged)))
    if not flags:
        return None
    # the shape of a migration preflight reason (core/preflight.py), args as the text spells them
    args = {'vmid': int(vmid), 'flags': ', '.join(flags)}
    return {'level': 'warning', 'code': XCREPL_ROOT_ONLY_FEATURES, 'args': args,
            'text': (f"CT {args['vmid']} has feature flags ({args['flags']}) that Proxmox only lets "
                     f"root@pam set. The replica is created on the target with an API token, so "
                     f"Proxmox refuses to create it and the runs of this job fail while the "
                     f"container has them.")}


def _task_log_tail(mgr, node, upid, lines=60):
    """The last lines of a PVE task log: one read for its length, one for the end."""
    if not _PVE_NODE_RE.fullmatch(str(node or '')) or not re.fullmatch(r'UPID:[^/?#%\s]{1,400}', str(upid or '')):
        return []
    url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/tasks/{upid}/log"
    head = mgr._api_get(url, params={'start': 0, 'limit': 1})
    if head.status_code != 200:
        return []
    total = int(head.json().get('total') or 0)
    resp = mgr._api_get(url, params={'start': max(0, total - lines), 'limit': lines})
    if resp.status_code != 200:
        return []
    return [str(e.get('t') or '') for e in resp.json().get('data') or [] if isinstance(e, dict)]


def _root_only_features_refusal(mgr, node, upid, vmid, cfg):
    """The plain error of a run whose replica Proxmox refused for its feature flags, from the
    end of the failed migration's log (its status just says 'migration aborted'). None when
    the log says something else or cannot be read."""
    try:
        said = next((m.group(0) for line in reversed(_task_log_tail(mgr, node, upid))
                     for m in [_ROOT_ONLY_FEATURES_RE.search(line)] if m), None)
    except Exception as e:
        logging.debug(f"[XCREPL] log of {upid} unreadable: {e}")
        return None
    if not said:
        return None
    cfg = cfg if isinstance(cfg, dict) else {}
    flags = _lxc_root_only_features(cfg.get('features'), _feature_on(cfg.get('unprivileged')))
    which = f" ({', '.join(flags)})" if flags else ''
    return (f"Proxmox refused to create the replica of CT {vmid} on the target: its feature "
            f"flags{which} can only be set by root@pam, and the replica is created there with an "
            f"API token. This job cannot replicate the container while it has them "
            f"(Proxmox: {said}).")


_XCREPL_NOT_ON_INCUS = 'Cross-cluster replication with an Incus cluster is not in this release'


@bp.route('/api/cross-cluster-replications/preflight', methods=['POST'])
@require_auth(perms=['cluster.config'])
def preflight_cross_cluster_replication():
    """What creating a cross-cluster replication job would warn about: {source_cluster, vmid, vm_type, target_cluster, source_node}, the last two optional. Only a container is read (its feature flags), a VM is not."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'JSON object expected'}), 400
    source_cluster = data.get('source_cluster')
    target_cluster = data.get('target_cluster') or ''
    if not source_cluster or not data.get('vmid'):
        return jsonify({'error': 'source_cluster and vmid are required'}), 400
    if not isinstance(source_cluster, str) or not isinstance(target_cluster, str):
        return jsonify({'error': 'source_cluster and target_cluster must be cluster ids'}), 400
    if source_cluster not in cluster_managers:
        return jsonify({'error': 'Source cluster not found'}), 404
    if target_cluster and target_cluster not in cluster_managers:
        return jsonify({'error': 'Target cluster not found'}), 404
    # the gates of the create route for what this reads: the clusters and the source guest
    for _cid in filter(None, (source_cluster, target_cluster)):
        ok, err = check_cluster_access(_cid)
        if not ok:
            return err
    _xu = build_authz_user(request.session.get('user', ''), request.session)
    try:
        vmid = int(data.get('vmid'))
        if not user_can_access_vm(_xu, source_cluster, vmid, 'vm.migrate'):
            return jsonify({'error': 'Access denied to the source VM'}), 403
    except (TypeError, ValueError):
        return jsonify({'error': 'vmid must be a number'}), 400
    if target_cluster and caller_is_scoped(_xu, target_cluster):
        return jsonify({'error': 'Access denied to the target cluster'}), 403
    refused = incus_side_refusal((source_cluster, target_cluster), _XCREPL_NOT_ON_INCUS)
    if refused:
        return refused
    warnings = []
    # a job inside one cluster clones and migrates there, no feature flag is set anew
    if data.get('vm_type') == 'lxc' and target_cluster != source_cluster:
        warn = _xcrepl_feature_warning(cluster_managers[source_cluster], vmid, str(data.get('source_node') or ''))
        if warn:
            warnings.append(warn)
    return jsonify({'warnings': warnings})


@bp.route('/api/cross-cluster-replications', methods=['POST'])
@require_auth(perms=['cluster.config'])
def create_cross_cluster_replication():
    """Create a new cross-cluster replication job."""
    data = request.json or {}
    if not isinstance(data, dict):
        return jsonify({'error': 'JSON object expected'}), 400

    source_cluster = data.get('source_cluster')
    target_cluster = data.get('target_cluster')
    vmid = data.get('vmid')

    if not source_cluster or not target_cluster or not vmid:
        return jsonify({'error': 'source_cluster, target_cluster and vmid are required'}), 400
    # a list or an object is no key of cluster_managers, and asking made a 500 of it
    if not isinstance(source_cluster, str) or not isinstance(target_cluster, str):
        return jsonify({'error': 'source_cluster and target_cluster must be cluster ids'}), 400

    if source_cluster not in cluster_managers:
        return jsonify({'error': 'Source cluster not found'}), 404
    if target_cluster not in cluster_managers:
        return jsonify({'error': 'Target cluster not found'}), 404
    # MK Nov 2026 - the job keeps the guest type, the target node and storage, and every run
    # puts them into API paths and the replica's disk lines; a source node sent along is held
    # to the same. Names only, on the cluster each one belongs to
    if data.get('vm_type', 'qemu') not in ('qemu', 'lxc'):
        return jsonify({'error': 'vm_type is qemu or lxc'}), 400
    from pegaprox.utils.sanitization import validate_hostname, validate_storage_name
    for _cid, _key, _ok, _what in ((source_cluster, 'source_node', validate_hostname, 'node'),
                                   (target_cluster, 'target_node', validate_hostname, 'node'),
                                   (target_cluster, 'target_storage', validate_storage_name, 'storage')):
        _v = data.get(_key)
        if _v in (None, '') or getattr(cluster_managers[_cid], 'cluster_type', 'proxmox') in ('xcpng', 'esxi'):
            continue
        if not (isinstance(_v, str) and _ok(_v)):
            return jsonify({'error': f'Invalid {_what} name'}), 400

    # MK Jun 2026 (sec-review) — cluster.config is a GLOBAL perm; the tenant/ACL
    # boundary in this codebase is check_cluster_access. The cross-cluster MIGRATION
    # endpoint gates both sides, so replication (which can overwrite/destroy a VM on
    # the target) must too — else a tenant-scoped operator could drive a job into a
    # cluster they don't own.
    for _cid in (source_cluster, target_cluster):
        ok, err = check_cluster_access(_cid)
        if not ok:
            return err

    # sec (audit): both clusters were gated for REACH, the vmid for nothing — so a scoped
    # cluster.config holder could author a job that has the worker snapshot and clone a
    # co-tenant's VM into a cluster they control. The XHM twin (api/xhm.py) gates the source
    # guest and confines the target; do the same here, since this moves guest data off-cluster.
    _xu = build_authz_user(request.session.get('user', ''), request.session)
    try:
        if not user_can_access_vm(_xu, source_cluster, int(vmid), 'vm.migrate'):
            return jsonify({'error': 'Access denied to the source VM'}), 403
    except (TypeError, ValueError):
        return jsonify({'error': 'vmid must be a number'}), 400
    if caller_is_scoped(_xu, target_cluster):
        return jsonify({'error': 'Access denied to the target cluster'}), 403
    # MK Dec 2026 - the job snapshots and remote-migrates over the Proxmox VE API (#542)
    refused = incus_side_refusal((source_cluster, target_cluster), _XCREPL_NOT_ON_INCUS)
    if refused:
        return refused

    # NS: Mar 2026 - same-cluster snapshot replication for non-ZFS (Issue #103)
    # target_node required when source == target cluster
    target_node = data.get('target_node', '')
    if source_cluster == target_cluster and not target_node:
        return jsonify({'error': 'target_node is required for same-cluster replication'}), 400
    # the scheduler reads it as text: a null stored here ended its tick for every job after this one
    schedule = data.get('schedule', '0 */6 * * *')
    if not isinstance(schedule, str):
        return jsonify({'error': 'schedule must be a string, e.g. "0 */6 * * *"'}), 400

    job_id = str(uuid.uuid4())[:8]
    now = datetime.now().isoformat()
    db = get_db()

    # MatthieuTr #532 — per-NIC bridge mapping. PVE's target-bridge takes a
    # "src:tgt,src:tgt" list, so a multi-NIC VM keeps each card on its own
    # destination bridge (same encoding the cross-cluster migration endpoint uses).
    # Validate every iface name (defence-in-depth) so nothing smuggles extra map
    # entries / commas into the PVE target-bridge param.
    def _ok_iface(n):
        return isinstance(n, str) and 1 <= len(n) <= 32 and n[0].isalpha() and all(c.isalnum() or c in '_.-' for c in n)
    bridge_map = data.get('target_bridge_map')
    if isinstance(bridge_map, dict) and bridge_map:
        if len(bridge_map) > 64:
            return jsonify({'error': 'target_bridge_map has too many entries'}), 400
        if not all(_ok_iface(s) and _ok_iface(t) for s, t in bridge_map.items()):
            return jsonify({'error': 'target_bridge_map contains an invalid bridge name'}), 400
        target_bridge = ','.join(f"{s}:{t}" for s, t in bridge_map.items())
    else:
        target_bridge = data.get('target_bridge', 'vmbr0') or 'vmbr0'
        if not _ok_iface(target_bridge):
            return jsonify({'error': 'invalid target_bridge'}), 400

    # helppp #552 — optional fixed replica VMID (NULL = let PVE pick at run time).
    # Parse defensively: garbage must 400, not crash the route with a 500.
    tv = data.get('target_vmid')
    if tv in (None, '', 0, '0'):
        target_vmid = None
    else:
        try:
            target_vmid = int(tv)
        except (TypeError, ValueError):
            return jsonify({'error': 'target_vmid must be an integer'}), 400
        if not (100 <= target_vmid <= 999999999):
            return jsonify({'error': 'target_vmid out of range (100–999999999)'}), 400
    # NS Oct 2026 - the replica takes a VMID on the target as the migration twin does: the one
    # set here, else the source's (a local job takes the next free one), and for a non-admin
    # inside the tenant's range (#1056)
    from pegaprox.utils.rbac import acts_as_admin
    if not acts_as_admin(_xu):
        from pegaprox.utils.rbac import check_tenant_vmid, quota_tenant
        _land = target_vmid or (None if source_cluster == target_cluster else vmid)
        if _land is None:
            # MK Dec 2026 - a job inside one cluster takes Proxmox VE's next ID at each run,
            # wherever the tenant's range is. An ID picked for the job now would hold nothing
            # (a second job or a create takes it too, and the job then fails at every run), so
            # a tenant with a range names the target ID itself
            from pegaprox.utils.rbac import tenant_vmid_range, TenantRangeUnknown
            try:
                _start, _end = tenant_vmid_range(quota_tenant(_xu))
            except TenantRangeUnknown:
                return jsonify({'error': 'Cannot verify the tenant VMID range right now - check the server logs',
                                'code': 'TENANT_VMID_RANGE', 'field': 'target_vmid'}), 403
            if _start:
                return jsonify({'error': f'Give the job a target VM ID in your range {_start}-{_end}',
                                'code': 'TENANT_VMID_RANGE', 'field': 'target_vmid',
                                'range': [_start, _end]}), 400
        _rok, _rmsg = check_tenant_vmid(quota_tenant(_xu), _land)
        if not _rok:
            return jsonify({'error': _rmsg}), 403
        # MK Dec 2026 - a local job with a target ID deletes the guest it finds there at each
        # run once the name or the job's tag says it is the replica, and a tag is something
        # vm.config may write. So the one who pins the ID may delete a guest on it
        if source_cluster == target_cluster and target_vmid and not user_can_access_vm(
                _xu, target_cluster, target_vmid, 'vm.delete', data.get('vm_type', 'qemu')):
            return jsonify({'error': f'The job replaces the guest on VM ID {target_vmid} at each run, '
                                     f'and you may not delete a guest there',
                            'code': 'REPLICA_TARGET_DELETE', 'field': 'target_vmid'}), 403
    # the replica is a guest of its own on the target, for the tenant quota as well (MK Oct 2026).
    # The job makes it at its first run, maybe days from now: the hold stays until that run
    # went through or the job is deleted (_update_repl_status, delete_cross_cluster_replication).
    # NS Jan 2027 - and names no VMID: a guest on the replica's number now, or one taking it
    # before that run and going again, dropped a hold that named it, and the replica came uncounted
    from pegaprox.utils.rbac import landing_adds, quota_tenant
    _qerr, _qwarn = tenant_quota_gate(
        _xu, f'replication of {vmid} to {target_cluster}',
        # MK Jan 2027 - measured where the cluster lists the guest, the node a run finds it on:
        # a source_node of the request the guest is not on counted its boot disk alone
        lambda: landing_adds(quota_tenant(_xu), target_cluster,
                             guest_size(cluster_managers[source_cluster], '',
                                        data.get('vm_type', 'qemu'), int(vmid))),
        cluster=cluster_managers[target_cluster].config.name,
        hold={'cluster_id': target_cluster, 'key': ('xcrepl', job_id), 'ttl': _REPLICA_HOLD_TTL})
    if _qerr:
        return _qerr
    delete_target = 1 if data.get('delete_target') else 0
    # #174 aderumier — opt-in incremental mode. Validated here; the engine still
    # falls back to 'full' at run time if the VM's disks aren't rbd/zfspool on
    # both sides, so this is a preference, not a guarantee.
    mode = str(data.get('mode', 'full')).lower()
    if mode not in ('full', 'incremental'):
        mode = 'full'

    db.execute('''
        INSERT INTO cross_cluster_replications
        (id, source_cluster, target_cluster, vmid, vm_type, schedule, retention,
         target_storage, target_bridge, target_node, target_vmid, delete_target,
         mode, enabled, created_by, created_token, created_role, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
    ''', (
        job_id,
        source_cluster,
        target_cluster,
        int(vmid),
        data.get('vm_type', 'qemu'),
        schedule,
        int(data.get('retention', 3)),
        data.get('target_storage', ''),
        target_bridge,
        target_node,
        target_vmid,
        delete_target,
        mode,
        getattr(request, 'session', {}).get('user', 'system'),
        # for an API token the name above is its owner: the token's id and role go beside
        # it, a scheduled run answers to the token (xcrepl_creator_refusal)
        *_xcrepl_token(getattr(request, 'session', {})),
        now, now,
    ))

    # MK Oct 2026 - a warning, not a refusal: the flags may be gone before the first run (#457)
    _fwarn = None
    if data.get('vm_type') == 'lxc' and source_cluster != target_cluster:
        _fwarn = _xcrepl_feature_warning(cluster_managers[source_cluster], int(vmid),
                                         str(data.get('source_node') or ''))

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'replication.created',
              f"Cross-cluster replication {job_id}: VM {vmid} from {source_cluster} to {target_cluster} "
              f"(target VMID {target_vmid or 'auto'}{', delete-target ON' if delete_target else ''})"
              + (f" - feature flags {_fwarn['args']['flags']} need root@pam on the target" if _fwarn else ''))

    return jsonify({'success': True, 'id': job_id, **({'quota_warning': _qwarn} if _qwarn else {}),
                    **({'warnings': [_fwarn]} if _fwarn else {})})


def _xcrepl_token(session):
    """(id, role) of the API token `session` stands for, (None, '') for someone signed in.
    A token relayed from another site has its role here and no id."""
    if not session.get('api_token'):
        return None, ''
    return session.get('token_id'), str(session.get('role') or '')


def xcrepl_creator_refusal(job):
    """Why the scheduler may not start `job` for its creator now, '' when it may.

    MK Jan 2027 - a run copies a guest to another cluster with the clusters' own
    credentials, long after the request that saved the job: the gates of
    create_cross_cluster_replication are asked again before each scheduled run, as a
    scheduled action asks (schedules._creator, #1093). A job saved with an API token is
    that token's, gone with it and held to its role. A row that names no creator, or the
    system, runs as before; a run started by hand is its caller's (run_cross_cluster_replication)."""
    from pegaprox.api.schedules import _creator
    from pegaprox.utils.rbac import has_permission
    name = job.get('created_by') or ''
    if not name or name == 'system':
        return ''
    try:
        creator = _creator(job)
        if not creator:
            if job.get('created_token') is not None:
                return (f"Not run: the API token of {name!r} it was made with is revoked or expired, "
                        "or its owner no longer exists or is disabled")
            return f"Not run: its creator {name!r} no longer exists or is disabled"
        if not has_permission(creator, 'cluster.config'):
            return f"Not run: its creator {name!r} no longer holds cluster.config"
        if not user_can_access_vm(creator, job.get('source_cluster') or '', int(job.get('vmid')), 'vm.migrate'):
            return f"Not run: its creator {name!r} may no longer migrate the source guest"
        if caller_is_scoped(creator, job.get('target_cluster') or ''):
            return f"Not run: its creator {name!r} may no longer replicate to the target cluster"
    except Exception as e:
        # an answer that could not be had is a no, for this job alone; the reason is shown on
        # the job, so it names the kind of error and not its text
        return f"Not run: its creator {name!r} could not be checked ({type(e).__name__})"
    return ''


def _job_epoch(value):
    """An ISO time of a job row as an epoch, 0.0 when it is none."""
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except (TypeError, ValueError):
        return 0.0


def xcrepl_source_refusal(job):
    """(why, for good) when `job` may not run now, ('', False) when it may. For good: the
    VMID it copies lost its guest after the job was made for that guest (db.vmid_vacated_at),
    so the guest on it now is another one, whoever owns it, and the job is switched off. A
    number whose state cannot be read refuses this run only. MK Jan 2027 - the job found
    its guest by the number alone. A failback that brings the guest home takes it as the
    job's own again (source_since)."""
    try:
        vacated = get_db().vmid_vacated_at(job.get('source_cluster') or '', int(job.get('vmid')))
    except Exception as e:
        return (f"Not run: whether VM {job.get('vmid')} is still the job's guest could not be read "
                f"({type(e).__name__})"), False
    if not vacated:
        return '', False
    since = max(_job_epoch(job.get('created_at')), float(job.get('source_since') or 0))
    if vacated < since:
        return '', False
    return (f"VM {job.get('vmid')} left {job.get('source_cluster')} after this job was made for it: the guest "
            f"on that VM ID now is another one, the job is switched off"), True


def _delete_replica_target(job):
    """#552 - tear down the replica VM for a job. Only removes a VM we can prove
    is this job's replica (xcrepl: job-tag; local: repl-<src>- name prefix), so a
    mis-set target VMID never nukes a bystander. Returns (ok, detail)."""
    src_vmid = int(job['vmid'])
    tgt_vmid = int(job.get('target_vmid') or 0) or src_vmid
    vm_type = job.get('vm_type', 'qemu') or 'qemu'
    job_id = job['id']
    is_local = job.get('source_cluster') == job.get('target_cluster')
    mgr = cluster_managers.get(job.get('target_cluster'))
    if not mgr:
        return (False, 'target cluster not found')
    if not mgr.is_connected:
        return (False, 'target cluster not connected')
    try:
        # authoritative node lookup — cluster/resources lags after a migrate (#552)
        node, found = _resolve_vm_node(mgr, tgt_vmid, vm_type)
        if not found:
            return (True, 'replica not present')
        # ownership check — never delete a VM that isn't provably ours.
        # local: EXACT replica name repl-<src>-<target_node> (not a loose prefix);
        # xcrepl: the job-specific replica tag.
        if is_local and job.get('target_vmid'):
            # a pinned job's own replica: the guest on the ID it cloned to, named or tagged so
            try:
                made = int(job.get('replica_vmid') or 0)
            except (TypeError, ValueError):
                made = 0
            vname = found.get('name', '') or ''
            owned = made == tgt_vmid and (vname == f"repl-{src_vmid}-{job.get('target_node', '')}"
                                          or _is_replica_of_job(mgr, node, tgt_vmid, vm_type, job_id))
        elif is_local:
            vname = found.get('name', '') or ''
            owned = (vname == f"repl-{src_vmid}-{job.get('target_node', '')}")
        else:
            owned = _is_replica_of_job(mgr, node, tgt_vmid, vm_type, job_id)
        if not owned:
            return (False, f'VMID {tgt_vmid} is not tagged/named as this job\'s replica — left untouched')

        if found.get('status') == 'running':
            # MK Dec 2026 (#806) - a replica is kept stopped. One that runs is a guest in use
            # (the authoritative copy of a failed-over guest whose mark is lost, or a replica
            # somebody started): it is neither stopped nor removed with the job
            return (False, _running_replica_error(tgt_vmid, node))
        dr = mgr._api_delete(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{tgt_vmid}",
                             params={'purge': 1, 'destroy-unreferenced-disks': 1})
        if dr.status_code != 200:
            return (False, f'delete failed: {dr.text[:160]}')
        dt = dr.json().get('data')
        if dt:
            # bounded wait — this teardown runs inline in the request greenlet, so
            # don't let one delete pin a worker for 10 min (sec-review). A replica
            # qmdestroy is quick; if it ever exceeds this, PVE still finishes it and
            # a retry sees 'replica not present'.
            ok, detail = _wait_for_task(mgr, dt, timeout=180)
            if not ok:
                return (False, f'delete task failed: {detail}')
        return (True, f'VM {tgt_vmid} removed')
    except Exception as e:
        return (False, str(e))


def _wants_delete_target(job):
    """Resolve whether the replica VM should be torn down on job delete.
    Per-request override (query ?delete_target=1 or JSON body) wins; otherwise
    fall back to the flag stored on the job."""
    raw = request.args.get('delete_target')
    if raw is None:
        # #563 — silent parse: a DELETE with an empty body but a JSON content-type
        # (what the fetch wrapper sends) used to make request.json throw a 400.
        body = request.get_json(silent=True) or {}
        if isinstance(body, dict) and 'delete_target' in body:
            raw = body.get('delete_target')
    if raw is None:
        raw = job.get('delete_target')
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in ('1', 'true', 'yes', 'on')


@bp.route('/api/cross-cluster-replications/<job_id>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def delete_cross_cluster_replication(job_id):
    """Delete a cross-cluster replication job (optionally its replica VM too)."""
    db = get_db()
    existing = db.query_one('SELECT * FROM cross_cluster_replications WHERE id = ?', (job_id,))
    if not existing:
        return jsonify({'error': 'Replication job not found'}), 404
    job = dict(existing)

    # MK Jun 2026 (sec-review) — per-cluster access gate (same boundary as create/run).
    # Without it, a tenant-scoped cluster.config holder could destroy another tenant's
    # replica VM via delete_target, or tamper with their job config.
    for _cid in (job.get('source_cluster'), job.get('target_cluster')):
        # #563 — a cluster that no longer exists can't be tenant-owned anymore and its
        # replica is gone with it, so its absence must not block cleanup of the orphaned
        # job. Still gate clusters that DO exist (the BOLA boundary the comment below means).
        if _cid and _cid in cluster_managers:
            ok, err = check_cluster_access(_cid)
            if not ok:
                return err

    # sec (audit): cluster reach alone — the create and list siblings gate the guest itself, so
    # a scoped caller could still delete or force-run a co-tenant's job (and with delete_target,
    # tear down the replica). Under the same #563 carve-out as the loop above: once the source
    # cluster is gone there are no ACLs or pool grants left to answer the question with, and the
    # guest went with it — gating there would only make the orphaned job undeletable again.
    _src = job.get('source_cluster') or ''
    _xu = build_authz_user(request.session.get('user', ''), request.session)
    if _src in cluster_managers:
        try:
            if not user_can_access_vm(_xu, _src, int(job.get('vmid')), 'vm.migrate'):
                return jsonify({'error': 'Access denied to this replication job'}), 403
        except (TypeError, ValueError):
            return jsonify({'error': 'Replication job has no valid guest'}), 403

    want_teardown = _wants_delete_target(job)
    # NS Oct 2026 - removing the replica is a delete on the target cluster, which a caller
    # confined there could not have created the job on either (#1068)
    _tgt_cid = job.get('target_cluster') or ''
    if want_teardown and _tgt_cid in cluster_managers and caller_is_scoped(_xu, _tgt_cid):
        return jsonify({'error': 'Access denied to the target cluster: delete the job with '
                                 'delete_target=0 to keep the replica'}), 403

    # Don't race an in-flight run: tearing the replica down mid-run just lets the run
    # re-create it (we hit exactly this during testing). Same _claim_job set the run
    # + scheduler use.
    if want_teardown:
        from pegaprox.background.cross_cluster_replication import is_job_inflight
        if is_job_inflight(job_id):
            return jsonify({'error': 'Replication job is running',
                            'detail': 'Wait for the current run to finish before deleting with target teardown.'}), 409

    # MK Dec 2026 (#806) - the replica of a job a recovery plan holds is the guest running on
    # the target now: removing it with the job would destroy the authoritative copy
    if want_teardown:
        from pegaprox.background.site_recovery import replication_held_by
        _held = replication_held_by(job, db)
        if _held:
            return jsonify({'error': f"This guest is failed over by recovery plan '{_held}': its replica on "
                                     f"the target is the running guest. Delete the job without removing "
                                     f"the target, or fail the guest back first.",
                            'code': 'SR_FAILED_OVER'}), 409

    target_detail = ''
    target_deleted = False
    if want_teardown:
        _tgt = job.get('target_cluster')
        if _tgt and _tgt not in cluster_managers:
            # #563 — target cluster was removed; the replica died with it, there's
            # nothing left to tear down. Drop the job rather than wedging on a teardown
            # that can never succeed.
            logging.info(f"[XCREPL] Job {job_id}: target cluster {_tgt} gone, dropping job without teardown")
            target_detail = ' (target cluster removed — replica gone with it)'
        else:
            ok, detail = _delete_replica_target(job)
            if not ok:
                # teardown genuinely failed — keep the job row so the operator keeps the
                # handle and can retry (or delete without teardown to just drop the job).
                logging.warning(f"[XCREPL] Job {job_id}: replica teardown failed, keeping job: {detail}")
                return jsonify({'error': 'Replica teardown failed — replication job kept',
                                'detail': detail}), 409
            target_deleted = True
            target_detail = f' (replica: {detail})'

    db.execute('DELETE FROM cross_cluster_replications WHERE id = ?', (job_id,))
    # a job that never ran leaves no replica to hold the tenant quota for
    from pegaprox.utils.rbac import quota_release_key
    quota_release_key(('xcrepl', job_id))

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'replication.deleted', f"Cross-cluster replication {job_id} deleted{target_detail}")

    return jsonify({'success': True, 'target_deleted': target_deleted, 'target_detail': target_detail.strip()})


@bp.route('/api/cross-cluster-replications/<job_id>/run', methods=['POST'])
@require_auth(perms=['cluster.config'])
def run_cross_cluster_replication(job_id):
    """Trigger a cross-cluster replication job immediately (async)."""
    db = get_db()
    job = db.query_one('SELECT * FROM cross_cluster_replications WHERE id = ?', (job_id,))
    if not job:
        return jsonify({'error': 'Replication job not found'}), 404

    # MK Jun 2026 (sec-review) — gate per-cluster access before kicking off a run that
    # migrates into / overwrites the replica on these clusters (same boundary as create).
    _job = dict(job)
    for _cid in (_job.get('source_cluster'), _job.get('target_cluster')):
        if _cid:
            ok, err = check_cluster_access(_cid)
            if not ok:
                return err

    # sec (audit): same gap as the delete twin — cluster reach only, while create and list
    # gate the guest. Forcing a run snapshots and clones that guest.
    _xu = build_authz_user(request.session.get('user', ''), request.session)
    try:
        if not user_can_access_vm(_xu, _job.get('source_cluster') or '',
                                  int(_job.get('vmid')), 'vm.migrate'):
            return jsonify({'error': 'Access denied to this replication job'}), 403
    except (TypeError, ValueError):
        return jsonify({'error': 'Replication job has no valid guest'}), 403
    # NS Oct 2026 - a run writes the replica on the target, as create would have (#1068)
    if caller_is_scoped(_xu, _job.get('target_cluster') or ''):
        return jsonify({'error': 'Access denied to the target cluster'}), 403
    refused = incus_side_refusal((_job.get('source_cluster'), _job.get('target_cluster')), _XCREPL_NOT_ON_INCUS)
    if refused:
        return refused
    # MK Oct 2026 - its guest is failed over: the replica is the running guest now
    from pegaprox.background.site_recovery import replication_held_by
    if replication_held_by(_job, db):
        return jsonify({'error': 'This guest is failed over by a site recovery plan. Its replica on the '
                                 'target is the running guest now: fail it back before replicating it again.',
                        'code': 'SR_FAILED_OVER'}), 409
    # MK Jan 2027 - the VMID holds another guest than the one the job was made for
    _gone, _ = xcrepl_source_refusal(_job)
    if _gone:
        return jsonify({'error': _gone, 'code': 'XCREPL_SOURCE_CHANGED'}), 409

    # MK May 2026 (#455) — block duplicate triggers while a previous run is still
    # in-flight. The scheduler uses the same _claim_job() guard.
    from pegaprox.background.cross_cluster_replication import _claim_job, _release_job, _tracked_run
    if not _claim_job(job_id):
        return jsonify({
            'error': 'Replication job is already running',
            'detail': 'Wait for the current run to finish, then retry.'
        }), 409

    # kick off in background so the API responds right away
    # NS: detect same-cluster -> use local replication
    job_dict = dict(job)
    # whoever starts a run by hand answers for it, to the tenant quota as well
    job_dict['run_by'] = _xu
    is_local = job_dict.get('source_cluster') == job_dict.get('target_cluster')
    handler = _execute_local_replication if is_local else _execute_replication
    try:
        # a user job: in an automatic group each step asks for the lease (#625)
        threading.Thread(target=ha.as_job(_tracked_run, f"replication job {job_dict.get('id')}"),
                         args=(handler, job_dict), daemon=True).start()
    except Exception as e:
        _release_job(job_id)
        return jsonify({'error': f'Failed to start replication: {e}'}), 500

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'replication.triggered', f"{'Local' if is_local else 'Cross-cluster'} replication {job_id} manually triggered")

    return jsonify({'success': True, 'message': 'Replication started'})


# NS: Mar 2026 - get snapshot replication jobs filtered by cluster (#103)
@bp.route('/api/clusters/<cluster_id>/snapshot-replications', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_snapshot_replications_for_cluster(cluster_id):
    """Get snapshot-based replication jobs where this cluster is source or target."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err

    db = get_db()
    rows = db.query(
        'SELECT * FROM cross_cluster_replications WHERE source_cluster = ? OR target_cluster = ?',
        (cluster_id, cluster_id)
    )
    # sec (audit): cross-cluster replication rows carry a vmid — scope them per-VM
    rows = scope_vm_rows(cluster_id, [dict(r) for r in rows])
    return jsonify(_xcrepl_errors_as_seen(_request_caller() or {}, rows))


@bp.route('/api/hardware-options', methods=['GET'])
@require_auth(perms=['node.view'])
def get_hardware_options():
    """Get available hardware options (CPU types, SCSI controllers, etc.)

    NS: Extended Dec 2025 with machine types

    MK Nov 2026 - ?cluster_id= answers from that cluster: the CPU models (and machine types) are
    read live from one of its nodes, so they follow its PVE version and its custom models. The
    first registered cluster used to answer for every dialog, an XCP-ng pool with its two types
    or an ESXi host with none. Without the parameter: the first Proxmox VE cluster the caller
    may see.
    """
    return _hardware_options_of(request.args.get('cluster_id'))


@bp.route('/api/clusters/<cluster_id>/hardware-options', methods=['GET'])
@require_auth(perms=['node.view'])
def get_cluster_hardware_options(cluster_id):
    """The same for one cluster, on its own cluster path: a dialog for another site's cluster
    asks it there through the federation's relay (core/federation_relay.py), which carries
    cluster paths only. MK Nov 2026"""
    return _hardware_options_of(cluster_id)


def _hardware_options_of(cluster_id):
    manager = None
    if cluster_id:
        ok, err = check_cluster_access(cluster_id)
        if not ok:
            return err
        manager = cluster_managers.get(cluster_id)
        if manager is not None and not hasattr(manager, 'get_cpu_types'):
            manager = None
    else:
        for cid, m in list(cluster_managers.items()):
            if getattr(m, 'cluster_type', 'proxmox') == 'proxmox' and hasattr(m, 'get_cpu_types') \
                    and check_cluster_access(cid)[0]:
                manager = m
                break
    if manager is not None:
        return jsonify({
            'cpu_types': manager.get_cpu_types(),
            'scsi_controllers': manager.get_scsi_controllers(),
            'network_models': manager.get_network_models(),
            'disk_bus_types': manager.get_disk_bus_types(),
            'cache_modes': manager.get_cache_modes(),
            'machine_types': manager.get_machine_types()
        })
    else:
        # Return defaults if no cluster configured
        return jsonify({
            'cpu_types': ['host', 'kvm64', 'qemu64', 'x86-64-v2-AES'],
            'scsi_controllers': [{'value': 'virtio-scsi-pci', 'label': 'VirtIO SCSI'}],
            'network_models': [{'value': 'virtio', 'label': 'VirtIO'}],
            'disk_bus_types': [{'value': 'scsi', 'label': 'SCSI', 'max': 30}],
            'cache_modes': [{'value': '', 'label': 'Default'}],
            'machine_types': [
                {'value': '', 'label': 'Default'},
                {'value': 'q35', 'label': 'q35 (Latest)'},
                {'value': 'pc-q35-11.0+pve1', 'label': 'q35 11.0+pve1'},
                {'value': 'pc-q35-10.1', 'label': 'q35 10.1'},
                {'value': 'pc-q35-9.2+pve1', 'label': 'q35 9.2+pve1'},
                {'value': 'pc-q35-8.2', 'label': 'q35 8.2'},
                {'value': 'i440fx', 'label': 'i440fx (Latest)'},
                {'value': 'pc-i440fx-11.0+pve1', 'label': 'i440fx 11.0+pve1'},
                {'value': 'pc-i440fx-10.1', 'label': 'i440fx 10.1'},
                {'value': 'pc-i440fx-9.2+pve1', 'label': 'i440fx 9.2+pve1'},
                {'value': 'pc-i440fx-8.2', 'label': 'i440fx 8.2'},
            ]
        })


# NS 2026-06-05 (security audit H-1/H-2): the console WS proxies self-mint a PVE
# ticket for whatever vmid is in the URL, so checking the `vm.console` permission
# alone is a BOLA — a console-capable user could reach ANY VM on ANY cluster/
# tenant. Every console entry point must also confirm THIS user is authorised for
# THIS cluster AND VM. Works without request.session (the async/standalone
# handlers don't have one) by taking the resolved user dict directly. by_session: the
# socket came with ?session= rather than a ws token.
def _incus_project_reach(cluster_id, username, groups):
    """True when a grant on a project of the Incus cluster `cluster_id` reaches it, as the
    pool fallback of check_cluster_access (#555) lets that caller in. MK Dec 2026 - phase 3b:
    a tenant with no cluster of its own and a grant on a project carrying vm.console got its
    SPICE session refused here although every other route let it in. Not on any other
    cluster type; the per-VM gate decides the guest either way."""
    if getattr(cluster_managers.get(cluster_id), 'cluster_type', None) != 'incus' or not username:
        return False
    try:
        return any(p for p in (get_db().get_user_pool_permissions(cluster_id, username, groups or []) or {}).values())
    except Exception as e:
        logging.error(f"[CONSOLE] project grants of '{username}' unread for {cluster_id}: {e}")
        return False


def _console_authz(user, cluster_id, vmid, vm_type=None, by_session=False):
    """Return (ok, reason) — user must have cluster access AND per-VM console access."""
    from pegaprox.utils.rbac import get_user_clusters, load_vm_acls, user_can_access_vm, portal_only_holds
    # NS Oct 2026 - load_users() answers {} when it cannot read the store, and the callers
    # add the username: that bare dict read as a default-tenant viewer, every cluster and
    # vm.console. A record without a role is no account.
    if not user or not user.get('role'):
        return False, 'no user'
    # NS Aug 2026 (audit re-verify) — a disabled account keeps no console access, even via a
    # pre-minted ws_token (this path is reached without require_auth's account-state gate).
    from pegaprox.utils.auth import mirror_switched_off
    if not user.get('enabled', True) or mirror_switched_off(user):
        return False, 'account disabled'
    # MK Oct 2026 - a portal_only account opens a console with the ws token the portal's
    # vm/console route mints, which asks whether the hoster offers consoles at all. The
    # per-VM gate below keeps it to its own guests either way.
    if by_session and portal_only_holds(user):
        return False, 'portal account without a portal ws token'
    # NS Oct 2026 (#1116, #1028) - the role an API token acts under, and no tenant override
    # lowering the account where it lives
    from pegaprox.utils.rbac import acts_as_admin
    if acts_as_admin(user):
        return True, None
    username = user.get('username', '') or ''
    # cluster gate (mirrors helpers.check_cluster_access, but no request.session)
    allowed = get_user_clusters(user)
    if allowed is not None and cluster_id not in allowed:
        # MK Dec 2026 - the one membership test (acl_grants_user), which knows the rows naming
        # a directory group of the account as well; groups that cannot be read reach
        # nothing through a group (#635)
        from pegaprox.utils.rbac import acl_grants_user, acl_group_keys_for
        cluster_acls = load_vm_acls().get(cluster_id, {}) or {}
        try:
            gkeys = acl_group_keys_for(cluster_acls.values(), username, user.get('groups', []))
        except Exception as e:
            logging.error(f"[CONSOLE] directory groups of '{username}' unread for {cluster_id}: {e}")
            gkeys = frozenset()
        if not any(acl_grants_user(a, username, gkeys) for a in cluster_acls.values()) \
                and not _incus_project_reach(cluster_id, username, user.get('groups', [])):
            return False, 'no cluster access'
    # per-VM gate
    try:
        vmid_int = int(vmid)
    except (TypeError, ValueError):
        return False, 'bad vmid'
    if not user_can_access_vm(user, cluster_id, vmid_int, 'vm.console', vm_type):
        return False, 'no VM access'
    return True, None


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/vncwebsocket')
def vnc_websocket_route(cluster_id, node, vm_type, vmid):
    """The VNC path asked without an upgrade: 426 for a signed-in caller
    
    NS: Auth via query param since WebSocket can't send custom headers
    """
    # MK 2026-06-10: don't call check_cluster_access() here. This route has no
    # @require_auth (it authenticates via the ?token=/?session= query param below,
    # because a WebSocket can't send custom headers), so request.session isn't
    # populated yet and check_cluster_access() would blow up with
    # AttributeError: 'Request' object has no attribute 'session' on every GET.
    # The cluster gate is enforced by _console_authz() below - it does the same
    # get_user_clusters() + VM-ACL fallback against the resolved query-param user.
    # NS: Mar 2026 - prefer WS token, session as fallback
    from pegaprox.utils.realtime import validate_ws_token
    ws_token = request.args.get('token')
    session_id = request.args.get('session')

    if ws_token:
        auth = validate_ws_token(ws_token)
        if not auth:
            return jsonify({'error': 'Invalid token', 'code': 'INVALID_TOKEN'}), 401
    elif session_id:
        auth = validate_session(session_id)
        if not auth:
            return jsonify({'error': 'Invalid session', 'code': 'INVALID_SESSION'}), 401
    else:
        return jsonify({'error': 'Auth required', 'code': 'AUTH_REQUIRED'}), 401

    # MK 2026-06-10 (#537/RBAC): coarse "global vm.console perm OR admin" pre-check dropped -
    # the per-VM _console_authz gate below is authoritative and portal/custom-role aware.
    # NS Oct 2026 (#1101, #1116) - the account by its own row, refused when unreadable,
    # and held to the role of the API token that minted the ws token
    user = resolve_authz_user(auth)
    if not user:
        return jsonify({'error': 'Auth required', 'code': 'AUTH_REQUIRED'}), 401
    # H-1/H-2: cluster + per-VM gate (vm.console alone isn't enough)
    _ok, _why = _console_authz(user, cluster_id, vmid, vm_type, by_session=not ws_token)
    if not _ok:
        return jsonify({'error': 'Permission denied', 'code': 'INSUFFICIENT_PERMISSIONS'}), 403

    # A request that reaches this rule is no WebSocket upgrade: a real one goes to the
    # flask-sock route below (vnc_websocket_proxy), the upgrade with a stripped Connection
    # header included (utils/ws_lenient.py). The token above is spent, a retry needs a new
    # one, as before.
    return jsonify({'error': 'WebSocket connection required'}), 426


# answer of a console the instance has no room for (utils/realtime.py MAX_CONSOLES)
CONSOLES_FULL_ERROR = 'Too many consoles are open on this instance - try again in a moment'
# MK Nov 2026 - and of one its account has no room for (MAX_CONSOLES_PER_USER). A close code
# of its own: the console page opens a dropped console again by itself, and here that opens
# nothing until one of the account's consoles is closed
ACCOUNT_CONSOLES_ERROR = 'This account has too many consoles open - close one of them first'
ACCOUNT_CONSOLES_CLOSE = 4429


def _console_full(held):
    """(reason, close code) of a console hold_websocket did not take."""
    if held is None:
        return ACCOUNT_CONSOLES_ERROR, ACCOUNT_CONSOLES_CLOSE
    return CONSOLES_FULL_ERROR, 1013


def _vnc_refusal(ws, message, code=1008):
    """End a VNC socket with a reason. RFB runs on it, so a text frame would be garbage to
    noVNC: the reason rides on the close."""
    try:
        ws.close(reason=code, message=str(message)[:120])
    except Exception:
        pass


# MK Dec 2026 - a console asked about its account once, when it opened. A demotion, or a
# permission, ACL or tenant taken away, left an open shell, terminal or VNC console as it
# was, while the live streams ask again every 30 s (api/realtime.py). The consoles ask on
# the same clock now. In the relay and not where rights change: they change in many
# places, and a federation mirror's arrive from another site.
CONSOLE_REAUTHZ_INTERVAL = 30


def _console_bound(auth, by_session, session_id=None):
    """{'sid', 'token_id'}: the session or API token a console was opened under, for
    hold_websocket and _RecheckedConsole. A ?session= console has its session, one opened
    with a ws token what that token was minted under."""
    if by_session:
        return {'sid': session_id, 'token_id': None}
    return {'sid': (auth or {}).get('sid'), 'token_id': (auth or {}).get('token_id')}


def _console_credential(bound):
    """Whether the session or API token of `bound` still stands: True, False, or None when
    it cannot be told now. One bound to neither answers True. A console that another site's
    tunnel opened here carries that site's session (fed:<home>:<handle>), which only the
    home site can tell about; it ends the tunnel there (federation_relay.federation_console)."""
    sid = (bound or {}).get('sid')
    if isinstance(sid, str) and sid.startswith('fed:'):
        return True
    from pegaprox.api.realtime import _credential_alive
    return _credential_alive(bound or {})


class _RecheckedConsole:
    """The browser's socket of a console, which asks `decide(user) -> (ok, why)` again for
    the account behind `auth`, read from its own row, at most every
    CONSOLE_REAUTHZ_INTERVAL seconds. On a no, refuse(ws) tells the page and receive()
    raises: the relay ends as for a browser that went away, and what came with that read
    never reaches the node or guest. An account that cannot be read is a no the second
    time in a row, as for the streams.

    bound: the session or API token it was opened under (_console_bound), asked first. MK
    Jan 2027 - only the account was asked, so a console opened with a ws token of an API
    token went on relaying after the token was revoked or ran out, and one whose session
    ended while it opened (after its token was spent, before hold_websocket counted it,
    where end_session_channels finds nothing) relayed on. Gone by the time the relay
    starts: the first read hangs up."""

    def __init__(self, ws, auth, decide, refuse, bound=None):
        self._ws, self._auth, self._decide, self._refuse = ws, auth, decide, refuse
        self._bound = bound
        self._due = time.monotonic() + CONSOLE_REAUTHZ_INTERVAL
        self._misses = 0
        if bound is not None and _console_credential(bound) is False:
            self._due = 0.0

    def __getattr__(self, name):
        return getattr(self._ws, name)

    def receive(self, timeout=None):
        # MK Dec 2026 - a long wait (the SSH login dialog waits five minutes for its
        # credentials) goes in reads up to the next check, so an account that lost the
        # console is hung up on the usual cadence, not once something arrives
        end = None if timeout is None else time.monotonic() + max(timeout, 0)
        while True:
            now = time.monotonic()
            wait = max(self._due - now, 0.0)
            if end is not None:
                wait = min(wait, max(end - now, 0.0))
            data = self._ws.receive(timeout=wait)
            if time.monotonic() >= self._due and not self._still_allowed():
                self._refuse(self._ws)
                raise ConnectionAbortedError('the account may no longer use this console')
            if data is not None or (end is not None and time.monotonic() >= end):
                return data

    def _still_allowed(self):
        self._due = time.monotonic() + CONSOLE_REAUTHZ_INTERVAL
        username = (self._auth or {}).get('user')
        try:
            alive = True if self._bound is None else _console_credential(self._bound)
            if alive is False:
                ok, why = False, 'its session or API token ended'
            else:
                # MK Dec 2026 - the socket is one request for as long as it is open: what its
                # last check kept of the account's groups and pool grants is read again, or a
                # member the directory dropped kept the console of its group's VM (#635)
                from pegaprox.utils.rbac import forget_request_authz_memos
                forget_request_authz_memos()
                user = resolve_authz_user(self._auth)
                ok, why = self._decide(user) if user else (None, 'account not readable')
                if ok and alive is None:
                    ok, why = None, 'its session or API token could not be read'
        except Exception as e:
            ok, why = None, type(e).__name__
        # the relays hold no database connection while they run, see _vnc_relay
        get_db().release_connection()
        if ok is None:
            self._misses += 1
            return self._misses < 2
        self._misses = 0
        if not ok:
            logging.info(f"[CONSOLE] hung up a console of '{_sl(username)}': {why}")
        return bool(ok)


# MK Nov 2026 - the one VNC console. It existed twice: here for reverse proxies, and as an
# asyncio server on port+1 that every direct install used, with Stable Mode, the SSH tunnel
# and the #312 keepalive only over there. The browser always comes here now, on the main
# port or on a legacy console port that serves this same app (app.py).
@sock.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/vncwebsocket')
def vnc_websocket_proxy(ws, cluster_id, node, vm_type, vmid):
    """WebSocket proxy for the VNC console of a guest"""
    # #625 - keyboard and mouse on a guest: the active's to hand out, or a standby's that
    # serves users. Before a token is spent or a stable-mode key is claimed
    if not ha.consoles_here():
        return _vnc_refusal(ws, STANDBY_CONSOLE_ERROR)

    # NS: Mar 2026 - prefer WS token, session as legacy fallback
    from pegaprox.utils.realtime import validate_ws_token
    ws_token = request.args.get('token')
    session_id = request.args.get('session')
    if ws_token:
        auth = validate_ws_token(ws_token)
        if not auth:
            return _vnc_refusal(ws, 'Invalid or expired token')
    elif session_id:
        auth = validate_session(session_id)
        if not auth:
            return _vnc_refusal(ws, 'Invalid session')
    else:
        return _vnc_refusal(ws, 'Authentication required')

    # #1101, #1116 - see vnc_websocket_route
    user = resolve_authz_user(auth)
    if not user:
        return _vnc_refusal(ws, 'Authentication required')

    # H-1/H-2: cluster + per-VM gate before this proxy self-mints a PVE ticket.
    # #537: the coarse "global vm.console OR admin" pre-check is gone, this is the gate,
    # and it knows portal users and custom roles
    _ok, _why = _console_authz(user, cluster_id, vmid, vm_type, by_session=not ws_token)
    if not _ok:
        logging.info(f"[VNC] console of {_sl(cluster_id)}/{vmid} refused for "
                     f"'{_sl(user.get('username'))}': {_why}")
        return _vnc_refusal(ws, 'Permission denied')

    # MK 2026-06-04 (PR #523 / Aikido SSRF triage): `node` flows raw into the
    # PVE vncproxy URL path below. The route's string converter blocks '/'
    # but not '..', so a crafted node could path-manipulate the request on the
    # (trusted) PVE host. Validate against the same node-name shape api/nodes.py
    # uses (_NODE_NAME_RE). vmid is already int-safe via the <int:vmid> route
    # converter, and vm_type only ever reaches the URL through the qemu/lxc
    # if/else - node is the only raw segment. (Closed the Aikido PR in favour
    # of this: its vm_type regex would have regressed the qemu/lxc normalisation.)
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9.\-]{0,62}$', node or '') or vm_type not in ('qemu', 'lxc'):
        return _vnc_refusal(ws, 'Invalid node or vm_type')

    manager = cluster_managers.get(cluster_id)
    if manager is None:
        return _vnc_refusal(ws, 'Cluster not found')

    # NS Oct 2026 (#988) - counted against the account until the request ends, and hung up
    # with the session it was opened under (#1038). As a console it leaves the request
    # pool, on budgets of its own
    bound = _console_bound(auth, not ws_token, session_id)
    held = hold_websocket(user['username'], ws, sid=bound['sid'], console=True,
                          token_id=bound['token_id'])
    if not held:
        return _vnc_refusal(ws, *_console_full(held))

    # MK Apr 2026 - Stable VNC Mode (D): if frontend asked for an encrypted
    # tunnel via /console?stable=1, it gets back an enc_session id which it
    # then passes here. We claim the matching AES-256-GCM key (one-shot,
    # auto-expires after 60s if never claimed) and use it to wrap forwarded
    # frames in both directions. None → plain mode (default, backwards-compat).
    crypto_session = None
    enc_sid = request.args.get('enc_session')
    if enc_sid:
        try:
            from pegaprox.utils import vnc_crypto as _vc
            _key = _vc.claim_session_key(enc_sid)
            if _key:
                crypto_session = _vc.VncCryptoSession(_key)
                logging.info(f"[VNC] stable mode active for sid={enc_sid[:8]}...")
            else:
                logging.info(f"[VNC] enc_session={enc_sid[:8]}... not found / expired - plain mode")
        except Exception as _e:
            logging.warning(f"[VNC] crypto setup failed ({_e}) - plain mode")

    ws = _RecheckedConsole(
        ws, auth, lambda u: _console_authz(u, cluster_id, vmid, vm_type, by_session=not ws_token),
        lambda w: _vnc_refusal(w, 'Permission denied'), bound=bound)
    _vnc_relay(ws, manager, cluster_id, node, vm_type, vmid, crypto_session)


# MK Nov 2026 - the TLS context of the console logins and tickets towards PVE, per cluster
# and verify flag. create_default_context() reads the whole CA store, about 25 ms of the
# hub, and every VNC open and terminal ticket made one, with verification off as well. A
# verifying one is made again once the system's CA bundle changed.
_console_ssl = {}


def _ca_store_stamp():
    paths = ssl.get_default_verify_paths()
    stamp = []
    for path in (paths.cafile, paths.capath):
        try:
            stamp.append(os.stat(path).st_mtime_ns if path else None)
        except OSError:
            stamp.append(None)
    return tuple(stamp)


def _console_ssl_context(cluster_id, verify):
    stamp = _ca_store_stamp() if verify else None
    known = _console_ssl.get((cluster_id, verify))
    if known is not None and known[0] == stamp:
        return known[1]
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    _console_ssl[(cluster_id, verify)] = (stamp, ctx)
    return ctx


def _pve_ws_sslopt(verify, host, target_host):
    """sslopt of a console websocket to PVE. Through the cluster's SSH tunnel it dials
    127.0.0.1: a verifying connection still checks the certificate against the node's own
    name, or every console of a cluster with ssl_verify on and the tunnel failed on a name
    the certificate never holds."""
    if not verify:
        return {"cert_reqs": ssl.CERT_NONE}
    return {"server_hostname": host} if target_host != host else {}


def _pve_socket_readable(s, timeout):
    """True once the socket under a PVE websocket has something to read, False after
    timeout. OpenSSL may already hold a decrypted record the socket no longer shows.
    Not select(): it refuses a descriptor above 1023, a busy instance holds more than
    that, and every console opened past it ended in its first second. gevent's watcher
    has no such ceiling."""
    from gevent.socket import wait_read
    try:
        if s.pending():
            return True
    except AttributeError:
        pass
    try:
        wait_read(s.fileno(), timeout=timeout)
    except socket.timeout:
        return False
    return True


def _vnc_relay(ws, manager, cluster_id, node, vm_type, vmid, crypto_session=None):
    """Get the vncproxy, dial PVE (through the cluster's SSH tunnel when it has one) and
    move RFB both ways until either side ends. crypto_session: Stable Mode, or None."""
    import gevent
    import urllib.request
    import websocket

    host, port = manager.host, manager.api_port
    pve_ws = None
    tunnel_endpoint = None
    try:
        # NS Jul 2026 (CodeAnt) - gate TLS verify on the per-cluster ssl_verify flag
        # (default off: PVE ships self-signed; honoured when the admin enables it).
        _verify_tls = bool(getattr(manager, '_ssl_verify', False))
        ssl_context = _console_ssl_context(cluster_id, _verify_tls)
        from pegaprox.core.manager import pve_opener
        opener = pve_opener(ssl_context)

        # Login to Proxmox for an auth ticket. Not on a token cluster: config.user and
        # pass_ are the token id and secret there, PVE answers 401 (#955).
        _token_auth = _console_uses_token(manager)
        pve_ticket = csrf_token = None
        if not _token_auth:
            login_req = urllib.request.Request(
                f"https://{manager.auth_host}:{port}/api2/json/access/ticket",
                data=urlencode({'username': manager.config.user,
                                'password': manager.config.pass_}).encode('utf-8'),
                method='POST')
            with opener.open(login_req, timeout=10) as response:
                login_result = json.loads(response.read().decode('utf-8'))
            pve_ticket = login_result['data']['ticket']
            csrf_token = login_result['data']['CSRFPreventionToken']

        # MK Apr 2026 (#352 follow-up) - single-vncproxy mode. If the JS already got a
        # vncproxy ticket+port via /console, reuse it so the VNC password noVNC uses matches
        # the one PVE's vncterm expects: PVE 9.1.x makes a fresh random password per
        # vncproxy call, two calls = two passwords and RFB auth fails (the recv=60B +
        # ttfb≈1s pattern). Validated first, garbage falls back to a fresh vncproxy.
        # MK Sep 2026 (#945, #956) - the vncproxy port goes in its OWN variable, `port`
        # stays the API port of the URL authority. Reusing the browser's ticket also means
        # the upgrade presents the manager's auth, not a fresh login cookie (#945.2 / #955).
        pve_port_q = request.args.get('pve_port')
        pve_ticket_q = request.args.get('pve_ticket')
        _ppt_ok, _ppt_port = _safe_vnc_passthrough(pve_port_q, pve_ticket_q)
        _reuse_manager_auth = False
        if pve_port_q and pve_ticket_q and _ppt_ok:
            vnc_ticket, vnc_port = pve_ticket_q, _ppt_port
            _reuse_manager_auth = True
        elif _token_auth:
            vnc_ticket, vnc_port = _vncproxy_via_manager(manager, node, vm_type, vmid)
            _reuse_manager_auth = True
        else:
            kind = 'qemu' if vm_type == 'qemu' else 'lxc'
            vnc_req = urllib.request.Request(
                f"https://{host}:{port}/api2/json/nodes/{node}/{kind}/{vmid}/vncproxy",
                data=urlencode({'websocket': '1'}).encode('utf-8'), method='POST')
            vnc_req.add_header('Cookie', f'PVEAuthCookie={pve_ticket}')
            vnc_req.add_header('CSRFPreventionToken', csrf_token)
            with opener.open(vnc_req, timeout=10) as response:
                vnc_result = json.loads(response.read().decode('utf-8'))
            vnc_ticket = vnc_result['data']['ticket']
            vnc_port = vnc_result['data']['port']
            logging.warning(f"[VNC] no pve_port/pve_ticket in URL - issued fresh vncproxy "
                            f"(port={vnc_port}); PVE 9.1.x may refuse the RFB password (#352)")

        pve_ws_path = _pve_console_ws_path(node, vm_type, vmid, vnc_port, vnc_ticket)

        # MK Apr 2026 - VNC SSH-Tunnel-Mode (D2 / second leg). A cluster with vnc_tunnel
        # gets a persistent SSH connection to the PVE node that forwards
        # localhost:RAND → pve:<api port>, so the WSS bytes ride inside SSH, which a
        # TLS-inspection engine cannot open. One pooled transport, a local port per session.
        # MK Sep 2026 (#956) - the cluster's API port, not a literal 8006.
        target_host, target_port = host, port
        try:
            _use_tunnel = _vnc_tunnel_wanted(manager)
        except Exception:
            _use_tunnel = False
        if _use_tunnel:
            try:
                from pegaprox.utils import vnc_tunnel as _vt
                tunnel_endpoint = _vt.acquire(
                    cluster_id=cluster_id,
                    pve_host=host,
                    ssh_user=node_login(manager.config),
                    ssh_port=node_ssh_port(manager.config),
                    ssh_key_content=getattr(manager.config, 'ssh_key', '') or '',
                    ssh_password=ssh_password_to(manager, host),
                    target_host='127.0.0.1',
                    target_port=port,
                )
                target_host, target_port = '127.0.0.1', tunnel_endpoint.local_port
                logging.info(f"[VNC] SSH tunnel mode active for cluster={cluster_id}: WSS routed "
                             f"via 127.0.0.1:{target_port} → SSH → {host}:{port}")
            except Exception as _tun_err:
                logging.warning(f"[VNC] SSH tunnel setup failed ({_tun_err}) - direct WSS to "
                                f"{host}:{port}; TLS inspection may still interfere")
                tunnel_endpoint = None
                target_host, target_port = host, port

        _connect_started = time.monotonic()
        pve_ws = websocket.create_connection(
            f"wss://{target_host}:{target_port}{pve_ws_path}",
            sslopt=_pve_ws_sslopt(_verify_tls, host, target_host),
            header=_pve_console_ws_auth(manager, pve_ticket, reuse_manager_auth=_reuse_manager_auth),
            redirect_limit=0,
            timeout=VNC_PVE_CONNECT_TIMEOUT,
        )
        _refuse_ws_redirect(pve_ws)
        _connect_ms = int((time.monotonic() - _connect_started) * 1000)
        # MK Apr 2026 - TCP_NODELAY + keepalive: no 40 ms input lag, and stateful
        # firewalls keep the session through natural idle periods
        _apply_vnc_socket_options(pve_ws.sock)
        logging.info(f"[VNC] connected to {host} for {vm_type}/{vmid} in {_connect_ms}ms")
        if _connect_ms > 3000:
            logging.warning(f"[VNC] slow PVE connect: {_connect_ms}ms - possible TLS-inspection "
                            f"/ EDR latency on the path to {host}")
    except Exception as e:
        logging.warning(f"[VNC] console of {vm_type}/{vmid} on {host} did not open: "
                        f"{type(e).__name__}: {e}")
        if pve_ws is not None:
            try:
                pve_ws.close()
            except Exception:
                pass
        if tunnel_endpoint is not None:
            try:
                tunnel_endpoint.stop()
            except Exception:
                pass
        return _vnc_refusal(ws, f'Could not open the console on Proxmox VE: {type(e).__name__}', 1011)

    # #713 - pve_ws is one SSL object. A read and a write on it at the same time can splice
    # a TLS record and pveproxy tears the session with a tlsv1 decode-error, so every
    # operation on it goes through this lock, and a read waits at most the slice for a
    # frame that is still arriving (websocket-client keeps the partial frame for the next
    # read, nothing is lost) before it hands the lock to a writer.
    pve_ws.settimeout(VNC_PVE_RECV_SLICE)
    _pve_io_lock = threading.Lock()
    state = {'on': True, 'sent': 0, 'recv': 0, 'ttfb': None}
    # why the session ended, first one wins - an error goes out at WARNING below
    ended = []
    _session_started = time.monotonic()

    def _stop(reason, failed):
        ended.append((reason, failed))
        state['on'] = False

    def _pve_readable():
        # waits for PVE outside the lock: a still screen costs a wakeup a second instead
        # of a hundred, and the browser's input never queues behind an empty read.
        s = pve_ws.sock
        if s is None:
            raise websocket.WebSocketConnectionClosedException('socket is already closed')
        return _pve_socket_readable(s, 1.0)

    def proxmox_to_client():
        """PVE → browser. In Stable Mode the plain RFB from PVE goes out wrapped in
        AES-256-GCM, so a middlebox re-encrypting our TLS sees ciphertext it cannot
        pattern-match or change. However it ends, the session ends with it."""
        try:
            _pump_from_pve()
        except Exception as e:
            _stop(f'PVE->Client crashed: {type(e).__name__}: {e}', True)
        finally:
            state['on'] = False

    def _pump_from_pve():
        while state['on']:
            try:
                if not _pve_readable():
                    continue
                with _pve_io_lock:
                    data = pve_ws.recv()
            except websocket.WebSocketTimeoutException:
                continue
            except websocket.WebSocketConnectionClosedException:
                return _stop('PVE closed', False)
            except Exception as e:
                if state['on']:
                    _stop(f'PVE->Client: {e}', True)
                return
            if isinstance(data, str):
                if not data:
                    # websocket-client answers a close frame with ''
                    return _stop('PVE closed', False)
                data = data.encode('latin-1', errors='replace')
            if not data:
                continue
            if state['ttfb'] is None:
                state['ttfb'] = int((time.monotonic() - _session_started) * 1000)
            state['recv'] += len(data)
            if crypto_session is not None:
                data = crypto_session.encrypt(data)
            try:
                ws.send(data)
            except Exception as e:
                if state['on']:
                    _stop('browser closed' if 'close' in str(e).lower() else f'browser: {e}',
                          'close' not in str(e).lower())
                return

    def pve_keepalive():
        """Keepalive for pvedaemon's idle timeout (#312). A WS ping every 15 s and an RFB
        FramebufferUpdateRequest every 20 s: pveproxy sits between us and qemu and can time
        out on RFB traffic, not WS frames. The request (8 bytes, big-endian: type 3,
        incremental 1, x 0, y 0, w 0xFFFF, h 0xFFFF; the server clamps) produces real RFB
        traffic end to end. 15 s grace first so the RFB handshake is done before any byte
        of ours goes in."""
        rfb_fb_update_request = b'\x03\x01\x00\x00\x00\x00\xff\xff\xff\xff'
        next_rfb_at = time.monotonic() + 15 + 20
        while state['on']:
            gevent.sleep(15)
            if not state['on']:
                return
            try:
                with _pve_io_lock:
                    write_with_deadline(pve_ws, pve_ws.ping)
            except Exception as e:
                return _stop(f'keepalive ping to PVE: {e}', True)
            now = time.monotonic()
            if now >= next_rfb_at:
                try:
                    with _pve_io_lock:
                        write_with_deadline(pve_ws, pve_ws.send_binary, rfb_fb_update_request)
                    next_rfb_at = now + 20
                except Exception as e:
                    return _stop(f'RFB keepalive to PVE: {e}', True)

    # MK Nov 2026 - the relay reads nothing from the database, and the connection this
    # greenlet opened while the console signed in stayed open for as long as it relays
    get_db().release_connection()
    helpers = [gevent.spawn(proxmox_to_client), gevent.spawn(pve_keepalive)]
    try:
        # browser → PVE. In Stable Mode each frame is an AES-256-GCM blob; unwrapping it
        # checks the tag, so bytes a middlebox changed end the session with 4099 and a
        # clear reason instead of a confusing RFB 'Authentication failed' later.
        while state['on']:
            try:
                data = ws.receive(timeout=1)
            except Exception:
                if state['on']:
                    _stop('browser closed', False)
                break
            if data is None:
                # MK Sep 2026 (#945.4) - simple-websocket returns None for a read that timed
                # out and for a peer that is gone alike
                if getattr(ws, 'connected', False):
                    continue
                _stop('browser closed', False)
                break
            state['sent'] += len(data)
            if isinstance(data, str):
                data = data.encode('latin-1', errors='replace')
            if crypto_session is not None:
                try:
                    data = crypto_session.decrypt(data)
                except Exception as _crypto_err:
                    logging.warning(f"[VNC] integrity check FAILED on browser→PVE frame "
                                    f"(host={host} vm={vm_type}/{vmid}): {_crypto_err}. "
                                    "TLS-inspection / EDR is modifying packets mid-flight.")
                    _stop('integrity check failed', True)
                    _vnc_refusal(ws, f'integrity_check_failed: {_crypto_err}', 4099)
                    break
            # #713 - a write to PVE that times out halfway ends the session, nothing may
            # follow a partial record
            try:
                with _pve_io_lock:
                    write_with_deadline(pve_ws, pve_ws.send, data)
            except Exception as e:
                _stop(f'Client->PVE: {e}', True)
                break
    finally:
        state['on'] = False
        gevent.killall(helpers, block=False)
        # MK Apr 2026 - richer session-end diagnostic. Helps support correlate short / weird
        # sessions with network / inspection issues. Easy to grep, machine-parseable.
        _duration_ms = int((time.monotonic() - _session_started) * 1000)
        _ttfb = state['ttfb']
        _short_session = _duration_ms < 5000 and state['recv'] < 4096
        _reason, _failed = ended[0] if ended else ('unknown', False)
        logging.log(
            logging.WARNING if (_short_session or _failed) else logging.INFO,
            f"[VNC] session ended host={host} vm={vm_type}/{vmid} reason={_reason} "
            f"connect={_connect_ms}ms ttfb={f'{_ttfb}ms' if _ttfb is not None else 'never'} "
            f"duration={_duration_ms}ms sent={state['sent']}B recv={state['recv']}B"
            f"{' SHORT_OR_EMPTY - middlebox/EDR may be interfering' if _short_session else ''}")
        # the TLS close of a tunnelled leg whose far end is gone can hang
        try:
            with gevent.Timeout(2):
                pve_ws.close()
        except (Exception, gevent.Timeout):
            pass
        if tunnel_endpoint is not None:
            try:
                tunnel_endpoint.stop()
            except Exception as _tend:
                logging.debug(f"[VNC] tunnel cleanup error: {_tend}")


# NS May 2026 - Proxmox built-in termproxy (xterm.js) for LXC + QEMU.
# Same idea as the VNC proxy above but talks PVE's text-frame termproxy
# protocol instead of RFB. No second login: the PegaProx session is
# already trusted to act as the cluster admin user, so we log into PVE
# server-side, fetch the termproxy ticket, send the `user:ticket\n`
# handshake to PVE on behalf of the browser, then bidirectionally proxy
# bytes between the PegaProx client WS and the PVE WS.
#
# Wire protocol (verbatim from pve-xtermjs/src/www/main.js):
#   client → PVE  (after auth):  "0:<len>:<data>"  (xterm input bytes)
#                                "1:<cols>:<rows>:" (resize, no body)
#                                "2"               (keepalive, optional)
#   PVE → client (after auth):   raw text bytes (TTY output, no framing)
#                                first message after handshake: "OK"
#
# Our wrapper handles the framing on both sides so the browser-side
# component is plain xterm.js with no PVE-specific glue.
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/termproxy', methods=['POST'])
@require_auth(perms=['vm.console'])
def get_termproxy_ticket_api(cluster_id, node, vm_type, vmid):
    """NS May 2026 - issues a PVE termproxy ticket for a VM/CT.

    Server-side: log into PVE with cluster credentials (NOT API token, since
    termproxy needs a real session cookie), POST /termproxy, return the
    termproxy_ticket (used as ?vncticket=) for the terminal socket, which mints
    its own PVEAuthCookie (vm_terminal_websocket_proxy).
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': 'Unsupported vm_type'}), 400

    # H-1/H-2: per-VM gate (cluster access alone isn't enough for a console). Not on
    # g.current_user: that is the token OWNER's record, an admin's for an admin-owned
    # viewer token (#1116)
    _u = resolve_authz_user(request.session)
    if not _u:
        return jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401
    _ok2, _why2 = _console_authz(_u, cluster_id, vmid, vm_type)
    if not _ok2:
        return jsonify({'error': 'Permission denied: no access to this VM'}), 403

    mgr = cluster_managers[cluster_id]
    pve_pwd = getattr(mgr.config, 'pass_', None) or getattr(mgr.config, 'password', None)
    pve_usr = getattr(mgr.config, 'user', None) or 'root@pam'
    # #955 - a token id with its secret is no password either; PVE would only answer 401
    # (the capability list asks the same question, core/pve_access.password_login)
    from pegaprox.core.pve_access import password_login
    if password_login(mgr.config):
        return jsonify({'error': 'Cluster has no stored password — termproxy needs user/pass auth (API tokens cannot mint termproxy tickets).'}), 400

    import urllib.request as _urlreq
    from urllib.parse import urlencode as _urlencode
    # NS Jul 2026 (CodeAnt) — gate TLS verify on the per-cluster ssl_verify flag
    # (default off: PVE ships self-signed; honoured when the admin enables it).
    _verify_tls = bool(getattr(mgr, '_ssl_verify', False))
    from pegaprox.core.manager import pve_opener
    opener = pve_opener(_console_ssl_context(cluster_id, _verify_tls))
    host, port = mgr.host, mgr.api_port

    # Step 1: real PVE session login
    try:
        login_req = _urlreq.Request(
            f"https://{mgr.auth_host}:{port}/api2/json/access/ticket",
            data=_urlencode({'username': pve_usr, 'password': pve_pwd}).encode('utf-8'),
            method='POST'
        )
        with opener.open(login_req, timeout=10) as resp:
            login_result = json.loads(resp.read().decode('utf-8'))
        auth_ticket = login_result['data']['ticket']
        csrf_token = login_result['data']['CSRFPreventionToken']
        pve_login_user = login_result['data'].get('username') or pve_usr
    except Exception as e:
        logging.exception(f"[TERMPROXY-API] PVE login failed: {e}")
        return jsonify({'error': f'PVE login failed: {type(e).__name__}'}), 500

    # Step 2: POST /termproxy with the session cookie
    try:
        if vm_type == 'qemu':
            tp_url = f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/termproxy"
        else:
            tp_url = f"https://{host}:{port}/api2/json/nodes/{node}/lxc/{vmid}/termproxy"
        tp_req = _urlreq.Request(tp_url, data=b'', method='POST')
        tp_req.add_header('Cookie', f'PVEAuthCookie={auth_ticket}')
        tp_req.add_header('CSRFPreventionToken', csrf_token)
        with opener.open(tp_req, timeout=10) as resp:
            tp_result = json.loads(resp.read().decode('utf-8'))
        term_ticket = tp_result['data']['ticket']
        term_port = tp_result['data']['port']
        term_user = tp_result['data'].get('user') or pve_login_user
    except Exception as e:
        logging.exception(f"[TERMPROXY-API] termproxy ticket failed: {e}")
        return jsonify({'error': f'termproxy ticket failed: {type(e).__name__}'}), 500

    log_audit(request.session.get('user', 'unknown'), 'vm.terminal',
              f'Terminal opened: {vm_type}/{vmid} on {node}',
              cluster=getattr(mgr.config, 'name', cluster_id))

    # NS 2026-06-05 (security audit C-1): the PVE session ticket (auth_ticket =
    # PVEAuthCookie = effectively root on pve:8006) is NO LONGER returned to the
    # browser. The terminal socket mints it server-side right before the PVE WS
    # connect (vm_terminal_websocket_proxy). Only the per-console termproxy ticket
    # (scoped to this vmid:port) leaves to the client.
    return jsonify({
        'success': True,
        'host': host,
        'port': term_port,
        'ticket': term_ticket,
        'user': term_user,
        'node': node,
        'vmid': vmid,
        'vm_type': vm_type,
    })


def _text_console_refusal(ws, message, code=1008):
    """End a shell or terminal socket: the page shows {'status': 'error'} in the terminal,
    the close carries the same reason."""
    try:
        ws.send(json.dumps({'status': 'error', 'message': message}))
        ws.close(reason=code, message=str(message)[:120])
    except Exception:
        pass


def _console_ws_auth(ws, refuse):
    """The ws token, or the legacy ?session=, of a console socket, and the account behind
    it: (auth, user, by_session), or None after refuse() told the page why."""
    from pegaprox.utils.realtime import validate_ws_token
    ws_token = request.args.get('token')
    session_id = request.args.get('session')
    if ws_token:
        auth = validate_ws_token(ws_token)
        if not auth:
            refuse(ws, 'Invalid or expired token')
            return None
    elif session_id:
        auth = validate_session(session_id)
        if not auth:
            refuse(ws, 'Invalid session')
            return None
    else:
        refuse(ws, 'Authentication required')
        return None
    user = resolve_authz_user(auth)
    if not user:
        refuse(ws, 'Authentication required')
        return None
    return auth, user, not ws_token


# NS May 2026 - Proxmox termproxy proxy.
# The page has already POSTed /termproxy and got a ticket for this guest; it sends
# ticket+port+host+user as query params on the WS open. We connect to PVE's vncwebsocket
# with that ticket, send the `user:ticket\n` handshake, wait for "OK", then move bytes
# both ways. No SSH, no second login - the cluster auth happens server-side.
# MK Nov 2026 - on the main port now. It only existed inside the SSH console server on
# port+2, so behind a proxy that sends everything to the main port there was no terminal.
# In this process the socket checks the guest itself (_console_authz); port+2 could only
# ask for the cluster and left the guest to the ticket call.
@sock.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/termwebsocket')
def vm_terminal_websocket_proxy(ws, cluster_id, node, vm_type, vmid):
    """WebSocket proxy for the xterm.js terminal of a guest"""
    # #625 - see vnc_websocket_proxy
    if not ha.consoles_here():
        return _text_console_refusal(ws, STANDBY_CONSOLE_ERROR)
    signed_in = _console_ws_auth(ws, _text_console_refusal)
    if signed_in is None:
        return
    auth, user, by_session = signed_in
    _ok, _why = _console_authz(user, cluster_id, vmid, vm_type, by_session=by_session)
    if not _ok:
        logging.info(f"[TERMPROXY] terminal of {_sl(cluster_id)}/{vmid} refused for "
                     f"'{_sl(user.get('username'))}': {_why}")
        return _text_console_refusal(ws, 'Permission denied')
    # the node name goes into the PVE path, see vnc_websocket_proxy
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9.\-]{0,62}$', node or '') or vm_type not in ('qemu', 'lxc'):
        return _text_console_refusal(ws, 'Invalid node or vm_type')
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return _text_console_refusal(ws, 'Cluster not found')
    if is_incus(mgr):
        # MK Dec 2026 (#542) - no termproxy ticket: the console or the exec shell of the guest,
        # opened by the manager with its certificate (api/incus_console_api.py)
        from pegaprox.api import incus_console_api
        return incus_console_api.relay(ws, mgr, auth=auth, user=user, by_session=by_session, cluster_id=cluster_id,
                                       node=node, vm_type=vm_type, vmid=vmid)

    pve_ticket = request.args.get('ticket') or ''
    pve_host = request.args.get('host') or ''
    pve_user = request.args.get('user') or ''
    _port_ok, pve_port = _safe_vnc_passthrough(request.args.get('port'), pve_ticket)
    if not (_port_ok and pve_host and pve_user) or any(c in pve_user for c in '\r\n\x00:'):
        return _text_console_refusal(ws, 'Missing termproxy params')

    # MK May 2026 (CodeAnt CWE-918) - SSRF gate: the page names the host, and only the
    # cluster's own addresses are dialled
    allowed_hosts = {getattr(mgr, 'host', None)}
    # behind a reverse proxy the proxy alone
    allowed_hosts.update(failover_hosts_of(mgr.config))
    allowed_hosts.discard(None)
    allowed_hosts.discard('')
    if pve_host not in allowed_hosts:
        logging.warning(f"[TERMPROXY] REJECT host {_sl(pve_host)!r} for cluster {_sl(cluster_id)}")
        return _text_console_refusal(ws, f"Host {pve_host!r} is not a known node of cluster {cluster_id}.")

    # on the console budgets before anything logs in to PVE
    bound = _console_bound(auth, by_session, request.args.get('session'))
    held = hold_websocket(user['username'], ws, sid=bound['sid'], console=True,
                          token_id=bound['token_id'])
    if not held:
        return _text_console_refusal(ws, *_console_full(held))

    # NS 2026-06-05 (C-1): the PVE session cookie (root on pve:8006) never transits the
    # browser; it is minted here. None without a stored password: termproxy needs one.
    try:
        pve_auth = mgr.mint_console_auth_ticket()
    except Exception as e:
        logging.warning(f"[TERMPROXY] could not mint the PVE ticket for {_sl(cluster_id)}: {e}")
        pve_auth = None
    if not pve_auth:
        return _text_console_refusal(ws, 'Console auth unavailable for this cluster (needs user/password auth)', 1011)
    ws = _RecheckedConsole(
        ws, auth, lambda u: _console_authz(u, cluster_id, vmid, vm_type, by_session=by_session),
        lambda w: _text_console_refusal(w, 'Permission denied'), bound=bound)
    _terminal_relay(ws, mgr, node, vm_type, vmid, pve_host, pve_port, pve_ticket, pve_user, pve_auth)


def _terminal_relay(ws, mgr, node, vm_type, vmid, pve_host, pve_port, pve_ticket, pve_user, pve_auth):
    """Wire protocol (verbatim from pve-xtermjs/src/www/main.js):
      client → PVE (after auth): "0:<len>:<data>" (xterm input, len in UTF-8 bytes)
                                 "1:<cols>:<rows>:" (resize, no body)
      PVE → client (after auth): raw TTY bytes, the first message after the handshake "OK"
    The page speaks plain xterm.js, the framing is ours on both sides."""
    import codecs
    import gevent
    import websocket

    verify = bool(getattr(mgr, '_ssl_verify', False))
    netloc = f'[{pve_host}]' if ':' in pve_host and not pve_host.startswith('[') else pve_host
    api_port = int(getattr(mgr, 'api_port', 8006) or 8006)
    path = (f"/api2/json/nodes/{node}/{vm_type}/{vmid}/vncwebsocket"
            f"?port={pve_port}&vncticket={url_quote(pve_ticket, safe='')}")
    pve_ws = None
    try:
        pve_ws = websocket.create_connection(
            f"wss://{netloc}:{api_port}{path}",
            sslopt=_pve_ws_sslopt(verify, pve_host, pve_host),
            header={'Cookie': f'PVEAuthCookie={pve_auth}'},
            redirect_limit=0,
            timeout=10,
        )
        _refuse_ws_redirect(pve_ws)
        _apply_vnc_socket_options(pve_ws.sock)
        pve_ws.send(f"{pve_user}:{pve_ticket}\n")
        pve_ws.settimeout(5)
        first = pve_ws.recv()
        first_str = first.decode('utf-8', errors='replace') if isinstance(first, (bytes, bytearray)) else (first or '')
        if not first_str.startswith('OK'):
            logging.warning(f"[TERMPROXY] PVE refused the handshake of {vm_type}/{vmid}: {first_str[:80]!r}")
            pve_ws.close()
            return _text_console_refusal(ws, f'PVE rejected: {first_str[:80]!r}', 1011)
    except Exception as e:
        # never the URL: it carries the vncticket, a live console credential
        logging.warning(f"[TERMPROXY] PVE terminal of {vm_type}/{vmid} on {pve_host} did not open: "
                        f"{type(e).__name__}: {e}")
        if pve_ws is not None:
            try:
                pve_ws.close()
            except Exception:
                pass
        return _text_console_refusal(ws, f'PVE WS connect failed: {type(e).__name__}', 1011)

    try:
        ws.send('{"status":"connected"}')
    except Exception:
        pve_ws.close()
        return

    # #713 - one SSL object, one lock around every operation on it, see _vnc_relay
    pve_ws.settimeout(VNC_PVE_RECV_SLICE)
    io_lock = threading.Lock()
    state = {'on': True}
    # a UTF-8 character split over two PVE frames is decoded whole
    decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')

    def pve_to_client():
        while state['on']:
            try:
                s = pve_ws.sock
                if s is None:
                    break
                if not _pve_socket_readable(s, 1.0):
                    continue
                with io_lock:
                    opcode, data = pve_ws.recv_data()
            except websocket.WebSocketTimeoutException:
                continue
            except Exception:
                break
            if opcode == websocket.ABNF.OPCODE_CLOSE:
                break
            text = decoder.decode(data) if isinstance(data, (bytes, bytearray)) else data
            if not text:
                continue
            try:
                ws.send(text)
            except Exception:
                break
        state['on'] = False

    def to_pve(msg):
        with io_lock:
            write_with_deadline(pve_ws, pve_ws.send, msg)

    def keepalive():
        # a quiet terminal stays open: a WS ping every 20 s, as the websockets client of
        # the port+2 server sent it, and termproxy's own "2", which pve-xtermjs sends
        while state['on']:
            gevent.sleep(20)
            if not state['on']:
                return
            try:
                with io_lock:
                    write_with_deadline(pve_ws, pve_ws.ping)
                to_pve('2')
            except Exception:
                state['on'] = False
                return

    # no database from here on either, see _vnc_relay
    get_db().release_connection()
    reader = gevent.spawn(pve_to_client)
    pinger = gevent.spawn(keepalive)
    try:
        while state['on']:
            try:
                msg = ws.receive(timeout=1)
            except Exception:
                break
            if msg is None:
                if getattr(ws, 'connected', False):
                    continue
                break
            if isinstance(msg, str):
                # resize: {type:'resize', cols, rows}
                if msg.startswith('{'):
                    try:
                        j = json.loads(msg)
                        if j.get('type') == 'resize':
                            to_pve(f"1:{int(j.get('cols', 80))}:{int(j.get('rows', 24))}:")
                            continue
                    except (ValueError, TypeError, AttributeError):
                        pass
                    except Exception:
                        break
                payload = msg
            else:
                try:
                    payload = msg.decode('utf-8')
                except UnicodeDecodeError:
                    payload = msg.decode('latin-1')
            try:
                to_pve(f"0:{len(payload.encode('utf-8'))}:{payload}")
            except Exception:
                break
    finally:
        state['on'] = False
        gevent.killall([reader, pinger], block=False)
        try:
            with gevent.Timeout(2):
                pve_ws.close()
        except (Exception, gevent.Timeout):
            pass
        logging.info(f"[TERMPROXY] session ended {vm_type}/{vmid}")


# an encrypted OpenSSH key names its own bcrypt rounds, ~12 ms each; ssh-keygen takes 16,
# hardening guides say 100
_SHELL_KEY_MAX_ROUNDS = 128


def _openssh_key_header(text):
    """(key type, bcrypt rounds, key text) of an OpenSSH private key, (None, 0, text) for
    another kind of key, None for an OpenSSH one that cannot be read. Read before paramiko
    sees the key: it would run the key's own rounds once for every class it tries.

    MK Dec 2026 - paramiko finds the block its own way (the first line that starts with
    the marker, Ed25519 from the second line on and past header lines, no END needed),
    so the rounds read here were not always the rounds it ran. The key text handed back
    is the block read here, written out again, and the only one paramiko gets."""
    import base64
    import struct
    begin, end = '-----BEGIN OPENSSH PRIVATE KEY-----', '-----END OPENSSH PRIVATE KEY-----'
    if begin not in text:
        return None, 0, text
    if end not in text:
        return None
    try:
        blob = base64.b64decode(''.join(text.split(begin, 1)[1].split(end, 1)[0].split()))
        magic = b'openssh-key-v1\x00'
        if not blob.startswith(magic):
            return None
        pos = len(magic)

        def string():
            nonlocal pos
            n = struct.unpack('>I', blob[pos:pos + 4])[0]
            out = blob[pos + 4:pos + 4 + n]
            if len(out) != n:
                raise ValueError('cut')
            pos += 4 + n
            return out
        string()                            # cipher
        kdf, kdf_opts = string(), string()
        pos += 4                            # number of keys
        public = string()
        key_type = public[4:4 + struct.unpack('>I', public[:4])[0]].decode('ascii', 'replace')
        rounds = 0
        if kdf == b'bcrypt':
            salt_len = struct.unpack('>I', kdf_opts[:4])[0]
            rounds = struct.unpack('>I', kdf_opts[4 + salt_len:8 + salt_len])[0]
    except Exception:
        return None
    b64 = base64.b64encode(blob).decode('ascii')
    body = '\n'.join(b64[i:i + 70] for i in range(0, len(b64), 70))
    return key_type, rounds, f'{begin}\n{body}\n{end}\n'


def _shell_private_key(paramiko, text, passphrase=''):
    """The private key the shell dialog sent, as a paramiko key, or None. RSA, Ed25519,
    ECDSA and, where paramiko still has it, DSA.

    MK Nov 2026 - parsed in gevent's threadpool: bcrypt lets go of the GIL, and on the hub
    an encrypted key held every request and console of the instance for as long as its
    rounds took (the console server on port+2 only held itself). One class per key, the
    one its type names, and no more rounds than _SHELL_KEY_MAX_ROUNDS."""
    import io
    header = _openssh_key_header(text)
    if header is None:
        logging.warning("[SHELL] refused an OpenSSH key that could not be read")
        return None
    key_type, rounds, text = header
    if rounds > _SHELL_KEY_MAX_ROUNDS:
        logging.warning(f"[SHELL] refused an SSH key with {rounds} bcrypt rounds "
                        f"(at most {_SHELL_KEY_MAX_ROUNDS})")
        return None
    by_type = {'ssh-rsa': paramiko.RSAKey, 'ssh-ed25519': paramiko.Ed25519Key,
               'ssh-dss': getattr(paramiko, 'DSSKey', None)}
    if key_type and key_type.startswith('ecdsa-sha2-'):
        classes = (paramiko.ECDSAKey,)
    elif key_type:
        classes = (by_type.get(key_type),)
    else:
        classes = (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey,
                   getattr(paramiko, 'DSSKey', None))

    def parse():
        for key_class in classes:
            if key_class is None:
                continue
            try:
                return key_class.from_private_key(io.StringIO(text), password=passphrase or None)
            except Exception:
                continue
        return None
    try:
        import gevent
        from gevent import monkey
        if monkey.is_module_patched('socket'):
            return gevent.get_hub().threadpool.apply(parse)
    except ImportError:
        pass
    return parse()


def _node_shell_authz(user, cluster_id):
    """(ok, what the page is told) of a node shell for `user` on `cluster_id`: node.shell,
    the cluster, and not confined there. Asked when the shell opens and while it runs."""
    from pegaprox.utils.rbac import get_user_clusters
    from pegaprox.api.helpers import caller_is_scoped
    # MK 2026-06-10 (RBAC): gate on the node.shell perm only - admin holds it via
    # all-perms so the explicit admin bypass was redundant; a custom role with node.shell now works.
    if 'node.shell' not in get_user_permissions(user):
        return False, 'Permission denied'
    allowed_clusters = get_user_clusters(user)
    if allowed_clusters is not None and cluster_id not in allowed_clusters:
        return False, 'Access denied to this cluster'
    # confined to single VMs or a pool here (a portal user, say): no node shell, the same
    # rule as the shell ticket route (require_unconfined)
    if caller_is_scoped(user, cluster_id):
        return False, 'Access denied: this action affects the whole cluster'
    return True, None


def _shell_say(ws, message):
    try:
        ws.send(json.dumps({'status': 'error', 'message': message}))
    except Exception:
        pass


# The node shell (SSH) - MK Nov 2026: the only one, the SSH console server on port+2 is gone
@sock.route('/api/clusters/<cluster_id>/nodes/<node>/shellws')
def node_shell_websocket_proxy(ws, cluster_id, node):
    """WebSocket proxy for node shell via SSH"""

    # #625 - a root shell on a hypervisor node: not from a standby unless it serves users
    if not ha.consoles_here():
        try:
            ws.send(json.dumps({'status': 'error', 'message': STANDBY_CONSOLE_ERROR}))
        except Exception:
            pass
        return

    # NS Feb 2026: Authentication + authorization (was missing entirely - critical security fix)
    # MK Oct 2026 (#1143) - the WS token first, the session as fallback, as both VNC sockets
    # do. The page only sends ?token=, so behind a reverse proxy (the one way to this route)
    # every shell ended in "Authentication required".
    from pegaprox.utils.realtime import validate_ws_token
    ws_token = request.args.get('token')
    session_id = request.args.get('session')
    if ws_token:
        session = validate_ws_token(ws_token)
        if not session:
            logging.error("SHELL WS: Invalid or expired token")
            try:
                ws.send('{"status":"error","message":"Invalid or expired token"}')
            except:
                pass
            return
    elif session_id:
        session = validate_session(session_id)
        if not session:
            logging.error("SHELL WS: Invalid session")
            try:
                ws.send('{"status":"error","message":"Invalid session"}')
            except:
                pass
            return
    else:
        logging.error("SHELL WS: No token or session provided")
        try:
            ws.send('{"status":"error","message":"Authentication required"}')
        except:
            pass
        return

    # Check permissions - require node.shell or admin role
    # NS Oct 2026 (#1101) - by the account's own row; one we cannot read opens nothing
    user = resolve_authz_user(session)
    if not user or not user.get('enabled', True):
        logging.error(f"SHELL WS: account {session['user']} could not be read or is disabled")
        try:
            ws.send('{"status":"error","message":"Invalid session"}')
        except:
            pass
        return
    _ok, _why = _node_shell_authz(user, cluster_id)
    if not _ok:
        logging.error(f"SHELL WS: User {session['user']} refused a shell on cluster {cluster_id}: {_why}")
        _shell_say(ws, _why)
        return

    logging.info(f"SHELL WS: User {session['user']} authenticated for shell on {cluster_id}/{node}")
    # #988 - counted against the account until the request ends, the credential wait included,
    # and hung up with its session (#1038), the one the token was minted under. As a console
    # it leaves the request pool, so the five minutes the login dialog may take hold no slot
    bound = _console_bound(session, not ws_token, session_id)
    held = hold_websocket(session['user'], ws, sid=bound['sid'], console=True,
                          token_id=bound['token_id'])
    if not held:
        try:
            ws.send(json.dumps({'status': 'error', 'message': _console_full(held)[0]}))
        except Exception:
            pass
        return
    # asked again while the login dialog waits and while the shell runs
    ws = _RecheckedConsole(ws, session, lambda u: _node_shell_authz(u, cluster_id),
                           lambda w: _shell_say(w, 'Permission denied'), bound=bound)

    logging.info(f"")
    logging.info(f"========================================")
    logging.info(f"SSH SHELL: {cluster_id}/{node}")
    logging.info(f"========================================")

    # Check paramiko availability first
    try:
        import paramiko
    except ImportError:
        logging.error("paramiko not installed!")
        try:
            ws.send('{"status":"error","message":"SSH library (paramiko) not installed on server"}')
        except:
            pass
        return
    
    if cluster_id not in cluster_managers:
        logging.error(f"Cluster {cluster_id} not found")
        try:
            ws.send('{"status":"error","message":"Cluster not found"}')
        except:
            pass
        return
    
    manager = cluster_managers[cluster_id]
    # MK Nov 2026 - SSH switched off for the cluster closes this shell too
    why = node_shell_refusal(manager)
    if why:
        logging.info(f"SHELL WS: SSH is switched off for cluster {cluster_id}, no shell")
        try:
            ws.send(json.dumps({'status': 'error', 'message': why}))
        except Exception:
            pass
        return

    # Get node IP address from cluster status
    logging.info(f"Step 1: Getting IP for node {node}...")
    
    # First authenticate with cluster. MK Nov 2026 - only when the manager is not connected:
    # a login of its own drops the cluster's caches, and with every shell going through
    # here that was a flush per shell (the console server on port+2 never logged in)
    if not manager.is_connected and not manager.connect_to_proxmox():
        logging.error("Failed to authenticate with cluster!")
        try:
            ws.send('{"status":"error","message":"Cluster auth failed"}')
        except:
            pass
        return
    
    # MK Oct 2026 (#1143) - the cluster/status lookup here read a cluster_port that was never
    # set, raised, and node_ip fell back to the connection host: every shell logged in on
    # that node while the terminal named the clicked one. The node's own address now, from
    # the manager, and no shell without it. ?ip= and the dialog's host field pick nothing.
    node_ip = node_shell_address(manager, node)
    if not node_ip:
        logging.error(f"  No address for node {_sl(node)}, no shell")
        try:
            ws.send(json.dumps({'status': 'error', 'message': f'Could not find the address of node {node}'}))
        except Exception:
            pass
        return
    logging.info(f"  Found node IP: {node_ip}")
    
    # Request credentials from client
    try:
        ws.send(json.dumps({'status': 'need_credentials', 'node': node, 'ip': node_ip}))
    except Exception as e:
        logging.error(f"Failed to send need_credentials: {e}")
        return
    
    logging.info(f"Step 2: Waiting for SSH credentials...")
    
    # Wait for credentials from client. MK Nov 2026 - five minutes and a key login, as the
    # SSH console server on port+2 had them: the page offers both
    try:
        cred_msg = ws.receive(timeout=300)
        if not cred_msg:
            logging.info("SHELL WS: no credentials within five minutes")
            ws.send('{"status":"error","message":"Login timeout"}')
            return

        creds = json.loads(cred_msg)
        if not isinstance(creds, dict):
            raise ValueError('credentials are no object')
        ssh_user = str(creds.get('username') or 'root')
        ssh_pass = str(creds.get('password') or '')
        ssh_key = str(creds.get('privateKey') or '')
        if not ssh_pass and not ssh_key:
            ws.send('{"status":"error","message":"Password or SSH key required"}')
            return

        logging.info(f"  Got credentials for user: {_sl(ssh_user)}")

    except Exception as e:
        logging.error(f"Error receiving credentials: {e}")
        try:
            ws.send('{"status":"error","message":"Failed to receive credentials"}')
        except Exception:
            pass
        return
    
    # Tell client we're connecting
    try:
        ws.send('{"status":"connecting"}')
    except:
        return
    
    logging.info(f"Step 3: Connecting SSH to {ssh_user}@{node_ip}...")
    
    try:
        # Create SSH client
        ssh = paramiko.SSHClient()
        apply_host_key_policy(ssh, paramiko)

        # #778 (zobsg) — strip IPv6 brackets before handing the host to paramiko (node_ip can fall
        # back to the bracketed config host); a bracketed literal fails to resolve in ssh.connect.
        _ssh_host = node_ip[1:-1] if node_ip and node_ip.startswith('[') and node_ip.endswith(']') else node_ip
        login = {'password': ssh_pass}
        if ssh_key:
            pkey = _shell_private_key(paramiko, ssh_key, ssh_pass)
            if pkey is None:
                ws.send('{"status":"error","message":"SSH key error: Could not parse SSH key - unsupported format"}')
                return
            login = {'pkey': pkey}
        # Connect
        ssh.connect(
            hostname=_ssh_host,
            # the cluster's ssh_port as every SSH path reads it, 22 for a stored value that
            # is no port; the node's own where node_endpoints gives it one at this address
            port=node_ssh_port(manager.config, node, _ssh_host),
            username=ssh_user,
            timeout=30,
            allow_agent=False,
            look_for_keys=False,
            **login
        )
        persist_host_keys(ssh)

        logging.info(f"Step 4: SSH connected! Opening shell...")
        
        # Get interactive shell
        channel = ssh.invoke_shell(term='xterm-256color', width=120, height=40)
        # MK Nov 2026 - a read that waits for the node instead of asking it a hundred times
        # a second; the second is only how soon the reader sees the session end
        channel.settimeout(1.0)

        ws.send('{"status":"connected"}')
        logging.info(f"Step 5: Shell ready!")

        import codecs
        import gevent
        state = {'on': True}
        # text frames, as the port+2 server sent them; a UTF-8 character split over two
        # reads is decoded whole
        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')

        # SSH -> WebSocket
        def ssh_to_ws():
            try:
                while state['on']:
                    try:
                        data = channel.recv(32768)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    text = decoder.decode(data)
                    if text:
                        ws.send(text)
            except Exception as e:
                if state['on']:
                    logging.info(f"SSH recv ended: {e}")
            finally:
                state['on'] = False

        # no database from here on either, see _vnc_relay
        get_db().release_connection()
        reader = gevent.spawn(ssh_to_ws)

        # Main loop: WebSocket -> SSH
        while state['on']:
            try:
                data = ws.receive(timeout=1)
            except Exception:
                break
            if data is None:
                if getattr(ws, 'connected', False):
                    continue
                logging.info("Client disconnected")
                break
            # Handle JSON messages
            # MK Nov 2026 - a resize is the one message the page sends; any other JSON is typed,
            # as the guest terminal (_terminal_relay) does it: a pasted {"a": 1} never arrived
            if isinstance(data, str) and data.startswith('{'):
                try:
                    msg = json.loads(data)
                    if isinstance(msg, dict) and msg.get('type') == 'resize':
                        channel.resize_pty(width=int(msg.get('cols', 120)), height=int(msg.get('rows', 40)))
                        continue
                except (ValueError, TypeError):
                    pass
            # Send to SSH - all of it, a paste can be bigger than one window
            try:
                channel.sendall(data.encode('utf-8') if isinstance(data, str) else data)
            except Exception as e:
                logging.info(f"SSH send ended: {e}")
                break

        state['on'] = False
        reader.kill(block=False)

    except paramiko.AuthenticationException:
        logging.info("SSH authentication failed")
        _shell_say(ws, 'SSH login failed - wrong user name, password or key')
    except paramiko.SSHException as e:
        logging.warning(f"SSH error: {e}")
        _shell_say(ws, f'SSH error: {e}')
    except Exception as e:
        logging.warning(f"Shell error: {type(e).__name__}: {e}")
        _shell_say(ws, f'{type(e).__name__}: {e}')
    finally:
        try:
            channel.close()
        except:
            pass
        try:
            ssh.close()
        except:
            pass
        logging.info(f"========================================")
        logging.info(f"SSH SESSION ENDED: {node}")
        logging.info(f"========================================")


# Migration API Routes
@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/migrate', methods=['POST'])
# vm.migrate is the per-VM check's; where the guest may go is helpers.require_guest_node's
@require_auth()
def migrate_vm_api(cluster_id, node, vm_type, vmid):
    """Migrate a VM or container to another node"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # MK: Check pool permission for vm.migrate
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.migrate', vm_type):
        return jsonify({'error': 'Permission denied: vm.migrate'}), 403

    try:
        manager = cluster_managers[cluster_id]
        data = request.json or {}
        target_node = data.get('target')
        online = data.get('online', True)

        if not target_node:
            return jsonify({'error': 'Target node is required'}), 400
        # MK Nov 2026 - a confined caller moves a guest onto a node their guests run on, as
        # clone and restore place one (#1081); asked fresh, it places a guest
        _nerr = require_guest_node(cluster_id, target_node, user=user, max_age=0)
        if _nerr:
            return _nerr
        if is_incus(manager):
            return _incus_migrate(cluster_id, manager, user, node, vm_type, vmid, target_node, data)

        # NS Mar 2026: xapi.vm.migrate for XCP-ng clusters
        if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
            from pegaprox.utils.rbac import has_permission
            if not has_permission(user, 'xapi.vm.migrate'):
                return jsonify({'error': 'Permission denied: xapi.vm.migrate'}), 403

            result = manager.migrate_vm_manual(node, vmid, vm_type, target_node, online)
        else:
            target_storage = data.get('targetstorage')
            with_local_disks = data.get('with-local-disks', False)
            force = data.get('force', False)  # For conntrack state in containers

            # NS: Feb 2026 - Affinity rule enforcement (Issue #73)
            from pegaprox.api.history import check_affinity_violation
            aff = check_affinity_violation(cluster_id, vmid, target_node)
            if aff.get('violation'):
                if aff.get('enforce'):
                    # the message names the rule's other guests, a confined caller gets the rule only
                    why = f"Migration blocked by affinity rule '{aff['rule']}'"
                    if not caller_is_scoped(user, cluster_id):
                        why += f": {aff['message']}"
                    return jsonify({
                        'error': why,
                        'affinity_violation': True, 'rule': aff['rule']
                    }), 409
                else:
                    # MK: just warn, don't block
                    logging.warning(f"Affinity warning for VMID {vmid} -> {target_node}: {aff['message']} (not enforced)")

            migrate_options = {
                'online': online,
                'targetstorage': target_storage,
                'with_local_disks': with_local_disks,
                'force': force
            }
            result = manager.migrate_vm_manual(node, vmid, vm_type, target_node, online, migrate_options)

        if result.get('success'):
            # Audit log
            user = getattr(request, 'session', {}).get('user', 'system')
            details = f"{vm_type.upper()} {vmid} migrated from {node} to {target_node}"
            if online:
                details += " (online)"
            log_audit(user, 'vm.migrated', details, cluster=manager.config.name)

            # NS: Register PegaProx user for this task
            upid = result.get('upid') or result.get('task') or result.get('data')
            if upid:
                register_task_user(upid, user, cluster_id)

            push_immediate_update(cluster_id, delay=0.5)
            return jsonify(result)
        else:
            return jsonify(result), 400
    except Exception as e:
        from pegaprox.core.federation import LeaseRefused
        from pegaprox.core.ha import NoLease
        if isinstance(e, (NoLease, LeaseRefused)) and is_incus(cluster_managers.get(cluster_id)):
            # refused at the exit, nothing went out: answered as every write refused there
            raise
        logging.error(f"[MIGRATE] Unhandled error migrating {vm_type}/{vmid}: {e}", exc_info=True)
        return jsonify({'error': 'Migration failed'}), 500


# MK Dec 2026 - Incus support, phase 3a (#542). An Incus guest moves to another member with
# POST /1.0/instances/<name>?target= (core/incus_migrate.py): cold, live (a VM with
# migration.stateful) or, for a running guest asked to move cold, with restart (stopped,
# moved, started). The affinity rules of PegaProx are the balancer's and are not asked
# here; Incus refuses what it cannot move itself (a guest with backups among it).
def _incus_migrate(cluster_id, manager, user, node, vm_type, vmid, target_node, data):
    """POST .../migrate of an Incus guest, after vm.migrate and the target check."""
    refused = incus_member_refusal(manager, target_node, status=400)
    if refused:
        return refused
    if data.get('targetstorage') not in (None, ''):
        return jsonify({'error': 'An Incus guest moves with its storage: targetstorage is not taken',
                        'code': 'INCUS_NO_TARGETSTORAGE'}), 400
    online, restart = data.get('online', True), data.get('restart', False)
    if not isinstance(online, bool) or not isinstance(restart, bool):
        return jsonify({'error': 'online and restart are true or false'}), 400
    if restart and not user_can_access_vm(user, cluster_id, vmid, 'vm.stop', vm_type):
        # a move with restart shuts a running guest down, which the power route gates by vm.stop
        return jsonify({'error': 'Permission denied: vm.stop (a move with restart shuts the guest down)'}), 403

    def ok(result):
        task = result.get('task') or (result.get('data') if isinstance(result.get('data'), str) else None)
        body = {'success': True, 'task': task, 'data': task}
        body.update({k: result[k] for k in ('message', 'warnings', 'target') if k in result})
        return body
    how = ' (online)' if online else (' (restart)' if restart else '')
    return _incus_write(cluster_id, manager, user, 'migrate_vm_manual',
                        (node, vmid, vm_type, target_node, online, {'restart': restart}),
                        what=f'move of {vm_type} {vmid}',
                        audit=('vm.migrated', f"{vm_type.upper()} {vmid} migrated from {node} to {target_node}{how}"),
                        ok=ok)


# MK Oct 2026 - what the migrate dialog warns about for a guest with snapshots. Proxmox does
# not move a local disk that is part of a snapshot while the VM runs (unless replication has
# it on the target already), and offline it only takes the snapshots along where the storage
# keeps them in the volume: ZFS, btrfs or a qcow2 file. Read only, one call per dialog.
# The volume rules live in core/preflight.py, which checks a whole set of guests that way.
_guest_volumes, _snapshot_family = preflight.guest_volumes, preflight.snapshot_family
_MIG_SNAPSHOTS_LISTED = 50


def _incus_migrate_check(mgr, vmid, vm_type, target, out):
    """The migrate-check of an Incus guest: live_ok, blocks [{code, text}] and warnings of
    core/incus_migrate.migration_check, next to the keys of the Proxmox VE answer, which say
    nothing here. refused is the first block for a target that was asked about."""
    got, bad = _incus_read(mgr, 'migration_check', (vmid, vm_type, target), f'the move check of {vmid}')
    if bad:
        return bad
    got = got if isinstance(got, dict) else {}
    blocks = [{'code': str(b.get('code') or ''), 'text': str(b.get('text') or '')}
              for b in got.get('blocks') or () if isinstance(b, dict)]
    warnings = [w if isinstance(w, dict) else str(w) for w in got.get('warnings') or ()]
    body = dict(out, live_ok=got.get('live_ok') is True, blocks=blocks, warnings=warnings)
    if target is not None:
        body['refused'] = blocks[0]['text'] if blocks else None
    return jsonify(body)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/migrate-check', methods=['GET'])
@require_auth()
def migrate_check_api(cluster_id, node, vm_type, vmid):
    """The snapshots of a guest and its local volumes, for the warnings of the migrate dialog

    refused_targets {node: {version, reason}}: the nodes Proxmox VE moves the guest to neither
    live nor offline, as it carries the guest identity of pve-manager 9.2.33 and newer and they
    run an older one (only nodes the caller sees). With ?target=<node>, refused is the reason
    for that node, None where it is not refused."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': 'vm_type is qemu or lxc'}), 400
    from pegaprox.utils.sanitization import validate_hostname
    if not validate_hostname(node):
        return jsonify({'error': 'Invalid node name'}), 400
    target = request.args.get('target')
    if target is not None and not validate_hostname(target):
        return jsonify({'error': 'Invalid target node name'}), 400
    denied = _require_vm_access(cluster_id, vmid, 'vm.migrate', vm_type)
    if denied:
        return denied

    mgr = cluster_managers[cluster_id]
    out = {'supported': True, 'snapshot_count': 0, 'snapshots': [], 'volumes': [], 'replicated_to': [],
           'refused_targets': {}}
    if target is not None:
        out['refused'] = None
    if is_incus(mgr):
        return _incus_migrate_check(mgr, vmid, vm_type, target, out)
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return jsonify(dict(out, supported=False))
    if not mgr.is_connected:
        return jsonify({'error': 'Cluster not connected', 'offline': True}), 503

    base = f"https://{mgr.host}:{mgr.api_port}/api2/json"

    def _read(path):
        try:
            r = mgr._api_get(base + path)
        except Exception:
            return None
        if r is None or r.status_code != 200:
            return None
        try:
            return r.json().get('data')
        except Exception:
            return None

    snaps = _read(f'/nodes/{node}/{vm_type}/{vmid}/snapshot')
    if not isinstance(snaps, list):
        return jsonify({'error': 'Could not read the snapshots of the guest'}), 502
    snaps = [s for s in snaps if isinstance(s, dict) and s.get('name') and s.get('name') != 'current']

    # MK Dec 2026 - Proxmox VE refuses a guest with an identity to an older node in the call, an
    # offline move as much as a live one. The config is read for it only where the node status
    # (the live view's) has such nodes next to this one
    cfg = None
    try:
        rows = node_map_for_caller(cluster_id, mgr.get_node_status())
    except Exception:
        rows = None
    older = preflight.identity_targets(node, rows)
    if older:
        cfg = _read(f'/nodes/{node}/{vm_type}/{vmid}/config')
        if preflight.has_guest_identity(cfg):
            out['refused_targets'] = {t: {'version': '.'.join(map(str, v)),
                                          'reason': preflight.identity_refusal(cfg, node, t, rows)}
                                      for t, v in sorted(older.items())}
        if target is not None:
            out['refused'] = (out['refused_targets'].get(target) or {}).get('reason')

    if not snaps:
        return jsonify(out)
    snaps.sort(key=lambda s: s.get('snaptime') or 0)
    out['snapshot_count'] = len(snaps)
    out['snapshots'] = [{'name': str(s['name']), 'vmstate': bool(s.get('vmstate'))}
                        for s in snaps[-_MIG_SNAPSHOTS_LISTED:]]

    if cfg is None:
        cfg = _read(f'/nodes/{node}/{vm_type}/{vmid}/config')
    if not isinstance(cfg, dict):
        return jsonify({'error': 'Could not read the configuration of the guest'}), 502
    from pegaprox.api.clusters import cluster_storage_resources
    stores = {s.get('storage'): s for s in (cluster_storage_resources(cluster_id, mgr) or [])
              if isinstance(s, dict) and s.get('node') == node}
    for vol in _guest_volumes(cfg, vm_type):
        st = stores.get(vol['storage'])
        # a storage this node does not list cannot be told apart, so it is not warned about
        if st is None or vol['flagged_shared'] or st.get('shared'):
            continue
        stype = str(st.get('plugintype') or '')
        out['volumes'].append({'key': vol['key'], 'storage': vol['storage'], 'type': stype,
                               'format': vol['format'],
                               'family': _snapshot_family(stype, vol['format'], vm_type)})
    if any(v['family'] == 'zfs' for v in out['volumes']):
        jobs = _read('/cluster/replication')
        out['replicated_to'] = sorted({str(j.get('target')) for j in (jobs or [])
                                       if isinstance(j, dict) and str(j.get('guest')) == str(vmid)
                                       and j.get('target') and not j.get('disable')})
    return jsonify(out)


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>', methods=['DELETE'])
@require_auth()   # vm.delete is the per-VM check's: a pool.admin grant deletes in its pool
def delete_vm_api(cluster_id, node, vm_type, vmid):
    # tenant check
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK: Check pool permission for vm.delete
    user = build_authz_user(request.session.get('user', ''), request.session)
    if not user_can_access_vm(user, cluster_id, vmid, 'vm.delete', vm_type):
        return jsonify({'error': 'Permission denied: vm.delete'}), 403
    denied = _xapi_refusal(cluster_id, user, 'vm.delete')
    if denied: return denied

    manager = cluster_managers[cluster_id]
    data = request.json or {}
    purge = data.get('purge', False)
    destroy_unreferenced = data.get('destroyUnreferenced', False)
    if is_incus(manager):
        # MK Dec 2026 (#542) - the delete is an operation: its grants, ACL row and vmid go once
        # it succeeded, in the manager's done-hook, never on a delete Incus refuses later
        return _incus_write(cluster_id, manager, user, 'delete_vm', (node, vmid, vm_type, purge, destroy_unreferenced),
                            what=f'delete of {vm_type} {vmid}',
                            audit=('vm.deleted', f"{vm_type.upper()} {vmid} delete started on {_sl(node)}"),
                            ok=lambda r: {'message': f'{vm_type.upper()} {vmid} delete started', 'task': r.get('task')})
    
    result = manager.delete_vm(node, vmid, vm_type, purge, destroy_unreferenced)
    
    if result.get('success'):
        usr = getattr(request, 'session', {}).get('user', 'system')
        # MK Sep 2026 - drop the per-VM ACL with the VM. The row is keyed by the NUMERIC
        # vmid, and Proxmox hands out the lowest free one, so a recycled id is the normal
        # case rather than a corner: leave the grant behind and the next guest to land on
        # this number is reachable by the previous one's users, across tenants. The portal's
        # own teardown route has done this since #556 for exactly this reason; the main
        # delete path, which is where almost every VM actually goes, never did.
        # Only on success, so a refused delete does not strip a live VM's grants.
        try:
            if get_db().delete_vm_acl(cluster_id, vmid):
                # the ACL snapshot is cached behind a 30s TTL and every write path is
                # expected to invalidate it - without this the grant outlives the row
                from pegaprox.utils.rbac import invalidate_vm_acls_cache
                invalidate_vm_acls_cache()
        except Exception as e:
            logging.error(f"{vm_type.upper()} {vmid} deleted but its VM ACL was NOT removed: {e} "
                          f"- remove the stale vm_acls row by hand, a recycled VMID would "
                          f"inherit the grant")
            # NS Oct 2026 - and in the audit trail, where an admin looks, as the portal's
            # teardown does: delete_vm_acl raises now instead of answering "no grant"
            log_audit(usr, 'vm.acl_cleanup_failed',
                      f"{vm_type.upper()} {vmid} deleted but its VM ACL is still there - remove it "
                      f"by hand, the next guest on this VMID would inherit it",
                      cluster=manager.config.name)
        if vm_type == 'lxc':
            # MK Jan 2027 - and the OCI run that made it, for the same reason as the ACL
            from pegaprox.api.oci_catalog import forget_container
            forget_container(cluster_id, vmid)
        log_audit(usr, 'vm.deleted', f"{vm_type.upper()} {vmid} deleted from {node}" + (" (purged)" if purge else ""), cluster=manager.config.name)
        broadcast_action('delete', vm_type, str(vmid), {'node': node, 'purge': purge}, cluster_id, usr)
        
        # NS: Register PegaProx user for this task
        upid = result.get('task') or result.get('upid') or result.get('data')
        if upid:
            register_task_user(upid, usr, cluster_id)
        
        # NS: Push immediate update for live UI
        push_immediate_update(cluster_id, delay=0.5)
        
        return jsonify({'message': f'{vm_type.upper()} {vmid} deleted', 'task': result.get('task')})
    else:
        return jsonify({'error': result.get('error', 'Delete failed')}), 500


def _scoped_guests(cluster_id, mgr, wanted, user):
    """(the cluster's guests by VMID, an error answer for a VMID elsewhere or out of reach)"""
    guests = {}
    rows = mgr.get_vm_resources(max_age=2)
    for row in (rows if isinstance(rows, list) else []):
        if isinstance(row, dict) and row.get('type') in ('qemu', 'lxc'):
            try:
                guests[int(row.get('vmid'))] = row
            except (TypeError, ValueError):
                continue
    # one answer for a guest elsewhere and one out of reach: which is which stays unsaid
    refused = [v for v in wanted if v not in guests
               or not user_can_access_vm(user, cluster_id, v, 'vm.migrate', guests[v].get('type'))]
    if refused:
        return guests, (jsonify({'error': f"Not on this cluster or out of reach: "
                                          f"{', '.join(str(v) for v in refused[:20])}"}), 400)
    return guests, None


@bp.route('/api/clusters/<cluster_id>/migration-preflight', methods=['POST'])
@require_auth()   # vm.migrate is asked of every guest named (_scoped_guests), a grant on it counts
def migration_preflight_api(cluster_id):
    """What a migration of these guests inside the cluster would run into

    Body: vms (VMIDs, or {vmid} objects as bulk-migrate takes them, at most 1000), target (a
    node; left out or empty, each guest goes to the node it fits best), online (default
    true), with_local_disks, and mode and parallel as bulk-migrate takes them, for the
    order of the steps; override as bulk-migrate takes it.

    Per guest ready, warning or blocked with the reasons (a block says whether it may be
    overridden) and what an abort leaves behind; the totals, what the target nodes hold
    afterwards and the steps a run would take. The set is placed as a whole: what one
    guest takes on a node counts for the guests after it. Reads only, so a standby
    answers it as well.
    """
    from pegaprox.core import bulk_migrate as bulk
    from pegaprox.utils.sanitization import validate_hostname
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'JSON object required'}), 400
    raw = data.get('vms')
    if not isinstance(raw, list) or not raw or len(raw) > preflight.GUESTS_MAX:
        return jsonify({'error': f'vms is a list of 1 to {preflight.GUESTS_MAX} guests'}), 400
    wanted = _vmid_list([v.get('vmid') if isinstance(v, dict) else v for v in raw])
    if wanted is None:
        return jsonify({'error': 'vms holds something that is no VMID'}), 400
    wanted = list(dict.fromkeys(wanted))
    target = data.get('target') or None
    if target is not None and (not isinstance(target, str) or not validate_hostname(target)):
        return jsonify({'error': 'target is a node name'}), 400
    online, local = data.get('online', True), data.get('with_local_disks', False)
    if not isinstance(online, bool) or not isinstance(local, bool):
        return jsonify({'error': 'online and with_local_disks are true or false'}), 400
    mode, parallel = data.get('mode'), data.get('parallel', 2)
    if mode is not None and mode not in bulk.MODES:
        return jsonify({'error': 'mode is sequential, parallel or all'}), 400
    if mode == 'parallel' and (isinstance(parallel, bool) or not isinstance(parallel, int)
                               or not 2 <= parallel <= bulk.PARALLEL_MAX):
        return jsonify({'error': f'parallel is a number from 2 to {bulk.PARALLEL_MAX}'}), 400
    user = build_authz_user(request.session.get('user', ''), request.session)
    # MK Dec 2026 - vm.migrate of the role as before, or a grant carrying it on every guest named
    # (rbac.vm_grant_carries); which of them the caller reaches is _scoped_guests' question
    from pegaprox.utils.rbac import vm_grant_carries
    if not (has_permission(user, 'vm.migrate')
            or all(vm_grant_carries(user, cluster_id, v, 'vm.migrate') for v in wanted)):
        return jsonify({'error': 'Permission denied', 'code': 'MISSING_PERMISSION', 'required': 'vm.migrate'}), 403
    if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng':
        if not has_permission(user, 'xapi.vm.migrate'):
            return jsonify({'error': 'Permission denied: xapi.vm.migrate'}), 403
    _guests, refused = _scoped_guests(cluster_id, mgr, wanted, user)
    if refused:
        return refused
    override, oerr = _override_ids(dict(data, dry_run=True), wanted)
    if oerr:
        return jsonify({'error': oerr}), 400
    try:
        res = preflight.intra(cluster_id, mgr, wanted, target, online, local, mode, parallel,
                              busy=bulk.busy_vmids(cluster_id), override=override, **_pf_caller(user, cluster_id))
    except Exception as e:
        logging.error(f"[PREFLIGHT] {cluster_id}: {e}", exc_info=True)
        return jsonify({'error': 'The migration preflight failed - see the PegaProx log'}), 500
    return jsonify(res)


@bp.route('/api/clusters/<cluster_id>/vms/bulk-migrate', methods=['POST'])
@require_auth(perms=['vm.migrate'])
def bulk_migrate_api(cluster_id):
    """Migrate several guests to one node

    Body: vms (a list of {vmid, node, type}), target, online (default true).

    With mode the migrations run on the server as a bulk run (#952) and the answer is the
    run (202, {run}), to follow with GET /api/bulk-migrations/<run_id>:
    - mode: sequential (one guest after another: the next starts when the migration
      task before it has ended), parallel (`parallel` at a time, 2-5) or all (every
      migration starts at once and nobody waits for them)
    - with_local_disks: (VMs) move local disks along
    A guest that is not on the cluster or out of the caller's reach refuses the request
    (400); one already there, one another running run still moves and one the migration
    preflight blocks are listed as skipped, with the reason.

    Without mode every migration starts at once, and the answer lists what Proxmox said
    to each start.

    Either way the preflight (POST .../migration-preflight) is asked first: what it blocks
    does not start. override names guests whose blocks may be overridden (too little memory
    or disk space on the target, an enforced affinity rule for an admin, ...), with
    confirm_override: true; that goes to the audit log. dry_run: true starts nothing and
    answers with the preflight and the steps the run would take. A preflight that fails
    starts nothing either (500).
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    mgr = cluster_managers[cluster_id]
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'JSON object required'}), 400
    vms = data.get('vms', [])  # List of {node, vmid, type}
    # NS Jul 2026 (pentest DoS) — cap the batch so one request can't fan out unbounded
    # per-VM cluster-walk + SQLCipher work (a 10 MB body could carry tens of thousands
    # of entries). 1000 is far above any realistic bulk migrate; split larger jobs.
    if isinstance(vms, list) and len(vms) > 1000:
        return jsonify({'error': 'Too many VMs in one request (max 1000). Split into smaller batches.'}), 400
    target_node = data.get('target')
    online = data.get('online', True)

    if not target_node:
        return jsonify({'error': 'Target node is required'}), 400

    if not vms:
        return jsonify({'error': 'No VMs specified'}), 400

    # the single-guest route asks this of an XCP-ng pool, the bulk one never did
    if getattr(mgr, 'cluster_type', 'proxmox') == 'xcpng':
        from pegaprox.utils.rbac import has_permission
        if not has_permission(build_authz_user(request.session.get('user', ''), request.session), 'xapi.vm.migrate'):
            return jsonify({'error': 'Permission denied: xapi.vm.migrate'}), 403
    # MK Nov 2026 - the target of a confined caller, as on the single-guest route, for a run too
    _nerr = require_guest_node(cluster_id, target_node, max_age=0)
    if _nerr:
        return _nerr
    if is_incus(mgr):
        # MK Dec 2026 (#542) - a member of the cluster, before anything moves
        refused = incus_member_refusal(mgr, target_node, status=400)
        if refused:
            return refused
        if not callable(getattr(mgr, 'migrate_vm_manual', None)):
            return incus_missing()

    # by type: 1 == True passed "true or false" here and `is True` below read it as false,
    # so a dry run asked for as 1 migrated the guests
    if not isinstance(data.get('dry_run', False), bool):
        return jsonify({'error': 'dry_run is true or false'}), 400
    if data.get('mode') is not None or data.get('dry_run') is True:
        return _start_bulk_run(cluster_id, mgr, data)

    # a target in another shape (['pve2']) broke the preflight, and Proxmox still read it as a node
    from pegaprox.utils.sanitization import validate_hostname
    if not isinstance(target_node, str) or not validate_hostname(target_node):
        return jsonify({'error': 'Target node is required'}), 400
    if not isinstance(vms, list) or not all(isinstance(v, dict) and v.get('node') and v.get('type') in ('qemu', 'lxc')
                                             for v in vms):
        return jsonify({'error': 'vms is a list of {vmid, node, type}'}), 400
    # MK Nov 2026 - each guest's node goes into the migrate call's path, and the checks below
    # look at its VMID only: 'n1/qemu/200/migrate?' moved guest 200 in the name of guest 100
    if getattr(mgr, 'cluster_type', 'proxmox') not in ('xcpng', 'esxi') and not all(
            isinstance(v['node'], str) and validate_hostname(v['node']) for v in vms):
        return jsonify({'error': 'Invalid node name'}), 400
    wanted = _vmid_list([v.get('vmid') for v in vms])
    if wanted is None:
        return jsonify({'error': 'vms holds something that is no VMID'}), 400
    override, oerr = _override_ids(data, wanted)
    if oerr:
        return jsonify({'error': oerr}), 400

    user = getattr(request, 'session', {}).get('user', 'system')

    # NS Aug 2026 (audit) — the single-VM migrate gates every vmid via user_can_access_vm, but this
    # bulk twin only had the cluster gate, so a VM-ACL/pool-scoped user could relocate foreign VMs
    # by listing their vmids. Build the authz user once and skip (don't abort on) each VM the caller
    # isn't scoped to.
    # NS Oct 2026 - as the API token acts, not as its owner's stored record (#1047)
    _authz_user = build_authz_user(request.session['user'], request.session)

    # LW: Feb 2026 - enforced violations skip that VM but don't abort the whole batch
    # MK Oct 2026 - the preflight judges the affinity rules now, with everything else it checks,
    # and skips what a bulk run moves already, as the dry run of the same body says
    from pegaprox.core import bulk_migrate as bulk
    reach = [v for v, vm in zip(wanted, vms)
             if user_can_access_vm(_authz_user, cluster_id, v, 'vm.migrate', vm.get('type', 'qemu'))]
    verdicts = _bulk_preflight(cluster_id, mgr, reach, target_node, online is not False, False, None, 1,
                               _authz_user, override, busy=bulk.busy_vmids(cluster_id))
    if verdicts is None:
        return jsonify({'error': 'The migration preflight failed - see the PegaProx log'}), 500
    log_audit(user, 'vm.bulk_migrated', f"Bulk migration of {len(vms)} VMs to {target_node}", cluster=mgr.config.name)
    _audit_overrides(user, mgr, f"Bulk migration to {target_node}", verdicts)

    results = []
    for vmid, vm in zip(wanted, vms):
        if vmid not in reach:
            results.append({
                'vmid': vmid, 'success': False, 'task': None,
                'error': 'Permission denied: vm.migrate'
            })
            continue

        pv = verdicts.get(vmid)
        if pv and not preflight.moving(pv):
            results.append({'vmid': vmid, 'success': False, 'task': None, 'error': preflight.block_note(pv)})
            continue

        if is_incus(mgr):
            restart = data.get('restart') is True
            if restart and not user_can_access_vm(_authz_user, cluster_id, vmid, 'vm.stop', vm.get('type', 'qemu')):
                results.append({'vmid': vmid, 'success': False, 'task': None,
                                'error': 'Permission denied: vm.stop (a move with restart shuts it down)'})
                continue
            # each move for the caller checked above; the manager refuses one without (#542)
            result = mgr.migrate_vm_manual(vm['node'], vmid, vm['type'], target_node, online is not False,
                                           {'restart': restart}, caller=incus_caller(_authz_user, cluster_id))
        else:
            result = mgr.migrate_vm_manual(vm['node'], vmid, vm['type'], target_node, online)

        # NS: Register PegaProx user for each migration task
        if result.get('task') or result.get('upid'):
            register_task_user(result.get('task') or result.get('upid'), user, cluster_id)

        results.append({
            'vmid': vmid,
            'success': result.get('success', False),
            'task': result.get('task'),
            'error': result.get('error')
        })
    
    # NS: Push immediate update for live UI (all migrations started)
    push_immediate_update(cluster_id, delay=0.5)
    
    return jsonify({
        'results': results,
        'total': len(vms),
        'successful': sum(1 for r in results if r['success'])
    })


# MK Oct 2026 (#952) - a bulk migration as a run on the server: one guest after another,
# a few at a time or all at once, followed per guest (core/bulk_migrate.py). The checks are
# those of the call above and of the node route, made before anything starts; the run
# asks again before each guest whether its starter may still move it.
_BULK_HOW = {'sequential': 'one at a time', 'parallel': '{n} at a time', 'all': 'all at once'}


def _override_ids(data, wanted):
    """The guests whose overridable blocks the caller overrides, (ids, error): a list of their
    VMIDs in override, and confirm_override: true beside it"""
    raw = data.get('override')
    if raw in (None, []):
        return set(), None
    ids = _vmid_list(raw) if isinstance(raw, list) and len(raw) <= 1000 else None
    if ids is None:
        return set(), 'override is a list of VMIDs'
    if not set(ids) <= set(wanted):
        return set(), 'override names a guest this request does not move'
    if data.get('confirm_override') is not True and data.get('dry_run') is not True:
        return set(), 'Overriding a block of the migration preflight needs confirm_override: true'
    return set(ids), None


def _pf_caller(user, cluster_id):
    """What the preflight takes of the caller: confined to some guests or not, and whether
    they may override an enforced affinity rule. MK Oct 2026 - only whoever may change the
    rules (history.py: an admin) may: the single migrate and the node's migrate-all refuse
    such a move to everyone, and bulk-migrate let a VM-ACL user past an admin's rule."""
    from pegaprox.utils.rbac import acts_as_admin
    return {'scoped': caller_is_scoped(user, cluster_id), 'affinity_override': acts_as_admin(user)}


def _bulk_preflight(cluster_id, mgr, vmids, target, online, local, mode, parallel, user, override,
                    backups=False, busy=(), shared=False):
    """{vmid: preflight row} of a bulk migration that starts now, None when the preflight
    broke: nothing starts then. Going on "as before the preflight existed" meant no check at
    all, the affinity check it replaced among them.

    shared: MK Jan 2027 - the reasons become the notes of a run, whose rows go to every account
    that may see their guest (_bulk_view), so they get the wording of a confined caller: no
    other guest, no figures of a node. What is checked and each verdict stay the same."""
    caller = _pf_caller(user, cluster_id)
    if shared:
        caller['scoped'] = True
    try:
        res = preflight.intra(cluster_id, mgr, vmids, target, online, local, mode, parallel, busy=busy,
                              override=override, backups=backups, **caller)
    except Exception as e:
        logging.error(f"[PREFLIGHT] bulk migration to {target} on {cluster_id}: {e}", exc_info=True)
        return None
    return {r['vmid']: r for r in res['guests']}


def _audit_overrides(usr, mgr, what, verdicts):
    done = [r for r in verdicts.values() if r.get('overridden')]
    if done:
        log_audit(usr, 'vm.migrate_block_overridden',
                  f"{what}: blocks of the migration preflight overridden for "
                  + '; '.join(f"{r['vmid']} ({preflight.block_note(r)})" for r in done[:20])
                  + (' ...' if len(done) > 20 else ''), cluster=mgr.config.name,
                  cluster_id=getattr(mgr, 'id', None))


def _start_bulk_run(cluster_id, mgr, data):
    from pegaprox.core import bulk_migrate as bulk
    from pegaprox.utils.sanitization import validate_hostname
    dry_run = data.get('dry_run') is True
    mode = data.get('mode')
    if mode not in bulk.MODES and not (dry_run and mode is None):
        return jsonify({'error': 'mode is sequential, parallel or all'}), 400
    parallel = 1
    if mode == 'parallel':
        parallel = data.get('parallel', 2)
        if isinstance(parallel, bool) or not isinstance(parallel, int) or not 2 <= parallel <= bulk.PARALLEL_MAX:
            return jsonify({'error': f'parallel is a number from 2 to {bulk.PARALLEL_MAX}'}), 400
    online, local = data.get('online', True), data.get('with_local_disks', False)
    if not isinstance(online, bool) or not isinstance(local, bool):
        return jsonify({'error': 'online and with_local_disks are true or false'}), 400
    target = data.get('target')
    if not isinstance(target, str) or not validate_hostname(target):
        return jsonify({'error': 'Target node is required'}), 400
    restart = data.get('restart', False)
    if is_incus(mgr):
        # MK Dec 2026 (#542) - an Incus guest takes its disks along anyway; restart moves a
        # running guest cold (stopped, moved, started) where online is false
        if local:
            return jsonify({'error': 'An Incus guest moves with its storage: with_local_disks is not taken'}), 400
        if not isinstance(restart, bool):
            return jsonify({'error': 'restart is true or false'}), 400
    if getattr(mgr, 'cluster_type', 'proxmox') in ('proxmox', 'incus'):
        nodes = mgr.get_node_status() or {}
        if target not in nodes:
            return jsonify({'error': f'{target} is no node of this cluster'}), 400
        tinfo = nodes.get(target) or {}
        if tinfo.get('offline') or tinfo.get('status', 'online') != 'online':
            return jsonify({'error': f'{target} is not online'}), 400

    wanted = _vmid_list([v.get('vmid') if isinstance(v, dict) else v for v in data.get('vms')]) \
        if isinstance(data.get('vms'), list) else None
    if wanted is None:
        return jsonify({'error': 'vms holds something that is no VMID'}), 400
    wanted = list(dict.fromkeys(wanted))

    user = build_authz_user(request.session.get('user', ''), request.session)
    guests, refused = _scoped_guests(cluster_id, mgr, wanted, user)
    if refused:
        return refused

    override, oerr = _override_ids(data, wanted)
    if oerr:
        return jsonify({'error': oerr}), 400
    busy = bulk.busy_vmids(cluster_id)
    # MK Oct 2026 - what the preflight blocks (an enforced affinity rule among it) is skipped
    # with its reason, unless the caller overrides a block that may be overridden
    if dry_run:
        try:
            res = preflight.intra(cluster_id, mgr, wanted, target, online, local, mode, parallel, busy=busy,
                                  override=override, **_pf_caller(user, cluster_id))
        except Exception as e:
            logging.error(f"[PREFLIGHT] dry run of a bulk migration to {target}: {e}", exc_info=True)
            return jsonify({'error': 'The migration preflight failed - see the PegaProx log'}), 500
        return jsonify({'dry_run': True, 'preflight': res, 'steps': res['steps']})
    # the notes of the run: a block as the starter reads it told a customer with one guest in the
    # run who else is in its HA rule and the memory of a node they may not see
    verdicts = _bulk_preflight(cluster_id, mgr, wanted, target, online, local, mode, parallel, user, override,
                               busy=busy, shared=True)
    if verdicts is None:
        return jsonify({'error': 'The migration preflight failed - see the PegaProx log'}), 500
    rows = []
    for vmid in wanted:
        g = guests[vmid]
        pv = verdicts.get(vmid)
        if g.get('node') == target:
            rows.append(bulk.new_row(g, 'skipped', f'Already on {target}'))
        elif vmid in busy:
            rows.append(bulk.new_row(g, 'skipped', 'Another bulk migration moves it already'))
        elif pv and not preflight.moving(pv):
            rows.append(bulk.new_row(g, 'skipped', preflight.block_note(pv)))
        else:
            rows.append(bulk.new_row(g))
    if not any(r['state'] == bulk.WAITING for r in rows):
        return jsonify({'error': 'None of these guests is left to migrate',
                        'skipped': [{'vmid': r['vmid'], 'reason': r['note']} for r in rows]}), 400

    usr = request.session.get('user', 'system')
    from pegaprox.utils.audit import get_client_ip
    run = bulk.BulkRun(cluster_id, mgr.config.name, usr, request.session, get_client_ip(), target, mode,
                       parallel, online, local, rows)
    run.restart = is_incus(mgr) and restart is True
    try:
        bulk.register(run)
    except bulk.TooMany as e:
        return jsonify({'error': str(e)}), 409
    moving = [str(r['vmid']) for r in rows if r['state'] == bulk.WAITING]
    log_audit(usr, 'vm.bulk_migrated',
              f"Bulk migration {run.id} of {len(moving)} guest(s) to {target}, "
              f"{_BULK_HOW[mode].format(n=parallel)} ({', '.join(moving[:50])}{' ...' if len(moving) > 50 else ''})",
              cluster=mgr.config.name)
    _audit_overrides(usr, mgr, f"Bulk migration {run.id} to {target}",
                     {v: r for v, r in verdicts.items() if str(v) in moving})
    bulk.launch(run)
    warned = sum(1 for r in verdicts.values() if r['verdict'] == preflight.WARNING)
    return jsonify({'run': run.view(run.rows_copy(), me=usr),
                    'preflight': {'checked': bool(verdicts), 'warnings': warned}}), 202


def _bulk_view(run, with_rows=True):
    """The run as the caller may see it, None when they may see none of it: the cluster out
    of their reach, or not one of its guests theirs to see"""
    if run is None:
        return None
    ok, _err = check_cluster_access(run.cluster_id)
    if not ok:
        return None
    rows = scope_vm_rows(run.cluster_id, run.rows_copy())
    if not rows:
        return None
    return run.view(rows, with_rows=with_rows, me=request.session.get('user', ''))


def _may_cancel(run):
    """Who started it, or a caller with vm.migrate on the whole cluster (an admin, an
    operator of the tenant that owns it): not one confined to some of its guests"""
    user = build_authz_user(request.session.get('user', ''), request.session)
    from pegaprox.utils.rbac import has_permission, acts_as_account
    # MK Jan 2027 - the starter's name on an API token of a narrower role is not the starter:
    # such a token has the runs it started itself
    tid = request.session.get('token_id')
    if request.session.get('user') == run.user and (
            acts_as_account(user) or (tid is not None and tid == run._session.get('token_id'))):
        return True
    return has_permission(user, 'vm.migrate') and not caller_is_scoped(user, run.cluster_id)


@bp.route('/api/bulk-migrations', methods=['GET'])
@require_auth(perms=['vm.view'])
def list_bulk_migrations():
    """Bulk migrations of the last hour

    The runs on the clusters the caller reaches, newest first, with their counts and
    without the guests. A run counts only the guests the caller may see. They run in the
    process of the active instance: a restart ends them."""
    from pegaprox.core import bulk_migrate as bulk
    out = []
    for run in bulk.runs():
        view = _bulk_view(run, with_rows=False)
        if view:
            out.append(view)
    return jsonify({'runs': out})


@bp.route('/api/bulk-migrations/<run_id>', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_bulk_migration(run_id):
    """One bulk migration, a line per guest

    Each guest with its state (wait, migrating, done, started, failed, skipped, cancelled,
    unknown), a note, its task and the node it went to; may_cancel says whether the
    caller may cancel the rest."""
    from pegaprox.core import bulk_migrate as bulk
    run = bulk.get(run_id)
    view = _bulk_view(run)
    if not view:
        return jsonify({'error': 'Bulk migration not found'}), 404
    view['may_cancel'] = view['state'] == 'running' and not view['cancelled_by'] and _may_cancel(run)
    return jsonify({'run': view})


@bp.route('/api/bulk-migrations/<run_id>/cancel', methods=['POST'])
@require_auth(perms=['vm.migrate'])
def cancel_bulk_migration(run_id):
    """Cancel the rest of a bulk migration

    No further guest starts. What is migrating finishes in Proxmox; the guests not
    started stay where they are."""
    from pegaprox.core import bulk_migrate as bulk
    run = bulk.get(run_id)
    if not _bulk_view(run, with_rows=False):
        return jsonify({'error': 'Bulk migration not found'}), 404
    if not _may_cancel(run):
        return jsonify({'error': 'Only who started it, or someone who migrates on the whole '
                                 'cluster, cancels a bulk migration'}), 403
    usr = request.session.get('user', 'system')
    if not bulk.cancel(run, usr):
        return jsonify({'error': 'This bulk migration is over'}), 409
    waiting = sum(1 for r in run.rows_copy() if r['state'] == bulk.WAITING)
    log_audit(usr, 'vm.bulk_migrate_cancelled',
              f"Bulk migration {run.id} to {run.target} (started by {run.user}): {waiting} guest(s) "
              f"not started", cluster=run.cluster_name, cluster_id=run.cluster_id)
    # the answer of the detail route: the rest is cancelled, there is nothing left to cancel
    view = _bulk_view(run) or {}
    view['may_cancel'] = False
    return jsonify({'run': view})


@bp.route('/api/clusters/<cluster_id>/fingerprint', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_fingerprint_api(cluster_id):
    """Get cluster SSL fingerprint for remote migration"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    manager = cluster_managers[cluster_id]
    result = manager.get_cluster_fingerprint()
    
    if result.get('success'):
        return jsonify(result)
    else:
        return jsonify({'error': result.get('error', 'Failed: fingerprint')}), 500


@bp.route('/api/clusters/<cluster_id>/vms/<node>/<vm_type>/<int:vmid>/remote-migrate', methods=['POST'])
@require_auth(perms=['vm.migrate'])
def remote_migrate_vm_api(cluster_id, node, vm_type, vmid):
    """Cross-cluster remote migration"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    # NS Jul 2026 (route-authz contract) — cross-cluster migrate is state-changing on
    # this VM; gate it per-VM like the local migrate/clone routes (was missing).
    denied = _require_vm_access(cluster_id, vmid, 'vm.migrate', vm_type)
    if denied: return denied

    # MK Dec 2026 (#806) - as in its cluster-level twin: the copy a failed-over guest runs as
    # leaves its cluster only by its failback, the one left at the source not at all, and a
    # copy kept (delete_source off) is a third one on a cluster PegaProx does not hold. This
    # is also the route a migration from another site lands on
    from pegaprox.background.sr_fence import move_refusal
    _moved = move_refusal(cluster_id, vmid)
    if _moved:
        return jsonify({'error': _moved, 'code': 'SR_FAILED_OVER'}), 409

    manager = cluster_managers[cluster_id]
    data = request.json or {}

    target_endpoint = data.get('target_endpoint')
    target_storage = data.get('target_storage')
    target_bridge = data.get('target_bridge')
    target_vmid = data.get('target_vmid')
    online = data.get('online', True)
    delete_source = data.get('delete_source', True)
    bwlimit = data.get('bwlimit')
    
    user = build_authz_user(request.session.get('user', ''), request.session)
    _qwarn = None
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        # NS Oct 2026 (#1088, #1048) - an XCP-ng pool logs into the target with stored
        # credentials, so the target is a registered pool, never a URL from the request
        from pegaprox.utils.rbac import has_permission
        if not has_permission(user, 'xapi.vm.migrate'):
            return jsonify({'error': 'Permission denied: xapi.vm.migrate'}), 403
        target_cluster = data.get('target_cluster')
        if not isinstance(target_cluster, str) or not all([target_cluster, target_storage, target_bridge]):
            return jsonify({'error': 'target_cluster (a registered XCP-ng pool), target_storage '
                                     'and target_bridge are required'}), 400
        target_mgr = cluster_managers.get(target_cluster)
        if (target_cluster == cluster_id or target_mgr is None
                or getattr(target_mgr, 'cluster_type', 'proxmox') != 'xcpng'):
            return jsonify({'error': 'Target must be another XCP-ng pool registered in PegaProx'}), 400
        ok, err = check_cluster_access(target_cluster)
        if not ok:
            return err
        if caller_is_scoped(user, target_cluster):
            return jsonify({'error': 'Access denied to target cluster'}), 403
        # MK Oct 2026 - the tenant quota, as for every other way a guest lands on a cluster;
        # migrate_send moves it, so between two pools both counted for the tenant it adds nothing
        from pegaprox.utils.rbac import landing_adds, quota_tenant
        _qerr, _qwarn = tenant_quota_gate(
            user, f'migration of {vm_type} {vmid} to another pool',
            lambda: landing_adds(quota_tenant(user), target_cluster, guest_size(manager, node, vm_type, vmid),
                                 source_cluster=cluster_id, source_removed=True),
            cluster=getattr(target_mgr.config, 'name', target_cluster),
            hold={'cluster_id': target_cluster, 'vmid': vmid})
        if _qerr:
            return _qerr
        result = manager.remote_migrate_vm(
            node, vmid, vm_type, None, target_storage, target_bridge,
            target_vmid, online, delete_source, bwlimit, target_pool=target_mgr)
    else:
        if not all([target_endpoint, target_storage, target_bridge]):
            return jsonify({'error': 'target_endpoint, target_storage, and target_bridge are required'}), 400
        # same rule as XHM: removing the source guest is vm.delete, not vm.migrate
        if delete_source and not user_can_access_vm(user, cluster_id, vmid, 'vm.delete', vm_type):
            return jsonify({'error': 'Access denied: removing the source guest needs '
                                     'vm.delete on it'}), 403
        # MK Nov 2026 - the tunnel version of the target node when the caller read it there
        # (a migration from another site, core/federation_migrate.py)
        _tunnel = migration_tunnel.known(data.get('target_tunnel'))
        if _tunnel is not None:
            why = migration_tunnel.refusal_to(manager, node, vm_type, _tunnel, 'the target node')
            if why:
                return jsonify({'error': why, 'code': migration_tunnel.CODE}), 409
        result = manager.remote_migrate_vm(
            node, vmid, vm_type,
            target_endpoint, target_storage, target_bridge,
            target_vmid, online, delete_source, bwlimit
        )
    
    if result.get('success'):
        # NS: Register PegaProx user for this task
        user = getattr(request, 'session', {}).get('user', 'system')
        upid = result.get('task') or result.get('upid')
        if upid:
            register_task_user(upid, user, cluster_id)
        # MK Dec 2026 - asked for, not done: the task says how it ends. The endpoint carries
        # the token secret of the target, only its host goes into the entry
        log_audit(user, 'vm.remote_migrate_requested',
                  f"{vm_type.upper()} {vmid} remote migration to {_remote_target_said(data)} requested"
                  + (', source kept' if not delete_source else '') + (f" (task {upid})" if upid else ''),
                  cluster=getattr(getattr(manager, 'config', None), 'name', cluster_id))
        
        # NS: Push immediate update for live UI
        push_immediate_update(cluster_id, delay=0.5)
        
        return jsonify({'message': f'Remote migration started for {vm_type}/{vmid}', 'task': result.get('task'),
                        **({'quota_warning': _qwarn} if _qwarn else {})})
    else:
        return jsonify({'error': result.get('error', 'Remote migration failed')}), \
            409 if result.get('code') == 'NOT_RUNNING' else 500


def _vmid_or_none(value):
    got = _vmid_list([value]) if value not in (None, '') else None
    return got[0] if got else None


def _cross_preflight_args(data, storage_map, bridge_map):
    """The flags and maps of a cross-cluster body the preflight takes: (dict, error)"""
    flags = {}
    for name, default in (('dry_run', False), ('online', True), ('force_online', False), ('delete_source', True)):
        flags[name] = data.get(name, default)
    if not isinstance(flags['dry_run'], bool):
        return None, 'dry_run is true or false'
    # MK Oct 2026 - a map in another shape was dropped without a word
    for value, name in ((storage_map, 'target_storage_map'), (bridge_map, 'target_bridge_map')):
        if value not in (None, '', {}) and not isinstance(value, dict):
            return None, f'{name} must be an object of source to target names'
    smap, err = preflight.map_arg(storage_map if isinstance(storage_map, dict) else None, 'target_storage_map')
    if err:
        return None, err
    bmap, err = preflight.map_arg(bridge_map if isinstance(bridge_map, dict) else None, 'target_bridge_map')
    if err:
        return None, err
    return dict(flags, storage_map=smap, bridge_map=bmap), None


def _cross_preflight_for(data, src_id, tgt_id, vmids, vm_type, target_node, storage_map, target_storage,
                         bridge_map, target_bridge, target_vmid, online, force_online, delete_source, user):
    """The preflight a cross-cluster migration starts with: (result or None, an answer to
    return instead of migrating: the dry run, a 400, the 409 of a block or a 500 when the
    preflight broke)"""
    args, err = _cross_preflight_args(data, storage_map, bridge_map)
    if err:
        return None, (jsonify({'error': err}), 400)
    override, err = _override_ids(data, vmids)
    if err:
        return None, (jsonify({'error': err}), 400)
    # MK Oct 2026 - a real run leaves the quota to the gate before it, which holds the room
    # for the guest; weighed here again the guest counted twice and a copy that fit was refused
    try:
        pf = preflight.cross(src_id, cluster_managers[src_id], tgt_id, cluster_managers[tgt_id], vmids, target_node,
                             storage_map=args['storage_map'], target_storage=None if args['storage_map'] else target_storage,
                             bridge_map=args['bridge_map'],
                             target_bridge=None if args['bridge_map'] else (target_bridge or 'vmbr0'),
                             target_vmid=_vmid_or_none(target_vmid), online=bool(online),
                             force_online=bool(force_online), delete_source=bool(delete_source), may_delete=True,
                             user=user, vm_type=vm_type, scoped=caller_is_scoped(user, src_id), override=override,
                             backups=args['dry_run'], quota=args['dry_run'])
    except Exception as e:
        # a broken preflight starts nothing: what it would have blocked was let through
        logging.error(f"[PREFLIGHT] cross-cluster {src_id} -> {tgt_id}: {e}", exc_info=True)
        return None, (jsonify({'error': 'The migration preflight failed - see the PegaProx log'}), 500)
    if args['dry_run']:
        return pf, (jsonify({'dry_run': True, 'preflight': pf, 'steps': pf['steps']}), 200)
    row = pf['guests'][0]
    if not preflight.moving(row):
        out = {'error': f"The migration preflight blocks it: {preflight.block_note(row)}", 'preflight': pf}
        if any(r['code'] == 'tunnel_too_old' for r in row['reasons']):
            out['code'] = migration_tunnel.CODE
        return pf, (jsonify(out), 409)
    return pf, None


def _incus_cross_refusal(source_id, target_id):
    """400 NOT_ON_INCUS when either cluster of a cross-cluster move is an Incus one, None
    otherwise. MK Dec 2026 (#542) - these routes are no /api/clusters/<id> routes, so the gate
    of core/incus_routes.py never saw them, and they would send a Proxmox VE remote migration
    to or from an Incus cluster. Since phase 4a an Incus guest moves to another cluster with
    Hypervisor Migration (api/xhm.py), and the answer says so. Asked after the access checks,
    so a caller learns nothing of a cluster out of their reach."""
    from pegaprox.core.incus_routes import NOT_ON_INCUS
    for cid in (source_id, target_id):
        if is_incus(cluster_managers.get(cid)):
            return jsonify(dict(NOT_ON_INCUS, error=INCUS_CROSS_CLUSTER_TEXT)), 400
    return None


# MK Dec 2026 - phase 4a (#542); federation_relay says the same for a move between sites
INCUS_CROSS_CLUSTER_TEXT = ('A guest moves to or from an Incus cluster with Hypervisor Migration (an '
                            'admin\'s, cold), not with the migration between clusters')


@bp.route('/api/cross-cluster-migrate/preflight', methods=['POST'])
@require_auth(perms=['vm.migrate'])
def cross_cluster_preflight_api():
    """What a migration of guests to another cluster would run into

    Body as POST /api/cross-cluster-migrate takes it - source_cluster, target_cluster,
    target_node, target_storage or target_storage_map, target_bridge or target_bridge_map,
    target_vmid, online, force_online, delete_source - with vms (a list of up to 100 VMIDs)
    in place of vmid where several guests go.

    Per guest ready, warning or blocked with the reasons and what an abort leaves behind:
    the storage and bridge maps against the target node, its memory and CPU with the whole
    set on it, the VMID there and the tenant's range and quota, the CPU type, snapshots,
    devices, HA and replication on the source, the newest backup, and whether the transfer
    network of the target is used. The totals and the steps of the migration. Reads only,
    so a standby answers it as well.
    """
    from pegaprox.utils.sanitization import validate_hostname
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'JSON object required'}), 400
    src_id, tgt_id = data.get('source_cluster'), data.get('target_cluster')
    if not isinstance(src_id, str) or not isinstance(tgt_id, str) or not src_id or not tgt_id or src_id == tgt_id:
        return jsonify({'error': 'source_cluster and target_cluster are two different clusters'}), 400
    raw = data.get('vms') if data.get('vms') is not None else [data.get('vmid')]
    if not isinstance(raw, list) or not raw or len(raw) > preflight.CROSS_GUESTS_MAX:
        return jsonify({'error': f'vms is a list of 1 to {preflight.CROSS_GUESTS_MAX} guests'}), 400
    wanted = _vmid_list([v.get('vmid') if isinstance(v, dict) else v for v in raw])
    if wanted is None:
        return jsonify({'error': 'vms holds something that is no VMID'}), 400
    wanted = list(dict.fromkeys(wanted))
    target_node = data.get('target_node')
    if not isinstance(target_node, str) or not validate_hostname(target_node):
        return jsonify({'error': 'Target node is required for cross-cluster migration'}), 400
    vm_type = data.get('vm_type', 'qemu')
    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': 'vm_type is qemu or lxc'}), 400
    target_vmid = data.get('target_vmid')
    if target_vmid not in (None, '') and (_vmid_or_none(target_vmid) is None or len(wanted) > 1):
        return jsonify({'error': 'target_vmid is one VMID, for a single guest'}), 400
    for name in ('target_storage', 'target_bridge'):
        if data.get(name) not in (None, '') and (not isinstance(data[name], str) or not preflight.NAME_RE.match(data[name])):
            return jsonify({'error': f'{name} is a name'}), 400
    if src_id not in cluster_managers:
        return jsonify({'error': 'Source cluster not found'}), 404
    if tgt_id not in cluster_managers:
        return jsonify({'error': 'Target cluster not found'}), 404
    ok, err = check_cluster_access(src_id)
    if not ok:
        return err
    ok, err = check_cluster_access(tgt_id)
    if not ok:
        return err
    refused = _incus_cross_refusal(src_id, tgt_id)
    if refused:
        return refused
    user = build_authz_user(request.session.get('user', ''), request.session)
    src_rows = cluster_managers[src_id].get_vm_resources(max_age=2)
    kinds = {}
    for row in (src_rows if isinstance(src_rows, list) else []):
        if isinstance(row, dict) and row.get('type') in ('qemu', 'lxc'):
            kinds[str(row.get('vmid'))] = row['type']
    for vmid in wanted:
        if not user_can_access_vm(user, src_id, vmid, 'vm.migrate', kinds.get(str(vmid), vm_type)):
            return jsonify({'error': 'Access denied to this VM (vm.migrate)'}), 403
    if caller_is_scoped(user, tgt_id):
        return jsonify({'error': 'Access denied to the target cluster'}), 403
    args, err = _cross_preflight_args(dict(data, dry_run=False), data.get('target_storage_map'),
                                      data.get('target_bridge_map'))
    if err:
        return jsonify({'error': err}), 400
    override, err = _override_ids(dict(data, dry_run=True), wanted)
    if err:
        return jsonify({'error': err}), 400
    delete_source = bool(args['delete_source'])
    may_delete = not delete_source or all(
        user_can_access_vm(user, src_id, v, 'vm.delete', kinds.get(str(v), vm_type)) for v in wanted)
    try:
        res = preflight.cross(src_id, cluster_managers[src_id], tgt_id, cluster_managers[tgt_id], wanted, target_node,
                              storage_map=args['storage_map'],
                              target_storage=None if args['storage_map'] else data.get('target_storage'),
                              bridge_map=args['bridge_map'],
                              target_bridge=None if args['bridge_map'] else (data.get('target_bridge') or 'vmbr0'),
                              target_vmid=_vmid_or_none(target_vmid), online=bool(args['online']),
                              force_online=bool(args['force_online']), delete_source=delete_source,
                              may_delete=may_delete, user=user, vm_type=vm_type,
                              scoped=caller_is_scoped(user, src_id), override=override)
    except Exception as e:
        logging.error(f"[PREFLIGHT] cross-cluster {src_id} -> {tgt_id}: {e}", exc_info=True)
        return jsonify({'error': 'The migration preflight failed - see the PegaProx log'}), 500
    return jsonify(res)


def _remote_target_said(data):
    """Where a remote migration goes, for the audit: the target pool of an XCP-ng one, the
    host= of a Proxmox VE endpoint (never the endpoint itself, which holds the token)."""
    pool = data.get('target_cluster')
    if isinstance(pool, str) and pool:
        return f"pool {pool}"
    for part in str(data.get('target_endpoint') or '').split(','):
        key, _, value = part.partition('=')
        if key.strip() == 'host' and value.strip():
            return value.strip()[:253]
    return 'another cluster'


@bp.route('/api/cross-cluster-migrate', methods=['POST'])
@require_auth(perms=['vm.migrate'])
def cross_cluster_migrate_api():
    """
    High-level cross-cluster migration API
    
    MK: This is the fancy one - migrates VMs between completely separate
    Proxmox clusters using SSH tunnels. Takes care of:
    - Creating temp API tokens on target
    - Setting up SSH tunnel for migration traffic
    - Cleaning up tokens after migration
    
    Known issue: For large VMs (>50GB disk), online migration may fail with
    "401 Unauthorized" during RAM sync due to Proxmox WebSocket ticket timeout.
    Workaround: Use offline migration for large VMs.
    """
    data = request.json or {}
    
    source_cluster_id = data.get('source_cluster')
    target_cluster_id = data.get('target_cluster')
    vmid = data.get('vmid')
    vm_type = data.get('vm_type', 'qemu')
    source_node = data.get('source_node')
    target_node = data.get('target_node')
    target_storage = data.get('target_storage')
    # per-storage mapping: {"local-lvm": "ceph-pool", "local": "nfs-stor"} → PVE format "local-lvm:ceph-pool,local:nfs-stor"
    storage_map = data.get('target_storage_map')
    if storage_map and isinstance(storage_map, dict):
        target_storage = ','.join(f"{s}:{t}" for s, t in storage_map.items())
    # per-NIC bridge mapping: {"vmbr0": "vmbr1", "vmbr1": "vmbr2"} → PVE format "vmbr0:vmbr1,vmbr1:vmbr2"
    # NS: Apr 2026 - was using = instead of : (#274), PVE remote_migrate uses same format as target-storage
    bridge_map = data.get('target_bridge_map')
    if bridge_map and isinstance(bridge_map, dict):
        target_bridge = ','.join(f"{s}:{t}" for s, t in bridge_map.items())
    else:
        target_bridge = data.get('target_bridge', 'vmbr0')
    target_vmid = data.get('target_vmid')
    online = data.get('online', True)
    force_online = data.get('force_online', False)  # Override automatic offline for large disks
    delete_source = data.get('delete_source', True)
    bwlimit = data.get('bwlimit', 0)  # 0 = no limit (maximum speed to beat ticket timeout)
    
    # MK Oct 2026 - checked as the preflight route checks it: a node as a list broke the
    # preflight and the migration started anyway
    from pegaprox.utils.sanitization import validate_hostname
    if not isinstance(target_node, str) or not validate_hostname(target_node):
        return jsonify({'error': 'Target node is required for cross-cluster migration'}), 400
    # NS Oct 2026 (#1048) - the gates and the migration have to mean the same guest. '0100'
    # or ' 100' missed the ACL row of VM 100 and got decided by the role instead.
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return jsonify({'error': 'vmid must be a number'}), 400

    if source_cluster_id not in cluster_managers:
        return jsonify({'error': 'Source cluster not found'}), 404
    if target_cluster_id not in cluster_managers:
        return jsonify({'error': 'Target cluster not found'}), 404
    # MK Nov 2026 - the source node and the guest type go into the path of the config read
    # and of the migration itself, the checks below ask about the VMID alone: a node
    # 'n1/qemu/200/remote_migrate?' moved and deleted guest 200 in the name of guest 100
    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': 'vm_type is qemu or lxc'}), 400
    if getattr(cluster_managers[source_cluster_id], 'cluster_type', 'proxmox') not in ('xcpng', 'esxi') \
            and not (isinstance(source_node, str) and validate_hostname(source_node)):
        return jsonify({'error': 'Invalid node name'}), 400
    # MK Feb 2026 - check access to BOTH source and target cluster
    ok, err = check_cluster_access(source_cluster_id)
    if not ok:
        return err
    ok, err = check_cluster_access(target_cluster_id)
    if not ok:
        return err
    refused = _incus_cross_refusal(source_cluster_id, target_cluster_id)
    if refused:
        return refused

    # NS Aug 2026 (audit re-verify) — object-level authz on the SOURCE VM. Cross-cluster migrate
    # relocates and (delete_source defaults True) DELETES the source guest, yet only had the two
    # cluster gates. The per-node twin remote_migrate_vm_api gates via _require_vm_access; this
    # route was missed, letting a VM-ACL/pool-scoped user relocate+delete a foreign VM.
    err = _require_vm_access(source_cluster_id, vmid, 'vm.migrate', vm_type)
    if err:
        return err

    # MK Dec 2026 (#806) - the copy a failed-over guest runs as moves only by its failback, and
    # the one left at the source not at all. After the check of the guest: the refusal names
    # its plan, which is nothing for a caller who reaches the cluster through another guest
    from pegaprox.background.sr_fence import move_refusal
    _moved = move_refusal(source_cluster_id, vmid)
    if _moved:
        return jsonify({'error': _moved, 'code': 'SR_FAILED_OVER'}), 409
    # NS Oct 2026 - the target side runs on a token we mint for the target cluster's own
    # account, on any node, storage and bridge the body names. Reaching that cluster through
    # one guest or pool is no standing to place one there, the replication twin refuses it
    # too; and the guest takes a VMID there as a create would, inside the tenant's range (#1056)
    _xu = build_authz_user(request.session.get('user', ''), request.session)
    if caller_is_scoped(_xu, target_cluster_id):
        return jsonify({'error': 'Access denied to the target cluster'}), 403
    # MK Nov 2026 - the migration writes on both clusters: neither may be one this instance
    # holds no federation lease on. A dry run only reads (the preflight), as on the ESXi
    # migrations
    _dry = str((data or {}).get('dry_run', '')).lower() in ('1', 'true', 'yes')
    if not _dry:
        from pegaprox.api.federation import refuse_unleased
        for _cid in (source_cluster_id, target_cluster_id):
            refused = refuse_unleased(_cid, f'cluster {_cid}')
            if refused:
                return refused
    from pegaprox.utils.rbac import acts_as_admin
    if not acts_as_admin(_xu):
        from pegaprox.utils.rbac import check_tenant_vmid, quota_tenant
        _rok, _rmsg = check_tenant_vmid(quota_tenant(_xu), target_vmid or vmid)
        if not _rok:
            return jsonify({'error': _rmsg}), 403
    # one VMID, and the preflight judges the one Proxmox is handed: a list had it look at
    # the source VMID while target-vmid went out form-encoded
    if target_vmid in (None, '', 0):
        target_vmid = None
    elif _vmid_or_none(target_vmid) is None:
        return jsonify({'error': 'target_vmid is one VMID'}), 400
    else:
        target_vmid = _vmid_or_none(target_vmid)
    # NS Oct 2026 (#1048) - delete_source destroys the source guest: vm.delete, like XHM
    if delete_source:
        err = _require_vm_access(source_cluster_id, vmid, 'vm.delete', vm_type)
        if err:
            return jsonify({'error': 'Access denied: removing the source guest needs '
                                     'vm.delete on it'}), 403

    source_manager = cluster_managers[source_cluster_id]
    target_manager = cluster_managers[target_cluster_id]

    # MK Dec 2026 - the disks are copied onto the target's storages: none onto an OCFS2
    # datastore there at its fill limit
    if not _dry:
        from pegaprox.core import ocfs2_fill
        _fill = ocfs2_fill.remote_refusal(source_manager, source_node, vmid, vm_type, target_cluster_id,
                                          target_storage)
        if _fill:
            return jsonify({'error': _fill, 'code': ocfs2_fill.LOCK_CODE}), 409

    # MK Oct 2026 - the quota before the preflight (a refused preflight answers 409 and lets the
    # hold go again); a dry run takes no hold, its preflight weighs the quota itself.
    # The guest lands as a new one on the target; kept at the source too it is
    # one more for the tenant quota, moved between two of the tenant's clusters it is not
    from pegaprox.utils.rbac import landing_adds, quota_tenant
    _qerr, _qwarn = (None, None) if _dry else tenant_quota_gate(
        _xu, f'cross-cluster migration of {vm_type} {vmid}',
        lambda: landing_adds(quota_tenant(_xu), target_cluster_id,
                             guest_size(source_manager, source_node, vm_type, vmid),
                             source_cluster=source_cluster_id, source_removed=bool(delete_source)),
        cluster=target_manager.config.name,
        hold={'cluster_id': target_cluster_id, 'vmid': target_vmid or vmid})
    if _qerr:
        return _qerr

    # what the preflight blocks does not start (override as on the bulk
    # migration), and a dry run answers with it and the steps instead of starting anything
    pf, refusal = _cross_preflight_for(data, source_cluster_id, target_cluster_id, [vmid], vm_type, target_node,
                                       storage_map, target_storage, bridge_map, target_bridge, target_vmid,
                                       online, force_online, delete_source, _xu)
    if refusal:
        return refusal

    
    # MK: Check VM disk size and warn about potential issues with online migration
    warnings = []
    try:
        vm_info = source_manager.get_vm_config(source_node, vmid, vm_type)
        if vm_info.get('success'):
            online, total_disk_gb, note = preflight.cross_online(vm_info.get('config', {}), online, force_online)
            if note:
                warnings.append(note)
                logging.warning(f"[CROSS-MIGRATE] Large VM ({total_disk_gb}GB) - "
                                + ("online migration forced by user, may fail" if online else
                                   "forcing offline migration due to Proxmox WebSocket ticket timeout limitation"))
    except Exception as e:
        logging.debug(f"Could not check VM size: {e}")
    
    # Generate unique token name: create_api_token replaces a token of the same name, and
    # two migrations started in the same second revoked the first one's while it copied
    import time
    token_name = f"pegaprox-migrate-{int(time.time())}-{uuid.uuid4().hex[:8]}"
    target_token = None
    started = False
    
    try:
        # Step 1: Create temporary API token on TARGET cluster (without privilege separation)
        logging.info(f"Creating temporary API token on target cluster ({target_cluster_id}) for user {target_manager.config.user}...")
        token_result = target_manager.create_api_token(token_name, expire=transfer_net.token_expiry())
        if not token_result.get('success'):
            # refused: the target cluster's login cannot make one, which a retry does not change
            return jsonify({'error': f'Could not create API token on target cluster: {token_result.get("error")}'}), \
                409 if token_result.get('refused') else 500
        
        target_token = token_result
        logging.info(f"Created token on target cluster: {target_token['token_id']}")
        
        # Step 2: Get target cluster fingerprint
        # MK Oct 2026 - a target with a transfer network is dialled at the target node's
        # address there, pinned to the certificate that node reports for itself
        xfer = transfer_net.migration_route(target_manager, target_node)
        if xfer and xfer['host']:
            fp_result = {'success': True, 'host': xfer['host'], 'fingerprint': xfer['fingerprint']}
        else:
            fp_result = target_manager.get_cluster_fingerprint()
        if not fp_result.get('success'):
            raise Exception(f'Could not get target fingerprint: {fp_result.get("error")}')
        transfer_net.report_fallback(xfer, getattr(source_manager, 'logger', None),
                                     request.session.get('user', 'system'))

        # Step 3: Build target endpoint string
        # MK: Format must be exact - Proxmox is picky about this
        # Format: apitoken=PVEAPIToken=<user>!<tokenname>=<secret>,host=<host>,fingerprint=<fp>
        target_endpoint = transfer_net.endpoint(target_token, fp_result['host'], fp_result['fingerprint'],
                                                fp_result.get('port'))
        
        # MK Aug 2026 (#733) — log the host + fingerprint we hand to PVE. remote_migrate on a
        # target added without SSL trust rejects with a bare {"data":null}/500 and swallows the
        # real reason, so this is often the only way to tell whether the fp we computed matches
        # the one the source node actually sees. The fingerprint is public cert data — the token
        # secret is NOT logged (the full target-endpoint stays redacted in remote_migrate_vm).
        #
        # (#733 follow-up) Both lines go to the SOURCE cluster logger, not the root logger.
        # As root-logger INFO they reached nobody on a stock container: app.py's basicConfig()
        # leaves root at WARNING unless --debug or PEGAPROX_LOG_LEVEL is set (the Dockerfile
        # ENTRYPOINT passes no args), and it attaches no FileHandler, so even at INFO they would
        # only hit stderr — never logs/<cluster>.log, whose per-cluster loggers set
        # propagate=False. The reporter tailing logs/ correctly saw nothing. The cluster logger
        # writes the file handler (DEBUG by default) right next to the "Remote migrating" /
        # "Migration data" lines people actually paste into issues.
        source_manager.logger.info(f"Starting remote migration of {vm_type}/{vmid} from {source_cluster_id} to {target_cluster_id}...")
        source_manager.logger.info(f"Target host: {fp_result['host']}, fingerprint: {fp_result['fingerprint']}, Token user: {target_token['token_id'].split('!')[0]}, Online: {online}")
        
        # Step 4: Perform the migration
        result = source_manager.remote_migrate_vm(
            source_node, vmid, vm_type,
            target_endpoint, target_storage, target_bridge,
            target_vmid, online, delete_source, bwlimit
        )
        
        if result.get('success'):
            task_upid = result.get('task')
            # The token goes when the task has ended, not before: the source node presents it
            # for as long as the migration runs (core/transfer_net.py). It is the cleanup's from
            # here on, so a step below that fails does not take it away from the running task
            started = True
            cleanup_thread = threading.Thread(target=ha.as_job(transfer_net.drop_token_when_done, 'token cleanup'),
                                              args=(target_manager, source_manager, token_name, task_upid,
                                                    f'{vm_type}/{vmid}'),
                                              daemon=True)
            cleanup_thread.start()

            # Log to audit
            # MK Jan 2027 - a row for each of the two clusters, under its id: the route has no
            # cluster in its path, and a row without one reached neither tenant's auditor
            user = request.session.get('user', 'system')
            for _cid, _mgr in ((source_cluster_id, source_manager), (target_cluster_id, target_manager)):
                log_audit(
                    user,
                    'vm.cross_cluster_migrate',
                    f"Cross-cluster migration: {vm_type}/{vmid} from {source_cluster_id} to {target_cluster_id}/{target_node}",
                    request.remote_addr, cluster=_mgr.config.name, cluster_id=_cid
                )
            
            # NS: Register PegaProx user for this task
            if task_upid:
                register_task_user(task_upid, user, source_cluster_id)
            
            # NS: Push immediate update for live UI (source cluster)
            push_immediate_update(source_cluster_id, delay=0.5)
            
            response = {
                'message': f'Cross-cluster migration started: {vm_type}/{vmid} from {source_cluster_id} to {target_cluster_id}/{target_node}',
                'task': result.get('task'),
                'online': online,
                'info': 'Temporary API token will be automatically cleaned up after migration completes.'
            }
            if xfer:
                response['transfer_network'] = transfer_net.describe(xfer)
                if not xfer['host']:
                    warnings.append(xfer['note'])
            if warnings:
                response['warnings'] = warnings
            if _qwarn:
                response['quota_warning'] = _qwarn
            
            if pf:
                response['preflight'] = {'verdict': pf['guests'][0]['verdict'], 'reasons': pf['guests'][0]['reasons']}
                if pf['guests'][0].get('overridden'):
                    _audit_overrides(user, source_manager, f"Cross-cluster migration of {vm_type}/{vmid} to "
                                                           f"{target_cluster_id}/{target_node}",
                                     {vmid: pf['guests'][0]})

            return jsonify(response)
        else:
            # Migration failed - cleanup token immediately
            error_msg = result.get('error', 'Cross-cluster migration failed')
            
            # MK: Add helpful hint for 401 errors
            if '401' in error_msg or 'Unauthorized' in error_msg or 'Broken pipe' in error_msg:
                error_msg += ". If this persists, check PegaProx version (token cleanup timing was fixed in 0.6.2)"
            
            target_manager.delete_api_token(token_name)
            return jsonify({'error': error_msg}), 500
            
    except Exception as e:
        # Cleanup token on any error - before the migration started; a started one keeps it
        if target_token and not started:
            target_manager.delete_api_token(token_name)
        logging.error(f"Cross-cluster migration error: {e}")
        return jsonify({'error': safe_error(e, 'Cross-cluster migration failed')}), 500


@bp.route('/api/clusters/<cluster_id>/nodes-status', methods=['GET'])
@require_auth(perms=["node.view"])
def get_cluster_nodes_status_api(cluster_id):
    """Get list of nodes with status info - LW: alternative endpoint with more details

    Each row: node, status, cpu_percent, mem_percent, mem_total (bytes), cpus (threads, null
    unknown) and arch (amd64, arm64, ... of the running kernel, null where PVE names none).
    A member of an Incus cluster a tenant sees only because it may create guests there (none
    of its guests runs on it) is node and status alone."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    # MK Nov 2026 - a confined caller gets the nodes their own guests run on
    try:
        mine = caller_guest_nodes(cluster_id)
    except Exception as e:
        logging.error(f"[NODES] cannot read the caller's guests on {cluster_id}: {e}")
        return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
    # MK Dec 2026 - and a tenant that makes guests on an Incus cluster the members its create
    # may go to, also before it has a guest there (incus_create_members): their names and
    # whether they are online, which is what the wizard places a guest by. CPU, memory and
    # the rest are of the members its own guests run on only
    create_only = frozenset()
    if mine is not None:
        create_only = incus_create_members(cluster_id) - set(mine)
        mine = set(mine) | create_only
    manager = cluster_managers[cluster_id]
    node_status = manager.get_node_status()
    
    # Return just the node names and basic info
    nodes = []
    for node_name, status in node_status.items():
        if mine is not None and node_name not in mine:
            continue
        if node_name in create_only:
            nodes.append({'node': node_name, 'status': status.get('status', 'unknown')})
            continue
        nodes.append({
            'node': node_name,
            'status': status.get('status', 'unknown'),
            'cpu_percent': status.get('cpu_percent', 0),
            'mem_percent': status.get('mem_percent', 0),
            # MK Dec 2026 - what the create dialog fits a guest to: the templates of the node's
            # architecture, a memory hint
            'mem_total': status.get('mem_total', 0),
            'cpus': (status.get('cpuinfo') or {}).get('cpus'),
            'arch': status.get('arch'),
        })
    
    return jsonify(nodes)


# VM/CT Creation API Routes
@bp.route('/api/clusters/<cluster_id>/nodes/<node>/nextid', methods=['GET'])
@require_auth(perms=['vm.view'])
def get_next_vmid_for_node_api(cluster_id, node):
    """The VM ID a new guest of the create dialog gets: {vmid, range}

    range is [start, end] of the caller's tenant VMID range, null without one. With a range
    the answer is the lowest ID in it no guest of the cluster has, none an ESXi migration or
    portal create here holds, and Proxmox VE takes (/cluster/nextid?vmid=N); a full range is
    a 409 {error, range}. Without one it is Proxmox VE's next ID.

    ?vmid=N checks a typed ID: {vmid, free, in_range, range, reason}; free is null when
    Proxmox VE gave no answer, reason says why one is not free. N that is no whole number from
    100 to 999999999 is a 400. Only for callers who may create (the whole cluster): a confined
    caller gets 403. MK Dec 2026
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    manager = cluster_managers[cluster_id]
    from pegaprox.core import target_vmid
    from pegaprox.utils.rbac import tenant_vmid_range, TenantRangeUnknown, quota_tenant
    from pegaprox.api.helpers import acting_user
    try:
        start, end = tenant_vmid_range(quota_tenant(acting_user() or {}))
    except TenantRangeUnknown:
        return jsonify({'error': 'Cannot read the tenant VMID range right now - check the server logs'}), 503
    rng = [start, end] if start else None

    raw = request.args.get('vmid')
    if raw is not None:
        # whether an ID is taken is a question about the whole cluster's guests
        _cerr = require_unconfined(cluster_id)
        if _cerr:
            return _cerr
        try:
            vmid = target_vmid.parse(raw, 'vmid')
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
        if vmid is None:
            return jsonify({'error': 'vmid is a whole number from 100 to 999999999'}), 400
        state, why = 'taken', f'VM ID {vmid} is in use on this cluster'
        if not _vmid_in_use(manager, vmid) and vmid not in target_vmid.claimed(cluster_id):
            state, why = target_vmid.ask(manager, vmid)
        return jsonify({'vmid': vmid, 'free': None if state == 'unknown' else state == 'free',
                        'in_range': not rng or start <= vmid <= end, 'range': rng,
                        'reason': '' if state == 'free' else why})

    if rng:
        vmid, refused = _free_vmid_in_range(manager, cluster_id, start, end)
        if refused:
            return jsonify(refused[0]), refused[1]
        return jsonify({'vmid': vmid, 'range': rng})

    result = manager.get_next_vmid()
    if result.get('success'):
        return jsonify({'vmid': result['vmid'], 'range': None})
    return jsonify(result), 400


def _next_id_bounds(mgr):
    """(lower, upper) of Proxmox VE's enforced next-id range, see target_vmid.next_id_bounds"""
    from pegaprox.core import target_vmid
    return target_vmid.next_id_bounds(mgr)


# a create or clone without a VM ID holds the one it picked this long: Proxmox VE writes the
# guest's config at the start of the task, after that the guest list has it
CREATE_HOLD_S = 120


def _free_vmid_in_range(manager, cluster_id, start, end, hold=False):
    """(vmid, None): the lowest ID from start to end that no guest of the cluster has, none an
    ESXi migration or portal create here holds, and Proxmox VE takes. (None, (body, status))
    when there is none (409) or the guests cannot be read (503). The create dialog's nextid
    offers it, and a create without a VM ID takes it. MK Dec 2026

    The part of the range that the cluster's next-id range leaves is searched, and an ID
    Proxmox VE refuses for that range is passed over rather than taken as an answer for the
    whole range. hold: the ID is held for CREATE_HOLD_S seconds, so a second create or clone
    without an ID that picks at the same moment takes the next one."""
    from pegaprox.core import target_vmid
    rng = [start, end]
    lo, hi = start, end
    bounds = _next_id_bounds(manager)
    if bounds:
        lo, hi = max(start, bounds[0]), min(end, bounds[1] - 1)
        if lo > hi:
            return None, ({'error': f'Proxmox VE takes no VM ID of your range {start}-{end}: its next-id '
                                    f'range is {bounds[0]}-{bounds[1] - 1}', 'range': rng}, 409)
    try:
        rows = manager.get_vm_resources(max_age=target_vmid.RESOURCES_MAX_AGE)
    except Exception:
        rows = None
    if not isinstance(rows, list) or getattr(rows, 'unavailable', False) is True:
        return None, ({'error': 'The guests of the cluster could not be read, so no free VM ID in '
                                f'your range {start}-{end} could be picked', 'range': rng}, 503)
    owner = f'{target_vmid.CREATE_OWNER}{uuid.uuid4().hex[:12]}'
    until = time.monotonic() + CREATE_HOLD_S
    refused = ''
    tries = 0
    for vmid in target_vmid.free_ids(rows, lo, hi, skip=target_vmid.claimed(cluster_id)):
        if tries >= target_vmid.PICK_TRIES:
            return None, ({'error': f'No free VM ID found in your range {start}-{end}: the first '
                                    f'{target_vmid.PICK_TRIES} the guest list shows as free are taken'
                                    + (f' or refused ({refused})' if refused else ''), 'range': rng}, 409)
        if hold and target_vmid.claim(cluster_id, vmid, owner, lambda: time.monotonic() < until) is not None:
            continue
        state, why = target_vmid.ask(manager, vmid)
        # the guest list names candidates, Proxmox VE confirms them; without its answer the
        # candidate stands, the create asks again
        if state in ('free', 'unknown'):
            if hold:
                _note_pick(cluster_id, vmid, owner)
            return vmid, None
        if hold:
            target_vmid.let_go(cluster_id, vmid, owner)
        if state == 'range':
            refused = why
        tries += 1
    if refused:
        return None, ({'error': f'Proxmox VE takes no VM ID of your range {start}-{end}: {refused}',
                       'range': rng}, 409)
    return None, ({'error': f'No free VM ID in your range {start}-{end}', 'range': rng}, 409)


def _note_pick(cluster_id, vmid, owner):
    """Keep a held pick with the request, for _let_go_picks"""
    from flask import has_app_context
    if has_app_context():
        g.__dict__.setdefault('_vmid_picks', []).append((cluster_id, vmid, owner))


def _let_go_picks():
    """MK Dec 2026 - the VM IDs this request picked and holds (_free_vmid_in_range with hold)
    are free again: the create or clone was refused before Proxmox VE got it. Kept on an
    accepted one, whose task may still make the guest."""
    from flask import has_app_context
    from pegaprox.core import target_vmid
    if not has_app_context():
        return
    for cid, vmid, owner in g.__dict__.pop('_vmid_picks', None) or ():
        target_vmid.let_go(cid, vmid, owner)


def _range_vmid_for(manager, cluster_id, tenant, field, hold=False):
    """The VM ID of a new guest that names none, for a tenant: (vmid, None) with the lowest free
    ID of its range, (None, None) without a range (Proxmox VE's next ID stands), (None, refusal)
    when no pick is possible: 403 for a tenant table that cannot be read, as a given ID gets,
    else nextid's 409 or 503. `field` is the body field the refusal names. A create and a clone
    take it. MK Dec 2026"""
    from pegaprox.utils.rbac import tenant_vmid_range, TenantRangeUnknown
    try:
        start, end = tenant_vmid_range(tenant)
    except TenantRangeUnknown:
        return None, (jsonify({'error': 'Cannot verify the tenant VMID range right now - check the server logs',
                               'code': 'TENANT_VMID_RANGE', 'field': field}), 403)
    if not start:
        return None, None
    vmid, refused = _free_vmid_in_range(manager, cluster_id, start, end, hold=hold)
    if refused:
        return None, (jsonify({**refused[0], 'code': 'TENANT_VMID_RANGE', 'field': field}), refused[1])
    return vmid, None


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/templates', methods=['GET'])
@require_auth(perms=['storage.view'])
def get_templates_api(cluster_id, node):
    """Get available templates for VM/CT creation"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404

    manager = cluster_managers[cluster_id]

    # LW: XCP-ng templates need xapi.template.view permission
    if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng':
        from pegaprox.utils.rbac import has_permission
        u = build_authz_user(request.session.get('user', ''), request.session)
        if not has_permission(u, 'xapi.template.view'):
            return jsonify({'error': 'Permission denied: xapi.template.view'}), 403

    if is_incus(manager):
        # MK Dec 2026 (#542) - the local images: no vmid, nobody's guest
        got, bad = _incus_read(manager, 'get_templates', (node,), f'the images of {node}')
        if bad:
            return bad
        templates = list(got or [])
        # MK Dec 2026 - phase 3b: an image is its project's. A confined caller (now also one that
        # makes guests in a granted project) gets those of the projects it may see, as the ISO
        # and storage content routes have it, not the names of another tenant's images
        try:
            _projects = _incus_caller_projects(cluster_id, manager)
        except Exception as e:
            logging.error(f"[templates] cannot read the caller's guests on {_sl(cluster_id)}: {e}")
            return jsonify({'error': 'Cannot read your guests on this cluster - check the server logs'}), 503
        if _projects is not None:
            templates = [t for t in templates if isinstance(t, dict) and (t.get('project') or 'default') in _projects]
    else:
        templates = manager.get_templates(node) or []
    # sec (audit): VM template rows carry a vmid and are scoped per guest, twin of the scoped
    # templates/existing route. Container templates are storage content (a volid, no vmid) and
    # XCP-ng templates carry a uuid: scope_vm_rows drops a row without a vmid, which took every
    # container template away from everyone - they stay, as ISO and vztmpl rows of the storage
    # routes do (MK Oct 2026)
    guests = [t for t in templates if t.get('vmid') is not None]
    content = [t for t in templates if t.get('vmid') is None]
    return jsonify(scope_vm_rows(cluster_id, guests) + content)


@bp.route('/api/clusters/<cluster_id>/xcp/os-types', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_xcp_os_types(cluster_id):
    """OS types for XCP-ng VM creation from scratch"""
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    mgr = cluster_managers[cluster_id]
    if not hasattr(mgr, 'get_os_types'):
        return jsonify([])
    return jsonify(mgr.get_os_types())


def _start_after_create_refused(config, manager):
    """403 when the new guest is to be started by someone who may create but not start.
    The permission is the one the power route asks for: xapi.vm.power on XCP-ng, vm.start
    elsewhere. NS Nov 2026. MK Dec 2026 - read as the create reads it: 'false' as text starts
    nothing and needs no permission"""
    from pegaprox.core.manager import _switched_on
    if not isinstance(config, dict) or not _switched_on(config.get('start')):
        return None
    needed = 'xapi.vm.power' if getattr(manager, 'cluster_type', 'proxmox') == 'xcpng' else 'vm.start'
    from pegaprox.utils.rbac import has_permission
    if has_permission(build_authz_user(request.session.get('user', ''), request.session), needed):
        return None
    return jsonify({'error': f'Starting the guest after creation needs the {needed} permission',
                    'code': 'MISSING_PERMISSION', 'required': needed}), 403


def _ha_after_create_refused(config):
    """403 when the new guest is to go into HA for someone who may not configure HA: the HA
    route asks for ha.config, a create was a way around it. MK Dec 2026"""
    from pegaprox.core.manager import _switched_on
    if not isinstance(config, dict) or not _switched_on(config.get('ha_enabled')):
        return None
    from pegaprox.utils.rbac import has_permission
    if has_permission(build_authz_user(request.session.get('user', ''), request.session), 'ha.config'):
        return None
    return jsonify({'error': 'Adding the new guest to HA needs the ha.config permission',
                    'code': 'MISSING_PERMISSION', 'required': 'ha.config'}), 403


# MK Dec 2026 - what the create and its preview check, in one place so the two cannot drift.
# The flight carries what the checks found out on to the quota and the create.
_ROOT_WHAT = {'qemu': 'the CPU affinity', 'lxc': 'LXC feature flags'}
_QEMU_CREATE_DRIVE = re.compile(r'(?:ide|sata|scsi|virtio)[0-9]+')


def _host_cd_refused(params):
    """Raises CreateRefused when the new VM gets the node's own CD/DVD drive ('cdrom' as the
    volume of a drive) and the caller does not act as admin. PVE asks Sys.Console on / for
    that drive, but of PegaProx's connection, never of the caller: vm.create alone reached a
    device of the host. MK Dec 2026"""
    if not any(_QEMU_CREATE_DRIVE.fullmatch(str(key)) and str(value).split(',', 1)[0].strip() == 'cdrom'
               for key, value in params.items()):
        return
    from pegaprox.api.helpers import caller_acts_as_admin
    from pegaprox.core.manager import CreateRefused
    if not caller_acts_as_admin():
        raise CreateRefused("The node's physical CD/DVD drive is for administrators only: "
                            "pick an ISO image or no media", 'cd_mode')


def _root_create_refused(kind, what):
    """403 when a create asks for what only root@pam may set (`what`, the words of
    ct_features_need_root or vm_create_need_root) and the caller may not configure guests.
    Such a create goes out on a root@pam session, where PVE checks nothing more: keyctl, fuse,
    mknod and mount reach from a container to its node. The features route asks vm.config for
    the same flags, so does this. MK Dec 2026"""
    from pegaprox.utils.rbac import has_permission
    if has_permission(build_authz_user(request.session.get('user', ''), request.session), 'vm.config'):
        return None
    return jsonify({'error': f'Proxmox lets only root@pam {what}. PegaProx does it through a root@pam '
                             'login, and only for a caller with the vm.config permission besides vm.create',
                    'code': 'MISSING_PERMISSION', 'required': 'vm.config',
                    'field': 'cpu_affinity' if kind == 'qemu' else 'features'}), 403


def _create_preflight(cluster_id, node, kind, preview=False):
    """(refusal, None) or (None, flight) for a create request of `kind` (qemu, lxc).

    flight: manager, config (the body), params (what goes to PVE, None off Proxmox), size
    ((cores, memory GB, disk GB) for the quota), tenant, root (words of what needs root@pam,
    or None) and access (pve_root_access() where root is needed)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err, None
    # NS Oct 2026 - a new guest has no grant to ask about yet: which node, storage and bridge
    # it takes is a call for the whole cluster, as on template and OCI deploy (#1081, #1086)
    _cerr = require_unconfined(cluster_id)
    if _cerr and not _incus_creates_confined(cluster_id):
        return _cerr, None
    if cluster_id not in cluster_managers:
        return (jsonify({'error': 'Cluster not found'}), 404), None
    manager = cluster_managers[cluster_id]
    ctype = getattr(manager, 'cluster_type', 'proxmox')
    # XCP-ng and ESXi have no containers, say that rather than ask for a root password
    if kind == 'lxc' and ctype in ('xcpng', 'esxi'):
        return (jsonify({'error': 'Containers can only be created on a Proxmox cluster',
                         'code': 'UNSUPPORTED'}), 400), None
    if preview and ctype != 'proxmox':
        return (jsonify({'error': 'A create preview is there for Proxmox VE clusters only',
                         'code': 'UNSUPPORTED'}), 400), None
    # NS Mar 2026: XCP-ng clusters need xapi.vm.create permission
    if ctype == 'xcpng':
        from pegaprox.utils.rbac import has_permission
        if not has_permission(build_authz_user(request.session.get('user', ''), request.session),
                              'xapi.vm.create'):
            return (jsonify({'error': 'Permission denied: xapi.vm.create'}), 403), None

    config = request.json or {}
    if not isinstance(config, dict):
        return (jsonify({'error': 'Expected a JSON object'}), 400), None
    refused = (_start_after_create_refused(config, manager) or _ha_after_create_refused(config)
               or _pool_on_create_refused(config) or _import_on_create_refused(config))
    if refused:
        return refused, None
    if ctype == 'incus':
        return _incus_create_preflight(manager, config, kind, node)

    from pegaprox.core.manager import CreateRefused
    if kind == 'lxc':
        # like the PVE wizard: a root password or an SSH key, else nobody gets in as root.
        # An empty password counts as none. Neither, or one PVE would not set as given, is refused
        # with the code of the other create refusals (ct_create_params raises the same one)
        from pegaprox.core.manager import ct_root_credentials
        _pw, _keys, _err = ct_root_credentials(config)
        if _err:
            return (jsonify(CreateRefused(_err, 'password' if _err.startswith('Password')
                                          else 'ssh_public_keys').body()), 400), None
        if not _pw and not _keys:
            return (jsonify(CreateRefused('Set a root password or an SSH public key for the container',
                                          'password').body()), 400), None

    flight = types.SimpleNamespace(manager=manager, config=config, params=None, size=None,
                                   tenant=None, root=None, access=None)
    # NS Sep 2026 - VMID range. Not fail-open like the quota: the quota is a ceiling and erring
    # open there is right, but a range exists to stop two tenants landing on the same id, and
    # silently allowing that produces a collision nobody notices until restore time. A tenant
    # with no range configured is unaffected. Before the values: a VMID the range cannot read
    # (a list) is the range's refusal, not a format error
    from pegaprox.utils.rbac import check_tenant_vmid, quota_tenant
    from pegaprox.api.helpers import acting_user
    # MK Dec 2026 - the tenant came from a second read of the whole users table, and a read that
    # failed made the caller a default-tenant user with no range. It is the record require_auth
    # signed the request in with now, and a caller whose record cannot be read creates nothing
    _unread = (jsonify({'error': 'Cannot verify the tenant VMID range right now - check the server logs',
                        'code': 'TENANT_VMID_RANGE', 'field': 'vmid'}), 503)
    try:
        _me = acting_user()
    except Exception as _ue:
        logging.error(f"[vmid-range] {kind} create: the caller's record could not be read: {_ue}")
        _me = None
    if not _me:
        return _unread, None
    # MK Jan 2027 - the tenant the caller acts in (rbac.quota_tenant), for range and quota
    flight.tenant = quota_tenant(_me)
    # MK Dec 2026 - a body without a VM ID had nothing to judge, and the manager took Proxmox VE's
    # next ID wherever the range was. A tenant with a range gets the ID nextid offers the dialogs
    if ctype == 'proxmox' and config.get('vmid') in (None, ''):
        _picked, _nopick = _range_vmid_for(manager, cluster_id, flight.tenant, 'vmid', hold=not preview)
        if _nopick:
            return _nopick, None
        if _picked:
            config['vmid'] = _picked
    try:
        _rok, _rmsg = check_tenant_vmid(flight.tenant, config.get('vmid'))
    except Exception as _re:
        logging.error(f"[vmid-range] {kind} create refused, the range check failed: {_re}")
        return _unread, None
    if not _rok:
        return (jsonify({'error': _rmsg, 'code': 'TENANT_VMID_RANGE', 'field': 'vmid'}), 403), None

    # MK Dec 2026 - the request checked as Proxmox VE will get it, before the quota counts it:
    # every disk of it, the EFI and TPM volumes too. A size that is no number is a 400 here; the
    # quota below used to skip itself on it while the create went on
    if ctype == 'proxmox':
        from pegaprox.core.manager import (vm_create_params, ct_create_params, ct_features_need_root,
                                           vm_create_need_root)
        build = vm_create_params if kind == 'qemu' else ct_create_params
        try:
            params = build(config, config.get('vmid') or 100)
            if kind == 'qemu':
                _host_cd_refused(params)
        except CreateRefused as e:
            return (jsonify(e.body()), 400), None
        except (ValueError, OverflowError) as e:
            # a value the builder could not read at all is the caller's, not a server error
            logging.info(f"[CREATE] {kind} body not readable: {type(e).__name__}: {str(e)[:120]}")
            return (jsonify({'error': 'A value of the create could not be read as Proxmox VE takes it',
                             'code': CreateRefused.code}), 400), None
        flight.params = params
        # a whole number of some hundred digits passes the builder and is no float: a 400, not
        # the OverflowError of the division
        try:
            mem_gb = params['memory'] / 1024.0
        except OverflowError:
            return (jsonify(CreateRefused('Memory (MiB) is larger than any node has', 'memory').body()), 400), None
        # an imported disk counts at the size of its image, QUOTA_UNKNOWN where that is unknown
        flight.size = (params['cores'] * params.get('sockets', 1), mem_gb, _new_volumes_gb(manager, node, params))
        # feature flags other than nesting, and any on a privileged container, are root@pam's on
        # PVE (check_ct_modify_config_perm), and so is a VM's CPU affinity. On a token or another
        # user the create failed with PVE's raw permission error: it goes through a root@pam
        # login where the cluster has one, as the features route does, and is refused with the
        # reason where it has none
        flight.root = ct_features_need_root(params) if kind == 'lxc' else vm_create_need_root(params)
        if flight.root:
            refused = _root_create_refused(kind, flight.root)
            if refused:
                return refused, None
            flight.access = manager.pve_root_access()
            if not flight.access.get('root'):
                return _root_refusal(flight.access, flight.root), None

    return None, flight


def _incus_creates_confined(cluster_id):
    """True on an Incus cluster for a caller confined here who holds a grant on a project of
    it with vm.create or pool.admin: such a caller makes guests in that project, and the
    manager keeps it to it before anything is asked of Incus (incus_projects.project_for).
    False for every other cluster and caller, whose confinement refuses the create as before.
    MK Dec 2026 - phase 3b"""
    if not is_incus(cluster_managers.get(cluster_id)):
        return False
    caller = incus_caller(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
    return caller is not None and caller.confined and bool(caller.projects)


def _incus_create_preflight(manager, config, kind, node=None):
    """The create checks of an Incus cluster: no root credentials (an image brings its own
    login, cloud-init sets one), no VM ID and no tenant range (_incus_new_guest_refusal),
    and the quota counts cores, memory (MiB) and disk_size (GiB) of the body, what the body
    leaves out as the guest gets it from its profiles (create_footprint); the manager
    checks the rest of it against incus_policy. MK Dec 2026 (#542)"""
    from pegaprox.core.manager import CreateRefused
    refused = _incus_new_guest_refusal(config, 'vmid')
    if refused:
        return refused, None
    size = []
    for field, default, scale in (('cores', 1, 1), ('memory', 0, 1024.0), ('disk_size', 0, 1)):
        value = config.get(field, default)
        if value in (None, ''):
            value = default
        try:
            if isinstance(value, bool):
                raise ValueError(field)
            number = float(value)
            if not (0 <= number < 1e9):
                raise ValueError(field)
        except (TypeError, ValueError, OverflowError):
            # OverflowError: a JSON integer past what a float holds (10**400)
            return (jsonify(CreateRefused(f'{field} is a number', field).body()), 400), None
        size.append(number / scale)
    from pegaprox.api.helpers import acting_user
    from pegaprox.utils.rbac import tenant_has_quota, quota_tenant
    me = acting_user() or {}
    tenant = quota_tenant(me)
    size = (int(size[0]) or 1, size[1], size[2])
    try:
        # read for a tenant with a quota only: it asks Incus for the profiles. The body's
        # size where they cannot be read, as the quota is open on a failed check
        if tenant_has_quota(tenant):
            # MK Dec 2026 - phase 3b: the profiles of the project the create goes to, checked
            # against the caller's grants as the create checks it (not the body's as it came)
            caller = incus_caller(build_authz_user(request.session.get('user', ''), request.session),
                                  manager.id)
            got = incus_method(manager, 'create_footprint')(
                node, config, 'virtual-machine' if kind == 'qemu' else 'container', caller=caller)
            if got:
                size = got
    except Exception as e:
        logging.debug(f"[quota] the profiles of an Incus create were not counted: {e}")
    return None, types.SimpleNamespace(manager=manager, config=config, params=None, size=size,
                                       tenant=tenant, root=None, access=None)


def _create_quota(flight, cluster_id, hold):
    """(refusal, held, check) of the tenant quota for the new guest. The create holds what it
    counted until the guest shows (hold), so two creates at the same moment do not both fit
    into one slot; the preview only asks. Fail-open: a quota bug must never block a create."""
    import contextlib
    held, chk = None, None
    try:
        from pegaprox.utils.rbac import check_tenant_quota
        from pegaprox.utils import rbac as _rbac
        cfg = flight.config
        if flight.size:
            cores, mem, disk = flight.size
        else:
            cores = int(cfg.get('cores') or 1) * int(cfg.get('sockets') or 1)
            mem = float(cfg.get('memory') or 0) / 1024.0  # MB -> GB
            disk = float(cfg.get('disk_size') or 0)       # already GB
        with (_rbac.quota_tenant_lock(flight.tenant) if hold else contextlib.nullcontext()):
            chk = check_tenant_quota(flight.tenant, add_cores=cores, add_mem_gb=mem, add_vms=1,
                                     add_disk_gb=disk)
            if not chk['ok'] and chk.get('enforce') == 'block':
                return (jsonify({'error': f"Tenant quota exceeded ({', '.join(chk['violations'])}) - "
                                          f"usage {chk['usage']} vs quota {chk['quota']}", 'quota': chk}), 403), None, chk
            if hold and chk.get('quota'):
                held = _rbac.quota_hold(flight.tenant, cluster_id, {'vms': 1, 'cores': cores, 'memory_gb': mem,
                                                                    'disk_gb': disk},
                                        vmids=[cfg['vmid']] if cfg.get('vmid') else ())
    except Exception as _qe:
        logging.debug(f"[quota] create pre-flight skipped: {_qe}")
    return None, held, chk


def _create_call(flight, cluster_id, node, kind, dry_run=False):
    """(refusal, result, through_root): the manager's create, through a root@pam session where
    the request asks for something only root@pam may set. A dry run opens no session."""
    if is_incus(flight.manager):
        try:
            create = incus_method(flight.manager, 'create_vm' if kind == 'qemu' else 'create_container')
        except IncusMissing:
            return incus_missing(), None, False
        caller = incus_caller(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
        return None, create(node, flight.config, dry_run=dry_run, caller=caller), False
    create = flight.manager.create_vm if kind == 'qemu' else flight.manager.create_container
    if dry_run:
        return None, create(node, flight.config, dry_run=True), False
    if not flight.root:
        return None, create(node, flight.config), False
    try:
        session, owned, refused = _session_as_root(flight.manager, cluster_id, flight.access, _ROOT_WHAT[kind])
    except requests.exceptions.RequestException as e:
        # a paused or unreachable cluster: no create went out, so the caller gives the hold back
        logging.warning(f"[CREATE] no root@pam session on {cluster_id}: {e}")
        return (jsonify({'error': 'Could not open a root@pam session on the cluster, nothing was created',
                         'code': 'PVE_ROOT_LOGIN_FAILED'}), 503), None, False
    if refused:
        return refused, None, False
    try:
        return None, create(node, flight.config, session=session), True
    finally:
        if owned is not None:
            try:
                owned.close()
            except Exception:
                pass


def _create_guest(cluster_id, node, kind):
    refused, flight = _create_preflight(cluster_id, node, kind)
    if refused:
        _let_go_picks()
        return refused
    refused, held, _chk = _create_quota(flight, cluster_id, hold=True)
    if refused:
        _let_go_picks()
        return refused
    from pegaprox.utils.rbac import quota_release, quota_hold_update
    refused, result, via_root = _create_call(flight, cluster_id, node, kind)
    if refused:
        quota_release(held)
        _let_go_picks()
        return refused
    if not result.get('success'):
        quota_release(held)
        _let_go_picks()
        if is_incus(flight.manager):
            return incus_failed(result)
        if result.get('left_behind'):
            # NS Jan 2027 - an XCP-ng create that broke off after the clone and could not take
            # it back: that VM is on the pool, so the audit log names it and who asked
            log_audit(getattr(request, 'session', {}).get('user', 'unknown'), 'vm.create_failed',
                      f"Create of VM {_sl(str(result['left_behind']))[:63]} on {_sl(node)} failed and "
                      f"left a part of it on the pool: {_sl(str(result.get('error') or ''))[:200]}",
                      cluster=flight.manager.config.name)
        return jsonify(result), _create_failed_status(result)

    config, manager = flight.config, flight.manager
    user = getattr(request, 'session', {}).get('user', 'unknown')
    if is_incus(manager):
        # MK Dec 2026 (#542) - the task makes the guest, its vmid comes once it exists: the
        # quota hold lasts while the task runs and until the guest is counted, the audit names
        # what was asked for
        task = result.get('task')
        if task and callable(getattr(manager, 'new_task_outcome', None)):
            quota_hold_update(held, alive=_incus_new_guest_alive(manager, task, held))
            register_task_user(task, user, cluster_id)
        else:
            quota_release(held)
        name = _sl(str(config.get('name') or ''))[:63] or '?'
        log_audit(user, 'vm.create' if kind == 'qemu' else 'container.create',
                  f"Create of {'VM' if kind == 'qemu' else 'CT'} {name} on {_sl(node)} started"
                  + (f" (task {task})" if task else ''), cluster=manager.config.name)
        push_immediate_update(cluster_id, delay=0.5)
        return jsonify(result)
    # without an ID in the request the manager took the next free one
    vmid = config.get('vmid') or result.get('vmid') or result.get('data', {}).get('vmid', 'unknown')
    if str(vmid).isdigit():
        quota_hold_update(held, vmids=[vmid])
    else:
        quota_release(held)        # one it cannot tell apart would count twice for hours
    _via = ' (through a root@pam login)' if via_root else ''
    if kind == 'qemu':
        name = config.get('name') or f'vm-{vmid}'
        log_audit(user, 'vm.create', f"Created VM {vmid} ({name}) on {node}{_via}", cluster=manager.config.name)
    else:
        # the name the container got: the create form sends it as `name` (manager.create_container)
        name = config.get('hostname', config.get('name', f'ct-{vmid}'))
        log_audit(user, 'container.create', f"Created CT {vmid} ({name}) on {node}{_via}",
                  cluster=manager.config.name)
    broadcast_action('create', kind, str(vmid), {'node': node, 'name': name}, cluster_id, user)
    if (flight.params or {}).get('pool'):
        # pool membership drives who reaches the guest
        from pegaprox.utils.rbac import invalidate_pool_cache
        invalidate_pool_cache(cluster_id)
    # NS: Push immediate update for live UI
    push_immediate_update(cluster_id, delay=0.5)
    return jsonify(result)


def _create_failed_status(result):
    """400 for a create the manager or PVE refused; a full OCFS2 datastore is a 409 with its
    code, as on the other routes its fill lock refuses"""
    from pegaprox.core import ocfs2_fill
    return 409 if result.get('code') == ocfs2_fill.LOCK_CODE else 400


def _vmid_in_use(manager, vmid):
    try:
        return any(str(r.get('vmid')) == str(vmid) for r in (manager.get_vm_resources() or [])
                   if isinstance(r, dict))
    except Exception:
        return False


def _create_preview(cluster_id, node, kind):
    refused, flight = _create_preflight(cluster_id, node, kind, preview=True)
    if refused:
        return refused
    refused, _held, chk = _create_quota(flight, cluster_id, hold=False)
    if refused:
        return refused
    _r, result, _v = _create_call(flight, cluster_id, node, kind, dry_run=True)
    if not result.get('success'):
        return jsonify(result), _create_failed_status(result)
    params = dict(result.get('params') or {})
    from pegaprox.core.manager import CreateRefused
    # the create leaves a taken ID to PVE; the preview says it before the user presses Create
    if _vmid_in_use(flight.manager, params.get('vmid')):
        return jsonify(CreateRefused(f"VM ID {params.get('vmid')} is in use on this cluster", 'vmid').body()), 400
    # one the guest list does not have may still be one Proxmox VE refuses: outside its next-id
    # range, or used before where it keeps IDs unique. Without its answer the create asks again
    from pegaprox.core import target_vmid
    try:
        _state, _why = target_vmid.ask(flight.manager, int(params.get('vmid')))
    except (TypeError, ValueError):
        _state, _why = 'unknown', ''
    if _state in ('taken', 'range'):
        return jsonify(CreateRefused(f"Proxmox VE takes no new guest with VM ID {params.get('vmid')}: {_why}",
                                     'vmid').body()), 400
    hidden = []
    if 'password' in params:
        params['password'] = '***'
        hidden.append('password')
    return jsonify({
        'params': params, 'hidden': hidden, 'ha': result.get('ha'),
        'root': {'needed': flight.root, 'via': (flight.access or {}).get('via') if flight.root else None},
        'quota': {k: chk.get(k) for k in ('ok', 'enforce', 'violations')} if chk and chk.get('quota') else None,
        'warnings': result.get('warnings') or [],
    })


def _pool_on_create_refused(config):
    """403 when the new guest is to go into a resource pool for someone who may not put guests
    into pools: the pool member route asks for pool.assign, a create was a way around it.
    PVE itself checks that the pool exists and VM.Allocate on /vms/{vmid} or /pool/{pool}
    for the cluster's connection. MK Dec 2026"""
    if not isinstance(config, dict) or config.get('pool') in (None, ''):
        return None
    from pegaprox.utils.rbac import has_permission
    if has_permission(build_authz_user(request.session.get('user', ''), request.session), 'pool.assign'):
        return None
    return jsonify({'error': 'Putting the new guest into a resource pool needs the pool.assign permission',
                    'code': 'MISSING_PERMISSION', 'required': 'pool.assign'}), 403


def _import_on_create_refused(config):
    """403 when a disk of the new VM is to be filled from an image of an import storage for
    someone who may not read storages: the content route that lists the images asks for
    storage.view. PVE checks Datastore.Audit or AllocateSpace on that storage for the
    cluster's connection. MK Dec 2026"""
    if not isinstance(config, dict):
        return None
    extra = config.get('additional_disks')
    extra = extra if isinstance(extra, list) else []
    if config.get('disk_import_from') in (None, '') and not any(
            isinstance(d, dict) and d.get('import_from') not in (None, '') for d in extra):
        return None
    from pegaprox.utils.rbac import has_permission
    if has_permission(build_authz_user(request.session.get('user', ''), request.session), 'storage.view'):
        return None
    return jsonify({'error': 'Importing a disk from an image needs the storage.view permission',
                    'code': 'MISSING_PERMISSION', 'required': 'storage.view'}), 403


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/qemu', methods=['POST'])
@require_auth(perms=["vm.create"])
def create_vm_api(cluster_id, node):
    """Create a new VM on a node

    A value that Proxmox VE would not read as that value (a size that is no number of GiB, a
    storage, bridge, MAC, VLAN or ISO in another format, a format the storage does not take)
    is a 400 with code INVALID_CREATE and, where it is about one, the body field in 'field'
    ('disk_size', 'additional_disks[1].size'). The tenant quota counts every new volume: each
    disk, the EFI and TPM volumes. A VM ID outside the caller's tenant range is a 403
    TENANT_VMID_RANGE (field vmid); without a VM ID a caller with a range gets the lowest free
    one of it (409 TENANT_VMID_RANGE when there is none). ha_enabled needs ha.config; an HA add
    that failed after the create comes back in 'warnings'. Without an HA group, a node whose
    create takes ha-managed gets ha-managed=1, and for that PVE checks Sys.Console on / for the
    cluster's connection (its user or API token), as on its HA routes. POST .../qemu/preview
    runs the same checks.

    General options of both create routes: 'pool' (a pool the cluster lists; needs pool.assign,
    else 403 MISSING_PERMISSION; PVE checks VM.Allocate on the pool for its connection),
    'tags' (a list, or a string split on ';', ',' and blanks; pve-tag each, 64 at most),
    'description' (8192 characters at most), 'startup_order', 'startup_up', 'startup_down'
    (whole seconds, only the parts given), 'protection'. 'name' is a DNS name, empty: vm-<id>.

    CD and system: 'cd_mode' iso (needs 'iso'), cdrom (the node's drive, for administrators
    only, else 400 INVALID_CREATE with field cd_mode; PVE checks Sys.Console on / for its
    connection, not for the caller) or none; without it an 'iso' given is used. 'efi_disk' false
    leaves an OVMF VM without efidisk0. 'bios', 'ostype' are PVE's enums, 'machine' its type
    pattern, 'vga' a bare display type, 'cpu' a CPU model name; 'cpu_flags' maps the
    VM-specific flags of qemu-server (aes, nested-virt, pcid, ...) to '+' or '-' and goes out
    as cpu=<type>,flags=+a;-b (nested-virt needs qemu-server 9.0.27 on the node).

    Disk options, on the first disk as disk_<name> and on each of 'additional_disks' as
    <name>: 'ro' (SCSI and VirtIO Block), 'backup' and 'replicate' (false: =0), 'aio'
    (io_uring, native, threads), 'mbps_rd', 'mbps_wr' (MB/s from 1, three decimals),
    'iops_rd', 'iops_wr' (from 10) and their '<limit>_max' bursts (need the limit, at least it).
    'disk_import_from' / 'import_from' fills the disk from an image of an import storage of the
    node (storage:import/name.qcow2, .raw or .vmdk, never a path or a guest's volume) and
    takes no size: it goes out as <storage>:0,import-from=<image>. It needs storage.view (403
    MISSING_PERMISSION) and counts in the tenant quota at the image's size, as more than any
    quota where that size cannot be read.

    CPU, memory and NIC: 'vcpus' (1 to sockets x cores, the total sends nothing), 'cpulimit'
    (0 to 128, two decimals, 0 sends nothing), 'cpuunits' (1 to 10000, 100 sends nothing),
    'cpu_affinity' (host CPUs like 0,5,8-11; root@pam only on PVE: it needs vm.config besides
    vm.create, else 403 MISSING_PERMISSION, and goes through a root@pam login of the cluster
    or is a 403 PVE_ROOT_REQUIRED with 'reason'), 'allow_ksm' false (allow-ksm=0, qemu-server
    9.0.30 on the node), 'net_none' (no net0, none in the boot order), 'net_queues' (1 to 64,
    VirtIO NIC only), 'net_mtu' 1 or 576 to 65520.
    """
    return _create_guest(cluster_id, node, 'qemu')


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/lxc', methods=['POST'])
@require_auth(perms=["vm.create"])
def create_container_api(cluster_id, node):
    """Create a new container on a node

    The body needs a root password ('password', 5 characters or more) or an SSH public key
    ('ssh_public_keys', or 'ssh_key'), else 400 INVALID_CREATE. With only a key no root
    password is set.
    Values are checked as on the VM create (400, INVALID_CREATE, with 'field') and the tenant
    quota counts the rootfs and every mount point. Feature flags other than nesting, and any
    flag of a privileged container, need vm.config besides vm.create (else 403
    MISSING_PERMISSION, as on PUT .../lxc/<vmid>/features) and go through a root@pam login of
    the cluster or are a 403 PVE_ROOT_REQUIRED. ha_enabled needs ha.config; a failed HA add
    comes back in 'warnings'.
    Without an HA group, a node whose create takes ha-managed gets ha-managed=1, and for that
    PVE checks Sys.Console on / for the cluster's connection, as on the VM create.
    POST .../lxc/preview runs the same checks. 'pool', 'tags', 'description', 'startup_*' and
    'protection' as on the VM create; 'hostname' (or 'name') is a DNS name, empty: ct-<id>.

    Container options: 'cpulimit' (0 to 8192, two decimals), 'cpuunits' (1 to 10000);
    'rootfs_quota', 'rootfs_acl' ('', 1, 0), 'rootfs_mountoptions' (discard, lazytime,
    noatime, nosuid), 'rootfs_replicate'; per mount point 'ro', 'quota', 'acl',
    'mountoptions' (also nodev, noexec), 'replicate' beside 'path' (unique), 'backup',
    'idmap', 'keepattrs'. A quota needs a privileged container on a storage other than ZFS.
    'net_name' (eth0), 'net_host_managed' (pve-container 6.0.15 on the node, no SLAAC),
    'mknod' (root@pam, as keyctl and fuse), 'dns_domain' (DNS names), 'dns_servers'
    (addresses, joined with spaces), 'ssh_public_keys' (one OpenSSH key a line, 64 KiB).
    """
    return _create_guest(cluster_id, node, 'lxc')


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/qemu/preview', methods=['POST'])
@require_auth(perms=["vm.create"])
def preview_vm_create_api(cluster_id, node):
    """What a VM create with this body would send to Proxmox VE, without creating it

    The same body, checks and refusals as POST .../qemu (400 with 'field', 403 for a missing
    permission, the tenant VMID range or a quota that blocks, PVE_ROOT_REQUIRED), and a VM ID
    the cluster already has is a 400 with field vmid. Nothing is written, no quota is held,
    nothing is audited. Answer: {params: the parameters of POST /nodes/{node}/qemu, hidden: [],
    ha: {how: 'param'|'post'|null, group}, root: {needed: words|null, via}, quota:
    {ok, enforce, violations}|null, warnings: []}. Proxmox VE clusters only.
    """
    return _create_preview(cluster_id, node, 'qemu')


@bp.route('/api/clusters/<cluster_id>/nodes/<node>/lxc/preview', methods=['POST'])
@require_auth(perms=["vm.create"])
def preview_container_create_api(cluster_id, node):
    """What a container create with this body would send to Proxmox VE, without creating it

    As the VM preview, for POST .../lxc. The root password is never answered: its value in
    'params' is '***' and 'hidden' lists 'password'.
    """
    return _create_preview(cluster_id, node, 'lxc')

