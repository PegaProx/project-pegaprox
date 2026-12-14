"""
Client Portal Plugin — Self-service portal for hosting customers
NS: Apr 2026

Clients log in at /portal and see only their assigned VMs.
Uses existing VM ACLs for permission enforcement.
Hoster configures allowed actions via config.json.
"""
import os
import re
import json
import logging
import math
import threading
import unicodedata
import uuid
from flask import request, jsonify, send_file

from pegaprox.api.plugins import register_plugin_route
from pegaprox.globals import cluster_managers
from pegaprox.utils.rbac import (load_vm_acls, user_can_access_vm, get_user_permissions,
                                 get_user_pool_vmids, acl_grants_user, has_permission)
from pegaprox.utils.auth import load_users


# One creation lock per tenant - see the note in the create handler. gevent monkey-patches
# threading.Lock into a greenlet-aware one, which is what the workers here actually are.
_tenant_create_locks = {}
_tenant_create_locks_guard = threading.Lock()


def _tenant_create_lock(tenant_id):
    with _tenant_create_locks_guard:
        lk = _tenant_create_locks.get(tenant_id)
        if lk is None:
            lk = threading.Lock()
            _tenant_create_locks[tenant_id] = lk
        return lk


# MK Dec 2026 - a portal VM create is a full clone, and its request lasts until the clone and
# the resize are done (up to 40 minutes). A tenant without a quota could start any number of
# them, and a customer whose proxy timed out the first one starts another. So at most this
# many per tenant at once, whatever the quota says.
_VM_CREATES_AT_ONCE = 2
_vm_creates_running = {}
_vm_creates_guard = threading.Lock()


def _vm_create_slot(tenant_id):
    """Take one of the tenant's portal VM create slots; False when all of them are taken."""
    with _vm_creates_guard:
        n = _vm_creates_running.get(tenant_id, 0)
        if n >= _VM_CREATES_AT_ONCE:
            return False
        _vm_creates_running[tenant_id] = n + 1
        return True


def _vm_create_slot_free(tenant_id):
    with _vm_creates_guard:
        n = _vm_creates_running.get(tenant_id, 0) - 1
        if n > 0:
            _vm_creates_running[tenant_id] = n
        else:
            _vm_creates_running.pop(tenant_id, None)


PLUGIN_NAME = "Client Portal"
PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))

def _load_config():
    cfg_path = os.path.join(PLUGIN_DIR, 'config.json')
    try:
        with open(cfg_path) as f:
            return json.load(f)
    except Exception:
        # the shipped config.json's actions; reboot asks vm.restart on the guest as well
        return {"allowed_actions": ["vm.view", "vm.start", "vm.stop", "vm.restart", "vm.console"]}


def _portal_user(username):
    """The acting user for authz checks.

    Always build this with build_authz_user rather than a raw load_users() lookup: the stored
    record carries no effective_role, so an admin-owned but viewer-scoped API token would reach
    user_can_access_vm with its owner's admin role and short-circuit the per-VM gate.
    """
    from pegaprox.utils.auth import build_authz_user
    return build_authz_user(username, request.session)


def _get_portal_config():
    """Return portal configuration (public, no secrets)"""
    cfg = _load_config()
    # MK #547 — the portal console needs to know if a reverse proxy is in front
    # so it routes the VNC websocket through the main port instead of port+1.
    try:
        from pegaprox.api.helpers import load_server_settings
        rp_enabled = bool(load_server_settings().get('reverse_proxy_enabled', False))
    except Exception:
        rp_enabled = False
    return {
        'portal_title': cfg.get('portal_title', 'Client Portal'),
        'allowed_actions': cfg.get('allowed_actions', []),
        'show_resource_usage': cfg.get('show_resource_usage', True),
        'show_ip_addresses': cfg.get('show_ip_addresses', True),
        'allow_password_change': cfg.get('allow_password_change', True),
        'allow_snapshots': cfg.get('allow_snapshots', False),
        # MK Nov 2026 - the page draws the ISO button on it, and it was never sent
        'allow_iso_mount': bool(cfg.get('allow_iso_mount', False)),
        'custom_logo_url': cfg.get('custom_logo_url', ''),
        'theme_color': cfg.get('theme_color', '#e57000'),
        'reverse_proxy_enabled': rp_enabled,
    }


def _get_my_vms():
    """Return all VMs the authenticated user can access across all clusters"""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401

    user = _portal_user(username)
    user['username'] = username

    # don't let admins use the portal — redirect them
    from pegaprox.models.permissions import ROLE_ADMIN
    if user.get('effective_role', user.get('role')) == ROLE_ADMIN:
        return {'redirect': '/', 'reason': 'admin'}

    cfg = _load_config()
    all_acls = load_vm_acls()
    result = []

    for cluster_id, mgr in cluster_managers.items():
        if not mgr.is_connected:
            continue

        cluster_acls = all_acls.get(cluster_id, {})
        # find VMIDs where this user has access
        user_vmids = set()
        for vmid_str, acl in cluster_acls.items():
            if acl_grants_user(acl, username):
                user_vmids.add(int(vmid_str))

        # #555 — pool-only users: include VMs reachable via their resource-pool perms.
        # Mirrors user_can_access_vm's pool branch (the action endpoints already honour it),
        # so a user added to a pool sees the pool's VMs without a per-VM ACL each.
        user_vmids |= get_user_pool_vmids(user, cluster_id)

        if not user_vmids:
            continue

        # get VM resources from cluster
        try:
            resources = mgr.get_vm_resources()
        except Exception:
            continue

        for vm in resources:
            vmid = vm.get('vmid')
            if vmid not in user_vmids:
                continue

            vm_info = {
                'vmid': vmid,
                'name': vm.get('name', f'VM {vmid}'),
                'type': vm.get('type', 'qemu'),
                'status': vm.get('status', 'unknown'),
                'node': vm.get('node', ''),
                'cluster_id': cluster_id,
                'cluster_name': mgr.config.name,
                'uptime': vm.get('uptime', 0),
            }

            if cfg.get('show_resource_usage', True):
                vm_info['cpu_percent'] = vm.get('cpu_percent', 0)
                vm_info['mem_percent'] = vm.get('mem_percent', 0)
                vm_info['maxmem'] = vm.get('maxmem', 0)
                vm_info['mem'] = vm.get('mem', 0)
                vm_info['maxcpu'] = vm.get('maxcpu', 0)
                vm_info['maxdisk'] = vm.get('maxdisk', 0)
                vm_info['disk'] = vm.get('disk', 0)

            # get IP addresses if guest agent available
            if cfg.get('show_ip_addresses', True) and vm.get('status') == 'running':
                try:
                    host = mgr.host
                    node = vm.get('node')
                    vt = vm.get('type', 'qemu')
                    if vt == 'qemu':
                        agent_resp = mgr._api_get(
                            f"https://{host}:8006/api2/json/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces"
                        )
                        if agent_resp.status_code == 200:
                            interfaces = agent_resp.json().get('data', {}).get('result', [])
                            ips = []
                            for iface in interfaces:
                                for addr in iface.get('ip-addresses', []):
                                    ip = addr.get('ip-address', '')
                                    if ip and not ip.startswith('127.') and not ip.startswith('fe80'):
                                        ips.append(ip)
                            if ips:
                                vm_info['ips'] = ips[:3]  # max 3 IPs
                    elif vt == 'lxc':
                        # LXC: IPs from config
                        cfg_resp = mgr._api_get(
                            f"https://{host}:8006/api2/json/nodes/{node}/lxc/{vmid}/interfaces"
                        )
                        if cfg_resp.status_code == 200:
                            interfaces = cfg_resp.json().get('data', [])
                            ips = [i.get('inet', '').split('/')[0] for i in interfaces
                                   if i.get('inet') and not i.get('inet', '').startswith('127.')]
                            if ips:
                                vm_info['ips'] = ips[:3]
                except Exception:
                    pass

            result.append(vm_info)

    return {'vms': result, 'user': username}


def _vm_power():
    """Handle VM power action (start/stop/shutdown/reboot)"""
    username = request.session.get('user', '')
    # NS Aug 2026 (Aikido pentest) — portal routes are reachable by API token; build the
    # authz user via build_authz_user so user_can_access_vm sees the token-floored
    # effective_role. A plain load_users() lookup carries no effective_role, letting an
    # admin-owned viewer-scoped token short-circuit the admin VM bypass and run power actions.
    from pegaprox.utils.auth import build_authz_user
    user = build_authz_user(username, request.session)
    cfg = _load_config()

    data = request.get_json() or {}
    cluster_id = data.get('cluster_id')
    vmid = data.get('vmid')
    action = data.get('action')  # start, stop, shutdown, reboot

    if not cluster_id or not vmid or not action:
        return {'error': 'Missing cluster_id, vmid, or action'}

    # map action to permission
    # NS Aug 2026 (Aikido) — reboot stops+starts the guest, so it must gate on vm.restart
    # (the dedicated perm the main API + scheduler use), not vm.start. A vm.start-only portal
    # user must not be able to reboot a guest through the portal.
    perm_map = {'start': 'vm.start', 'stop': 'vm.stop', 'shutdown': 'vm.stop', 'reboot': 'vm.restart'}
    required_perm = perm_map.get(action, 'vm.start')

    # check allowed actions
    if required_perm not in cfg.get('allowed_actions', []):
        return {'error': f'Action not allowed by hoster: {action}'}

    # check VM ACL
    if not user_can_access_vm(user, cluster_id, int(vmid), required_perm):
        return {'error': 'Permission denied'}

    if cluster_id not in cluster_managers:
        return {'error': 'Cluster not found'}

    mgr = cluster_managers[cluster_id]
    if not mgr.is_connected:
        return {'error': 'Cluster not connected'}

    # find VM node
    try:
        resources = mgr.get_vm_resources()
        vm = next((r for r in resources if r.get('vmid') == int(vmid)), None)
        if not vm:
            return {'error': 'VM not found'}

        node = vm.get('node')
        vm_type = vm.get('type', 'qemu')
        host = mgr.host

        action_map = {
            'start': f"https://{host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/status/start",
            'stop': f"https://{host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/status/stop",
            'shutdown': f"https://{host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/status/shutdown",
            'reboot': f"https://{host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/status/reboot",
        }

        url = action_map.get(action)
        if not url:
            return {'error': f'Unknown action: {action}'}

        resp = mgr._api_post(url)
        if resp.status_code == 200:
            from pegaprox.utils.audit import log_audit
            log_audit(username, f'portal.vm.{action}', f'Client portal: {action} VM {vmid}', cluster=mgr.config.name, cluster_id=cluster_id)
            return {'success': True, 'action': action, 'vmid': vmid}
        else:
            return {'error': f'Action failed: {resp.text[:100]}'}

    except Exception as e:
        return {'error': str(e)}


def _vm_console():
    """Get VNC console ticket + WS token for embedded noVNC"""
    username = request.session.get('user', '')
    user = _portal_user(username)
    user['username'] = username
    cfg = _load_config()

    cluster_id = request.args.get('cluster_id')
    vmid = request.args.get('vmid')

    if not cluster_id or not vmid:
        return {'error': 'Missing cluster_id or vmid'}

    if 'vm.console' not in cfg.get('allowed_actions', []):
        return {'error': 'Console not allowed'}

    if not user_can_access_vm(user, cluster_id, int(vmid), 'vm.console'):
        return {'error': 'Permission denied'}

    if cluster_id not in cluster_managers:
        return {'error': 'Cluster not found'}

    mgr = cluster_managers[cluster_id]
    try:
        resources = mgr.get_vm_resources()
        vm = next((r for r in resources if r.get('vmid') == int(vmid)), None)
        if not vm:
            return {'error': 'VM not found'}

        result = mgr.get_vnc_ticket(vm.get('node'), int(vmid), vm.get('type', 'qemu'))
        if result.get('success'):
            from pegaprox.utils.realtime import create_ws_token
            # sec (audit): mint at the caller's EFFECTIVE role. Using the stored role handed an
            # admin-owned viewer token a ws_token stamped 'admin', and the ws-token validate path
            # floors its gates by exactly that stamp — so the ceiling was defeated at the source.
            from pegaprox.utils.auth import request_credential
            # NS Oct 2026 - and it ends with the portal session it is minted under
            ws_token = create_ws_token(username,
                                       user.get('effective_role', user.get('role', 'viewer')),
                                       sid=request_credential()[0])
            result['ws_token'] = ws_token
            from pegaprox.utils.audit import log_audit
            log_audit(username, 'vm.console', f'Portal: VNC console opened for VM {vmid}', cluster=mgr.config.name, cluster_id=cluster_id)
            return result
        return {'error': result.get('error', 'Console failed')}
    except Exception as e:
        return {'error': str(e)}


def _vm_snapshots():
    """List or create snapshots for a VM"""
    username = request.session.get('user', '')
    user = _portal_user(username)
    user['username'] = username
    cfg = _load_config()

    if not cfg.get('allow_snapshots', False):
        return {'error': 'Snapshots not allowed'}

    cluster_id = request.args.get('cluster_id') or (request.get_json() or {}).get('cluster_id')
    vmid = request.args.get('vmid') or (request.get_json() or {}).get('vmid')

    if not cluster_id or not vmid:
        return {'error': 'Missing cluster_id or vmid'}

    if not user_can_access_vm(user, cluster_id, int(vmid), 'vm.snapshot'):
        return {'error': 'Permission denied'}

    if cluster_id not in cluster_managers:
        return {'error': 'Cluster not found'}

    mgr = cluster_managers[cluster_id]
    host = mgr.host

    # find VM
    try:
        resources = mgr.get_vm_resources()
        vm = next((r for r in resources if r.get('vmid') == int(vmid)), None)
        if not vm:
            return {'error': 'VM not found'}

        node = vm.get('node')
        vm_type = vm.get('type', 'qemu')
    except Exception as e:
        return {'error': str(e)}

    if request.method == 'GET':
        # list snapshots
        try:
            resp = mgr._api_get(f"https://{host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot")
            if resp.status_code == 200:
                snaps = [s for s in resp.json().get('data', []) if s.get('name') != 'current']
                return {'snapshots': snaps, 'max': cfg.get('max_snapshots_per_vm', 5)}
            return {'error': 'Failed to list snapshots'}
        except Exception as e:
            return {'error': str(e)}

    elif request.method == 'POST':
        # create snapshot
        data = request.get_json() or {}
        snap_name = data.get('name', f'portal-{int(os.popen("date +%s").read().strip())}')
        description = data.get('description', f'Created via Client Portal by {username}')

        # check limit
        max_snaps = cfg.get('max_snapshots_per_vm', 5)
        try:
            resp = mgr._api_get(f"https://{host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot")
            if resp.status_code == 200:
                existing = [s for s in resp.json().get('data', []) if s.get('name') != 'current']
                if len(existing) >= max_snaps:
                    return {'error': f'Snapshot limit reached ({max_snaps} max). Delete old snapshots first.'}
        except Exception:
            pass

        try:
            snap_resp = mgr._api_post(
                f"https://{host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot",
                data={'snapname': snap_name, 'description': description}
            )
            if snap_resp.status_code == 200:
                from pegaprox.utils.audit import log_audit
                log_audit(username, 'portal.snapshot_created', f'Snapshot "{snap_name}" on VM {vmid}', cluster=mgr.config.name, cluster_id=cluster_id)
                return {'success': True, 'name': snap_name}
            return {'error': f'Snapshot failed: {snap_resp.text[:100]}'}
        except Exception as e:
            return {'error': str(e)}

    return {'error': 'Method not allowed'}


def _vm_snapshot_rollback():
    """Rollback VM to a snapshot"""
    username = request.session.get('user', '')
    user = _portal_user(username)
    user['username'] = username
    cfg = _load_config()

    if not cfg.get('allow_snapshots', False):
        return {'error': 'Snapshots not allowed'}

    data = request.get_json() or {}
    cluster_id = data.get('cluster_id')
    vmid = data.get('vmid')
    snapname = data.get('snapname')

    if not cluster_id or not vmid or not snapname:
        return {'error': 'Missing cluster_id, vmid, or snapname'}

    if not user_can_access_vm(user, cluster_id, int(vmid), 'vm.snapshot'):
        return {'error': 'Permission denied'}

    if cluster_id not in cluster_managers:
        return {'error': 'Cluster not found'}

    mgr = cluster_managers[cluster_id]

    try:
        resources = mgr.get_vm_resources()
        vm = next((r for r in resources if r.get('vmid') == int(vmid)), None)
        if not vm:
            return {'error': 'VM not found'}

        node = vm.get('node')
        vm_type = vm.get('type', 'qemu')

        if not _valid_snapshot_name(snapname):
            return {'error': 'Invalid snapshot name'}
        result = mgr.rollback_snapshot(node, int(vmid), vm_type, snapname)
        if result.get('success'):
            from pegaprox.utils.audit import log_audit
            log_audit(username, 'portal.snapshot_rollback', f'Rollback to "{snapname}" on VM {vmid}', cluster=mgr.config.name, cluster_id=cluster_id)
            return {'success': True, 'snapname': snapname}
        return {'error': result.get('error', 'Rollback failed')}
    except Exception as e:
        return {'error': str(e)}


def _vm_snapshot_delete():
    """Delete a snapshot"""
    username = request.session.get('user', '')
    user = _portal_user(username)
    user['username'] = username
    cfg = _load_config()

    if not cfg.get('allow_snapshots', False):
        return {'error': 'Snapshots not allowed'}

    data = request.get_json() or {}
    cluster_id = data.get('cluster_id')
    vmid = data.get('vmid')
    snapname = data.get('snapname')

    if not cluster_id or not vmid or not snapname:
        return {'error': 'Missing cluster_id, vmid, or snapname'}

    if not user_can_access_vm(user, cluster_id, int(vmid), 'vm.snapshot'):
        return {'error': 'Permission denied'}

    if cluster_id not in cluster_managers:
        return {'error': 'Cluster not found'}

    mgr = cluster_managers[cluster_id]
    host = mgr.host

    try:
        resources = mgr.get_vm_resources()
        vm = next((r for r in resources if r.get('vmid') == int(vmid)), None)
        if not vm:
            return {'error': 'VM not found'}

        node = vm.get('node')
        vm_type = vm.get('type', 'qemu')

        if not _valid_snapshot_name(snapname):
            return {'error': 'Invalid snapshot name'}
        resp = mgr._api_delete(
            f"https://{host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot/{snapname}"
        )
        if resp.status_code == 200:
            from pegaprox.utils.audit import log_audit
            log_audit(username, 'portal.snapshot_deleted', f'Deleted snapshot "{snapname}" on VM {vmid}', cluster=mgr.config.name, cluster_id=cluster_id)
            return {'success': True, 'snapname': snapname}
        return {'error': f'Delete failed: {resp.text[:100]}'}
    except Exception as e:
        return {'error': str(e)}


def _valid_snapshot_name(name):
    """sec (audit): the portal interpolated the snapshot name straight into the PVE API path
    (.../{vmid}/snapshot/{snapname}), while the authz gate above it only validated the vmid — so
    a name carrying path separators or dot-segments reached a DIFFERENT guest's endpoint, or a
    different endpoint entirely. The dashboard turned out to have the same hole, so the rule
    moved to utils.sanitization and the manager sinks enforce it for everyone."""
    from pegaprox.utils.sanitization import validate_snapshot_name
    return validate_snapshot_name(name)


def _change_password():
    """Change authenticated user's password"""
    cfg = _load_config()
    if not cfg.get('allow_password_change', True):
        return {'error': 'Password change not allowed'}

    username = request.session.get('user', '')
    data = request.get_json() or {}
    current = data.get('current_password', '')
    new_pwd = data.get('new_password', '')

    if not current or not new_pwd:
        return {'error': 'Current and new password required'}

    from pegaprox.utils.auth import verify_password, hash_password, save_single_user
    user = _portal_user(username)

    if user.get('auth_source', 'local') != 'local':
        return {'error': 'Password managed by external provider'}

    if not verify_password(current, user.get('password_salt', ''), user.get('password_hash', '')):
        return {'error': 'Current password incorrect'}

    salt, pwd_hash = hash_password(new_pwd)
    user['password_salt'] = salt
    user['password_hash'] = pwd_hash

    from datetime import datetime
    user['password_changed_at'] = datetime.now().isoformat()
    # regression fix (audit): the identity rewrite in this campaign removed the `users =
    # load_users()` binding but left `save_users(users)` here, so this route raised NameError
    # and the portal password change was dead — the hash was never written and the session
    # revocation below never ran. Single-row write, same as api/auth.py uses.
    save_single_user(username, user)

    # NS Aug 2026 (Aikido pentest) — a password change must revoke the user's other live
    # sessions (matches the main dashboard's behaviour, users.py). Keep the current portal
    # session alive so the customer isn't logged straight back out.
    from pegaprox.utils.auth import invalidate_all_user_sessions
    _cur_sid = request.headers.get('X-Session-ID') or request.cookies.get('session_id')
    invalidate_all_user_sessions(username, except_session=_cur_sid)

    from pegaprox.utils.audit import log_audit
    log_audit(username, 'portal.password_changed', 'Password changed via client portal')

    return {'success': True}


# LW: Apr 2026 — ISO mount for portal customers
# hoster defines allowed ISOs in config.json: "allowed_isos": ["local:iso/debian.iso", ...]
# or "iso_storage": "local" to allow all ISOs from a specific storage
# MK Nov 2026 - all of it only once the hoster sets allow_iso_mount. The routes did not ask the
# switch, so a hoster who listed ISOs with the switch off still had them mounted through the API.
# The drive is a CD-ROM slot: it is written as a key of the guest's config, and any other key
# (scsi0, net0, args) was taken as given
_CDROM_DRIVE = re.compile(r'^(ide[0-3]|sata[0-5])$')


def _iso_mount_off(cfg):
    if not cfg.get('allow_iso_mount', False):
        return {'error': 'ISO mounting is not enabled'}, 403
    return None

def _list_allowed_isos():
    """List ISOs that portal customers are allowed to mount"""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    cfg = _load_config()
    off = _iso_mount_off(cfg)
    if off:
        return off

    # hoster can specify individual ISOs or an entire storage
    allowed_list = cfg.get('allowed_isos', [])
    iso_storage = cfg.get('iso_storage', '')

    isos = []
    if iso_storage:
        # list all ISOs from the configured storage across all clusters
        for cid, mgr in cluster_managers.items():
            if not mgr.is_connected:
                continue
            try:
                for iso in mgr.get_iso_list(list(mgr.get_node_status().keys())[0], iso_storage):
                    volid = iso.get('volid', '')
                    name = volid.split('/')[-1] if '/' in volid else volid
                    if volid not in [i['volid'] for i in isos]:
                        isos.append({'volid': volid, 'name': name, 'size': iso.get('size', 0), 'cluster_id': cid})
            except:
                pass
    # also add individually allowed ISOs
    for iso_id in allowed_list:
        if iso_id not in [i['volid'] for i in isos]:
            name = iso_id.split('/')[-1] if '/' in iso_id else iso_id
            isos.append({'volid': iso_id, 'name': name, 'size': 0, 'cluster_id': ''})

    return {'isos': isos}


def _mount_iso():
    """Mount an allowed ISO to a customer's VM"""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    data = request.get_json() or {}
    cluster_id = data.get('cluster_id', '')
    vmid = data.get('vmid')
    iso_volid = data.get('iso', '')
    drive = data.get('drive', 'ide2')  # ide2 is standard CD-ROM

    if not all([cluster_id, vmid, iso_volid]):
        return {'error': 'cluster_id, vmid, iso required'}, 400
    off = _iso_mount_off(_load_config())
    if off:
        return off
    if not isinstance(drive, str) or not _CDROM_DRIVE.match(drive):
        return {'error': 'drive must be a CD-ROM slot (ide0-ide3, sata0-sata5)'}, 400

    # check VM access
    # fix (audit): user_can_access_vm takes the user DICT — passing the username string made
    # its first `user.get(...)` raise AttributeError, so mounting an ISO from the portal has
    # always 500'd. Build the identity the same way every other handler here does, and gate on
    # vm.config: attaching a CD-ROM is a config change, not a read.
    from pegaprox.utils.auth import build_authz_user as _bau
    _iso_user = _bau(username, request.session)
    try:
        if not user_can_access_vm(_iso_user, cluster_id, int(vmid), 'vm.config'):
            return {'error': 'Access denied'}, 403
    except (TypeError, ValueError):
        return {'error': 'vmid must be a number'}, 400

    # MK: security audit — verify ISO is in explicit allowed list or allowed storage
    cfg = _load_config()
    allowed = cfg.get('allowed_isos', [])
    iso_storage = cfg.get('iso_storage', '')
    # prevent path traversal in volid
    if '..' in iso_volid or '/' in iso_volid.split(':')[-1].split('/')[0]:
        return {'error': 'Invalid ISO path'}, 400
    if iso_volid not in allowed and not (iso_storage and iso_volid.startswith(f'{iso_storage}:iso/')):
        return {'error': 'This ISO is not allowed'}, 403

    mgr = cluster_managers.get(cluster_id)
    if not mgr or not mgr.is_connected:
        return {'error': 'Cluster not available'}, 503

    # find node
    try:
        vms = mgr.get_vm_resources()
        vm = next((v for v in vms if v.get('vmid') == int(vmid)), None)
        if not vm:
            return {'error': 'VM not found'}, 404
        node = vm.get('node')
        vm_type = vm.get('type', 'qemu')
        if vm_type != 'qemu':
            return {'error': 'ISO mount only supported for QEMU VMs'}, 400

        url = f"https://{mgr.host}:8006/api2/json/nodes/{node}/qemu/{vmid}/config"
        resp = mgr._api_post(url, data={drive: f'{iso_volid},media=cdrom'})
        if resp.status_code == 200:
            from pegaprox.utils.audit import log_audit
            log_audit(username, 'portal.iso_mount', f'Mounted {iso_volid} on VM {vmid}', cluster=mgr.config.name, cluster_id=cluster_id)
            return {'success': True, 'message': f'ISO mounted on {drive}'}
        return {'error': f'Mount failed: {resp.text[:200]}'}, 500
    except Exception as e:
        return {'error': str(e)}, 500


def _unmount_iso():
    """Remove ISO from VM CD-ROM drive"""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    data = request.get_json() or {}
    cluster_id = data.get('cluster_id', '')
    vmid = data.get('vmid')
    drive = data.get('drive', 'ide2')

    if not all([cluster_id, vmid]):
        return {'error': 'cluster_id, vmid required'}, 400
    off = _iso_mount_off(_load_config())
    if off:
        return off
    if not isinstance(drive, str) or not _CDROM_DRIVE.match(drive):
        return {'error': 'drive must be a CD-ROM slot (ide0-ide3, sata0-sata5)'}, 400
    # same defect as _mount_iso — a username string where a user dict belongs
    from pegaprox.utils.auth import build_authz_user as _bau
    _iso_user = _bau(username, request.session)
    try:
        if not user_can_access_vm(_iso_user, cluster_id, int(vmid), 'vm.config'):
            return {'error': 'Access denied'}, 403
    except (TypeError, ValueError):
        return {'error': 'vmid must be a number'}, 400

    mgr = cluster_managers.get(cluster_id)
    if not mgr or not mgr.is_connected:
        return {'error': 'Cluster not available'}, 503

    try:
        vms = mgr.get_vm_resources()
        vm = next((v for v in vms if v.get('vmid') == int(vmid)), None)
        if not vm:
            return {'error': 'VM not found'}, 404
        node = vm.get('node')
        url = f"https://{mgr.host}:8006/api2/json/nodes/{node}/qemu/{vmid}/config"
        resp = mgr._api_post(url, data={drive: 'none,media=cdrom'})
        if resp.status_code == 200:
            from pegaprox.utils.audit import log_audit
            log_audit(username, 'portal.iso_unmount', f'Unmounted ISO from VM {vmid}', cluster=mgr.config.name, cluster_id=cluster_id)
            return {'success': True}
        return {'error': f'Unmount failed: {resp.text[:200]}'}, 500
    except Exception as e:
        return {'error': str(e)}, 500


def _portal_snapshot_policies():
    """Read-only list of snapshot policies that touch the caller's VMs.
    Filters: returns only policies whose target_value matches a VM the
    caller has access to (via VM-ACL / pool / tenant). NS May 2026."""
    from pegaprox.core.db import get_db
    username = request.session.get('user', '')
    user = _portal_user(username)
    user['username'] = username

    # collect (cluster_id, vmid, tags) the caller can reach via _get_my_vms logic
    # Re-use the existing helper to avoid duplicating ACL/permission code.
    try:
        my_vms_data = _get_my_vms()
    except Exception:
        my_vms_data = {'vms': []}

    by_cluster = {}
    for vm in (my_vms_data.get('vms') or []):
        cid = vm.get('cluster_id') or vm.get('clusterId')
        if not cid: continue
        d = by_cluster.setdefault(cid, {'vmids': set(), 'tags': set()})
        if vm.get('vmid') is not None:
            d['vmids'].add(str(vm['vmid']))
        for t in (vm.get('tags') or '').split(';'):
            t = t.strip()
            if t: d['tags'].add(t.lower())

    policies_out = []
    try:
        c = get_db().conn.cursor()
        for cid, ctx in by_cluster.items():
            c.execute('''SELECT id, cluster_id, name, target_type, target_value,
                         schedule, schedule_at, retention_count, retention_days,
                         enabled, last_run_at, last_run_status
                         FROM snapshot_policies WHERE cluster_id = ? AND enabled = 1''', (cid,))
            for row in c.fetchall():
                pol = dict(row)
                applies = False
                if pol['target_type'] == 'vm':
                    wanted = {x.strip() for x in (pol['target_value'] or '').split(',') if x.strip()}
                    applies = bool(wanted & ctx['vmids'])
                elif pol['target_type'] == 'tag':
                    applies = (pol['target_value'] or '').strip().lower() in ctx['tags']
                if applies:
                    policies_out.append(pol)
    except Exception:
        logging.exception('[client_portal] snapshot-policies failed')
        return {'error': 'internal error'}, 500

    return {'policies': policies_out}


# MK Dec 2026 - PVE takes a password shaped like a crypt() hash for that hash and stores it as
# given (cipassword in qemu-server, the root password in pve-container), so the customer could
# never log in with what they typed. The ids of both PVE patterns, and only their start.
_HASH_SHAPED = re.compile(r'\$(?:1|2[axy]?|5|6)\$')
_HASH_SHAPED_SAYS = 'Password must not look like a password hash (such as one that starts with $6$)'


_QUOTA_KEYS = ('quota_max_vms', 'quota_max_cores', 'quota_max_memory_gb', 'quota_max_disk_gb')


def _checked_quota(tenant_id, what, **adds):
    """check_tenant_quota for a portal create, under the tenant's locks: (q, None), or (None, the
    403 or 503 answer). A blocking quota refuses what does not fit; a warning one lets it through
    with its violations in q.

    A quota that cannot be checked answers 503, in warn mode too: check_tenant_quota fails open,
    also on a tenant table it cannot read. In block mode so does a counted cluster whose guest
    list did not answer, as the check counts none of its guests. That needs the UnreadList a PVE
    cluster answers with; a manager that answers [] on an error looks empty."""
    from pegaprox.utils import rbac
    counted = {}
    try:
        q = rbac.check_tenant_quota(tenant_id, counted=counted, **adds)
        # only a tenant with a quota gets it back: none is no quota or a check that failed open
        if not q.get('quota'):
            # the tenant table tells which; one that cannot be read is no answer either
            tenants = rbac.load_tenants()
            if rbac.store_unavailable(tenants):
                raise RuntimeError('the tenant table could not be read')
            t = tenants.get(tenant_id) or {}
            if any(int(t.get(k, 0) or 0) > 0 for k in _QUOTA_KEYS):
                raise RuntimeError('check_tenant_quota failed open')
        unread = []
        if q.get('quota') and q.get('enforce') == 'block':
            unread = [cid for cid in list(cluster_managers)
                      if cid not in counted and rbac.tenant_counts_cluster(tenant_id, cid)]
    except Exception:
        logging.exception('[client_portal] quota check failed')
        return None, ({'error': 'Cannot verify your quota right now - try again shortly'}, 503)
    if q.get('violations') and q.get('enforce') == 'block':
        return None, ({'error': 'Quota exceeded (' + ', '.join(q['violations']) + ')',
                       'quota': q.get('quota'), 'usage': q.get('usage')}, 403)
    if unread:
        logging.error(f'[client_portal] tenant {tenant_id!r}: the guest list of {", ".join(unread)} '
                      f'could not be read, so the quota for a {what} cannot be checked - refusing')
        return None, ({'error': 'Cannot verify your quota right now - try again shortly'}, 503)
    return q, None


def _ct_create_options():
    """#556 — expose what a portal user is allowed to create (templates + limits) and
    their current tenant-quota usage, so the create form can render + pre-validate."""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    user = _portal_user(username)
    from pegaprox.models.permissions import ROLE_ADMIN
    if user.get('effective_role', user.get('role')) == ROLE_ADMIN:
        return {'redirect': '/', 'reason': 'admin'}
    cfg = _load_config(); cc = cfg.get('ct_create') or {}
    # no button for a caller the create refuses: no vm.clone, a cluster outside its tenant, or
    # one it reaches only through a pool (the create answers 403, or 503 when that cannot be asked)
    enabled = bool(cfg.get('allow_ct_create')) and bool(cc.get('cluster_id')) and bool(cc.get('node'))
    try:
        enabled = enabled and has_permission(user, 'vm.clone') and _vm_target_in_tenant(user, cc['cluster_id'])
    except Exception:
        logging.exception('[client_portal] could not resolve the caller\'s clusters')
        enabled = False
    out = {
        'enabled': enabled,
        'templates': cc.get('templates') or [],          # admin whitelist of ostemplate volids
        'max_cores': int(cc.get('max_cores', 2) or 2),
        'max_memory_mb': int(cc.get('max_memory_mb', 2048) or 2048),
        'max_disk_gb': int(cc.get('max_disk_gb', 16) or 16),
        'target_cluster': cc.get('cluster_id', '') if enabled else '',
    }
    # tenant quota usage (best-effort; only if the user is in a tenant)
    tenant_id = user.get('tenant_id')
    if tenant_id:
        try:
            from pegaprox.utils.rbac import check_tenant_quota
            q = check_tenant_quota(tenant_id, add_vms=0, force=True)
            out['quota'] = q.get('quota', {}); out['usage'] = q.get('usage', {})
            out['quota_enforce'] = q.get('enforce', 'block')
        except Exception:
            pass
    return out


def _create_ct():
    """#556 — portal self-service: create an LXC within the tenant quota + the hoster's
    guardrails. Non-admin portal users only. The target cluster/node/storage/bridge are
    ADMIN-configured (never user-supplied); the user only picks a whitelisted template +
    capped cores/memory/disk + a hostname/password. The new CT is ACL-granted to the
    creator so it shows up in their portal."""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    user = _portal_user(username)
    from pegaprox.models.permissions import ROLE_ADMIN
    if user.get('effective_role', user.get('role')) == ROLE_ADMIN:
        return {'redirect': '/', 'reason': 'admin'}

    cfg = _load_config(); cc = cfg.get('ct_create') or {}
    if not cfg.get('allow_ct_create') or not cc.get('cluster_id') or not cc.get('node'):
        return {'error': 'Container creation is not enabled'}, 403
    # MK Dec 2026 - the same permission as the portal's VM create: a portal customer (role
    # user) holds it, a viewer and an API token scoped to viewer do not. vm.create would shut
    # out the customers themselves, the user role does not carry it
    if not has_permission(user, 'vm.clone'):
        return {'error': 'Permission denied'}, 403

    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return {'error': 'Expected a JSON object'}, 400
    # --- validate strictly against the hoster's guardrails ---
    template = data.get('template', '')
    if template not in (cc.get('templates') or []):
        return {'error': 'Selected template is not allowed'}, 400
    try:
        cores = int(data.get('cores', 1)); memory = int(data.get('memory', 512)); disk = int(data.get('disk_gb', 8))
    except (ValueError, TypeError, OverflowError):
        # OverflowError: JSON's Infinity, which int() cannot take
        return {'error': 'Cores / memory / disk must be numbers'}, 400
    max_cores = int(cc.get('max_cores', 2) or 2)
    max_mem = int(cc.get('max_memory_mb', 2048) or 2048)
    max_disk = int(cc.get('max_disk_gb', 16) or 16)
    if not (1 <= cores <= max_cores):   return {'error': f'Cores must be between 1 and {max_cores}'}, 400
    if not (128 <= memory <= max_mem):  return {'error': f'Memory must be between 128 and {max_mem} MB'}, 400
    if not (1 <= disk <= max_disk):     return {'error': f'Disk must be between 1 and {max_disk} GB'}, 400
    hostname = (data.get('hostname') or '').strip()
    import re
    if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$', hostname):
        return {'error': 'Invalid hostname — letters/digits/hyphens only, must start and end alphanumeric'}, 400
    password = data.get('password') or ''
    if not isinstance(password, str):
        return {'error': 'Password must be a string'}, 400
    if len(password) < 8:
        return {'error': 'Password must be at least 8 characters'}, 400
    # PVE's crypt() would end the password at a NUL, root would get another one
    if '\x00' in password:
        return {'error': 'Password must not contain a NUL character'}, 400
    if _HASH_SHAPED.match(password):
        return {'error': _HASH_SHAPED_SAYS}, 400

    # --- tenant quota (block if enforced) ---
    # MK Sep 2026 - two ways past this. `if tenant_id:` skipped the whole check for an
    # account whose tenant field is empty, and the except swallowed a failed check and
    # carried on creating - so a quota that could not be computed was read as "no quota".
    # Self-service creation is exactly where a quota has to hold: it is the one route a
    # customer can call in a loop.
    from pegaprox.utils.rbac import DEFAULT_TENANT_ID as _DT
    tenant_id = user.get('tenant_id') or _DT

    # MK Sep 2026 - the quota below is computed over the clusters the TENANT holds, while
    # the container is created on the one the hoster configured. Nothing tied the two
    # together, so if ct_create.cluster_id sits outside the customer's tenant the two
    # halves measure different worlds: usage never counts what this route creates, and an
    # enforced quota silently stops enforcing on the one path a customer can call in a
    # loop. Same cluster resolver the quota uses, so they cannot disagree. A default-tenant
    # account answers None ("all clusters") and is unaffected.
    # MK Dec 2026 - the caller's clusters also hold its pool clusters, whose guests the quota
    # does not count, and an unread tenant table came back as no clusters, so a 403. The VM
    # create's check asks the quota's own question and raises on an unread table.
    _target_cid = cc['cluster_id']
    try:
        _in_tenant = _vm_target_in_tenant(user, _target_cid)
    except Exception:
        logging.exception('[client_portal] could not resolve the caller\'s clusters')
        return {'error': 'Cannot verify your quota right now - try again shortly'}, 503
    if not _in_tenant:
        logging.error(f"[client_portal] ct_create targets {_target_cid!r}, which is outside "
                      f"tenant {tenant_id!r} - refusing, because that tenant's quota would "
                      f"never account for the container")
        return {'error': 'Container creation is not configured for your account'}, 403

    # MK Sep 2026 - the check and the create were two separate steps with nothing between
    # them. Usage is computed from what exists, so two requests arriving together both
    # measured the world before either had created anything, both passed, and both went on
    # to create. A customer at one container below the ceiling could have as many as they
    # could fire in parallel, which on a self-service route is not a theoretical number.
    # One lock per tenant is enough: the check only has to see the effect of the create it
    # is racing, and creates for different tenants never need to wait on each other. Keyed
    # by tenant id, which comes from a stored user record rather than from the request, so
    # this map is bounded by the install and not by anyone calling it.
    # MK Dec 2026 - the check took no hold, so the container counted only once the cluster
    # showed it at its size. A dashboard create, a clone or a portal VM create of the same tenant
    # checked in between measured the world without it. Two holds now, as the VM create takes
    # them, under rbac.quota_tenant_lock: the container itself and its size.
    from pegaprox.utils import rbac
    from pegaprox.core import target_vmid
    vmid_owner = f'{target_vmid.PORTAL_OWNER}ct:{uuid.uuid4().hex}'
    size = {'cores': cores, 'memory_gb': memory / 1024.0, 'disk_gb': float(disk)}
    holds = []
    with _tenant_create_lock(tenant_id):
        with rbac.quota_tenant_lock(tenant_id):
            # MK Dec 2026 - a check that failed open, or a counted cluster that did not answer,
            # let the container through as if the tenant had no quota. _checked_quota answers
            # both with 503, as it does for the VM create.
            # `disk` is the already-validated disk_gb from the form above, in GB
            q, refused = _checked_quota(tenant_id, 'portal container create', add_cores=cores,
                                        add_mem_gb=memory / 1024.0, add_vms=1, add_disk_gb=float(disk))
            if refused:
                return refused

            # MK Dec 2026 - create_container took PVE's next id, whatever the tenant's VMID range,
            # so a tenant's container could land outside its range, even inside another tenant's.
            # Picked as the VM create picks it: in the range (the cluster's next id without one),
            # confirmed by PVE, and held in the core registry until PVE has the container.
            mgr = cluster_managers.get(_target_cid)
            if not mgr or not mgr.is_connected:
                return {'error': 'Target cluster is currently unavailable'}, 503
            try:
                start, end = rbac.tenant_vmid_range(tenant_id)
                new_vmid, why = target_vmid.pick(mgr, _target_cid, start, end, vmid_owner, lambda: True,
                                                 tag='[client_portal]')
            except Exception:
                logging.exception('[client_portal] could not pick a container id')
                target_vmid.release(vmid_owner)
                return {'error': 'Cannot pick a container id right now - try again shortly'}, 503
            if new_vmid is None:
                if why:
                    logging.error(f'[client_portal] no id for a container of tenant {tenant_id!r} on '
                                  f'{_target_cid}: {why}')
                    return {'error': 'Cannot pick a container id right now - try again shortly'}, 503
                return {'error': 'No free container id left in your range - contact your administrator'}, 403

            if q.get('quota'):
                try:
                    holds.append(rbac.quota_hold(tenant_id, _target_cid, {'vms': 1}))
                    # bounded: it is traded for a grow hold below, and must not outlive a create
                    # that never got that far by hours
                    holds.append(rbac.quota_hold(tenant_id, _target_cid, size, ttl=1800))
                except Exception:
                    logging.exception('[client_portal] could not hold the quota for the new container')
                    for tok in holds:
                        rbac.quota_release(tok)
                    target_vmid.release(vmid_owner)
                    return {'error': 'Cannot verify your quota right now - try again shortly'}, 503

        cluster_id = _target_cid; node = cc['node']
        res = {}
        try:
            mgr = cluster_managers.get(cluster_id)
            if not mgr or not mgr.is_connected:
                return {'error': 'Target cluster is currently unavailable'}, 503

            ct_config = {
                'vmid': new_vmid,
                'template': template, 'hostname': hostname, 'name': hostname,
                'memory': memory, 'cores': cores, 'password': password,
                'storage': cc.get('storage', 'local-lvm'), 'disk_size': str(disk),
                'net_bridge': cc.get('bridge', 'vmbr0'),
            }
            res = mgr.create_container(node, ct_config)
            if not res.get('success'):
                return {'error': res.get('error', 'Container creation failed')}, 500
            new_vmid = res.get('vmid') or ct_config.get('vmid')
        finally:
            # PVE wrote the container's config before it answered, so the id is taken there now;
            # on a failure nothing is under it
            target_vmid.release(vmid_owner)
            if holds and not res.get('success'):
                for tok in holds:
                    rbac.quota_release(tok)

    if holds:
        # PVE wrote the container's config (locked) before it answered, so the cluster shows it
        # now, at its size once the create task is done. The container's hold goes once it
        # shows; its size is traded for a grow hold that goes once the row has all of it.
        try:
            with rbac.quota_tenant_lock(tenant_id):
                if str(new_vmid).isdigit():
                    rbac.quota_hold_update(holds[0], vmids=[int(new_vmid)])
                    rbac.quota_hold(tenant_id, cluster_id, size, vmids=[int(new_vmid)], grow=True,
                                    base={}, ttl=1800)
                else:
                    # one it cannot tell apart from the others would count twice
                    rbac.quota_release(holds[0])
                rbac.quota_release(holds[1])
        except Exception:
            logging.exception(f'[client_portal] CT {new_vmid}: could not trade the quota hold')

    # grant the creator access to their new CT (portal scopes on VM-ACL / pool)
    # MK Dec 2026 - one row, as the VM create grants it: saving back the whole table
    # (save_vm_acls) brought back a grant an admin revoked between the read and the write, and
    # a grant that failed there was only a log line while the customer was told it worked
    from pegaprox.core.db import get_db
    from pegaprox.utils.audit import log_audit
    granted = True
    try:
        get_db().save_vm_acl(cluster_id, str(new_vmid), {'users': [username]})
    except Exception:
        logging.exception(f'[client_portal] CT {new_vmid}: the ACL grant failed')
        granted = False
        # a failed commit leaves the row pending on this thread's connection, and the next commit
        # there would grant the container behind the audit line below
        try:
            get_db().conn.rollback()
        except Exception:
            pass
    rbac.invalidate_vm_acls_cache()
    if not granted:
        # unlike a VM it cannot be removed again: PVE's create task still runs on it
        log_audit(username, 'portal.ct_create_failed',
                  f'Client portal: created container "{hostname}" (CT {new_vmid}) on {cluster_id}/{node}, '
                  f'but granting it to {username} failed - it is left without an owner')
        return {'error': f'The container was created (CT {new_vmid}), but it could not be added to your '
                         f'account - contact your administrator'}, 500

    log_audit(username, 'portal.ct_created',
              f'Client portal: created container "{hostname}" (CT {new_vmid}) on {cluster_id}/{node}')
    return {'success': True, 'vmid': new_vmid, 'cluster_id': cluster_id, 'hostname': hostname}


def _vm_templates(mgr, vc, max_age=30):
    """The templates from the hoster's list that really are templates on the configured node
    and are the hoster's own (_not_the_hosters), as {vmid: row}. Any other id in the list (a
    normal VM, one that was deleted, one someone else owns) is left out. Raises when the
    cluster's guest list, the ACL table or the tenant table could not be read: an unread list
    is not an empty one."""
    allowed = {int(t) for t in (vc.get('templates') or [])}
    rows = mgr.get_vm_resources(max_age=max_age)
    if getattr(rows, 'unavailable', False):
        raise RuntimeError(f'the guest list of the cluster could not be read: {getattr(rows, "text", "")}')
    found = {r['vmid']: r for r in rows or []
             if r.get('type') == 'qemu' and r.get('template') and r.get('vmid') in allowed
             and r.get('node') == vc.get('node')}
    for vmid, why in _not_the_hosters(vc['cluster_id'], found).items():
        logging.warning(f'[client_portal] vm_create template {vmid} is left out: {why}')
        found.pop(vmid, None)
    return found


def _not_the_hosters(cluster_id, rows):
    """The templates of rows ({vmid: row}) that belong to someone other than the hoster, as
    {vmid: why}: one with a VM ACL row, one inside a tenant's VMID range, one in a pool.

    MK Dec 2026 - the whitelist holds bare VMIDs. When the hoster's template is gone (or not
    made yet), a tenant can put a template of its own under that id, and every portal customer
    would get its disk. Read fresh, not from the ACL cache."""
    if not rows:
        return {}
    from pegaprox.utils.rbac import load_tenants, store_unavailable
    acls = load_vm_acls()
    if store_unavailable(acls):
        raise RuntimeError('the VM ACL table could not be read')
    tenants = load_tenants()
    if store_unavailable(tenants):
        raise RuntimeError('the tenant table could not be read')
    granted = {str(v) for v in (acls.get(cluster_id) or {})}
    ranges = []
    for tid, t in (tenants or {}).items():
        try:
            start, end = int(t.get('vmid_range_start', 0) or 0), int(t.get('vmid_range_end', 0) or 0)
        except (TypeError, ValueError, AttributeError):
            continue
        # the same reading as rbac.tenant_vmid_range
        if start > 0 and end >= start:
            ranges.append((tid, start, end))
    out = {}
    for vmid, row in rows.items():
        if str(vmid) in granted:
            out[vmid] = 'it has a VM ACL row'
        elif row.get('pool'):
            out[vmid] = f'it is in the pool {row["pool"]!r}'
        else:
            tid = next((tid for tid, start, end in ranges if start <= vmid <= end), None)
            if tid is not None:
                out[vmid] = f'it is inside the VMID range of tenant {tid!r}'
    return out


def _template_facts(mgr, node, vmid):
    """A template's (or a clone's) boot disk and its size, the size of all its disks, its sockets,
    its vcpus and whether it has a Cloud-Init drive (blueprints.template_facts), whether it still
    is a template (_template), brings its own Cloud-Init user data (_cicustom_user) or SSH keys
    (_sshkeys), from one GET of its config. None when the config cannot be read."""
    from pegaprox.api.blueprints import _read_config, template_facts
    raw = _read_config(mgr, node, vmid)
    if not raw:
        return None
    facts = template_facts(raw, set())
    facts['_vcpus'] = raw.get('vcpus')
    facts['_template'] = raw.get('template') in (1, '1')
    facts['_cicustom_user'] = any(p.strip().startswith('user=')
                                  for p in str(raw.get('cicustom') or '').split(','))
    facts['_sshkeys'] = bool(raw.get('sshkeys'))
    return facts


def _vm_target_in_tenant(user, cluster_id):
    """Whether the caller may create on the hoster's VM-create (or container-create) cluster:
    its tenant's quota counts that cluster (see _create_ct) and the caller can reach it.
    get_user_clusters alone is not enough: it also answers the caller's pool clusters, whose
    guests the quota does not count. Raises when the tenant table cannot be read, which rbac
    answers as no clusters."""
    from pegaprox.utils.rbac import (DEFAULT_TENANT_ID, get_user_clusters, load_tenants,
                                     store_unavailable, tenant_counts_cluster)
    if store_unavailable(load_tenants()):
        raise RuntimeError('the tenant table could not be read')
    tenant_id = user.get('tenant_id') or DEFAULT_TENANT_ID
    allowed = get_user_clusters(dict(user, tenant_id=tenant_id))
    return tenant_counts_cluster(tenant_id, cluster_id) and (allowed is None or cluster_id in allowed)


def _vm_caps(vc):
    """The hoster's caps on a portal VM: (cores, memory MB, disk GB). The disk cap is for all of
    the VM's disks together: a full clone copies the template's other disks as well."""
    return (int(vc.get('max_cores', 2) or 2), int(vc.get('max_memory_mb', 2048) or 2048),
            int(vc.get('max_disk_gb', 32) or 32))


def _other_disks_gb(facts):
    """What a template's (or a clone's) disks other than the boot disk hold, in GB"""
    return max(0.0, (facts.get('_disk_gb') or 0) - (facts.get('_boot_gb') or 0))


def _vm_create_options():
    """What a portal user may create as a VM, for the create form: the hoster's templates with
    each one's minimum disk and sockets, the limits, and the tenant's quota usage."""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    user = _portal_user(username)
    from pegaprox.models.permissions import ROLE_ADMIN
    if user.get('effective_role', user.get('role')) == ROLE_ADMIN:
        return {'redirect': '/', 'reason': 'admin'}
    cfg = _load_config(); vc = cfg.get('vm_create') or {}
    # no form for a caller the create refuses: no vm.clone, or a cluster outside its tenant
    enabled = bool(cfg.get('allow_vm_create')) and bool(vc.get('cluster_id')) and bool(vc.get('node'))
    try:
        enabled = enabled and has_permission(user, 'vm.clone') and _vm_target_in_tenant(user, vc['cluster_id'])
    except Exception:
        logging.exception('[client_portal] could not resolve the caller\'s permissions or clusters')
        enabled = False
    max_cores, max_mem, max_disk = _vm_caps(vc)
    templates = []
    mgr = cluster_managers.get(vc.get('cluster_id')) if enabled else None
    if mgr and mgr.is_connected:
        try:
            for vmid, r in sorted(_vm_templates(mgr, vc).items()):
                # left out without a boot disk, its size= or a Cloud-Init drive, no longer a
                # template, or with its own Cloud-Init user data, which the create refuses; listed
                # as is when its config cannot be read now (the create answers 503)
                facts = _template_facts(mgr, vc['node'], vmid) or {}
                if facts and not (facts.get('_template') and facts.get('boot_disk') and facts.get('_boot_gb')
                                  and facts.get('cloudinit') and not facts.get('_cicustom_user')):
                    continue
                if (facts.get('_sockets') or 1) > max_cores:
                    continue   # even one core would be more vCPUs than the hoster allows
                # rounded up, as the create refuses less than the template's disk (3.5 GB needs 4);
                # the row's maxdisk, which PVE takes from the boot disk's size=, when the config
                # cannot be read
                disk_gb = math.ceil(facts.get('_boot_gb') or (r.get('maxdisk') or 0) / 1024 ** 3)
                other = _other_disks_gb(facts)
                if disk_gb + other > max_disk:
                    continue   # the template's disks alone are more than the hoster allows
                # disk_gb..disk_max_gb is what the form offers for the boot disk
                templates.append({'vmid': vmid, 'name': r.get('name') or f'Template {vmid}',
                                  'disk_gb': disk_gb, 'disk_max_gb': math.floor(max_disk - other),
                                  'other_disks_gb': math.ceil(other), 'sockets': facts.get('_sockets') or 1})
        except Exception:
            logging.exception('[client_portal] could not list the VM templates')
    out = {'enabled': enabled, 'templates': templates,
           'max_cores': max_cores, 'max_memory_mb': max_mem, 'max_disk_gb': max_disk}
    # only the form shows them, and only where the tenant has a quota: no walk of the tenant's
    # clusters for a caller without the form, or for a tenant without a quota
    tenant_id = user.get('tenant_id')
    if enabled and tenant_id:
        try:
            from pegaprox.utils.rbac import check_tenant_quota
            q = check_tenant_quota(tenant_id, add_vms=0)
            out['quota'] = q.get('quota', {}); out['usage'] = q.get('usage', {})
        except Exception:
            pass
    return out


# MK Dec 2026 - PVE writes each SSH key into the Cloud-Init user data as a bare YAML line, and
# YAML ends a line at NEL, LS and PS too (U+0085, U+2028, U+2029), not only at CR and LF. A key
# comment holding one of them would add user data of the customer's own, a runcmd for one.
# Control characters have no business in a key line either.
_NOT_IN_A_LINE = ('Cc', 'Zl', 'Zp')


def _one_line(text):
    """Whether text holds no control character and no Unicode line or paragraph separator"""
    return not any(unicodedata.category(c) in _NOT_IN_A_LINE for c in text)


def _vm_form(data, vc):
    """The customer's VM form, checked against the hoster's caps: (form, None), or (None, the 400
    answer)."""
    if not isinstance(data, dict):
        return None, ({'error': 'Expected a JSON object'}, 400)
    try:
        template = int(data.get('template'))
        cores = int(data.get('cores', 1)); memory = int(data.get('memory', 1024)); disk = int(data.get('disk_gb', 8))
    except (ValueError, TypeError, OverflowError):
        # OverflowError: JSON's Infinity, which int() cannot take
        return None, ({'error': 'Template / cores / memory / disk must be numbers'}, 400)
    max_cores, max_mem, max_disk = _vm_caps(vc)
    if not (1 <= cores <= max_cores):   return None, ({'error': f'Cores must be between 1 and {max_cores}'}, 400)
    if not (512 <= memory <= max_mem):  return None, ({'error': f'Memory must be between 512 and {max_mem} MB'}, 400)
    if not (1 <= disk <= max_disk):     return None, ({'error': f'Disk must be between 1 and {max_disk} GB'}, 400)
    for field, label in (('hostname', 'Hostname'), ('username', 'User name'), ('ssh_key', 'SSH key')):
        if data.get(field) is not None and not isinstance(data[field], str):
            return None, ({'error': f'{label} must be a string'}, 400)
    hostname = (data.get('hostname') or '').strip()
    if not re.fullmatch(r'[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', hostname):
        return None, ({'error': 'Invalid hostname - letters/digits/hyphens only, must start and end alphanumeric'}, 400)
    ciuser = (data.get('username') or '').strip()
    if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', ciuser) or ciuser == 'root':
        return None, ({'error': 'Invalid user name - up to 32 lowercase letters, digits, - and _, starting with a letter or _, not root'}, 400)
    password = data.get('password') or ''
    if not isinstance(password, str):
        return None, ({'error': 'Password must be a string'}, 400)
    if len(password) < 8:
        return None, ({'error': 'Password must be at least 8 characters'}, 400)
    # PVE's crypt() stops at a NUL, so the guest would get a shorter password
    if '\x00' in password:
        return None, ({'error': 'Password must not contain a NUL character'}, 400)
    if _HASH_SHAPED.match(password):
        return None, ({'error': _HASH_SHAPED_SAYS}, 400)
    # cipassword is a line of the VM config, and PVE refuses one with a line break only after the clone
    if '\r' in password or '\n' in password:
        return None, ({'error': 'Password must not contain a line break'}, 400)
    sshkey = (data.get('ssh_key') or '').strip()
    # one OpenSSH public key on one line: cloud-init writes it to authorized_keys as is
    if sshkey and (len(sshkey) > 4096 or not _one_line(sshkey) or
                   not re.fullmatch(r'(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-\S+) [A-Za-z0-9+/=]+( [^\r\n]*)?', sshkey)):
        return None, ({'error': 'Invalid SSH public key'}, 400)
    return {'template': template, 'cores': cores, 'memory': memory, 'disk': disk, 'hostname': hostname,
            'ciuser': ciuser, 'password': password, 'sshkey': sshkey}, None


def _vm_template_check(mgr, vc, form):
    """Whether the form's template can be cloned as asked. The guest list, read fresh, must show
    it on the hoster's node, in the whitelist and as the hoster's own (no ACL row, no tenant's
    VMID range, no pool). Its live config must still mark it a template and have a
    boot disk with a size= and a Cloud-Init drive, but no cicustom user data, which would replace
    the customer's login. The clone keeps its sockets and gets the cores asked for on each, so
    cores x sockets must not exceed the core cap. The disk asked for must be at least the size of
    its boot disk, as PVE cannot shrink one. (facts, None), or (None, the 400 or 503 answer)."""
    template, cores, disk = form['template'], form['cores'], form['disk']
    max_cores = _vm_caps(vc)[0]
    try:
        allowed = _vm_templates(mgr, vc, max_age=0)
    except Exception:
        logging.exception('[client_portal] could not list the VM templates')
        return None, ({'error': 'Cannot read the templates right now - try again shortly'}, 503)
    if template not in allowed:
        return None, ({'error': 'Selected template is not allowed'}, 400)
    facts = _template_facts(mgr, vc['node'], template)
    if facts is None:
        return None, ({'error': 'Cannot read the template right now - try again shortly'}, 503)
    if not facts.get('_template'):
        # a second read after the row: the template may have been deleted and its VMID reused
        return None, ({'error': 'Selected template is not allowed'}, 400)
    if not facts.get('boot_disk') or not facts.get('cloudinit'):
        return None, ({'error': 'This template has no boot disk or no Cloud-Init drive - contact your administrator'}, 400)
    if facts.get('_cicustom_user'):
        # PVE then writes that file as the user data, without the login asked for
        return None, ({'error': 'This template brings its own Cloud-Init user data, which would replace your '
                                'login - contact your administrator'}, 400)
    # the clone keeps the template's sockets, so the guest gets cores x sockets vCPUs
    sockets = facts['_sockets'] = facts.get('_sockets') or 1
    if cores * sockets > max_cores:
        are = f'{cores} cores are' if cores > 1 else '1 core is'
        return None, ({'error': f'This template has {sockets} CPU sockets: {are} {cores * sockets} vCPUs, '
                                f'more than the {max_cores} allowed'}, 400)
    # PVE fails a shrink only in the resize task, so it is refused here. That needs the boot
    # disk's size=; without it the row's maxdisk, which PVE takes from it, is 0 too
    boot_gb = facts.get('_boot_gb')
    if not boot_gb:
        return None, ({'error': "This template's boot disk has no size in its config - contact your administrator"}, 400)
    if disk < boot_gb:
        return None, ({'error': f'Disk must be at least {math.ceil(boot_gb)} GB for this template'}, 400)
    # max_disk_gb is for all of the VM's disks: the clone gets the template's other disks too
    max_disk = _vm_caps(vc)[2]
    other = _other_disks_gb(facts)
    if disk + other > max_disk:
        room = math.floor(max_disk - other)
        if room < math.ceil(boot_gb):
            return None, ({'error': f"This template's disks are larger than the {max_disk} GB allowed "
                                    f"- contact your administrator"}, 400)
        return None, ({'error': f'This template has {round(other, 1):g} GB on other disks, so the disk '
                                f'can be at most {room} GB'}, 400)
    return facts, None


def _configure_new_vm(mgr, node, cluster_id, new_vmid, form, facts, username):
    """The clone's config, its boot disk's size and its grant to the customer. None when all of it
    went through, else what failed. The clone has what the template had when the clone copied
    it, which may be more than the template had when it was checked, so its own config decides
    what is taken out of it."""
    from pegaprox.utils import rbac
    from urllib.parse import quote
    cloned = _template_facts(mgr, node, new_vmid)
    if cloned is None:
        return "reading the new VM's config failed"
    if cloned.get('_cicustom_user'):
        # PVE would write that file as the user data, without the login asked for
        return 'the template brings its own Cloud-Init user data'
    boot = cloned.get('boot_disk') or facts['boot_disk']
    boot_gb = cloned.get('_boot_gb') or facts['_boot_gb']
    if form['disk'] < boot_gb:
        # PVE cannot shrink it, and the quota holds only the disk asked for
        return 'the template grew after it was checked, so the VM is larger than the disk asked for'
    if max(0.0, (cloned.get('_disk_gb') or 0) - boot_gb) > _other_disks_gb(facts) + 1e-6:
        # a disk added to the template or grown since its check: more than the cap and the hold
        return "the template's other disks grew after it was checked, so the VM is larger than allowed"
    # no bridge is set: the VM keeps the template's NIC. sockets as checked and counted: the
    # template's may have changed before the clone copied them
    ci = {'cores': form['cores'], 'sockets': facts['_sockets'], 'memory': form['memory'],
          'ciuser': form['ciuser'], 'cipassword': form['password'], 'ipconfig0': 'ip=dhcp'}
    delete = []
    if form['sshkey']:
        ci['sshkeys'] = quote(form['sshkey'], safe='')   # PVE takes sshkeys url-encoded only
    elif cloned.get('_sshkeys'):
        delete.append('sshkeys')   # the clone keeps the template's keys, the customer gave none
    if cloned.get('_vcpus'):
        # the clone keeps the template's vcpus: the guest would start with that many vCPUs,
        # not the cores x sockets the cap and the quota count (and not at all with more)
        delete.append('vcpus')
    if delete:
        ci['delete'] = ','.join(delete)
    if not mgr.update_vm_config(node, new_vmid, 'qemu', ci).get('success'):
        return 'configuring the VM failed'
    if form['disk'] > boot_gb:
        # the template's own boot disk, not always scsi0. Not resize_vm_disk: it answers before
        # PVE has run the resize, and a failed resize only shows in that task
        url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/qemu/{new_vmid}/resize"
        try:
            resp = mgr._api_put(url, data={'disk': boot, 'size': f"{form['disk']}G"})
            upid = resp.json().get('data') if resp.status_code == 200 else None
        except Exception:
            # _api_put passes a timeout or a dropped connection on; the VM still has to be removed
            logging.exception(f'[client_portal] resizing VM {new_vmid} failed')
            upid = None
        if not upid or not mgr._wait_for_task(node, upid, timeout=600):
            return 'resizing the disk failed'
    # one row: saving back the whole table (save_vm_acls) would bring back a grant an admin
    # revoked since it was read
    from pegaprox.core.db import get_db
    err = None
    try:
        get_db().save_vm_acl(cluster_id, str(new_vmid), {'users': [username]})
    except Exception:
        logging.exception(f'[client_portal] VM {new_vmid}: the ACL grant failed')
        err = 'granting access to the VM failed'
        # a failed commit leaves the row pending on this thread's connection, and the next commit
        # there would grant the VM the caller removes
        try:
            get_db().conn.rollback()
        except Exception:
            pass
    rbac.invalidate_vm_acls_cache()
    return err


def _create_vm():
    """Portal self-service: clone a VM from a QEMU template the hoster whitelists, within the
    tenant quota and the hoster's caps. The hoster fixes cluster, node and storage (used by a
    full clone), and the NIC comes with the template; the customer picks the template, the
    hostname, cores, memory, disk and the Cloud-Init login. All of it finishes before the
    answer: a VM whose config, resize or grant fails is removed again, a failed clone is left to
    PVE (see below)."""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    user = _portal_user(username)
    from pegaprox.models.permissions import ROLE_ADMIN
    if user.get('effective_role', user.get('role')) == ROLE_ADMIN:
        return {'redirect': '/', 'reason': 'admin'}

    cfg = _load_config(); vc = cfg.get('vm_create') or {}
    if not cfg.get('allow_vm_create') or not vc.get('cluster_id') or not vc.get('node'):
        return {'error': 'VM creation is not enabled'}, 403
    if not has_permission(user, 'vm.clone'):
        return {'error': 'Permission denied'}, 403
    form, refused = _vm_form(request.get_json(silent=True) or {}, vc)
    if refused:
        return refused

    from pegaprox.utils import rbac
    tenant_id = rbac.quota_tenant(user)
    cluster_id = vc['cluster_id']
    try:
        in_tenant = _vm_target_in_tenant(user, cluster_id)
    except Exception:
        logging.exception('[client_portal] could not resolve the caller\'s clusters')
        return {'error': 'Cannot verify your quota right now - try again shortly'}, 503
    if not in_tenant:
        logging.error(f"[client_portal] vm_create targets {cluster_id!r}, which is outside "
                      f"tenant {tenant_id!r} - refusing")
        return {'error': 'VM creation is not configured for your account'}, 403

    if not _vm_create_slot(tenant_id):
        return {'error': f'{_VM_CREATES_AT_ONCE} VMs are already being created for your account - '
                         f'wait until one of them is done', 'code': 'VM_CREATES_BUSY'}, 429
    try:
        return _clone_for_customer(username, tenant_id, vc, form)
    finally:
        _vm_create_slot_free(tenant_id)


def _clone_for_customer(username, tenant_id, vc, form):
    """_create_vm from the template check on, in one of the tenant's slots. Whose template it is
    is asked twice: in the template check, and once more right before the clone."""
    from pegaprox.utils import rbac
    template, hostname = form['template'], form['hostname']
    cluster_id = vc['cluster_id']; node = vc['node']
    mgr = cluster_managers.get(cluster_id)
    if not mgr or not mgr.is_connected:
        return {'error': 'Target cluster is currently unavailable - try again shortly'}, 503
    facts, refused = _vm_template_check(mgr, vc, form)
    if refused:
        return refused
    # counted like the blueprint deploy: a full clone copies every disk of the template, the
    # boot disk grown to the size asked for
    adds = {'vms': 1, 'cores': form['cores'] * facts['_sockets'], 'memory_gb': form['memory'] / 1024.0,
            'disk_gb': max(0.0, (facts.get('_disk_gb') or 0) - facts['_boot_gb']) + form['disk']}

    # The quota check (_checked_quota), the VMID pick and the quota holds run under the portal's
    # lock (a tenant's portal VM and CT creates one at a time) and rbac.quota_tenant_lock, taken in
    # that order. The clone runs after both are released; the holds count the new VM until the
    # cluster shows it at its full size. A quota that cannot be held answers 503 as well.
    from pegaprox.utils.audit import log_audit
    from pegaprox.core import target_vmid
    vmid_owner = f'{target_vmid.PORTAL_OWNER}vm:{uuid.uuid4().hex}'
    what = f'portal VM create from template {template}'
    cluster_name = mgr.config.name
    holds = []
    quota_warning = None
    with _tenant_create_lock(tenant_id), rbac.quota_tenant_lock(tenant_id):
        q, refused = _checked_quota(tenant_id, 'portal VM create', add_cores=adds['cores'],
                                    add_mem_gb=adds['memory_gb'], add_vms=1, add_disk_gb=adds['disk_gb'])
        if refused:
            return refused
        has_quota = bool(q.get('quota'))
        if q.get('violations'):
            # warn: let it through and audit it after the locks, in tenant_quota_gate's words
            # (api/helpers.py)
            msg = (f"Tenant quota exceeded ({', '.join(q['violations'])}) - usage {q.get('usage')} "
                   f"vs quota {q.get('quota')}")
            quota_warning = {'violations': q['violations'], 'usage': q.get('usage'),
                             'quota': q.get('quota'), 'message': msg}

        # The cluster shows a VMID only once the clone task has written its config. The core
        # registry holds the one picked here until this create is over, so neither another
        # portal create nor an ESXi migration of this process takes it, and PVE is asked
        # about each candidate (its next-id range and 'unique' setting included).
        try:
            start, end = rbac.tenant_vmid_range(tenant_id)
            new_vmid, why = target_vmid.pick(mgr, cluster_id, start, end, vmid_owner, lambda: True,
                                             tag='[client_portal]')
        except Exception:
            logging.exception('[client_portal] could not pick a VMID')
            target_vmid.release(vmid_owner)
            return {'error': 'Cannot pick a VM id right now - try again shortly'}, 503
        if new_vmid is None:
            if why:
                logging.error(f'[client_portal] no VMID for a VM of tenant {tenant_id!r} on {cluster_id}: {why}')
                return {'error': 'Cannot pick a VM id right now - try again shortly'}, 503
            return {'error': 'No free VM id left in your range - contact your administrator'}, 403

        try:
            if has_quota:
                # Two holds. The VM itself, tied to its VMID, goes once the clone shows on the
                # cluster. Its size, not tied, stays until the clone is done (the clone's row has
                # no size, then the template's) and is then traded for a grow hold (below).
                holds.append(rbac.quota_hold(tenant_id, cluster_id, {'vms': 1}, vmids=[new_vmid]))
                holds.append(rbac.quota_hold(tenant_id, cluster_id, {k: adds[k] for k in ('cores', 'memory_gb', 'disk_gb')}))
        except Exception:
            # without its holds a second create could pass the quota while this one clones
            logging.exception('[client_portal] could not hold the quota for the new VM')
            for tok in holds:
                rbac.quota_release(tok)
            target_vmid.release(vmid_owner)
            return {'error': 'Cannot verify your quota right now - try again shortly'}, 503

    try:
        # MK Dec 2026 - whose template it is was asked before the locks, the quota check and the
        # VMID pick, and those can take a while. Asked again here, as close to the clone as it
        # gets, on a fresh read of the ACL table, the tenant table and the template's row.
        try:
            still_ours = template in _vm_templates(mgr, dict(vc, templates=[template]), max_age=0)
        except Exception:
            logging.exception('[client_portal] could not check the template again before the clone')
            return {'error': 'Cannot read the templates right now - try again shortly'}, 503
        if not still_ours:
            return {'error': 'Selected template is not allowed'}, 400
        if quota_warning:
            log_audit(username, 'tenant.quota_warning', f"{what}: {quota_warning['message']}", cluster=cluster_name)
        full = bool(vc.get('full_clone', True))
        res = mgr.clone_vm(node, template, 'qemu', new_vmid, name=hostname, full=full,
                           target_storage=vc.get('storage') if full else None,
                           description=f'Created via Client Portal by {username}')
        if not res.get('success'):
            # PVE refused it, so nothing was created - or the call timed out, and then the clone
            # may still run
            logging.error(f'[client_portal] VM {new_vmid} for {username}: cloning template {template} '
                          f'could not be started: {res.get("error")}')
            log_audit(username, 'portal.vm_create_failed',
                      f'Client portal: cloning template {template} to VM {new_vmid} could not be started on '
                      f'{cluster_id}/{node} ({str(res.get("error"))[:200]}); if the call timed out, check the '
                      f'node for a VM {new_vmid}',
                      cluster=cluster_name, cluster_id=cluster_id)
            return {'error': 'VM creation failed (cloning the template failed) - contact your administrator'}, 500
        upid = res.get('data')
        if not upid or not mgr._wait_for_task(node, upid, timeout=1800):
            # Nothing is deleted: PVE removes a failed clone itself, a hard-killed one stays locked
            # and cannot be deleted, one this wait gave up on (after 30 minutes) may still finish,
            # and if this create lost a race for the VMID, the VM there is the other create's.
            # Volumes may be left on the storage.
            logging.error(f'[client_portal] VM {new_vmid} for {username}: cloning template {template} '
                          f'failed (task {upid})')
            log_audit(username, 'portal.vm_create_failed',
                      f'Client portal: cloning template {template} to VM {new_vmid} failed on {cluster_id}/{node}; '
                      f'check the node for a VM {new_vmid} or volumes left behind',
                      cluster=cluster_name, cluster_id=cluster_id)
            return {'error': 'VM creation failed (cloning the template failed) - contact your administrator'}, 500

        if holds:
            try:
                with rbac.quota_tenant_lock(tenant_id):
                    # the grow hold first: if it cannot be taken, the two holds stay until the end.
                    # It goes once the cluster shows the grown VM; its ttl outlasts the config
                    # and the resize wait below (600 s), so the resize cannot outlive it
                    rbac.quota_hold(tenant_id, cluster_id,
                                    {k: adds[k] for k in ('cores', 'memory_gb', 'disk_gb')},
                                    vmids=[new_vmid], grow=True, base={}, ttl=1800)
                    for tok in holds:
                        rbac.quota_release(tok)
                    holds = []
            except Exception:
                logging.exception(f'[client_portal] VM {new_vmid}: could not trade the quota hold')

        err = _configure_new_vm(mgr, node, cluster_id, new_vmid, form, facts, username)
        if err:
            # our clone task ended OK, so the VM on this VMID is ours to remove
            logging.error(f'[client_portal] VM {new_vmid} for {username}: {err} - removing it')
            gone = mgr.delete_vm(node, new_vmid, 'qemu', purge=True, destroy_unreferenced=True)
            if not gone.get('success'):
                logging.error(f'[client_portal] removing VM {new_vmid} failed: {gone.get("error")}')
                log_audit(username, 'portal.vm_create_failed',
                          f'Client portal: VM {new_vmid} on {cluster_id}/{node}: {err}, and removing it failed '
                          f'({gone.get("error")}) - it is left without an owner',
                          cluster=cluster_name, cluster_id=cluster_id)
            else:
                log_audit(username, 'portal.vm_create_failed',
                          f'Client portal: VM {new_vmid} on {cluster_id}/{node}: {err}, so it was removed',
                          cluster=cluster_name, cluster_id=cluster_id)
            end = 'try again shortly' if gone.get('success') else 'contact your administrator'
            return {'error': f'VM creation failed ({err}) - {end}'}, 500
    finally:
        for tok in holds:
            rbac.quota_release(tok)
        target_vmid.release(vmid_owner)

    log_audit(username, 'portal.vm_created',
              f'Client portal: created VM "{hostname}" (VM {new_vmid}) from template {template} on {cluster_id}/{node}',
              cluster=cluster_name, cluster_id=cluster_id)
    out = {'success': True, 'vmid': new_vmid, 'cluster_id': cluster_id, 'hostname': hostname}
    if quota_warning:
        out['quota_warning'] = quota_warning
    return out


def _destroy_options():
    """#556 — portal probe: is self-service teardown enabled by the hoster?
    The frontend uses this (not the public /config blob) to decide whether to
    render the Destroy button."""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    user = _portal_user(username)
    from pegaprox.models.permissions import ROLE_ADMIN
    if user.get('effective_role', user.get('role')) == ROLE_ADMIN:
        return {'redirect': '/', 'reason': 'admin'}
    cfg = _load_config()
    return {'enabled': bool(cfg.get('allow_destroy'))}


def _destroy_guest():
    """#556 (down half) — self-service teardown of one of the caller's OWN guests.

    Fail-secure authorization — ALL of the following must pass or we deny:
      (a) hoster opt-in flag allow_destroy (default off),
      (b) the target is in the caller's own _get_my_vms() set — the single
          trusted ACL/pool ownership computation the whole portal uses
          (closes IDOR/BOLA against another tenant's guest),
      (c) user_can_access_vm(..., 'vm.stop') — a portal-manageable guest.
          vm.delete is intentionally NOT in the inherit_role whitelist
          (rbac.py), so we authorize via vm.stop and NEVER add vm.delete to a
          role — that would grant delete to every ACL'd user product-wide,
      (d) a type-the-name confirm matching the LIVE guest name.
    Then purge-delete, drop the stale VM-ACL row (so a recycled VMID can't
    inherit this grant), and audit."""
    username = request.session.get('user', '')
    if not username:
        return {'error': 'Not authenticated', 'code': 'AUTH_REQUIRED'}, 401
    user = _portal_user(username)
    from pegaprox.models.permissions import ROLE_ADMIN
    if user.get('effective_role', user.get('role')) == ROLE_ADMIN:
        return {'redirect': '/', 'reason': 'admin'}

    cfg = _load_config()
    if not cfg.get('allow_destroy'):
        return {'error': 'Teardown is not enabled'}, 403

    data = request.get_json(silent=True) or {}
    cluster_id = data.get('cluster_id')
    vmid = data.get('vmid')
    confirm_name = (data.get('confirm_name') or '').strip()
    if not cluster_id or vmid is None:
        return {'error': 'Missing cluster_id or vmid'}, 400

    # (b) OWNERSHIP — reuse _get_my_vms (VM-ACL users + resource-pool grants).
    my = _get_my_vms()
    if isinstance(my, tuple):
        my = my[0]
    if not isinstance(my, dict) or 'vms' not in my:
        return {'error': 'Not permitted'}, 403
    target = next((v for v in (my.get('vms') or [])
                   if str(v.get('vmid')) == str(vmid) and v.get('cluster_id') == cluster_id), None)
    if not target:
        return {'error': 'Not found or not permitted'}, 404

    # (c) second, independent authz — vm.stop IS in the inherit_role whitelist.
    try:
        vmid_int = int(vmid)
    except (ValueError, TypeError):
        return {'error': 'Invalid vmid'}, 400
    if not user_can_access_vm(user, cluster_id, vmid_int, 'vm.stop'):
        return {'error': 'Permission denied'}, 403

    # (d) type-the-name confirm — compared to the LIVE name from _get_my_vms,
    # server-side (the disabled button is only UX; a crafted POST can't skip it).
    live_name = target.get('name') or ''
    if not confirm_name or confirm_name != live_name:
        return {'error': 'Type the exact guest name to confirm'}, 400

    node = target.get('node')
    vm_type = target.get('type', 'qemu')
    mgr = cluster_managers.get(cluster_id)
    if not mgr or not mgr.is_connected:
        return {'error': 'Cluster is currently unavailable'}, 503

    res = mgr.delete_vm(node, vmid_int, vm_type, purge=True, destroy_unreferenced=True)
    if not res.get('success'):
        return {'error': res.get('error', 'Teardown failed')}, 500

    # drop the stale VM-ACL row so a recycled VMID doesn't inherit this grant.
    try:
        from pegaprox.core.db import get_db
        if get_db().delete_vm_acl(cluster_id, vmid_int):
            # MK Sep 2026 - the row went but the cached snapshot did not: load_vm_acls
            # keeps a 30s TTL copy and every write path is supposed to invalidate it, so
            # until this the grant outlived the row it was read from.
            from pegaprox.utils.rbac import invalidate_vm_acls_cache
            invalidate_vm_acls_cache()
    except Exception as e:
        # ACL cleanup failed AFTER the guest was already purged (irreversible). A
        # lingering vm_acls row would grant the old owner access if PVE recycles this
        # VMID for a different guest (BOLA-adjacent) — so log LOUD (error) + audit it
        # so ops can remove the stale row manually. (CodeAnt review 2026-07-11.)
        logging.error(f'[client_portal] destroyed {vm_type} {vmid_int} on {cluster_id} but '
                      f'VM-ACL cleanup FAILED: {e} — remove the stale vm_acls row manually '
                      f'to avoid a recycled-VMID access grant')
        try:
            from pegaprox.utils.audit import log_audit
            log_audit(username, 'portal.acl_cleanup_failed',
                      f'ORPHANED VM-ACL after teardown of {vm_type} {vmid_int} on '
                      f'{cluster_id}/{node} — manual cleanup required ({e})')
        except Exception:
            pass

    from pegaprox.utils.audit import log_audit
    log_audit(username, 'portal.guest_destroyed',
              f'Client portal: destroyed {vm_type} {vmid_int} ("{live_name}") on {cluster_id}/{node}')
    return {'success': True, 'vmid': vmid_int}


def register(app):
    """Register plugin routes"""
    register_plugin_route('client_portal', 'config', _get_portal_config)
    register_plugin_route('client_portal', 'my-vms', _get_my_vms)
    register_plugin_route('client_portal', 'ct/create-options', _ct_create_options)
    register_plugin_route('client_portal', 'ct/create', _create_ct)
    register_plugin_route('client_portal', 'vm/create-options', _vm_create_options)
    register_plugin_route('client_portal', 'vm/create', _create_vm)
    register_plugin_route('client_portal', 'vm/destroy-options', _destroy_options)
    register_plugin_route('client_portal', 'vm/destroy', _destroy_guest)
    register_plugin_route('client_portal', 'vm/power', _vm_power)
    register_plugin_route('client_portal', 'vm/console', _vm_console)
    register_plugin_route('client_portal', 'vm/snapshots', _vm_snapshots)
    register_plugin_route('client_portal', 'vm/snapshot-rollback', _vm_snapshot_rollback)
    register_plugin_route('client_portal', 'vm/snapshot-delete', _vm_snapshot_delete)
    register_plugin_route('client_portal', 'account/change-password', _change_password)
    # ISO mount for portal customers
    register_plugin_route('client_portal', 'vm/isos', _list_allowed_isos)
    register_plugin_route('client_portal', 'vm/iso-mount', _mount_iso)
    register_plugin_route('client_portal', 'vm/iso-unmount', _unmount_iso)
    # NS May 2026 — read-only view of snapshot policies that affect the
    # caller's VMs, plus latest run history. Lets customers see "yes my DB
    # gets snapshotted hourly" without any management surface.
    register_plugin_route('client_portal', 'snapshot-policies', _portal_snapshot_policies)

    logging.info("[PLUGINS] Client Portal plugin registered")
