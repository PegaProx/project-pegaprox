"""Every way out of this process, counted, and every step that needs a confirmed lease
(#625 stage 2, design 5.2 to 5.4, slice S4).

The transport guard only holds if every exit to a cluster, a node or a BMC goes through
it. So this file reads the source and fails when one does not:

  EXITS          every place a call leaves (a requests session or a direct request,
                 urllib, a websocket, a paramiko client or transport, an exec on one, a
                 subprocess, a XenAPI or pyvmomi session, SMTP, a raw socket), by file,
                 function and kind, how many, and why it is safe: guarded at the exit,
                 or a kind the guard is not for (a read, a login, a console, this host,
                 a service outside the clusters, the other members)
  AUTOMATIONS    every thread or greenlet started in the background, and whether its
                 steps confirm (CONFIRM_SITES) or it is a user job whose calls ask at the
                 exit (ha.as_job)
  CONFIRM_SITES  the steps of design 5.2: each call is preceded by ha.confirm_step() or
                 ha.confirm_lease() in the same block or around it, with no sleep between
  READ_SITES     every `with ha.reading()`: the background reads that pass the guard unasked
  NEED_SITES     the SSH steps inside /etc/pve or corosync, which ask for NEED_STEP at the
                 exit whatever confirmed before them (design 5.4)

A new exit, a new background start or a step that lost its confirm fails here with what
to do. The inventory with the reasoning is in the S4 report (s4_inventory.md).

What the scan sees: pegaprox/, plugins/ and whatever else the root of the checkout lets
the code import (a module or a package next to pegaprox/), the calls of a function
including those in its lambdas, an import under another name, a name assigned an exit (`send = requests.post`), getattr() with the
name spelled out, and requests, urllib, urllib3, http.client, websocket, paramiko,
subprocess, XenAPI, pyVmomi, smtplib and raw sockets. What it cannot see, and what holds
there instead:

  * an exit listed as no cluster's (external, read, local, ...) called with the address
    of a cluster, a webhook pointed at the PVE API for one: the scan sees the exit, not
    where its URL points
  * a call through a guarded exit from a site that confirmed nothing (the manager's
    session in a lambda handed to run_concurrent, a client of a guarded factory): no
    exit of its own; the guard refuses it at run time for want of a token, and a test
    that runs it fails (tests/conftest.py)
  * getattr() with a name worked out at run time, an exit kept in an attribute or a
    container (`self._post = requests.post`, functools.partial), importlib or
    __import__, exec and eval, and a module of the standard library or a package that
    is not in the list above (ftplib, asyncio streams, httpx, os.exec*)

MK Oct 2026 (#625)
"""
import ast
import os
from collections import Counter

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# --- the scan ---------------------------------------------------------------------------

_VERBS = {'get', 'post', 'put', 'delete', 'patch', 'head', 'request', 'options'}


# the modules an exit comes from: a name assigned one of theirs is that exit
_EXIT_MODULES = ('requests', 'urllib', 'urllib3', 'http', 'websocket', 'websockets', 'paramiko',
                 'subprocess', 'os', 'XenAPI', 'pyVim', 'smtplib', 'socket', 'gevent')


def _aliases(nodes, out=None):
    """{local name: module path} of the imports among `nodes` and below them:
    `import requests as _req` makes `_req.put(...)` a requests.put. Then the names
    assigned an exit by name: `send = requests.post` makes `send(...)` one too."""
    out = dict(out or {})
    assigns = []
    for top in nodes:
        for node in ast.walk(top):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        out[a.asname] = a.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    out[a.asname or a.name] = f'{node.module}.{a.name}'
            elif (isinstance(node, ast.Assign) and len(node.targets) == 1
                  and isinstance(node.targets[0], ast.Name)
                  and isinstance(node.value, (ast.Attribute, ast.Name))):
                assigns.append(node)
    for node in assigns:
        d = _dotted(node.value, out)
        if d.split('.', 1)[0] in _EXIT_MODULES and d != node.targets[0].id:
            out[node.targets[0].id] = d
    return out


def _scopes(tree):
    """{id(function): the aliases it sees}: the imports and exit names at module level, and
    those of the outermost function it sits in (a local `import requests as _r` in one
    function says nothing about a variable `_r` in another)."""
    imports, todo = [], list(tree.body)
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.Import, ast.ImportFrom, ast.Assign)):
            imports.append(n)
        elif not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(n))
    module = _aliases(imports)
    out = {}

    def tops(node):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield ch
            elif isinstance(ch, ast.ClassDef):
                yield from tops(ch)
    for top in tops(tree):
        seen = _aliases([top], module)
        for n in ast.walk(top):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out[id(n)] = seen
    return module, out


def _dotted(node, aliases=None):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append((aliases or {}).get(node.id, node.id))
    elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr'
          and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)
          and isinstance(node.args[1].value, str)):
        # getattr(requests, 'post') is requests.post
        parts.append(f'{_dotted(node.args[0], aliases)}.{node.args[1].value}')
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func, aliases) + '()')
    return '.'.join(reversed(parts))


_URLLIB3 = {'urllib3.PoolManager', 'urllib3.ProxyManager', 'urllib3.HTTPConnectionPool',
            'urllib3.HTTPSConnectionPool', 'urllib3.connection_from_url', 'urllib3.request',
            'urllib3.poolmanager.PoolManager', 'urllib3.connectionpool.HTTPConnectionPool',
            'urllib3.connectionpool.HTTPSConnectionPool', 'urllib3.connection.HTTPConnection',
            'urllib3.connection.HTTPSConnection'}
_HTTP_CLIENT = {'http.client.HTTPConnection', 'http.client.HTTPSConnection'}


def _kind(call, aliases=None):
    d = _dotted(call.func, aliases)
    last = d.rsplit('.', 1)[-1]
    if d.endswith('ha_transport.http'):
        # the guarded way out for a call without a session of its own: it asks itself
        return 'http-guarded'
    if d in ('requests.Session', 'requests.session'):
        return 'http-session'
    if d.startswith('requests.') and last in _VERBS:
        return 'http-direct'
    if d in _URLLIB3:
        return 'http-urllib3'
    if d in _HTTP_CLIENT:
        return 'http-client'
    if last == 'urlopen' or d.endswith('opener.open'):
        return 'http-urllib'
    if d in ('websocket.create_connection', 'websocket.WebSocket', 'websockets.connect'):
        return 'ws'
    if d in ('paramiko.SSHClient', 'paramiko.Transport'):
        return 'ssh-paramiko'
    if last in ('exec_command', 'invoke_shell', 'open_sftp', 'open_channel'):
        return 'ssh-exec'
    if (d.startswith('subprocess.') or d in ('os.popen', 'os.system')) and \
            last in ('run', 'Popen', 'call', 'check_output', 'check_call', 'popen', 'system'):
        return 'subprocess'
    if d == 'XenAPI.Session':
        return 'xapi'
    if last == 'SmartConnect':
        return 'soap'
    if d in ('smtplib.SMTP', 'smtplib.SMTP_SSL'):
        return 'smtp'
    if d in ('socket.create_connection', 'socket.socket', 'gevent.socket.socket'):
        return 'socket'
    return None


def _files():
    """pegaprox/ and plugins/, and whatever else the root of the checkout lets the code
    import: a module next to pegaprox/ is a way out as much as one inside it, so is a
    package of its own. Not the tests, and not a virtualenv or a package build in the
    checkout (no __init__.py at their top). Not a dot file either: the SSH websocket server
    (pegaprox/api/.ssh_ws_server.py) is written out by a running instance and git ignores it,
    so a checkout an instance runs from would count calls the repository does not have."""
    out, tops = [], ['pegaprox', 'plugins']
    for name in sorted(os.listdir(ROOT)):
        path = os.path.join(ROOT, name)
        if name.startswith('.') or name == 'tests':
            continue
        if name.endswith('.py') and os.path.isfile(path):
            out.append(name)
        elif name not in tops and os.path.isfile(os.path.join(path, '__init__.py')):
            tops.append(name)
    for base in tops:
        for d, dirs, names in os.walk(os.path.join(ROOT, base)):
            dirs[:] = [n for n in dirs if n != '__pycache__']
            out += [os.path.relpath(os.path.join(d, n), ROOT) for n in names
                    if n.endswith('.py') and not n.startswith('.')]
    return sorted(out)


def _functions(tree):
    """(qualname, node) of every function, nested ones by their dotted path."""
    out = []

    def walk(node, prefix):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = prefix + ch.name
                if not isinstance(ch, ast.ClassDef):
                    out.append((q, ch))
                walk(ch, q + '.')
            else:
                walk(ch, prefix)
    walk(tree, '')
    return out


def _own_calls(func, lambdas=False):
    """The calls of `func` itself, nested functions and classes left out; with `lambdas`
    those of the lambdas in it too (what it hands a pool runs in its name)."""
    todo, calls = list(ast.iter_child_nodes(func)), []
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) or (
                isinstance(node, ast.Lambda) and not lambdas):
            continue
        if isinstance(node, ast.Call):
            calls.append(node)
        todo.extend(ast.iter_child_nodes(node))
    return calls


_trees = {}


def _tree(rel):
    if rel not in _trees:
        with open(os.path.join(ROOT, rel), encoding='utf-8') as fh:
            _trees[rel] = ast.parse(fh.read())
    return _trees[rel]


def _scan():
    found = Counter()
    for rel in _files():
        tree = _tree(rel)
        module, scopes = _scopes(tree)
        funcs = _functions(tree)
        inside = set()
        for q, f in funcs:
            for c in _own_calls(f, lambdas=True):
                inside.add(id(c))
                k = _kind(c, scopes.get(id(f), module))
                if k:
                    found[(rel, q, k)] += 1
        for c in ast.walk(tree):
            if isinstance(c, ast.Call) and id(c) not in inside and _kind(c, module):
                found[(rel, '<module>', _kind(c, module))] += 1
    return found


GUARD_HOOKS = {'guard_session', 'guard_client', 'guard_xapi', 'guard_soap', 'guard_http',
               'guard_ssh', 'guard', 'node_cmd'}


def _callee(call):
    f = call.func
    return f.id if isinstance(f, ast.Name) else getattr(f, 'attr', None)


def _func(rel, qualname):
    for q, f in _functions(_tree(rel)):
        if q == qualname:
            return f
    raise AssertionError(f'{rel}: {qualname} is gone - update the inventory in {__file__}')


# --- the inventory: every exit ------------------------------------------------------------
#
# Verdicts:
#   guard     the exit itself asks the guard: the function calls one of GUARD_HOOKS
#   client    an exec on a paramiko client from a guarded factory (_ssh_connect of the
#             PVE, PBS and XCP-ng managers, xhm._connect_ssh, secure_ssh_client)
#   console   a console ticket, proxy or shell
#   login     a login, or the check of one
#   read      reads only
#   local     this host (systemctl, dpkg, ping, ip route, scp to here, a local convert)
#   external  not a cluster: the update server, webhooks, OIDC, ACME, SMTP, SIEM, push
#   peer      the other PegaProx members (signed peer calls, ha.py, federation.py)
#   unused    no caller; the first one has to guard it

EXITS = {
    # PVE REST
    ('pegaprox/core/manager.py', 'PegaProxManager._create_session', 'http-session'): (1, 'guard'),
    ('pegaprox/core/manager.py', 'PegaProxManager.connect_to_proxmox', 'http-session'): (1, 'guard'),
    # the password login of root's disk operations and of a migration token (#1389)
    ('pegaprox/core/manager.py', '_password_login', 'http-session'): (1, 'guard'),
    ('pegaprox/core/manager.py', 'PegaProxManager.mint_console_auth_ticket', 'http-urllib'): (1, 'console'),
    ('pegaprox/core/manager.py', 'PegaProxManager.tls_fingerprint', 'socket'): (1, 'read'),
    # the connection check: GET /version per API address (the session only while it is
    # known good), and `sudo -n true` on a client from the guarded _ssh_connect
    ('pegaprox/core/conncheck.py', 'probe_host', 'http-session'): (1, 'read'),
    ('pegaprox/core/conncheck.py', 'probe_ssh', 'ssh-exec'): (1, 'client'),
    # PBS
    ('pegaprox/core/pbs.py', 'PBSManager.__init__', 'http-session'): (1, 'guard'),
    ('pegaprox/core/pbs.py', 'PBSManager._ssh_connect', 'ssh-paramiko'): (1, 'guard'),
    ('pegaprox/core/pbs.py', 'PBSManager._perform_update', 'ssh-exec'): (5, 'guard'),
    # ESXi
    ('pegaprox/core/vmware.py', 'VMwareManager.connect', 'http-direct'): (5, 'login'),
    ('pegaprox/core/vmware.py', 'VMwareManager.api_get', 'http-direct'): (2, 'read'),
    ('pegaprox/core/vmware.py', 'VMwareManager.api_post', 'http-guarded'): (2, 'guard'),
    ('pegaprox/core/vmware.py', 'VMwareManager.api_delete', 'http-guarded'): (1, 'guard'),
    ('pegaprox/core/vmware.py', 'VMwareManager._ping_session', 'http-direct'): (1, 'read'),
    ('pegaprox/core/vmware.py', 'VMwareManager._connect_soap', 'soap'): (1, 'guard'),
    ('pegaprox/core/vmware.py', 'VMwareManager._connect_soap', 'socket'): (1, 'read'),
    # a SOAP login and its logout, nothing else
    ('pegaprox/api/vmware.py', 'diagnose_vmware_connection', 'soap'): (1, 'login'),
    # the Windows preparation in a running guest (MK Nov 2026): a file PUT into the guest
    # through ha_transport.http, the GET of one of its files, and one TLS handshake that reads
    # the host key the node's curl is pinned to
    ('pegaprox/core/esxi_guestops.py', 'GuestSession.put', 'http-guarded'): (1, 'guard'),
    ('pegaprox/core/esxi_guestops.py', 'GuestSession.get', 'http-guarded'): (1, 'read'),
    ('pegaprox/core/esxi_guestops.py', 'pinned_key', 'socket'): (1, 'read'),
    # XCP-ng
    ('pegaprox/core/xcpng.py', 'XcpngManager.connect', 'xapi'): (1, 'guard'),
    ('pegaprox/core/xcpng.py', 'XcpngManager.remote_migrate_vm', 'xapi'): (1, 'guard'),
    ('pegaprox/core/xcpng.py', 'XcpngManager._ssh_connect', 'ssh-paramiko'): (1, 'guard'),
    ('pegaprox/core/xcpng.py', 'XcpngManager._ssh_exec', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/xcpng.py', 'XcpngManager._perform_node_update', 'ssh-exec'): (3, 'client'),
    ('pegaprox/core/xcpng.py', 'XcpngManager.node_reboot_look', 'socket'): (1, 'read'),
    # the HTTP side of XAPI: RRD reads and the disk export, one hop inside the pool (xapi_get),
    # and uploads into an SR
    ('pegaprox/core/xcpng.py', 'xapi_get', 'http-direct'): (1, 'read'),
    ('pegaprox/core/xcpng.py', 'XcpngManager.upload_to_storage', 'http-guarded'): (1, 'guard'),
    ('pegaprox/core/xhm.py', '_run_esxi_to_xcpng', 'http-guarded'): (1, 'guard'),
    ('pegaprox/core/xhm.py', '_run_pve_to_xcpng', 'http-guarded'): (1, 'guard'),
    # the way out of the calls above: a session of one call, asked before the send and
    # once its connection is up (requests.request itself outside an automatic group)
    ('pegaprox/core/ha_transport.py', 'http', 'http-direct'): (1, 'guard'),
    ('pegaprox/core/ha_transport.py', 'http', 'http-session'): (1, 'guard'),
    # PBS: the probes of a route that adds one
    ('pegaprox/api/pbs.py', 'probe_pbs_fingerprint', 'socket'): (1, 'read'),
    ('pegaprox/api/pbs.py', 'auto_attach_pbs_to_clusters', 'socket'): (1, 'read'),
    ('pegaprox/api/pbs.py', 'storage_preflight', 'socket'): (2, 'read'),
    ('pegaprox/api/pbs.py', 'storage_preflight', 'http-session'): (1, 'login'),
    # Incus: the client's session asks the guard, the certificate probe only reads. MK Dec
    # 2026 - phase 2: the TLS socket carries the upload, which asks the guards itself
    # (ha_transport.guard_request), and the websockets of _open_ws: the console and exec of an
    # operation the guarded POST started (the console class), and the event stream, a read
    ('pegaprox/core/incus_client.py', 'IncusClient._build', 'http-session'): (1, 'guard'),
    ('pegaprox/core/incus_client.py', 'probe_certificate', 'socket'): (1, 'read'),
    ('pegaprox/core/incus_client.py', 'IncusClient.open_tls_socket', 'socket'): (1, 'console'),
    ('pegaprox/core/incus_client.py', 'IncusClient._open_ws', 'ws'): (1, 'console'),
    # MK Dec 2026 - phase 3a: the SSH side of an Incus member. The login hands out a
    # guard_client'ed client (a factory below); the execs on it ask at each command
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_open', 'ssh-paramiko'): (1, 'guard'),
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_run', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_send_reboot', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_stream', 'ssh-exec'): (1, 'client'),
    # BMC
    ('pegaprox/core/redfish.py', 'read_node_bmc_redfish._get', 'http-direct'): (1, 'read'),
    # SSH to nodes: the subprocess ladder goes through node_cmd, the paramiko one through
    # the clients of _ssh_connect
    ('pegaprox/core/ha_transport.py', 'node_cmd', 'subprocess'): (2, 'guard'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ssh_connect', 'ssh-paramiko'): (1, 'guard'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ssh_execute', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/manager.py', 'PegaProxManager._perform_node_update', 'ssh-exec'): (2, 'client'),
    # the reboot command of a node update, and the OCFS2 kernel check's way to it (its uid read)
    ('pegaprox/core/manager.py', 'PegaProxManager._send_reboot', 'ssh-exec'): (1, 'guard'),
    ('pegaprox/core/manager.py', 'PegaProxManager.reboot_node_now', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/manager.py', 'PegaProxManager.sync_content_to_nodes', 'ssh-exec'): (5, 'client'),
    ('pegaprox/core/manager.py', 'PegaProxManager._resolve_storage_path', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ssh_run_command_with_password', 'subprocess'): (1, 'local'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_verify_network', 'subprocess'): (1, 'local'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_ping_host', 'subprocess'): (1, 'local'),
    ('pegaprox/utils/ssh.py', '_ssh_exec', 'ssh-paramiko'): (5, 'guard'),
    ('pegaprox/utils/ssh.py', '_ssh_exec', 'ssh-exec'): (1, 'guard'),
    # the stored key's leg of _pve_node_exec, on a client of _ssh_connect (#1224)
    ('pegaprox/utils/ssh.py', '_run_on_client', 'ssh-exec'): (1, 'client'),
    ('pegaprox/utils/ssh_security.py', 'secure_ssh_client', 'ssh-paramiko'): (1, 'guard'),
    ('pegaprox/utils/ssh_pool.py', 'get_pooled_transport', 'ssh-paramiko'): (1, 'unused'),
    # TCP probes of a node before the call, and the socket _ssh_exec connects with
    ('pegaprox/core/manager.py', 'PegaProxManager._get_node_ip_impl._quick_probe', 'socket'): (1, 'read'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_get_node_ip', 'socket'): (1, 'read'),
    # the probe of a node's DNS answer that has a pinned host key (MK Dec 2026)
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_get_all_node_ips._answers', 'socket'): (1, 'read'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_ping_host', 'socket'): (1, 'read'),
    ('pegaprox/utils/ssh.py', '_ssh_exec._make_sock', 'socket'): (1, 'guard'),
    # and the one the keyboard-interactive Transport of _connect_ssh gets (MK Dec 2026)
    ('pegaprox/core/xhm.py', '_connect_ssh', 'socket'): (1, 'guard'),
    ('pegaprox/core/xhm.py', '_connect_ssh', 'ssh-paramiko'): (3, 'guard'),
    ('pegaprox/core/xhm.py', '_run_xcpng_to_pve', 'ssh-exec'): (2, 'client'),
    ('pegaprox/core/xhm.py', '_run_pve_to_xcpng', 'ssh-exec'): (2, 'client'),
    ('pegaprox/core/xhm.py', '_run_esxi_to_pve', 'ssh-exec'): (13, 'client'),
    ('pegaprox/core/xhm.py', '_ssh_cleanup', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/xhm.py', '_free_partial', 'ssh-exec'): (1, 'client'),
    # the pvesm alloc of both legs onto Proxmox, and the kernel map of an RBD target image,
    # on the client of _connect_ssh the leg hands them
    ('pegaprox/core/xhm.py', '_alloc_raw_volume', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/xhm.py', '_is_block_device', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/xhm.py', '_rbd_block_device', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/xhm.py', '_rbd_unmap', 'ssh-exec'): (1, 'client'),
    # MK Dec 2026 - phase 4a (#542): the vzdump read and the template written by the moves of a
    # container to and from Incus, on the client of _connect_ssh
    ('pegaprox/core/xhm_incus_ct.py', '_node_stream', 'ssh-exec'): (1, 'client'),
    # MK Dec 2026 - and the dd of a VM between PVE and Incus with pvesm path of its new volume
    ('pegaprox/core/xhm_incus_vm.py', '_exec', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/xhm.py', '_run_esxi_to_xcpng', 'subprocess'): (2, 'local'),
    ('pegaprox/core/incremental_repl.py', '_relay_pipe', 'ssh-exec'): (2, 'client'),
    ('pegaprox/core/incremental_repl.py', '_relay_pipe._slurp', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/incremental_repl.py', 'rbd_snap_exists', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/incremental_repl.py', 'rbd_image_exists', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/incremental_repl.py', 'rbd_prune_snapshots', 'ssh-exec'): (2, 'client'),
    ('pegaprox/core/incremental_repl.py', 'zfs_snap_exists', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/incremental_repl.py', 'zfs_dataset_exists', 'ssh-exec'): (1, 'client'),
    ('pegaprox/core/incremental_repl.py', '_ssh_run', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/ceph.py', '_rbd_cmd', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/ceph.py', '_rbd_batch', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/datacenter.py', 'login_iscsi_target._exec', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/nodes.py', '_ssh_sudo_prefix', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/nodes.py', '_ssh_run_script', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/nodes.py', '_ssh_run_checked', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/nodes.py', '_ssh_write_file', 'ssh-exec'): (8, 'client'),
    ('pegaprox/api/nodes.py', 'get_smbios_autoconfig_status', 'ssh-exec'): (3, 'client'),
    ('pegaprox/api/nodes.py', 'deploy_smbios_autoconfig', 'ssh-exec'): (2, 'client'),
    ('pegaprox/api/nodes.py', 'get_smbios_autoconfig_status_all', 'ssh-exec'): (2, 'client'),
    ('pegaprox/api/nodes.py', 'deploy_smbios_autoconfig_all', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/nodes.py', 'starlvm_plugin_status._probe', 'ssh-exec'): (1, 'client'),
    ('pegaprox/api/nodes.py', 'run_custom_script._exec_on_node', 'ssh-exec'): (4, 'client'),
    ('pegaprox/api/templates_lib.py', '_run_deploy.run', 'ssh-exec'): (1, 'client'),
    # the clients of routes, from secure_ssh_client
    ('pegaprox/api/storage.py', 'rescan_storage', 'ssh-exec'): (5, 'client'),
    ('pegaprox/api/vms.py', 'test_node_connection', 'ssh-paramiko'): (1, 'read'),
    ('pegaprox/api/vms.py', 'test_node_connection', 'ssh-exec'): (4, 'read'),
    ('pegaprox/api/vms.py', 'join_node_to_cluster', 'ssh-exec'): (2, 'client'),
    ('pegaprox/api/vms.py', 'remove_node_from_cluster', 'ssh-exec'): (3, 'client'),
    # a file from a backup into a running container, pct exec on stdin, on a client from
    # the guarded _ssh_connect at the node's own address (#1139)
    ('pegaprox/api/vms.py', 'restore_backup_file', 'ssh-exec'): (1, 'client'),
    # `id -u` on the guarded client, the shutdown on a channel of its transport after
    # guard_ssh (see test_a_channel_of_a_transport_asks_guard_ssh_first)
    ('pegaprox/api/vms.py', 'node_action_api', 'ssh-exec'): (5, 'guard'),
    # the join fingerprint is read through PegaProxManager.tls_fingerprint above (#1087)
    # consoles
    ('pegaprox/api/vms.py', 'node_shell_websocket_proxy', 'ssh-paramiko'): (1, 'console'),
    ('pegaprox/api/vms.py', 'node_shell_websocket_proxy', 'ssh-exec'): (1, 'console'),
    ('pegaprox/api/vms.py', 'vnc_poll', 'http-urllib'): (2, 'console'),
    # the one VNC console (the login and the vncproxy, then the upgrade) and the VM
    # terminal, both routes of the main port since the console servers of their own are gone
    ('pegaprox/api/vms.py', '_vnc_relay', 'http-urllib'): (2, 'console'),
    ('pegaprox/api/vms.py', '_vnc_relay', 'ws'): (1, 'console'),
    ('pegaprox/api/vms.py', '_terminal_relay', 'ws'): (1, 'console'),
    ('pegaprox/api/vms.py', 'get_termproxy_ticket_api', 'http-urllib'): (2, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', 'SshVncTunnelPool._get_or_create_client', 'ssh-paramiko'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', 'TunnelEndpoint._accept_loop', 'ssh-exec'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '_ssh_server._serve_one', 'ssh-paramiko'): (1, 'console'),
    ('pegaprox/api/vms.py', '_screenshot_via_rfb', 'ws'): (1, 'console'),
    ('pegaprox/api/vms.py', 'vnc_poll', 'ws'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '<module>', 'socket'): (2, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', 'SshVncTunnelPool.acquire', 'socket'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '_SshServer.check_channel_direct_tcpip_request', 'socket'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '_drive', 'socket'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '_echo_server', 'socket'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '_ssh_server', 'socket'): (1, 'console'),
    # this host
    ('pegaprox/utils/install_kind.py', 'detect', 'subprocess'): (1, 'local'),
    ('pegaprox/api/settings.py', 'perform_pegaprox_update', 'subprocess'): (7, 'local'),
    # systemctl for the update, the rollback and the restart button
    ('pegaprox/api/settings.py', '_restart_through_systemd', 'subprocess'): (3, 'local'),
    ('pegaprox/api/settings.py', 'generate_support_bundle', 'subprocess'): (1, 'local'),
    ('plugins/client_portal/__init__.py', '_vm_snapshots', 'subprocess'): (1, 'local'),
    ('pegaprox/core/manager.py', 'PegaProxManager._get_pegaprox_server_ip', 'socket'): (1, 'local'),
    ('pegaprox/app.py', '_create_listener', 'socket'): (1, 'local'),
    ('pegaprox/app.py', '_start_http_redirect', 'socket'): (1, 'local'),
    ('pegaprox/app.py', '_test_ipv6_available', 'socket'): (1, 'local'),
    ('pegaprox/background/syslog_server.py', '_tcp_listener', 'socket'): (1, 'local'),
    ('pegaprox/background/syslog_server.py', '_udp_listener', 'socket'): (1, 'local'),
    # outside the clusters
    ('pegaprox/api/settings.py', 'check_pegaprox_update', 'http-direct'): (1, 'external'),
    ('pegaprox/api/settings.py', 'perform_pegaprox_update', 'http-direct'): (5, 'external'),
    ('pegaprox/api/settings.py', 'get_pegaprox_changelog', 'http-direct'): (1, 'external'),
    ('pegaprox/api/settings.py', '_get_healed_sponsor', 'http-direct'): (1, 'external'),
    ('pegaprox/background/alerts.py', 'check_update_available_alert', 'http-direct'): (1, 'external'),
    ('pegaprox/background/site_recovery.py', '_fire_webhook', 'http-direct'): (1, 'external'),
    # whether a host of a cluster answers its API port at all, without a login (#806)
    ('pegaprox/background/sr_fence.py', 'answers.one', 'http-direct'): (1, 'read'),
    ('pegaprox/utils/webhooks.py', '_post_ntfy', 'http-direct'): (1, 'external'),
    ('pegaprox/utils/webhooks.py', 'send_to_channel', 'http-direct'): (1, 'external'),
    ('plugins/notifications/__init__.py', '_send_ntfy', 'http-direct'): (1, 'external'),
    ('pegaprox/utils/oidc.py', 'get_oidc_endpoints', 'http-direct'): (1, 'external'),
    ('pegaprox/utils/oidc.py', 'oidc_exchange_code', 'http-direct'): (1, 'external'),
    ('pegaprox/utils/oidc.py', 'oidc_get_user_info', 'http-direct'): (2, 'external'),
    ('pegaprox/utils/oidc.py', 'oidc_get_user_groups_ex', 'http-direct'): (1, 'external'),
    ('pegaprox/api/auth.py', 'oidc_test_connection', 'http-direct'): (2, 'external'),
    # ACME requests pass the URL guard before reaching this external CA session.
    ('pegaprox/core/acme.py', '_acme_request', 'http-session'): (1, 'external'),
    ('pegaprox/core/acme.py', '_cloudflare_api', 'http-direct'): (1, 'external'),
    # MK Dec 2026 - Incus phase 2: the simplestreams catalogue of the image remotes an
    # admin listed, a GET of no cluster (the pull itself goes through IncusClient)
    ('pegaprox/core/incus_catalog.py', '_session', 'http-session'): (1, 'external'),
    ('pegaprox/api/siem.py', '_http_post', 'http-urllib'): (1, 'external'),
    ('pegaprox/api/push.py', '_send_one', 'http-urllib'): (1, 'external'),
    # where that send opens its TCP connection: to the addresses its endpoint check vetted only
    ('pegaprox/api/push.py', '_VettedHTTPSConnection._connect_vetted', 'socket'): (1, 'external'),
    ('pegaprox/app.py', 'download_static_files', 'http-urllib'): (3, 'external'),
    ('pegaprox/utils/email.py', 'send_email', 'smtp'): (2, 'external'),
    ('pegaprox/api/siem.py', '_send_syslog', 'socket'): (2, 'external'),
    # the group, and the witness calling its members
    ('pegaprox/core/ha.py', '_new_session', 'http-session'): (1, 'peer'),
    # the kept connections of the lease calls (_LeaseLink), to members only
    ('pegaprox/core/ha.py', '_LeaseLink._connect', 'socket'): (1, 'peer'),
    ('pegaprox/witness.py', 'https_call', 'http-session'): (1, 'peer'),
    # the members of a federation: signed calls to other PegaProx instances on kept
    # sessions, never to a cluster, and none at all while the federation is switched off
    ('pegaprox/core/federation.py', '_session_for', 'http-session'): (1, 'peer'),
    # linked mode: the console tunnel to another member's own console server, on its
    # address and pinned to its certificate; that member checks the console token, the
    # cluster and the guest or node as for its own users
    ('pegaprox/core/federation_relay.py', 'open_console', 'socket'): (1, 'peer'),
    ('pegaprox/core/federation_relay.py', 'open_console', 'ws'): (1, 'peer'),
    # the health check of a witness: its own port
    ('pegaprox/witness.py', 'cmd_health', 'socket'): (1, 'local'),
    # and its own port at the address it paired with (the other socket only binds, to
    # tell an address of this host)
    ('pegaprox/witness.py', '_dial_own', 'socket'): (2, 'local'),
    # the QNetd helper on a Unix socket of this host: the root socket unit of the local kind
    # (/run/pegaprox-qnetd/local.sock) or the sidecar's volume. No cluster, no node
    ('pegaprox/core/qnetd.py', '_UnixHelper.call', 'socket'): (1, 'local'),
    # the group's virtual IP: its probes and announcements on a link of this host, about the
    # host's own address (ha_vip decides by the lease). Its netlink socket, made from the
    # socket class as it was before gevent, is no exit the scan sees: it only changes an
    # address of this host
    ('pegaprox/core/ha_vip_net.py', '_frame_socket', 'socket'): (1, 'local'),
    # one command with a deadline, on the clients of NodeShell (the manager's _ssh_connect)
    # and SshTransport (secure_ssh_client): both guard_client'ed, every exec asks
    ('pegaprox/core/nodejobs.py', 'exec_bounded', 'ssh-exec'): (1, 'client'),
    # the helper copied to an ssh QNetd host over SFTP, on the same guarded client
    ('pegaprox/core/qnetd.py', 'SshTransport.install_helper', 'ssh-exec'): (1, 'client'),
}

VERDICTS = {'guard', 'client', 'console', 'login', 'read', 'local', 'external', 'peer', 'unused'}


def test_every_exit_is_in_the_inventory():
    found = _scan()
    new = sorted(k for k in found if k not in EXITS)
    assert not new, (
        'A call leaves this process where the inventory does not know it: '
        + '; '.join(f'{f}:{q} ({k}) x{found[(f, q, k)]}' for f, q, k in new)
        + '. If it can change a cluster, a node or a BMC, send it through a guarded exit '
          '(pegaprox/core/ha_transport.py: guard_session, guard_client, guard_xapi, '
          'guard_soap, guard_http, guard_ssh, node_cmd) and list it as "guard"; '
          'otherwise list it in EXITS with the verdict that says why it needs none.')
    gone = sorted(k for k in EXITS if k not in found)
    assert not gone, f'listed exits that are gone - take them out of EXITS: {gone}'


def test_the_count_of_each_exit_is_the_one_listed():
    found = _scan()
    moved = {k: (found[k], EXITS[k][0]) for k in EXITS if k in found and found[k] != EXITS[k][0]}
    assert not moved, (f'more or fewer calls than listed (found, listed): {moved} - check '
                       'each new one as the first one was checked, then fix the count')


def test_the_inventory_counts_what_the_report_says():
    assert {v for _n, v in EXITS.values()} <= VERDICTS
    by = Counter()
    for (_f, _q, kind), (n, verdict) in EXITS.items():
        by[verdict] += n
    # S4 with the witness and the lease link, and the connection check, the three restarts
    # asking systemctl in one helper, the join fingerprint read through tls_fingerprint,
    # and the QDevice setup with its QNetd hosts, and the stored key's leg of _pve_node_exec,
    # less the ESXi guest config over REST (the API has no such call), and the session of
    # the federation's member calls (kept per member address since the batched rounds),
    # the three frees of a partial volume of the XCP-ng transfer in one helper and the
    # cleanup of a failed ESXi disk, and the console tunnel of the federation's linked mode,
    # less the console servers on port+1 and port+2 (their subprocess calls, the listening
    # socket and three copies of the VNC relay, now one relay and the terminal on the main
    # port), and the file PUT, GET and key read of the Windows preparation in a running guest,
    # less the three execs of the multipath routes, which go through NodeShell now, and the
    # three pvesm allocs of the legs onto Proxmox in one helper, with the test, map and unmap
    # of an RBD target image in three more, and the reboot of a node update in a helper of its
    # own that the OCFS2 kernel check reboots through as well, the socket with a connect
    # timeout the keyboard-interactive way of xhm._connect_ssh dials for its Transport, the frames
    # of the group's virtual IP on a link of this host, and the probe of whether a cluster's hosts
    # answer at all that Site Recovery asks before it calls a site away, and the Incus client's
    # session, its certificate probe and its TLS socket, and (Incus phase 2) its websockets and
    # the catalogue of the image remotes, (Incus phase 3a) the SSH login of a member with
    # its three execs, and the probe of a node's DNS answer in the HA address fallback (MK Dec
    # 2026), and (Incus phase 4a) the streams of the VM and the container moves, whether a ZFS
    # dataset is there before an incremental seed makes it, the mktemp by which a node makes the
    # file of a custom script before its text goes in, and the TCP connect of a Web Push send,
    # which dials the addresses it vetted itself (MK Jan 2027), less the disk export and the chart
    # read of an XCP-ng pool, in one helper now that takes no redirect out of the pool:
    # 268 calls out of this process, 175 (function, kind) pairs in 161 functions; 46 of them
    # guarded at the exit and 95 execs on a client from a guarded factory. No route relies on
    # the write gate alone any more
    assert sum(n for n, _v in EXITS.values()) == 268 and len(EXITS) == 175
    assert len({(f, q) for f, q, _k in EXITS}) == 161
    assert by['guard'] == 46 and by['client'] == 95


@pytest.mark.parametrize('key', sorted(k for k, v in EXITS.items() if v[1] == 'guard'),
                         ids=lambda k: f'{k[1]}-{k[2]}')
def test_a_guarded_exit_asks_the_guard_in_the_same_function(key):
    rel, qualname, kind = key
    func = _func(rel, qualname)
    hooks = {_callee(c) for c in _own_calls(func)} & GUARD_HOOKS
    if qualname == 'node_cmd' or kind == 'http-guarded':
        hooks.add(kind)           # it is the guard
    if not hooks and '.' in qualname:
        # a helper nested in the exit (the socket _ssh_exec connects with): the function
        # around it asked before it runs
        outer = _func(rel, qualname.rsplit('.', 1)[0])
        hooks = {_callee(c) for c in _own_calls(outer)} & GUARD_HOOKS
    assert hooks, (f'{rel}:{qualname} is listed as guarded but asks no guard hook - put one of '
                   f'{sorted(GUARD_HOOKS)} in front of the {kind} call')


# the factories a "client" exec takes its client from; each hands out a guarded client
CLIENT_FACTORIES = (
    ('pegaprox/core/manager.py', 'PegaProxManager._ssh_connect'),
    ('pegaprox/core/pbs.py', 'PBSManager._ssh_connect'),
    ('pegaprox/core/xcpng.py', 'XcpngManager._ssh_connect'),
    ('pegaprox/core/xhm.py', '_connect_ssh'),
    ('pegaprox/utils/ssh_security.py', 'secure_ssh_client'),
    # MK Dec 2026 - phase 3a: the login to an Incus member
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_open'),
)


@pytest.mark.parametrize('rel,qualname', CLIENT_FACTORIES)
def test_every_client_a_factory_hands_out_is_guarded(rel, qualname):
    func = _func(rel, qualname)
    returns = [n for n in _parents(func) if isinstance(n, ast.Return) and n.value is not None
               and not _nested(n, _parents(func), func)]
    handed = [r for r in returns if not (isinstance(r.value, ast.Constant) and r.value.value is None)
              and not (isinstance(r.value, ast.Tuple) and isinstance(r.value.elts[0], ast.Constant))]
    assert handed, f'{qualname} hands out nothing any more - update CLIENT_FACTORIES'
    for r in handed:
        value = r.value.elts[0] if isinstance(r.value, ast.Tuple) else r.value
        assert isinstance(value, ast.Call) and _callee(value) == 'guard_client', \
            f'{rel}:{qualname} line {r.lineno} hands out a client without ha_transport.guard_client()'


def test_a_channel_of_a_transport_asks_guard_ssh_first():
    """A channel opened on a client's transport (transport.open_session()) is not the
    client: what is sent on it goes past guard_client. The function asks guard_ssh()
    right before it opens one, with no sleep in between (a node reboot was sent on such
    a channel after the lease had ended)."""
    opens = [(rel, q, f, c) for rel in _files() for q, f in _functions(_tree(rel))
             for c in _own_calls(f) if _callee(c) == 'open_session']
    assert opens, 'no channel is opened on a transport any more - drop this rule'
    for rel, q, f, c in opens:
        assert _confirmed(c, _parents(f), f, {'guard_ssh'}), (
            f'{rel}:{q} line {c.lineno} opens a channel on a transport without '
            'ha_transport.guard_ssh() right before it: what it sends there goes out unasked')


def test_the_channel_rule_tells_an_asked_channel_from_one_that_is_not():
    """Counterproof for the rule above."""
    src = '''
def asked(ssh, ip):
    t = ssh.get_transport()
    ha_transport.guard_ssh(ip, 'shutdown')
    ch = t.open_session()
def asked_too_late(ssh, ip):
    ch = ssh.get_transport().open_session()
    ha_transport.guard_ssh(ip, 'shutdown')
def asked_before_a_sleep(ssh, ip):
    ha_transport.guard_ssh(ip, 'shutdown')
    time.sleep(2)
    ch = ssh.get_transport().open_session()
'''
    tree = ast.parse(src)
    got = {q: _confirmed(next(c for c in _own_calls(f) if _callee(c) == 'open_session'),
                         _parents(f), f, {'guard_ssh'}) for q, f in _functions(tree)}
    assert got == {'asked': True, 'asked_too_late': False, 'asked_before_a_sleep': False}


def test_the_scan_tells_an_exit_from_anything_else():
    """Counterproof: the scan finds what it is meant to find."""
    src = '''
import requests, subprocess, paramiko
def f(s):
    requests.post(u)
    s.post(u)
    subprocess.run(['ssh', 'h', 'x'])
    paramiko.SSHClient()
    c.exec_command('x')
    XenAPI.Session(u)
    SmartConnect(host=h)
    log.post_something()
'''
    tree = ast.parse(src)
    kinds = sorted(_kind(c) for c in ast.walk(tree) if isinstance(c, ast.Call) and _kind(c))
    assert kinds == ['http-direct', 'soap', 'ssh-exec', 'ssh-paramiko', 'subprocess', 'xapi']
    # an import under another name is still the same exit, in the function that imports
    # it, and a variable of that name elsewhere is none
    src = '''
import socket as _s
def g():
    import requests as _r
    _r.put(u)
    _s.socket()
def h(_r):
    _r.get('data')
'''
    tree = ast.parse(src)
    module, scopes = _scopes(tree)
    got = {}
    for q, f in _functions(tree):
        got[q] = sorted(_kind(c, scopes[id(f)]) for c in _own_calls(f) if _kind(c, scopes[id(f)]))
    assert got == {'g': ['http-direct', 'socket'], 'h': []}


def test_the_scan_sees_each_shape_of_a_write_an_attack_on_it_tried():
    """The review of S4 put unguarded writes into the code in shapes the first scan did not
    see. Each of these is found now, as the exit it is; what the scan still cannot see is
    in the docstring of this file (a getattr() whose name is worked out at run time
    stands for it here)."""
    src = '''
import urllib3
import http.client
import requests
from concurrent.futures import ThreadPoolExecutor
send = requests.post
def pool():
    urllib3.PoolManager(cert_reqs='CERT_NONE').request('POST', u)
def conn():
    http.client.HTTPSConnection('10.0.0.1', 8006).request('POST', p)
def by_name():
    getattr(requests, 'post')(u)
def assigned_at_module_level():
    send(u)
def assigned_here():
    put = requests.put
    put(u)
def in_a_lambda():
    import requests as _r
    ThreadPoolExecutor(2).submit(lambda: _r.post(u))
def by_a_name_worked_out(verb):
    getattr(requests, verb)(u)
'''
    tree = ast.parse(src)
    module, scopes = _scopes(tree)
    got = {q: sorted(k for k in (_kind(c, scopes[id(f)]) for c in _own_calls(f, lambdas=True)) if k)
           for q, f in _functions(tree)}
    assert got == {'pool': ['http-urllib3'], 'conn': ['http-client'], 'by_name': ['http-direct'],
                   'assigned_at_module_level': ['http-direct'], 'assigned_here': ['http-direct'],
                   'in_a_lambda': ['http-direct'], 'by_a_name_worked_out': []}
    # a module next to pegaprox/ is read as well; the tests and a virtualenv are not
    files = _files()
    assert 'pegaprox_multi_cluster.py' in files
    assert not [f for f in files if f.startswith(('tests/', 'venv/', '.'))]


# --- every background start ------------------------------------------------------------------

_STARTS = {'Thread', 'spawn', 'spawn_later', 'Timer', '_in_background', 'start_new_thread'}


def _starts():
    found = Counter()
    for rel in _files():
        tree = _tree(rel)
        inside = set()
        for q, f in _functions(tree):
            for c in _own_calls(f, lambdas=True):
                inside.add(id(c))
                if _callee(c) in _STARTS and _dotted(c.func) not in ('pool.spawn', '_pool.spawn',
                                                                     'GEVENT_POOL.spawn'):
                    found[(rel, q)] += 1
        for c in ast.walk(tree):
            if isinstance(c, ast.Call) and id(c) not in inside and _callee(c) in _STARTS:
                found[(rel, '<module>')] += 1
    return found


# Verdicts:
#   confirm  an automation; its steps are in CONFIRM_SITES (or it starts none itself)
#   job      a user job or a fan-out of HA agent work: started through ha.as_job, so each
#            call it sends asks for the lease at the exit
#   read     reads, DB, mail or the UI only; nothing it reaches changes a cluster
#   carry    a fan-out helper; it carries the caller's token (ha.carry)
#   console  a console
#   lease    the lease, the watch and the restart of ha.py itself
#   local    this host only (a restart of the service, syslog, the ACME loop)
AUTOMATIONS = {
    ('pegaprox/api/clusters.py', 'update_ha_config'): (2, 'job'),
    ('pegaprox/api/clusters.py', 'trigger_balance_now'): (1, 'confirm'),
    ('pegaprox/api/clusters.py', 'install_self_fence_agent'): (1, 'job'),
    ('pegaprox/api/clusters.py', 'uninstall_self_fence_agent'): (1, 'job'),
    # the Ceph status behind the health score, API GETs only (alert_events.ceph_status)
    ('pegaprox/api/clusters.py', '_health_ceph_spawn'): (1, 'read'),
    ('pegaprox/api/dr_drill.py', 'start_drill'): (1, 'job'),
    ('pegaprox/api/drift.py', 'start_scanner'): (1, 'read'),
    # the replication and backup reads behind the Prometheus series, API GETs only
    ('pegaprox/api/metrics_exporter.py', '_spawn'): (1, 'read'),
    # the node network configs behind the transfer network view, API GETs only
    ('pegaprox/core/transfer_net.py', '_spawn'): (1, 'read'),
    # the token delete after a Site Recovery or replication migration, a job of its own
    ('pegaprox/core/transfer_net.py', 'drop_token_when_done'): (1, 'job'),
    # follows a migration that removes its source, then drops the grants on the freed VMID:
    # task status reads and the local DB only
    ('pegaprox/core/transfer_net.py', 'follow_move'): (1, 'read'),
    ('pegaprox/api/groups.py', 'trigger_xclb_balance_now'): (1, 'confirm'),
    # a history report (power, costs, right-sizing) worked out in a greenlet of its own:
    # the metrics history and the guest list (an API GET), nothing else
    ('pegaprox/api/helpers.py', '_report_start'): (1, 'read'),
    ('pegaprox/api/multi_sdn.py', 'start_scanner'): (1, 'confirm'),
    # the watch of the cross-cluster EVPN spans: vtysh reads in ha.reading() and the alerts (#1154)
    ('pegaprox/api/multi_sdn_checks.py', 'start_watch'): (1, 'read'),
    ('pegaprox/api/realtime.py', 'update_sse_subscription'): (1, 'read'),
    ('pegaprox/api/reports.py', '<module>'): (2, 'read'),
    ('pegaprox/api/schedules.py', 'start_scheduler'): (1, 'confirm'),
    ('pegaprox/api/settings.py', 'perform_pegaprox_update'): (1, 'local'),
    ('pegaprox/api/settings.py', 'rollback_pegaprox_update'): (1, 'local'),
    ('pegaprox/api/settings.py', 'restart_server'): (1, 'local'),
    # the worker of a rolling update, for a start (by hand or by a schedule) and for a
    # Continue after a restart
    ('pegaprox/api/settings.py', '_launch_rolling_update'): (1, 'job'),
    ('pegaprox/api/siem.py', 'start_worker'): (1, 'read'),
    ('pegaprox/api/site_recovery.py', '_safe_spawn_failover'): (1, 'job'),
    ('pegaprox/api/snapshots.py', 'start_scheduler'): (1, 'confirm'),
    # the due policies of one cluster, the scheduler's steps (_execute_policy)
    ('pegaprox/api/snapshots.py', '_scheduler_loop'): (1, 'confirm'),
    ('pegaprox/api/snapshots.py', 'run_policy_now'): (1, 'confirm'),
    ('pegaprox/api/storage.py', '<module>'): (1, 'confirm'),
    ('pegaprox/api/storage.py', 'iso_sync_trigger'): (1, 'job'),
    ('pegaprox/api/storage.py', 'iso_sync_all'): (1, 'job'),
    ('pegaprox/api/templates_lib.py', 'deploy'): (1, 'job'),
    # a blueprint deploy: the library's build, then clone and config, as a user job (#1220)
    ('pegaprox/api/blueprints.py', 'deploy_blueprint'): (1, 'job'),
    ('pegaprox/api/oci_catalog.py', '_spawn'): (1, 'job'),
    ('pegaprox/api/vms.py', 'download_iso_from_url'): (1, 'read'),
    ('pegaprox/api/vms.py', 'join_node_to_cluster'): (1, 'read'),
    ('pegaprox/api/vms.py', 'remove_node_from_cluster'): (1, 'read'),
    ('pegaprox/api/vms.py', 'run_cross_cluster_replication'): (1, 'job'),
    ('pegaprox/api/vms.py', 'node_shell_websocket_proxy'): (1, 'console'),
    # the reader and the keepalive of a VNC console and of a VM terminal: they move the
    # bytes of a console that is open already
    ('pegaprox/api/vms.py', '_vnc_relay'): (2, 'console'),
    ('pegaprox/api/vms.py', '_terminal_relay'): (2, 'console'),
    # the stop of the main server and of each legacy console port, the same app's listeners,
    # and the log and audit lines of the virtual IP the handler gave up first
    ('pegaprox/app.py', '_start_gevent_server.signal_handler'): (3, 'local'),
    # one thread (a greenlet under gevent) per client of the extra HTTP redirect port
    ('pegaprox/app.py', '_start_http_redirect'): (1, 'local'),
    ('pegaprox/core/ha.py', 'pull_soon'): (1, 'peer'),
    # the federation's sync (60 s) and lease rounds (10 s): member calls and this host's
    # database, no cluster call of their own; started when the federation is switched on.
    # A cluster this instance lost to another member has its manager stopped in the
    # same thread, nothing new is started for it
    ('pegaprox/core/federation.py', 'start_workers'): (2, 'peer'),
    # linked mode: one pull of the accounts of a member whose account has not arrived yet
    # (at most once per member and half minute), and the reader of a console tunnel, which
    # only passes another member's console bytes to the browser
    ('pegaprox/core/federation_relay.py', '_pull_soon'): (1, 'peer'),
    ('pegaprox/api/federation_relay.py', '_pump'): (1, 'peer'),
    # the end of a migration between two sites: follows its task and drops the target's
    # token, like the cleanup of a migration between two clusters of this instance
    ('pegaprox/core/federation_migrate.py', 'follow'): (1, 'job'),
    # the live feed of another site's clusters: reads that site's frames into a browser's
    # stream here, sends nothing to a cluster
    ('pegaprox/core/federation_stream.py', 'Feed.start'): (1, 'peer'),
    # the watch over what is under way on an enrolled cluster: it only stops node commands
    # and closes SSH clients of a cluster whose federation lease is gone, nothing goes out
    ('pegaprox/core/ha_transport.py', '_watch_start'): (1, 'local'),
    # the reader that empties a node command's pipe: it keeps at most the SSH output cap
    # of the answer, nothing goes out
    ('pegaprox/core/ha_transport.py', '_CappedPipe.__init__'): (1, 'local'),
    # the lease loop, the etag tick and when_active (the deferred boot gates)
    ('pegaprox/core/ha.py', '_lease_spawn'): (1, 'lease'),
    # the group's virtual IP: its tick, its probes and, in manual mode, a look at the group
    # (watch_once). It changes an address of this host by the lease and nothing of a cluster
    ('pegaprox/core/ha_vip.py', '_spawn'): (1, 'lease'),
    ('pegaprox/api/vms.py', 'cross_cluster_migrate_api'): (1, 'job'),
    ('pegaprox/api/vmware.py', 'start_vmware_migration'): (1, 'job'),
    # a guest of an ESXi bulk run, started as the single route starts one
    ('pegaprox/api/vmware.py', '_bulk_start_item'): (1, 'job'),
    ('pegaprox/api/xhm.py', 'xhm_start'): (1, 'job'),
    ('pegaprox/app.py', 'main'): (3, 'local'),
    # the batch restore runs its restores in ha.as_job, like the server-side bulk migration
    ('pegaprox/core/batch_restore.py', 'launch'): (1, 'job'),
    ('pegaprox/background/alerts.py', 'start_alert_thread'): (1, 'read'),
    ('pegaprox/background/broadcast.py', 'broadcast_resources_loop'): (1, 'read'),
    # the ESXi pushes and keepalive of a tick, one thread per host and kind (MK Dec 2026)
    ('pegaprox/background/broadcast.py', '_vmw_once'): (1, 'read'),
    ('pegaprox/background/broadcast.py', 'start_broadcast_thread'): (1, 'read'),
    ('pegaprox/background/cross_cluster_lb.py', 'run_cross_cluster_balance_check'): (1, 'job'),
    ('pegaprox/background/cross_cluster_lb.py', 'start_cross_cluster_lb_thread'): (1, 'confirm'),
    ('pegaprox/background/cross_cluster_replication.py', '_xcrepl_loop'): (1, 'job'),
    ('pegaprox/background/cross_cluster_replication.py', 'start_cross_cluster_replication_thread'): (1, 'confirm'),
    ('pegaprox/background/guest_index.py', 'start_guest_index_thread'): (1, 'read'),
    # the values of this host and of this process, once a minute in every role: /proc and
    # the sizes of this machine's file systems, nothing else is asked
    ('pegaprox/background/host_status.py', 'start_host_status_thread'): (1, 'local'),
    # and its helper of one sample, for the sizes of the file systems: it only stats them
    ('pegaprox/background/host_status.py', '_sizes'): (1, 'local'),
    ('pegaprox/background/metrics.py', 'start_metrics_collector'): (1, 'read'),
    # the RRD of a cluster that is back in a snapshot: GETs of the PVE API, written into
    # this process's own history only
    ('pegaprox/background/metrics_gaps.py', '_start'): (1, 'read'),
    # the stored snapshots converted to parts, a minute after the start: this host's database
    ('pegaprox/background/metrics_store.py', 'start_backfill'): (1, 'local'),
    ('pegaprox/background/password_expiry.py', 'start_password_expiry_thread'): (1, 'read'),
    ('pegaprox/background/scheduler.py', 'start_scheduler_thread'): (1, 'confirm'),
    # the weekly restore tests: the loop confirms each test, the run is a job of its own
    ('pegaprox/background/restore_tests.py', 'start_restore_test_thread'): (1, 'confirm'),
    ('pegaprox/background/restore_tests.py', 'tick'): (1, 'job'),
    # the SMART values of the disks every 15 minutes on the active while an admin switched
    # the history on: one list and one SMART GET per disk of the PVE API, written into this
    # process's own history table
    ('pegaprox/background/smart_history.py', 'start_smart_history_thread'): (1, 'read'),
    # and its node reads of one pass, eight at a time under _fan_out: the same GETs
    ('pegaprox/background/smart_history.py', '_fan_out'): (1, 'read'),
    # the OCFS2 status every 5 minutes on the active: one probe per node that only reads,
    # in ha.reading() (READ_SITES), and GETs of the PVE API
    ('pegaprox/background/ocfs2_health.py', 'start_ocfs2_health_thread'): (1, 'read'),
    # aio of the guest disks on OCFS2 every 10 s on the active: each config write confirms
    # (CONFIRM_SITES); the one-click fix runs on the board of core/nodejobs.py (ha.as_job)
    ('pegaprox/background/ocfs2_aio.py', 'start_ocfs2_aio_thread'): (1, 'confirm'),
    # the lease of a running OCFS2 job, pushed out every minute: this host's database only;
    # the job itself runs on the board of core/nodejobs.py (ha.as_job)
    ('pegaprox/core/ocfs2_jobs.py', 'Run.start'): (1, 'local'),
    # the hookscript of the VM start guard on a VM PegaProx made or moved onto a datastore, once
    # its task ended: started through ha.as_job by the request or job that made the VM
    ('pegaprox/core/ocfs2_vmguard.py', '_launch'): (1, 'job'),
    # the task of a start PegaProx sent, followed to its end: GETs of the PVE API, and a start
    # that failed written to this host's audit log and live view (MK Dec 2026)
    ('pegaprox/core/start_tasks.py', '_launch'): (1, 'read'),
    # the support bundle of an OCFS2 domain an admin asked for: one script per node that
    # only reads, in ha.reading() (READ_SITES), GETs of the PVE API and a file of this host
    ('pegaprox/core/ocfs2_bundle.py', '_spawn'): (1, 'read'),
    ('pegaprox/background/site_recovery.py', '_migrate_vm_cross_cluster'): (1, 'job'),
    ('pegaprox/background/site_recovery.py', 'start_heartbeat'): (1, 'confirm'),
    # the fence loop of site recovery on the active (#806): each write to a cluster confirms
    # on its own (Site.write in CONFIRM_SITES); a pass takes the source clusters side by side,
    # each on ha.carry
    ('pegaprox/background/sr_fence.py', 'start'): (1, 'confirm'),
    ('pegaprox/background/sr_fence.py', 'tick'): (1, 'carry'),
    # the login to a source cluster that is back, and the probe of its hosts (the heartbeat
    # asks the other clusters the same way); a login and a GET of /version, nothing else
    ('pegaprox/background/sr_fence.py', 'reconnect'): (1, 'job'),
    ('pegaprox/background/sr_fence.py', 'answers'): (1, 'read'),
    ('pegaprox/background/site_recovery.py', '_heartbeat_check.any_answers'): (1, 'read'),
    # the copies a forced removal of a failed-over guest leaves at the source, detached
    ('pegaprox/api/site_recovery.py', '_detach_left_copies'): (1, 'job'),
    ('pegaprox/background/syslog_server.py', '_tcp_listener'): (1, 'local'),
    # the retention prune of syslog.db, beside the flushes (MK Dec 2026)
    ('pegaprox/background/syslog_server.py', '_drain_loop'): (1, 'local'),
    ('pegaprox/background/syslog_server.py', '_syslog_loop'): (3, 'local'),
    ('pegaprox/background/syslog_server.py', 'start_syslog_server'): (1, 'local'),
    ('pegaprox/core/backup_verify.py', 'start_verification'): (1, 'job'),
    # a bulk migration of a user, one guest after another (#952)
    ('pegaprox/core/bulk_migrate.py', 'launch'): (1, 'job'),
    # and the ESXi bulk run, a few guests of one ESXi server at a time
    ('pegaprox/core/esxi_bulk.py', 'launch'): (1, 'job'),
    # the unmount of the ESXi tools installer once a source brought back after a failed
    # migration runs its tools again (MK Nov 2026)
    ('pegaprox/core/v2p_guestprep.py', 'roll_back'): (1, 'job'),
    # Live Mirror's downtime: the guest agent pinged and firstboot.json read until a prepared
    # guest is up, while the mirror runs (MK Nov 2026)
    ('pegaprox/core/v2p_twostage.py', 'live_started'): (1, 'job'),
    # one SSH login per node after a cluster was added, `sudo -n true` at most (#1136)
    ('pegaprox/core/node_creds.py', 'check_in_background'): (1, 'read'),
    ('pegaprox/core/ha.py', '_later'): (1, 'lease'),
    ('pegaprox/core/ha.py', 'restart_process'): (1, 'lease'),
    ('pegaprox/core/ha.py', '_fan_out'): (1, 'peer'),
    ('pegaprox/core/ha.py', '_in_background'): (1, 'lease'),
    ('pegaprox/core/ha.py', 'start_loop'): (1, 'lease'),
    ('pegaprox/core/ha.py', '_lease_call_spawn'): (2, 'lease'),
    ('pegaprox/core/manager.py', 'PegaProxManager.enter_maintenance_mode'): (1, 'job'),
    # the guests of an evacuation that move several at a time (#1216): one greenlet per guest,
    # each started on ha.carry(one), with what the evacuation may send
    ('pegaprox/core/manager.py', 'PegaProxManager._evacuate_together'): (1, 'carry'),
    ('pegaprox/core/manager.py', 'PegaProxManager.start_ha_monitor'): (4, 'job'),
    ('pegaprox/core/manager.py', 'PegaProxManager.stop_ha_monitor'): (1, 'job'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_trigger_recovery'): (1, 'confirm'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_redeploy_in_background'): (1, 'job'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_storage_heartbeat_init'): (1, 'local'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_acquire_recovery_lock'): (1, 'local'),
    ('pegaprox/core/manager.py', 'PegaProxManager.start_node_update'): (3, 'job'),
    ('pegaprox/core/manager.py', 'PegaProxManager._schedule_update_clear'): (2, 'read'),
    ('pegaprox/core/manager.py', 'PegaProxManager.start'): (2, 'confirm'),
    ('pegaprox/core/pbs.py', 'PBSManager.start_update'): (2, 'job'),
    # a disconnected PBS logged in again, a login and GET /version (#1156)
    ('pegaprox/core/pbs.py', 'start_reconnect_loop'): (1, 'read'),
    # a QDevice setup, removal or bulk run of an admin, through ha.as_job (the board of
    # core/nodejobs.py, which every job of that kind is started from)
    ('pegaprox/core/nodejobs.py', 'Board.launch'): (1, 'job'),
    # the status of the QNetd hosts the qnetd alert rules watch, at most once a minute:
    # version, status and ca of the helper, in ha.reading() (READ_SITES)
    ('pegaprox/core/qnetd.py', 'kick_refresh'): (1, 'read'),
    # the deadline of one SSH command: it closes that channel of this process (the login,
    # while the exec request is still unanswered), nothing is sent to anyone; and the reader
    # of its stderr beside stdout, on the same channel
    ('pegaprox/core/nodejobs.py', 'exec_bounded'): (2, 'local'),
    ('pegaprox/core/v2p.py', '_ssh_pipe_transfer'): (1, 'read'),
    # verify=full: the md5 of the ESXi source file and of the node's copy side by side; the
    # node side runs on ha.carry, with the mark of the job it checks for
    ('pegaprox/core/v2p.py', '_full_check_disk'): (2, 'read'),
    ('pegaprox/core/vmware.py', 'load_vmware_servers'): (1, 'read'),
    ('pegaprox/core/xcpng.py', 'XcpngManager.start'): (1, 'confirm'),
    # the loop of an Incus manager: GETs of members, instances, metrics, and the vmid map
    # in our own database (#542). MK Dec 2026 - phase 3b: its balancer round moves a guest,
    # after a confirmed step (IncusBalancerMixin._bal_move in CONFIRM_SITES)
    ('pegaprox/core/incus.py', 'IncusCore.start'): (1, 'confirm'),
    # and the follower of an operation a user started: /wait on it, a GET of its guest, the
    # audit line of one that failed. The write itself went out in the request
    ('pegaprox/core/incus_tasks.py', 'IncusTasksMixin._spawn_follower'): (1, 'read'),
    # MK Dec 2026 - phase 4a: the guest list read again after a read before a task said OK
    # failed (the instances step of the pass, GETs only)
    ('pegaprox/core/incus_tasks.py', 'IncusTasksMixin._reread_soon'): (1, 'read'),
    # MK Dec 2026 - Incus phase 2: the event stream (GET /1.0/events) and the passes it
    # asks for, reads only; the page's side of a terminal relay and the pings of its control
    # socket, a console the guarded POST started
    ('pegaprox/core/incus_events.py', 'IncusEventsMixin._start_events'): (2, 'read'),
    ('pegaprox/api/incus_console_api.py', '_pump'): (1, 'console'),
    ('pegaprox/core/incus_console.py', 'TerminalSession.__init__'): (1, 'console'),
    # MK Dec 2026 - phase 3a: the follower of an evacuation or restore the request sent, GETs
    # of the operation, the member and its guests only
    ('pegaprox/core/incus_maintenance.py', 'IncusMaintenanceMixin._mnt_spawn'): (1, 'read'),
    # MK Dec 2026 - phase 3a: the update of an Incus member (apt and its reboot over SSH), a user
    # job; and the timer that drops its finished task from the node rows (memory only, #592)
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin.start_node_update'): (1, 'job'),
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_clear_later'): (1, 'read'),
    # the reader of the stderr of an upgrade beside its stdout: it reads the open channel only
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_stream'): (1, 'read'),
    # MK Dec 2026 - phase 3a: a move with restart whose shutdown outlasts the request goes on
    # as a job (ha.as_job): it waits for the stop, then moves and starts the guest
    ('pegaprox/core/incus_migrate.py', 'IncusMigrateMixin._mig_restart'): (1, 'job'),
    # MK Dec 2026 - phase 3b: the SPICE console of a VM, the watcher of its control socket and
    # the Incus-to-page side of each channel's relay, a console the guarded POST started
    ('pegaprox/api/incus_spice_api.py', '_pump'): (1, 'console'),
    ('pegaprox/core/incus_spice.py', 'SpiceConsole.__init__'): (1, 'console'),
    # the DELETE of a vga operation whose control socket did not connect, so it frees the
    # console lock at once (a job, ha.as_job); and the check of a balancer round, in a
    # greenlet beside the loop, whose one move is confirmed in _bal_move (CONFIRM_SITES)
    ('pegaprox/core/incus_spice.py', 'IncusSpiceMixin._spice_drop'): (1, 'job'),
    ('pegaprox/core/incus_balancer.py', 'IncusBalancerMixin._balance_tick'): (1, 'confirm'),
    # and one whose answer was lost while the guest could not be read: a job reads it again and
    # starts it where it is (the move is never sent again)
    ('pegaprox/core/incus_migrate.py', 'IncusMigrateMixin._mig_lost'): (1, 'job'),
    # MK Dec 2026 - phase 4a (#542): Move Disk with restart whose shutdown outlasts the request,
    # as _mig_restart: a job that waits for the stop, moves the disk and starts the guest; and one
    # whose answer was lost while the guest could not be read, as _mig_lost. Both start through
    # _pool_job, which holds the move as pending for a migration until the job ended
    ('pegaprox/core/incus_migrate.py', 'IncusMigrateMixin._pool_job'): (1, 'job'),
    # the temporary backup of a move whose create got no answer: a job deletes it once Incus made it
    ('pegaprox/core/incus_transfer.py', 'IncusTransferMixin.xhm_export'): (1, 'job'),
    ('pegaprox/core/xcpng.py', 'XcpngManager.start_node_update'): (1, 'job'),
    # the thread fallback and the greenlets of a fan-out with a whole deadline, both on the carried tasks
    ('pegaprox/utils/concurrent.py', 'run_per_node'): (2, 'carry'),
    ('pegaprox/utils/rbac.py', 'get_pool_membership_cache'): (1, 'read'),
    ('pegaprox/utils/realtime.py', 'push_immediate_update'): (1, 'read'),
    ('pegaprox/utils/vnc_polling.py', 'VncPollSession.__init__'): (1, 'console'),
    ('pegaprox/utils/vnc_polling.py', '_start_reaper_once'): (1, 'console'),
    # MK Dec 2026 - a polling console ended from outside (its session ended, or its next console
    # needs the place) is dropped in a greenlet: the console registry is held there
    ('pegaprox/utils/vnc_polling.py', 'end_later'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', 'TunnelEndpoint.__init__'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '_echo_server'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '<module>'): (3, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '_ssh_server._serve_one'): (1, 'console'),
    ('pegaprox/utils/vnc_tunnel.py', '_ssh_server'): (1, 'console'),
    # the witness process stopping its own server on SIGTERM
    ('pegaprox/witness.py', 'serve.stop'): (1, 'local'),
    # and its upkeep: its own port for its health, the bundle from a member for an update
    ('pegaprox/witness.py', 'serve'): (1, 'peer'),
}


def test_every_background_start_is_in_the_inventory():
    found = _starts()
    new = sorted(k for k in found if k not in AUTOMATIONS)
    assert not new, (
        'A thread or greenlet is started where the inventory does not know it: '
        + '; '.join(f'{f}:{q} x{found[(f, q)]}' for f, q in new)
        + '. If what it runs changes a cluster, either confirm each step '
          '(ha.confirm_step, list the steps in CONFIRM_SITES) or start it through '
          'ha.as_job(fn, what) - then list it in AUTOMATIONS.')
    gone = sorted(k for k in AUTOMATIONS if k not in found)
    assert not gone, f'listed starts that are gone - take them out of AUTOMATIONS: {gone}'
    moved = {k: (found[k], AUTOMATIONS[k][0]) for k in AUTOMATIONS if found.get(k, 0) != AUTOMATIONS[k][0]}
    assert not moved, f'more or fewer starts than listed (found, listed): {moved}'


@pytest.mark.parametrize('key', sorted(k for k, v in AUTOMATIONS.items() if v[1] == 'job'),
                         ids=lambda k: k[1])
def test_a_user_job_is_started_through_as_job(key):
    rel, qualname = key
    calls = _own_calls(_func(rel, qualname))
    assert any(_callee(c) == 'as_job' for c in calls), \
        f'{rel}:{qualname} starts a job that is not wrapped in ha.as_job()'


# What a 'read' start sends to a node: an SSH command and POST /nodes/<n>/execute cannot
# say they only read, and a plain thread carries neither a token nor the job mark of
# whoever started it, so in an automatic group its first such call is refused. It says
# so with `with ha.reading()` around the call, or it is started on ha.carry(fn).
_NODE_SENDS = {'_pve_node_exec', '_node_ssh_exec', '_ssh_run_command', '_ssh_run_command_output', '_ssh_read_output',
               '_ssh_run_command_with_key', '_ssh_run_command_with_key_output',
               '_ssh_run_command_with_password', '_ssh_run_command_with_password_output',
               '_ssh_exec', '_ssh_execute', 'exec_command', 'invoke_shell', 'node_cmd', '_ha_agent_ssh'}


def _start_target(call):
    kw = {k.arg: k.value for k in call.keywords}
    name = _callee(call)
    if name == 'Thread':
        return kw.get('target')
    if name == 'Timer':
        return kw.get('function') or (call.args[1] if len(call.args) > 1 else None)
    if name == 'spawn_later':
        return call.args[1] if len(call.args) > 1 else None
    return call.args[0] if call.args else kw.get('target')


def _unread_sends(tree, scope, target, depth=3):
    """The node sends outside `with ha.reading()` that `target` (what a start in the
    function `scope` runs) reaches through the functions of its own file, up to `depth`
    calls down: [(function, call, line)]. None when it is started on ha.carry or
    ha.as_job. Another object's methods (mgr.x) are not followed."""
    by_name = {}
    for q, f in _functions(tree):
        by_name.setdefault(q.rsplit('.', 1)[-1], []).append((q, f))

    def resolve(expr, at):
        if isinstance(expr, ast.Lambda):
            return [('<lambda>', expr)]
        if isinstance(expr, ast.Name):
            named = by_name.get(expr.id, [])
            return ([x for x in named if x[0].startswith(at + '.')]
                    or [x for x in named if '.' not in x[0]] or named)
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id == 'self':
            return by_name.get(expr.attr, [])
        return []

    if isinstance(target, ast.Call) and _callee(target) in ('carry', 'as_job'):
        return None
    todo, seen, hits = [(q, f, 0) for q, f in resolve(target, scope)], set(), []
    while todo:
        q, f, d = todo.pop()
        if id(f) in seen:
            continue
        seen.add(id(f))
        lam = isinstance(f, ast.Lambda)
        parents = None if lam else _parents(f)
        calls = [n for n in ast.walk(f) if isinstance(n, ast.Call)] if lam else _own_calls(f, lambdas=True)
        for c in calls:
            name = _callee(c)
            if name in _NODE_SENDS:
                if lam or not _in_reading(c, parents, f):
                    hits.append((q, name, c.lineno))
            elif d < depth and (isinstance(c.func, ast.Name) or (
                    isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)
                    and c.func.value.id == 'self')):
                todo.extend((x[0], x[1], d + 1) for x in resolve(c.func, q))
    return hits


@pytest.mark.parametrize('key', sorted(k for k, v in AUTOMATIONS.items() if v[1] == 'read'),
                         ids=lambda k: k[1])
def test_a_read_in_the_background_says_it_reads(key):
    rel, qualname = key
    tree = _tree(rel)
    if qualname == '<module>':
        inside = {id(c) for _q, f in _functions(tree) for c in _own_calls(f, lambdas=True)}
        starts = [c for c in ast.walk(tree) if isinstance(c, ast.Call) and id(c) not in inside
                  and _callee(c) in _STARTS]
    else:
        starts = [c for c in _own_calls(_func(rel, qualname), lambdas=True) if _callee(c) in _STARTS]
    for c in starts:
        target = _start_target(c)
        hits = _unread_sends(tree, qualname, target) if target is not None else []
        assert not hits, (f'{rel}:{qualname} starts {ast.unparse(target)} as a read, and it sends to a '
                          f'node outside `with ha.reading()`: {hits} - an automatic leader refuses that '
                          'in a plain thread. Put the reads in ha.reading() (and in READ_SITES) or '
                          'start it on ha.carry(fn)')


def test_the_background_read_rule_finds_a_send_a_helper_makes():
    """Counterproof: a send one helper down is found; one in ha.reading() and a start on
    ha.carry are not."""
    src = '''
def probe(m):
    return _pve_node_exec(m, 'n1', 'stat x')
def watch(m):
    while True:
        probe(m)
def watch_reading(m):
    with ha.reading():
        _pve_node_exec(m, 'n1', 'stat x')
def start(m):
    threading.Thread(target=watch, args=(m,)).start()
    threading.Thread(target=watch_reading, args=(m,)).start()
    threading.Thread(target=ha.carry(watch), args=(m,)).start()
'''
    tree = ast.parse(src)
    func = dict(_functions(tree))['start']
    got = [_unread_sends(tree, 'start', _start_target(c))
           for c in sorted(_own_calls(func), key=lambda c: c.lineno) if _callee(c) == 'Thread']
    assert got == [[('probe', '_pve_node_exec', 3)], [], None]


# --- the steps of design 5.2 -------------------------------------------------------------------

CONFIRM = {'confirm_step', 'confirm_lease'}

# (file, function, the calls that are steps)
CONFIRM_SITES = [
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_recovery_worker',
     ['_ha_ssh_stop_vms_on_node', '_ha_write_poison_pill', '_ha_fence_outside', '_ha_fence_node']),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_start_vm_on_node',
     ['_ha_try_force_quorum', '_ha_fence_node', '_ha_clear_vm_lock', '_ha_move_vm_config', 'post']),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_check_restore_quorum',
     ['_ssh_run_command_with_key', '_ssh_run_command', '_ssh_run_command_with_password']),
    ('pegaprox/core/manager.py', 'PegaProxManager.ha_start_moved_vms', ['post']),
    ('pegaprox/core/manager.py', 'PegaProxManager.run_balance_check', ['migrate_vm']),
    ('pegaprox/core/manager.py', 'PegaProxManager._enforce_affinity_rules', ['migrate_vm']),
    # the moves back onto a plb_pin_ node, from the balance cycle and the API (#811)
    ('pegaprox/core/manager.py', 'PegaProxManager.reconcile_proxlb_pins', ['migrate_vm']),
    # the Proxmox HA rules a rolling update switches off, and on again from the daemon loop (#954)
    ('pegaprox/core/manager.py', 'PegaProxManager.suspend_negative_ha_rules', ['_api_put']),
    ('pegaprox/core/manager.py', 'PegaProxManager.restore_suspended_ha_rules', ['_api_put']),
    ('pegaprox/core/manager.py', 'PegaProxManager.get_efficient_snapshots', ['_node_ssh_exec']),
    ('pegaprox/core/xcpng.py', 'XcpngManager.run_balance_check', ['_do_balance_migrate']),
    # MK Dec 2026 - phase 3b: the live move the Incus balancer makes from the check of a round
    ('pegaprox/core/incus_balancer.py', 'IncusBalancerMixin._bal_move', ['migrate_vm_manual']),
    ('pegaprox/api/storage.py', 'run_auto_storage_balance', ['post']),
    ('pegaprox/background/scheduler.py', 'run_scheduled_tasks', ['execute_scheduled_task']),
    ('pegaprox/background/restore_tests.py', '_run_slot', ['run_verification']),
    # a test guest a run left behind, removed from the schedule loop
    ('pegaprox/core/backup_verify.py', 'sweep', ['remove_test_guest']),
    ('pegaprox/api/schedules.py', 'check_schedules', ['execute_scheduled_action']),
    ('pegaprox/api/settings.py', 'run_rolling_update.run_node',
     ['enter_maintenance_mode', 'start_node_update']),
    ('pegaprox/api/snapshots.py', '_execute_policy', ['create_snapshot']),
    ('pegaprox/api/snapshots.py', '_prune', ['delete_snapshot', '_api_delete']),
    # each guest of a failover in a step of its own since the fence of the copy left at the
    # source (#806)
    ('pegaprox/background/site_recovery.py', '_emergency_one', ['_start_replicated_vm']),
    ('pegaprox/background/site_recovery.py', '_planned_one', ['_migrate_vm_cross_cluster']),
    ('pegaprox/background/site_recovery.py', '_failback_one', ['_migrate_vm_cross_cluster']),
    ('pegaprox/background/sr_fence.py', 'Site.write', ['_api_put', '_api_post', '_api_delete']),
    ('pegaprox/background/cross_cluster_replication.py', '_xcrepl_loop', ['Thread']),
    ('pegaprox/background/cross_cluster_lb.py', 'run_cross_cluster_balance_check',
     ['create_api_token', 'remote_migrate_vm']),
    ('pegaprox/api/multi_sdn.py', '_msdn_scan_once', ['_reconcile_on_cluster']),
    # aio=native written into a guest config by the OCFS2 aio fix
    ('pegaprox/background/ocfs2_aio.py', '_write', ['_api_put']),
]


def _has(node, names):
    return any(isinstance(n, ast.Call) and _callee(n) in names for n in ast.walk(node))


def _is_sleep(node):
    return any(isinstance(n, ast.Call) and _callee(n) == 'sleep' for n in ast.walk(node))


def _parents(func):
    parents, todo = {}, [func]
    while todo:
        node = todo.pop()
        for ch in ast.iter_child_nodes(node):
            parents[ch] = node
            if not isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                todo.append(ch)
    return parents


def _nested(node, parents, func):
    """Whether `node` sits in a function defined inside `func`."""
    while node is not func:
        node = parents[node]
        if node is not func and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return True
    return False


def _in_reading(node, parents, func):
    while node is not func:
        node = parents[node]
        if isinstance(node, ast.With) and any(
                isinstance(i.context_expr, ast.Call) and _callee(i.context_expr) == 'reading'
                for i in node.items):
            return True
    return False


def _confirmed(node, parents, func, names=CONFIRM):
    """A step is confirmed when, walking out from it: an `if` around it confirms in its
    test (the step in the body of a yes, or in the else of a `not`), or an earlier
    statement of a block around it confirms, with no sleep after that one. `names` are
    the calls that count as the confirm."""
    child = node
    while child is not func:
        parent = parents[child]
        if isinstance(parent, ast.If) and _has(parent.test, names):
            negated = isinstance(parent.test, ast.UnaryOp) and isinstance(parent.test.op, ast.Not)
            if (child in parent.orelse) if negated else (child in parent.body):
                return True
        for field in ('body', 'orelse', 'finalbody', 'handlers'):
            block = getattr(parent, field, None)
            if isinstance(block, list) and child in block:
                before = block[:block.index(child)]
                for i in range(len(before) - 1, -1, -1):
                    if _has(before[i], names):
                        if not any(_is_sleep(s) for s in before[i + 1:]):
                            return True
                        break
                    if _is_sleep(before[i]):
                        return False
        child = parent
    return False


@pytest.mark.parametrize('rel,qualname,steps', CONFIRM_SITES, ids=[s[1] for s in CONFIRM_SITES])
def test_each_step_of_5_2_asks_for_the_lease_first(rel, qualname, steps):
    func = _func(rel, qualname)
    parents = _parents(func)
    for name in steps:
        calls = [c for c in _own_calls(func) if _callee(c) == name and not _in_reading(c, parents, func)]
        assert calls, f'{qualname} no longer calls {name} - update CONFIRM_SITES'
        for c in calls:
            assert _confirmed(c, parents, func), (
                f'{rel}:{qualname}: {name}() on line {c.lineno} goes out without a confirmed '
                'lease - put `if not ha.confirm_step(...): return` (or break) right before it, '
                'with no sleep in between')


def test_the_recovery_confirms_again_after_each_of_its_waits():
    """Design 5.2: after the 30 s wait for the poison pill and the 10 s for the guests."""
    func = _func('pegaprox/core/manager.py', 'PegaProxManager._ha_recovery_worker')
    for block in (n for n in ast.walk(func) if hasattr(n, 'body') and isinstance(n.body, list)):
        for i, stmt in enumerate(block.body):
            if isinstance(stmt, ast.Expr) and _is_sleep(stmt) and isinstance(stmt.value.args[0], ast.Constant) \
                    and stmt.value.args[0].value in (10, 30):
                nxt = block.body[i + 1] if i + 1 < len(block.body) else None
                assert nxt is not None and _has(nxt, CONFIRM), \
                    f'the {stmt.value.args[0].value} s wait on line {stmt.lineno} is not followed by a confirm'


def test_the_confirm_check_itself_tells_confirmed_from_not():
    """Counterproof for the walker."""
    src = '''
def f():
    if not ha.confirm_step('a'):
        return
    step_a()
    ha.confirm_step('b')
    time.sleep(5)
    step_b()
    if x and ha.confirm_step('c'):
        step_c()
    if not ha.confirm_step('d'):
        pass
    else:
        step_d()
    step_e()
    with ha.reading():
        step_f()
'''
    func = ast.parse(src).body[0]
    parents = _parents(func)
    got = {_callee(c): _confirmed(c, parents, func) for c in _own_calls(func)
           if _callee(c).startswith('step_')}
    assert got == {'step_a': True, 'step_b': False, 'step_c': True, 'step_d': True,
                   'step_e': True, 'step_f': True}
    # step_e is confirmed by 'd' above it; a sleep in between would take that away
    reading = [c for c in _own_calls(func) if _callee(c) == 'step_f'][0]
    assert _in_reading(reading, parents, func)


# --- the reads that pass unasked -----------------------------------------------------------
#
# Every SSH command counts as a change at the exit (design 5.3): the guard cannot tell a
# read from a write. A background read that must not wait for a confirm says what it is
# with `with ha.reading()`, and that is a way past the guard - so each such block is
# listed here, with the calls it is for. A new one fails until it is looked at and added.

READ_SITES = [
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_check_node_via_ssh._try_ssh_ip',
     {'_ssh_run_command_with_key_output': 1, '_ssh_run_command_output': 1,
      '_ssh_run_command_with_password_output': 1}),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_detect_fence_strategy',
     {'_ssh_run_command_with_key_output': 1, '_ssh_run_command_output': 1,
      '_ssh_run_command_with_password_output': 1}),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_check_agents.one', {'_ha_agent_ssh': 1}),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_redeploy_fence_agents.look', {'_ha_agent_ssh': 1}),
    ('pegaprox/core/manager.py', 'PegaProxManager.get_efficient_snapshots', {'_node_ssh_exec': 2}),
    ('pegaprox/core/manager.py', 'PegaProxManager.get_node_sensors', {'_ssh_read_output': 2}),
    # the `echo OK` that finds a working address before the guests are stopped
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_ssh_stop_vms_on_node',
     {'_ssh_run_command_output': 1, '_ssh_run_command_with_key_output': 1,
      '_ssh_run_command_with_password_output': 1}),
    # cat of a failed node's guest configs in /etc/pve on another node, before its
    # recovery decides which of them can move
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_read_guest_configs', {'_ssh_node_output': 1}),
    ('pegaprox/core/bmc.py', 'read_node_bmc_inband',
     {'_ssh_run_command_with_key_output': 1, '_ssh_run_command_output': 1,
      '_ssh_run_command_with_password_output': 1}),
    ('pegaprox/utils/vnc_grab.py', 'screendump_to_png', {'_pve_node_exec': 1}),
    # the login check of a cluster just added: a login and `sudo -n true` per node (#1136)
    ('pegaprox/core/node_creds.py', 'check_in_background.run', {'run_check': 1}),
    # the progress of an ESXi import: stat, lvs and the dd log of the target volume, from
    # a plain thread of the import job
    ('pegaprox/core/v2p.py', '_monitor_disk_write.probe', {'_pve_node_exec': 1}),
    # verify=full of an ESXi import: stat and block md5s of the source file on ESXi
    ('pegaprox/core/v2p.py', '_full_check_disk._esxi_side', {'_ssh_exec': 1}),
    # the background status of the QNetd hosts (version, status, ca of the helper over SSH
    # for an ssh host): plain threads of the alert loop, refused unasked in an automatic group
    ('pegaprox/core/qnetd.py', 'kick_refresh.work', {'run_per_node': 1}),
    # the probe of the nodes of one OCFS2 domain by the status loop: a fixed script that
    # writes nothing, one SSH call per node (core/ocfs2_probe.py)
    ('pegaprox/background/ocfs2_health.py', '_look', {'probe_nodes': 1}),
    # the support bundle of a domain: the logins and one read-only script per node
    ('pegaprox/core/ocfs2_bundle.py', 'collect', {'open_shells': 1, 'per_node': 1}),
    # the disk timeouts inside a guest, read through its agent by a fixed script that writes nothing
    ('pegaprox/core/ocfs2_guest_timeouts.py', '_start_exec', {'_api_post': 1}),
    # the EVPN checks of a node: ping, a TCP connect closed at once, one datagram and vtysh
    # show commands, from a request and from the watch of the verified spans (#1154)
    ('pegaprox/api/multi_sdn_checks.py', '_node_read', {'_pve_node_exec': 1}),
    # MK Dec 2026 - phase 3a, an Incus member over SSH: its journal (journalctl), what an upgrade
    # would install (apt-get -s), its boot id and uptime (cat) for the reboot proof, and the
    # GET of its state through Incus that says Incus serves it again
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin.get_node_syslog', {'_ssh_exec': 1}),
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin.get_node_apt_updates', {'_ssh_exec': 1}),
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_boot_look', {'_ssh_exec': 1}),
    ('pegaprox/core/incus_ssh.py', 'IncusSshMixin._ssh_member_serves', {'get': 1}),
    # phase 4b: the hardening checks and the package scan of an Incus member, one script of
    # constants each that reads (sshd -T, sysctl, stat, apt-get -s, debsecan) and writes nothing
    ('pegaprox/core/incus_hardening.py', 'IncusHardeningMixin._hd_ssh', {'_ssh_exec': 1}),
    # phase 4c: resolv.conf, /etc/hosts and timedatectl show of an Incus member, one script of
    # constants as the login that writes nothing (also the read back of a lost write, and the
    # keys of a cloud-init config only root reads, as root)
    ('pegaprox/core/incus_member_system.py', 'IncusMemberSystemMixin._sys_read', {'_ssh_exec': 1}),
]


def _reading_blocks():
    found = set()
    for rel in _files():
        for q, f in _functions(_tree(rel)):
            parents = _parents(f)
            for n in parents:
                if isinstance(n, ast.With) and not _nested(n, parents, f) and any(
                        isinstance(i.context_expr, ast.Call) and _callee(i.context_expr) == 'reading'
                        for i in n.items):
                    found.add((rel, q))
    return found


def test_every_read_that_passes_the_guard_is_listed():
    found = _reading_blocks()
    listed = {(rel, q) for rel, q, _calls in READ_SITES}
    new = sorted(found - listed - {('pegaprox/core/ha.py', 'reading')})
    assert not new, (f'`with ha.reading()` in {new}: the calls inside it go out unasked in an '
                     'automatic group. Keep it to reads only and list it in READ_SITES')
    assert not listed - found, f'listed reads that are gone - take them out: {sorted(listed - found)}'


@pytest.mark.parametrize('rel,qualname,calls', READ_SITES, ids=[s[1] for s in READ_SITES])
def test_a_read_that_passes_the_guard_unasked_says_so(rel, qualname, calls):
    func = _func(rel, qualname)
    parents = _parents(func)
    for name, n in calls.items():
        inside = [c for c in _own_calls(func) if _callee(c) == name and _in_reading(c, parents, func)]
        assert len(inside) == n, (f'{rel}:{qualname}: {len(inside)} of the {n} {name}() reads listed sit '
                                  'in `with ha.reading()` - without it an automatic leader refuses them '
                                  'for want of a confirmed step')


# design 5.4: a change inside /etc/pve or corosync wants the lease time of a step left at
# the exit, whatever confirmed before it in the same thread (a same-goal step needs none)
NEED_SITES = [
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_move_vm_config'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_try_force_quorum'),
    ('pegaprox/core/manager.py', 'PegaProxManager._ha_check_restore_quorum'),
]
_SSH_STEPS = {'_ssh_run_command', '_ssh_run_command_with_key', '_ssh_run_command_with_password'}


@pytest.mark.parametrize('rel,qualname', NEED_SITES, ids=[s[1] for s in NEED_SITES])
def test_the_ssh_steps_inside_etc_pve_and_corosync_say_their_need(rel, qualname):
    calls = [c for c in _own_calls(_func(rel, qualname)) if _callee(c) in _SSH_STEPS]
    assert calls, f'{qualname} sends no SSH step any more - update NEED_SITES'
    for c in calls:
        need = [k for k in c.keywords if k.arg == 'need']
        assert need and ast.unparse(need[0].value) == 'ha.NEED_STEP', \
            f'{rel}:{qualname} line {c.lineno}: pass need=ha.NEED_STEP to {_callee(c)}()'
