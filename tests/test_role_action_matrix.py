"""What each kind of account can do, end to end: one row per action, one column per role.

The permission tests next to this one ask one permission at a time, mostly of rbac directly.
Two gaps went through that way: a reboot asked for vm.restart, which no pool grant could carry
(test_pool_grant_restart.py), and the inventory asked for vm.view, which no pool grant could
carry either (#793). Each permission was right on its own; what a pool user could actually do
was not. This module drives the real routes through the real app for every role and action in
EXPECTED below, with the cluster manager faked:

  allowed  2xx, and the manager call behind the route was made
  denied   401 or 403, and it was not
  a list   allowed, and the answer holds exactly the guests (nodes, rows, accounts) named

The estate: cluster_1 belongs to tenant_owner and has two nodes. VM 100 (pve1) and CT 102
(pve2) are in pool_1; VM 101 (pve1) has an ACL row for the accounts in ACL_ROW; VM 103 (pve2)
is nobody's in particular. tenant_other owns cluster_2 only. The pool grants go through the
real grant endpoint with the presets of the Pool Permissions dialog, read from
web/src/settings_modal.js, so a preset the endpoint would refuse fails here first. The tenant
roles are made from the shipped templates through the real template endpoint.

A cell where the code does not do what the model says is in KNOWN_GAPS with the reason. The
matrix holds what the code does there today; a strict xfail per cell in
test_role_action_gaps_and_reach.py holds the model, so closing a gap turns that test red until
its entry goes. MK Dec 2026
"""
import ast
import re
import sys
import time

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.api.users import POOL_PERMISSIONS


CLUSTER = 'cluster_1'
OWNER, OTHER = 'tenant_owner', 'tenant_other'
POOL = 'pool_1'

GUESTS = [
    {'vmid': 100, 'name': 'pooled-vm', 'type': 'qemu', 'node': 'pve1', 'status': 'running'},
    {'vmid': 101, 'name': 'acl-vm', 'type': 'qemu', 'node': 'pve1', 'status': 'running'},
    {'vmid': 102, 'name': 'pooled-ct', 'type': 'lxc', 'node': 'pve2', 'status': 'running'},
    {'vmid': 103, 'name': 'loose-vm', 'type': 'qemu', 'node': 'pve2', 'status': 'stopped'},
]
GUEST = {g['vmid']: g for g in GUESTS}
POOLED = {100: 'qemu', 102: 'lxc'}
# failed over by a site recovery plan: the copies here are held (#806)
SR_HELD = (102, 103)

TASKS = [{'upid': f'UPID:{g["node"]}:task{g["vmid"]}', 'vmid': g['vmid'], 'type': 'qmstart'}
         for g in GUESTS] + [{'upid': 'UPID:pve1:aptupdate', 'type': 'aptupdate'}]
STORAGE_ROWS = [
    {'volid': 'local:100/vm-100-disk-0.qcow2', 'vmid': 100, 'content': 'images', 'size': 1},
    {'volid': 'local:101/vm-101-disk-0.qcow2', 'vmid': 101, 'content': 'images', 'size': 1},
    {'volid': 'local:backup/vzdump-qemu-103-2026_12_01-00_00_00.vma.zst', 'vmid': 103,
     'content': 'backup', 'size': 1},
    {'volid': 'local:iso/debian.iso', 'content': 'iso', 'size': 1},
]


def _pool_presets():
    """The quick-select presets of the Pool Permissions dialog, as the dialog sends them."""
    src = open('web/src/settings_modal.js', encoding='utf-8').read()
    found = re.findall(r"permissions: (\[[^\]]*\])\s*\}\)\}\s*className=\"[^\"]*\"\s*>\s*"
                       r"([A-Za-z][A-Za-z ]*?)\s*</button>", src)
    presets = {label: ast.literal_eval(perms) for perms, label in found if label != 'Clear'}
    assert set(presets) == {'Operator', 'Power User', 'Admin'}, \
        f'the preset buttons of the pool dialog changed shape: {sorted(presets)}'
    return presets


PRESETS = _pool_presets()

# role: the account record (the preset of a pool role is in POOL_GRANTS)
ROLES = {
    'admin':       dict(role='admin'),
    # a tenant admin: the shipped tenant_admin template as a role of tenant_owner, plus admin.users
    'tadmin':      dict(role='tenant_admin', tenant_id=OWNER, permissions=['admin.users']),
    # a global admin a directory mapping lowers to that same role where they live
    'ladmin':      dict(role='admin', tenant_id=OWNER, tenant_permissions={
                       OWNER: {'role': 'tenant_admin', 'extra': ['admin.users'], 'denied': []}}),
    'operator':    dict(role='user', tenant_id=OWNER),
    'viewer':      dict(role='viewer', tenant_id=OWNER),
    'pool_op':     dict(role='user', tenant_id=OTHER),
    'pool_power':  dict(role='user', tenant_id=OTHER),
    'pool_admin':  dict(role='user', tenant_id=OTHER),
    # the Power User preset on an account whose own role is viewer
    'pool_viewer': dict(role='viewer', tenant_id=OTHER),
    'acl':         dict(role='user', tenant_id=OWNER),
    # the same ACL row on a viewer
    'acl_viewer':  dict(role='viewer', tenant_id=OWNER),
    'portal':      dict(role='user', tenant_id=OWNER, portal_only=True),
    'other':       dict(role='user', tenant_id=OTHER),
    'denied':      dict(role='user', tenant_id=OWNER, denied=['vm.stop', 'vm.snapshot', 'vm.console']),
    # the same denials, and the ACL row
    'acl_denied':  dict(role='user', tenant_id=OWNER, denied=['vm.stop', 'vm.snapshot', 'vm.console']),
    # the shipped backup_operator template as a role of tenant_owner
    'backup_op':   dict(role='backup_operator', tenant_id=OWNER),
}
# the templates the estate makes tenant_owner roles of
TEMPLATES = ('tenant_admin', 'backup_operator')
POOL_GRANTS = {'pool_op': 'Operator', 'pool_power': 'Power User', 'pool_admin': 'Admin',
               'pool_viewer': 'Power User'}
ACL_ROW = ['acl', 'acl_viewer', 'portal', 'acl_denied']
# the guest a role acts on in the VM rows: its own where it has one
TARGET = {r: (101 if r in ACL_ROW else 100) for r in ROLES}

Y, N = 'Y', 'N'
ALL, POOL_, ACL, TENANT = 'all', 'pool', 'acl', 'tenant'

# what the list answers hold, by the symbol the table uses
LISTED = {
    'vms_list':        {ALL: {100, 101, 102, 103}, POOL_: {100, 102}, ACL: {101}},
    'resources':       {ALL: {100, 101, 102, 103}, POOL_: {100, 102}, ACL: {101}},
    'nodes_list':      {ALL: {'pve1', 'pve2'}, ACL: {'pve1'}},
    'storage_content': {ALL: {100, 101, 103, None}, POOL_: {100, None}, ACL: {101, None}},
    'tasks':           {ALL: {100, 101, 102, 103, None}, POOL_: {100, 102}, ACL: {101}},
    'users_list':      {ALL: set(ROLES),
                        TENANT: {r for r, kw in ROLES.items() if kw.get('tenant_id') == OWNER}},
    # the guests of the cluster a site recovery plan holds (SR_HELD), as far as the caller sees them
    'sr_roles':        {ALL: {102, 103}, POOL_: {102}, ACL: set()},
}

COLUMNS = ('admin', 'tadmin', 'ladmin', 'operator', 'viewer', 'pool_op', 'pool_power',
           'pool_admin', 'pool_viewer', 'acl', 'acl_viewer', 'portal', 'other', 'denied',
           'acl_denied', 'backup_op')

# The model: permissions.py (roles), rbac.py (tenant scope; ACL rows and pool grants are
# additive object grants; an addition never un-forbids a denial), POOL_PERMISSIONS,
# portal_only (utils/auth.PORTAL_ONLY_ENDPOINTS: nothing of this API), and the confinement
# rules of api/helpers (a confined caller reads and places guests only on nodes its guests
# run on, and never runs a whole-cluster route).
EXPECTED = {
    #                    admin tadm ladm oper view p_op  p_pow  p_adm  p_view acl  acl_v portal other denied acl_d bk_op
    'vms_list':          (ALL, ALL, ALL, ALL, ALL, POOL_, POOL_, POOL_, POOL_, ACL, ACL, N, N, ALL, ACL, ALL),
    'resources':         (ALL, ALL, ALL, ALL, ALL, POOL_, POOL_, POOL_, POOL_, ACL, ACL, N, N, ALL, ACL, ALL),
    'vm_status':         (Y,   Y,   Y,   Y,   Y,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, Y),
    'config_read':       (Y,   Y,   Y,   Y,   Y,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, Y),
    'snapshot_list':     (Y,   Y,   Y,   Y,   Y,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, Y),
    'nodes_list':        (ALL, ALL, ALL, ALL, ALL, ALL,  ALL,  ALL,  ALL,   ACL, ACL,  N, N, ALL, ACL, N),
    # pve2 runs a pooled guest and none of the ACL row's
    'node_status':       (Y,   Y,   Y,   Y,   Y,   Y,    Y,    Y,    Y,     N,   N,    N, N, Y,   N, N),
    'node_syslog':       (Y,   Y,   Y,   Y,   Y,   N,    N,    N,    N,     N,   N,    N, N, Y,   N, N),
    'storage_content':   (ALL, ALL, ALL, ALL, ALL, POOL_, POOL_, POOL_, POOL_, ACL, ACL, N, N, ALL, ACL, ALL),
    'tasks':             (ALL, ALL, ALL, ALL, ALL, POOL_, POOL_, POOL_, POOL_, ACL, ACL, N, N, ALL, ACL, N),
    'start':             (Y,   Y,   Y,   Y,   N,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'stop':              (Y,   Y,   Y,   Y,   N,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, N,   N, N),
    'shutdown':          (Y,   Y,   Y,   Y,   N,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, N,   N, N),
    'reboot':            (Y,   Y,   Y,   Y,   N,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'reset':             (Y,   Y,   Y,   Y,   N,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'suspend':           (Y,   Y,   Y,   Y,   N,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, N,   N, N),
    'resume':            (Y,   Y,   Y,   Y,   N,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'console':           (Y,   Y,   Y,   Y,   Y,   Y,    Y,    Y,    Y,     Y,   Y,    N, N, N,   N, N),
    'snapshot_create':   (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, N,   N, N),
    'snapshot_rollback': (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, N,   N, N),
    'snapshot_delete':   (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, N,   N, N),
    'backup_now':        (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, Y),
    # to pve2: the ACL row's guest runs on pve1, so its holders may not place one there (#1081)
    'migrate':           (Y,   Y,   Y,   Y,   N,   N,    N,    Y,    N,     N,   N,    N, N, Y,   N, N),
    'clone':             (Y,   Y,   Y,   Y,   N,   N,    N,    Y,    N,     Y,   Y,    N, N, Y,   Y, N),
    'config_write':      (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    # the migrate dialog's read; where the guest may go is the move's own question
    'migrate_check':     (Y,   Y,   Y,   Y,   N,   N,    N,    Y,    N,     Y,   Y,    N, N, Y,   Y, N),
    # backup.restore / backup.delete of the role and vm.backup of the guest, or a grant
    # carrying vm.backup on the guest alone
    'backup_restore':    (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, Y),
    'backup_delete':     (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, Y),
    # the hardware of the guest is its config
    'disk_resize':       (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'disk_add':          (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'disk_move':         (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'disk_remove':       (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'cdrom':             (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'nic_add':           (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'nic_update':        (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'nic_link':          (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'nic_remove':        (Y,   Y,   Y,   Y,   N,   N,    Y,    Y,    Y,     Y,   Y,    N, N, Y,   Y, N),
    'settings_read':     (Y,   N,   N,   N,   N,   N,    N,    N,    N,     N,   N,    N, N, N,   N, N),
    'settings_write':    (Y,   N,   N,   N,   N,   N,    N,    N,    N,     N,   N,    N, N, N,   N, N),
    'users_list':        (ALL, TENANT, TENANT, N, N, N,  N,    N,    N,     N,   N,    N, N, N,   N, N),
    # a viewer carries PBS, ESXi and XCP-ng view permissions the tenant_admin template does not
    # have, and nobody but a global admin hands out more than they hold
    'user_create':       (Y,   N,   N,   N,   N,   N,    N,    N,    N,     N,   N,    N, N, N,   N, N),
    # a new guest is a whole-cluster call (require_unconfined) and needs vm.create
    'create_vm':         (Y,   Y,   Y,   N,   N,   N,    N,    N,    N,     N,   N,    N, N, N,   N, N),
    'create_ct':         (Y,   Y,   Y,   N,   N,   N,    N,    N,    N,     N,   N,    N, N, N,   N, N),
    'vm_delete':         (Y,   Y,   Y,   N,   N,   N,    N,    Y,    N,     N,   N,    N, N, N,   N, N),
    # which guests a failover left behind or runs in their place (#806): what vm.view shows
    'sr_roles':          (ALL, ALL, ALL, ALL, ALL, POOL_, POOL_, POOL_, POOL_, ACL, ACL, N, N, ALL, ACL, ALL),
}

# (action, role): (what the code answers today, why that is not the model). Empty since the
# listing of /resources, the denials and the role gates in front of the per-VM routes were
# settled (Dec 2026); a gap found next goes here with its reason.
KNOWN_GAPS = {}


# --- the fake cluster ------------------------------------------------------------------

class _Reply:
    def __init__(self, status, data=None):
        self.status_code, self._data, self.text = status, data, ''

    def json(self):
        return {'data': self._data}


class _PveSession:
    """The raw API session a few routes open themselves (node list, storage, vzdump)."""

    def __init__(self):
        self.calls = []

    def get(self, url, **kw):
        self.calls.append(('GET', url))
        if url.endswith('/api2/json/nodes'):
            return _Reply(200, [{'node': 'pve1', 'status': 'online'},
                                {'node': 'pve2', 'status': 'online'}])
        if url.endswith('/storage/local/content'):
            return _Reply(200, [dict(r) for r in STORAGE_ROWS])
        return _Reply(404)

    def post(self, url, **kw):
        self.calls.append(('POST', url))
        if url.endswith('/vzdump'):
            return _Reply(200, 'UPID:pve1:vzdump')
        # a restore is a create on the node from the backup
        if url.endswith(('/qemu', '/lxc')):
            return _Reply(200, 'UPID:pve1:qmrestore')
        return _Reply(404)

    def delete(self, url, **kw):
        self.calls.append(('DELETE', url))
        if '/storage/local/content/' in url:
            return _Reply(200)
        return _Reply(404)

    def hit(self, method, tail):
        return any(m == method and u.endswith(tail) for m, u in self.calls)


def _manager(api):
    ok = {'success': True, 'task': 'UPID:pve1:task', 'data': 'UPID:pve1:task'}
    m = api.make_fake_manager(
        CLUSTER,
        get_vm_resources=[dict(g) for g in GUESTS],
        get_tasks=[dict(t) for t in TASKS],
        vm_action=ok,
        get_vnc_ticket={'success': True, 'ticket': 'PVEVNC:x', 'port': '5900'},
        get_vm_rrd={'success': True, 'data': []},
        get_snapshots=[],
        create_snapshot=ok, delete_snapshot=ok, rollback_snapshot=ok,
        migrate_vm_manual={'success': True, 'upid': 'UPID:pve1:migrate'},
        get_next_vmid={'success': True, 'vmid': 200},
        clone_vm=ok,
        get_vm_config={'success': True, 'config': {'raw': {}, 'general': {}}},
        update_vm_config={'success': True, 'message': 'updated'},
        delete_vm=ok,
        create_vm={'success': True, 'vmid': 300, 'data': 'UPID:pve1:create'},
        create_container={'success': True, 'vmid': 301, 'data': 'UPID:pve1:create'},
        get_node_summary={'node': 'pve2', 'status': 'online'},
        get_node_syslog=[{'n': 1, 't': 'a line'}],
        **{name: dict(ok, message='done') for name in (
            'resize_vm_disk', 'add_disk', 'remove_disk', 'move_disk', 'set_cdrom', 'add_network',
            'update_network', 'remove_network', 'toggle_network_link')},
        # the migrate dialog's read: a guest without snapshots
        _api_get=_Reply(200, []),
    )
    m.is_connected = True
    m.host, m.api_port = 'pve.test', 8006
    m.config.name = CLUSTER
    m._vm_resources_cache = None
    m.session = _PveSession()
    m._create_session.return_value = m.session
    return api.set_manager(CLUSTER, m)


# --- the actions -----------------------------------------------------------------------

def _vm_path(vmid, tail=''):
    g = GUEST[vmid]
    return f"/api/clusters/{CLUSTER}/vms/{g['node']}/{g['type']}/{vmid}{tail}"


def _ids(key):
    return lambda body: {row.get(key) for row in body}


def _backup_of(vmid):
    return f"local:backup/vzdump-{GUEST[vmid]['type']}-{vmid}-2026_12_01-00_00_00.vma.zst"


VM_BODY = {'vmid': 300, 'name': 'newvm', 'cores': 1, 'sockets': 1, 'memory': 512}
CT_BODY = {'vmid': 301, 'hostname': 'newct', 'template': 'local:vztmpl/x.tar.zst', 'cores': 1,
           'memory': 512, 'password': 'pw-for-a-test', 'storage': 'local', 'disk_size': '4'}
NEW_USER = {'username': 'newbie', 'password': 'C0rrect!horse9', 'role': 'viewer', 'tenant_id': OWNER}

# name: (method, path for a vmid, body, made the call, what a list answer holds).
# Ordered: the reads come before anything that changes the estate.
ACTIONS = {
    'vms_list': ('get', lambda v: f'/api/clusters/{CLUSTER}/vms', None,
                 lambda m, db, r: m.get_vm_resources.called, lambda b: {r['vmid'] for r in b['vms']}),
    'resources': ('get', lambda v: f'/api/clusters/{CLUSTER}/resources', None,
                  lambda m, db, r: m.get_vm_resources.called, _ids('vmid')),
    'vm_status': ('get', lambda v: _vm_path(v, '/rrd/hour'), None,
                  lambda m, db, r: m.get_vm_rrd.called, None),
    'config_read': ('get', lambda v: _vm_path(v, '/config'), None,
                    lambda m, db, r: m.get_vm_config.called, None),
    'snapshot_list': ('get', lambda v: _vm_path(v, '/snapshots'), None,
                      lambda m, db, r: m.get_snapshots.called, None),
    'nodes_list': ('get', lambda v: f'/api/clusters/{CLUSTER}/nodes', None,
                   lambda m, db, r: m.session.hit('GET', '/api2/json/nodes'), _ids('node')),
    'node_status': ('get', lambda v: f'/api/clusters/{CLUSTER}/nodes/pve2/summary', None,
                    lambda m, db, r: m.get_node_summary.called, None),
    'node_syslog': ('get', lambda v: f'/api/clusters/{CLUSTER}/nodes/pve1/syslog', None,
                    lambda m, db, r: m.get_node_syslog.called, None),
    'storage_content': ('get', lambda v: f'/api/clusters/{CLUSTER}/datastores/local/content?node=pve1',
                        None, lambda m, db, r: m.session.hit('GET', '/storage/local/content'),
                        _ids('vmid')),
    'tasks': ('get', lambda v: f'/api/clusters/{CLUSTER}/tasks', None,
              lambda m, db, r: m.get_tasks.called, _ids('vmid')),
    # no manager behind these two: the answer itself is what they hand out
    'settings_read': ('get', lambda v: '/api/settings/server', None,
                      lambda m, db, r: 'password_min_length' in (r.get_json(silent=True) or {}),
                      None),
    'users_list': ('get', lambda v: '/api/users', None,
                   lambda m, db, r: isinstance(r.get_json(silent=True), list), _ids('username')),
    'sr_roles': ('get', lambda v: f'/api/site-recovery/roles/{CLUSTER}', None,
                 lambda m, db, r: isinstance(r.get_json(silent=True), dict) and 'error' not in r.get_json(),
                 lambda b: {int(k) for k in b}),
    **{action: ('post', (lambda a: lambda v: _vm_path(v, f'/{a}'))(action), None,
                lambda m, db, r: m.vm_action.called, None)
       for action in ('start', 'stop', 'shutdown', 'reboot', 'reset', 'suspend', 'resume')},
    'console': ('get', lambda v: _vm_path(v, '/vnc'), None,
                lambda m, db, r: m.get_vnc_ticket.called, None),
    'snapshot_create': ('post', lambda v: _vm_path(v, '/snapshots'), {'snapname': 'before'},
                        lambda m, db, r: m.create_snapshot.called, None),
    'snapshot_rollback': ('post', lambda v: _vm_path(v, '/snapshots/before/rollback'), None,
                          lambda m, db, r: m.rollback_snapshot.called, None),
    'snapshot_delete': ('delete', lambda v: _vm_path(v, '/snapshots/before'), None,
                        lambda m, db, r: m.delete_snapshot.called, None),
    'backup_now': ('post', lambda v: _vm_path(v, '/backups/create'), {'storage': 'local'},
                   lambda m, db, r: m.session.hit('POST', '/vzdump'), None),
    'migrate': ('post', lambda v: _vm_path(v, '/migrate'), {'target': 'pve2'},
                lambda m, db, r: m.migrate_vm_manual.called, None),
    'clone': ('post', lambda v: _vm_path(v, '/clone'), {'name': 'copy'},
              lambda m, db, r: m.clone_vm.called, None),
    'config_write': ('put', lambda v: _vm_path(v, '/config'), {'description': 'set here'},
                     lambda m, db, r: m.update_vm_config.called, None),
    'migrate_check': ('get', lambda v: _vm_path(v, '/migrate-check'), None,
                      lambda m, db, r: m._api_get.called, None),
    # over the guest itself, from a backup of it
    'backup_restore': ('post', lambda v: _vm_path(v, '/backups/restore'),
                       lambda v: {'volid': _backup_of(v), 'storage': 'local'},
                       lambda m, db, r: m.session.hit('POST', '/qemu') or m.session.hit('POST', '/lxc'),
                       None),
    'backup_delete': ('delete', lambda v: _vm_path(v, f'/backups/{_backup_of(v)}'), None,
                      lambda m, db, r: any(k == 'DELETE' for k, _ in m.session.calls), None),
    'disk_resize': ('put', lambda v: _vm_path(v, '/resize'), {'disk': 'scsi0', 'size': '+1G'},
                    lambda m, db, r: m.resize_vm_disk.called, None),
    'disk_add': ('post', lambda v: _vm_path(v, '/disks'), {'storage': 'local', 'size': '8'},
                 lambda m, db, r: m.add_disk.called, None),
    'disk_move': ('post', lambda v: _vm_path(v, '/disks/scsi0/move'), {'storage': 'local', 'delete': False},
                  lambda m, db, r: m.move_disk.called, None),
    'disk_remove': ('delete', lambda v: _vm_path(v, '/disks/scsi1'), None,
                    lambda m, db, r: m.remove_disk.called, None),
    'cdrom': ('put', lambda v: _vm_path(v, '/cdrom'), {'iso': None},
              lambda m, db, r: m.set_cdrom.called, None),
    'nic_add': ('post', lambda v: _vm_path(v, '/networks'), {'bridge': 'vmbr0'},
                lambda m, db, r: m.add_network.called, None),
    'nic_update': ('put', lambda v: _vm_path(v, '/networks/net0'), {'bridge': 'vmbr0'},
                   lambda m, db, r: m.update_network.called, None),
    'nic_link': ('put', lambda v: _vm_path(v, '/networks/net0/link'), {'link_down': True},
                 lambda m, db, r: m.toggle_network_link.called, None),
    'nic_remove': ('delete', lambda v: _vm_path(v, '/networks/net1'), None,
                   lambda m, db, r: m.remove_network.called, None),
    'settings_write': ('post', lambda v: '/api/settings/server', {'password_min_length': 11},
                       lambda m, db, r: _min_length() == 11, None),
    'user_create': ('post', lambda v: '/api/users', NEW_USER,
                    lambda m, db, r: db.get_user('newbie') is not None, None),
    'create_vm': ('post', lambda v: f'/api/clusters/{CLUSTER}/nodes/pve1/qemu', VM_BODY,
                  lambda m, db, r: m.create_vm.called, None),
    'create_ct': ('post', lambda v: f'/api/clusters/{CLUSTER}/nodes/pve1/lxc', CT_BODY,
                  lambda m, db, r: m.create_container.called, None),
    'vm_delete': ('delete', lambda v: _vm_path(v), {'purge': False},
                  lambda m, db, r: m.delete_vm.called, None),
}
# a row of the table is an action, and an action is a row of the table
assert set(ACTIONS) == set(EXPECTED), set(ACTIONS) ^ set(EXPECTED)
VM_ACTIONS = [a for a in ACTIONS if a in (
    'vm_status', 'config_read', 'snapshot_list', 'start', 'stop', 'shutdown', 'reboot', 'reset',
    'suspend', 'resume', 'console', 'snapshot_create', 'snapshot_rollback', 'snapshot_delete',
    'backup_now', 'migrate', 'clone', 'config_write', 'migrate_check', 'backup_restore',
    'backup_delete', 'disk_resize', 'disk_add', 'disk_move', 'disk_remove', 'cdrom', 'nic_add',
    'nic_update', 'nic_link', 'nic_remove', 'vm_delete')]
# a container has no route for these
QEMU_ONLY = {'cdrom'}


def _min_length():
    from pegaprox.api.helpers import load_server_settings
    return load_server_settings().get('password_min_length')


def expected(action, role):
    return EXPECTED[action][COLUMNS.index(role)]


# --- the estate ------------------------------------------------------------------------

@pytest.fixture
def estate(api, seed, db, monkeypatch):
    """Every account of the table, the grants, and a client per account."""
    # a VM action starts a push that reads the cluster half a second later, on whatever
    # manager the next cell has put in place by then
    for mod in list(sys.modules.values()):
        if getattr(mod, '__name__', '').startswith('pegaprox.') and \
                callable(getattr(mod, 'push_immediate_update', None)):
            monkeypatch.setattr(mod, 'push_immediate_update', lambda *a, **k: None)

    seed.tenant(OWNER, clusters=[CLUSTER])
    seed.tenant(OTHER, clusters=['cluster_2'])
    accounts = {'admin': seed.user('admin', **ROLES['admin'])}
    root = api.as_user(accounts['admin'])
    _manager(api)
    for template in TEMPLATES:
        r = root.post(f'/api/roles/templates/{template}/apply', json={'tenant_id': OWNER})
        assert r.status_code == 200, (template, r.get_data(as_text=True))
    for name, kw in ROLES.items():
        if name != 'admin':
            accounts[name] = seed.user(name, **kw)
    seed.vm_acl(CLUSTER, 101, ACL_ROW)
    # a plan that failed the pooled CT and the loose VM over to cluster_2 (#806): their copies
    # here are held, which only the roles read and a start of them see
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, status) "
               "VALUES ('srp', 'g', 'DR', ?, 'cluster_2', 'completed')", (CLUSTER,))
    for vmid in SR_HELD:
        db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_type, failed_over, failed_over_at, "
                   "failed_over_vmid, fence_state) VALUES (?, 'srp', ?, ?, 'emergency', '2026-12-01T10:00:00', ?, "
                   "'fenced')", (f'srv{vmid}', vmid, GUEST[vmid]['type'], vmid))
    for name, preset in POOL_GRANTS.items():
        r = root.post(f'/api/clusters/{CLUSTER}/pools/{POOL}/permissions',
                      json={'subject_type': 'user', 'subject_id': name,
                            'permissions': PRESETS[preset]})
        assert r.status_code == 200, (name, r.get_data(as_text=True))
    # which guest is in which pool is read off the cluster and kept; this is that copy
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CLUSTER] = {
            'data': {f'{vmid}:{kind}': POOL for vmid, kind in POOLED.items()},
            'timestamp': time.time(), 'refreshing': False}
    clients = {name: api.as_user(user) for name, user in accounts.items()}
    return clients


def _symbol(action, body):
    seen = ACTIONS[action][4](body)
    for name, members in LISTED[action].items():
        if seen == members:
            return name
    return f'listed {sorted(seen, key=str)}'


def run_cell(api, db, clients, action, role, vmid=None):
    """(what the cell came to, the answer it read it from)"""
    method, path, body, made_call, listed = ACTIONS[action]
    m = _manager(api)
    target = vmid or TARGET[role]
    if callable(body):
        body = body(target)
    kw = {'json': body} if body is not None else {}
    r = getattr(clients[role], method)(path(target), **kw)
    text = f'{r.status_code} {r.get_data(as_text=True)[:160]}'
    called = made_call(m, db, r)
    if r.status_code in (401, 403):
        return (N if not called else 'refused after the call'), text
    if 200 <= r.status_code < 300 and called:
        return (Y if listed is None else _symbol(action, r.get_json())), text
    return f'answered {r.status_code}' + ('' if called else ' without the call'), text


# --- the matrix ------------------------------------------------------------------------

@pytest.mark.parametrize('role', COLUMNS)
def test_what_each_role_can_do(api, db, estate, role):
    wrong = []
    for action in ACTIONS:
        got, text = run_cell(api, db, estate, action, role)
        gap = KNOWN_GAPS.get((action, role))
        want = gap[0] if gap else expected(action, role)
        if got != want:
            note = ' (a known gap that changed: see KNOWN_GAPS)' if gap else ''
            wrong.append(f'{action}: expected {want}, got {got}{note} - {text}')
    assert not wrong, f'{role}:\n  ' + '\n  '.join(wrong)


# --- the table itself ------------------------------------------------------------------

def test_every_preset_of_the_dialog_is_grantable():
    for label, perms in PRESETS.items():
        assert perms and set(perms) <= set(POOL_PERMISSIONS), (label, perms)


def test_the_table_is_whole():
    assert all(len(row) == len(COLUMNS) for row in EXPECTED.values())
    assert set(COLUMNS) == set(ROLES)
    for action, row in EXPECTED.items():
        listed = LISTED.get(action, {})
        for cell in row:
            assert cell in (Y, N) or cell in listed, (action, cell)
    for (action, role), (observed, _) in KNOWN_GAPS.items():
        assert observed != expected(action, role), (action, role)
