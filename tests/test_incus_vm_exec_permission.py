"""vm.exec: a root shell inside an Incus guest without its login (D3, 23.12.2026).

A permission of its own, admin only. It reaches anyone else only through a VM permission row
that lists it explicitly; never through a row that inherits the role
(ACL_INHERITED_VM_PERMISSIONS is what every such row hands out), never through the user or
viewer role, a role template or a pool grant. A custom role may carry the right, the shell is
not handed out by it (incus_console_api.may_exec, tests/test_incus_vm_exec_only_by_an_acl_row.py).
The permission list of the UI shows it with its warning.

MK Dec 2026 (#542)
"""
from pegaprox.models.permissions import (PERMISSIONS, PERMISSION_WARNINGS, ROLE_ADMIN, ROLE_PERMISSIONS, ROLE_USER,
                                         ROLE_VIEWER)
from pegaprox.utils import rbac

CID = 'inc0exec'
VMID = 4100


def test_it_is_a_permission_with_a_warning_that_only_admin_holds():
    assert 'vm.exec' in PERMISSIONS and 'root shell' in PERMISSIONS['vm.exec']
    assert 'vm.exec' in PERMISSION_WARNINGS and 'inherits the role' in PERMISSION_WARNINGS['vm.exec']
    assert 'vm.exec' in ROLE_PERMISSIONS[ROLE_ADMIN]
    assert 'vm.exec' not in ROLE_PERMISSIONS[ROLE_USER] and 'vm.exec' not in ROLE_PERMISSIONS[ROLE_VIEWER]
    for name, tpl in rbac.ROLE_TEMPLATES.items():
        assert 'vm.exec' not in tpl['permissions'], name


def test_no_inherited_row_and_no_pool_grant_carries_it():
    from pegaprox.api.users import POOL_PERMISSIONS
    assert 'vm.exec' not in rbac.ACL_INHERITED_VM_PERMISSIONS
    assert 'vm.exec' not in POOL_PERMISSIONS


def _acls_changed():
    rbac.invalidate_vm_acls_cache()


def test_who_may_open_a_shell_on_a_guest(seed):
    admin = seed.user('boss', role='admin')
    plain = seed.user('plain', role='user')
    looker = seed.user('looker', role='viewer')
    inherits = seed.user('inherits', role='viewer')
    listed = seed.user('listed', role='viewer')
    other = seed.user('other', role='viewer')
    seed.vm_acl(CID, VMID, ['inherits'])                                    # inherit_role, the default
    seed.vm_acl(CID, VMID + 1, ['listed'], inherit_role=False, permissions=['vm.console', 'vm.exec'])
    seed.vm_acl(CID, VMID + 2, ['other'], inherit_role=False, permissions=['vm.console'])
    _acls_changed()
    can = rbac.user_can_access_vm
    assert can(admin, CID, VMID, 'vm.exec', 'lxc')
    assert not can(plain, CID, VMID, 'vm.exec', 'lxc')
    assert not can(looker, CID, VMID, 'vm.exec', 'lxc')
    # the row inherits the role: console yes, the shell no
    assert can(inherits, CID, VMID, 'vm.console', 'lxc')
    assert not can(inherits, CID, VMID, 'vm.exec', 'lxc')
    # a row that lists it: on its guest only
    assert can(listed, CID, VMID + 1, 'vm.exec', 'lxc')
    assert not can(listed, CID, VMID, 'vm.exec', 'lxc')
    assert not can(other, CID, VMID + 2, 'vm.exec', 'lxc')


def test_a_token_of_an_admin_with_a_lower_role_has_no_shell(seed):
    seed.user('boss', role='admin')
    token = dict(seed.db.get_user('boss'), username='boss', effective_role='user')
    assert not rbac.user_can_access_vm(token, CID, VMID, 'vm.exec', 'lxc')
    assert not rbac.has_permission(token, 'vm.exec')


def test_a_denial_takes_it_from_a_listed_row(seed):
    u = seed.user('listed', role='viewer', denied=['vm.exec'])
    seed.vm_acl(CID, VMID, ['listed'], inherit_role=False, permissions=['vm.exec'])
    _acls_changed()
    assert not rbac.user_can_access_vm(u, CID, VMID, 'vm.exec', 'lxc')


def test_the_ui_lists_it_with_its_warning(api, seed):
    from test_ha_api import _admin
    admin = _admin(api, seed)
    rows = {r['permission']: r for r in admin.get('/api/permissions').get_json()}
    assert rows['vm.exec']['category'] == 'vm' and rows['vm.exec']['warning'] == PERMISSION_WARNINGS['vm.exec']


def test_an_admin_lists_it_on_a_row_and_a_pool_grant_is_refused(api, seed):
    from test_ha_api import _admin
    admin = _admin(api, seed)
    seed.user('listed', role='viewer')
    api.set_manager(CID, api.make_fake_manager(CID))
    r = admin.put(f'/api/clusters/{CID}/vm-acls/{VMID}', json={'users': ['listed'], 'inherit_role': False,
                                                                'permissions': ['vm.exec']})
    assert r.status_code == 200, r.data
    _acls_changed()
    assert rbac.user_can_access_vm(dict(seed.db.get_user('listed'), username='listed'), CID, VMID, 'vm.exec')
    r = admin.post(f'/api/clusters/{CID}/pools/p1/permissions', json={'subject_type': 'user', 'subject_id': 'listed',
                                                                       'permissions': ['vm.exec']})
    assert r.status_code == 400 and 'vm.exec' in r.get_json()['error']

