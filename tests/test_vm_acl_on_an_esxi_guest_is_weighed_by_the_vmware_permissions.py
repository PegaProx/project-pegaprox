"""A VM-ACL row on an ESXi guest is weighed by the permissions it grants on that guest.

The rows of an ESXi guest are read by user_can_access_vmware_vm, and one that inherits
grants the ESXi set there (ACL_INHERITED_VMWARE_PERMISSIONS). set_vm_acl did not look at
the key: it held the writer to the ten vm.* permissions of a Proxmox VE row and asked
vm.config on the guest. So an account that manages users and Proxmox VE guests, with
nothing on the ESXi side but the view, named itself in such a row and then held the ESXi
migrate permission on the guest, which is all /api/xhm/migrate asks before it copies the
disks to a Proxmox VE cluster.
MK Jan 2027
"""
import types

import pytest

import pegaprox.globals as ppglobals
import pegaprox.utils.rbac as rbac
from pegaprox.models.permissions import PERMISSIONS

ESXI = 'esxi1'
KEY, MIGRATE = f'vmware:{ESXI}', 'vmware.vm.migrate'   # the ACL key of its guests, the permission at stake
URL = f'/api/clusters/{KEY}/vm-acls/12'
VM_PERMISSIONS = list(rbac.ACL_INHERITED_VM_PERMISSIONS)


@pytest.fixture
def esxi(api, monkeypatch):
    rbac.invalidate_vm_acls_cache()
    monkeypatch.setitem(ppglobals.vmware_managers, ESXI, types.SimpleNamespace(linked_clusters=[]))
    return api


def _pve_lead(seed):
    """A user manager with all ten vm.* permissions an inheriting row stands for. On the
    ESXi side it has the viewer role's view of the guests and nothing else."""
    return seed.user('hank', role='viewer', permissions=['admin.users', 'cluster.view'] + VM_PERMISSIONS)


def _row(db):
    return db.conn.execute('SELECT users FROM vm_acls WHERE cluster_id=? AND vmid=?',
                           (KEY, '12')).fetchone()


def test_an_inheriting_row_on_an_esxi_guest_needs_the_vmware_permissions(esxi, db, seed):
    hank = _pve_lead(seed)

    r = esxi.as_user(hank).put(URL, json={'users': ['hank'], 'inherit_role': True})

    assert r.status_code == 403, r.get_data(as_text=True)
    assert MIGRATE in r.get_json()['error']
    assert _row(db) is None
    assert not rbac.user_can_access_vmware_vm(hank, ESXI, '12', MIGRATE)
    from pegaprox.api.xhm import _may_migrate_source
    assert not _may_migrate_source(hank, ESXI, 12)


def test_the_default_of_inherit_role_is_weighed_the_same(esxi, db, seed):
    hank = _pve_lead(seed)

    r = esxi.as_user(hank).put(URL, json={'users': ['hank']})

    assert r.status_code == 403, r.get_data(as_text=True)
    assert _row(db) is None


def test_a_row_on_an_esxi_guest_is_written_by_who_manages_that_guest(esxi, db, seed):
    """Holding vm.config, a Proxmox VE permission, is not control of an ESXi guest."""
    hank = _pve_lead(seed)

    r = esxi.as_user(hank).put(URL, json={'users': ['hank'], 'inherit_role': False,
                                          'permissions': ['vm.view']})

    assert r.status_code == 403, r.get_data(as_text=True)
    assert _row(db) is None


def test_a_delegate_with_the_vmware_permissions_still_writes_the_inheriting_row(esxi, db, seed):
    lead = seed.user('vera', role='user', permissions=['admin.users'])
    bob = seed.user('bob', role='viewer')

    r = esxi.as_user(lead).put(URL, json={'users': ['bob'], 'inherit_role': True})

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _row(db) is not None
    rbac.invalidate_vm_acls_cache()
    assert rbac.user_can_access_vmware_vm(bob, ESXI, '12', MIGRATE)


def test_a_row_on_a_proxmox_guest_is_weighed_as_before(esxi, db, seed):
    hank = _pve_lead(seed)
    seed.user('bob', role='viewer')

    r = esxi.as_user(hank).put('/api/clusters/cluster_1/vm-acls/100',
                               json={'users': ['bob'], 'inherit_role': True})

    assert r.status_code == 200, r.get_data(as_text=True)


def test_every_name_an_inheriting_row_hands_out_is_a_permission():
    """A name no role can hold would shut every delegate out of the inheriting row."""
    inherited = rbac.ACL_INHERITED_VM_PERMISSIONS + rbac.ACL_INHERITED_VMWARE_PERMISSIONS
    assert [p for p in inherited if p not in PERMISSIONS] == []
