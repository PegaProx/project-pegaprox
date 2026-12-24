"""vm.exec reaches an account that is no admin only through the VM ACL row of the guest that
names it and lists vm.exec itself (D3, 23.12.2026). A role that carries it does not hand out a
shell (a custom role made with every box ticked would give a root shell in every guest it
reaches), nor do the account's own extra permissions, nor a row that inherits the role. The
console relay (may_exec) and the guest-permissions answer the Shell toggle reads say the same.

MK Dec 2026 (#542, phase 2)
"""
import pytest

from pegaprox.api.incus_console_api import may_exec
from pegaprox.models.permissions import PERMISSIONS
from pegaprox.utils import rbac
from test_incus_guest_permissions_vm_exec import INCUS, VMID, _incus_manager, _route


@pytest.fixture
def accounts(seed):
    rbac.save_custom_roles({'global': {'everything': {'name': 'Everything', 'permissions': sorted(PERMISSIONS)}},
                            'tenants': {}})
    rbac.invalidate_roles_cache()
    out = {
        'boss': seed.user('boss', role='admin'),
        'rolly': seed.user('rolly', role='everything'),
        'extra': seed.user('extra', role='user', permissions=['vm.exec']),
        'inherits': seed.user('inherits', role='everything'),
        'listed': seed.user('listed', role='viewer'),
        'console': seed.user('console', role='viewer'),
        'refused': seed.user('refused', role='viewer', denied=['vm.exec']),
    }
    seed.vm_acl(INCUS, VMID, ['inherits'])
    seed.vm_acl(INCUS, VMID + 1, ['listed', 'refused'], inherit_role=False,
                permissions=['vm.view', 'vm.console', 'vm.exec'])
    seed.vm_acl(INCUS, VMID + 2, ['console'], inherit_role=False, permissions=['vm.view', 'vm.console'])
    rbac.invalidate_vm_acls_cache()
    yield out
    rbac.invalidate_roles_cache()


def test_a_role_that_carries_it_opens_no_shell(accounts):
    # the role does carry it: the right alone is held, the shell is not handed out by it
    assert rbac.has_permission(accounts['rolly'], 'vm.exec')
    assert rbac.user_can_access_vm(accounts['rolly'], INCUS, VMID, 'vm.exec', 'lxc')
    for name in ('rolly', 'extra', 'inherits'):
        assert not may_exec(accounts[name], INCUS, VMID, 'lxc'), name
        assert not may_exec(accounts[name], INCUS, VMID + 1, 'qemu'), name


def test_an_explicit_row_on_the_guest_or_an_admin_opens_it(accounts):
    assert may_exec(accounts['boss'], INCUS, VMID, 'lxc')
    assert may_exec(accounts['listed'], INCUS, VMID + 1, 'qemu')
    assert not may_exec(accounts['listed'], INCUS, VMID, 'lxc')
    # a row without it, a denial over a row that lists it
    assert not may_exec(accounts['console'], INCUS, VMID + 2, 'lxc')
    assert not may_exec(accounts['refused'], INCUS, VMID + 1, 'qemu')


def test_the_shell_toggle_is_offered_by_the_same_rule(api, accounts):
    _incus_manager(api)
    rolly = api.as_user(accounts['rolly'])
    many = rolly.get(_route(INCUS)).get_json()
    assert 'vm.exec' not in many['all'] and not any('vm.exec' in p for p in many['guests'].values()), many
    assert 'vm.console' in many['all'], many
    assert 'vm.exec' not in rolly.get(_route(INCUS, VMID)).get_json()['permissions']
    listed = api.as_user(accounts['listed'])
    assert listed.get(_route(INCUS)).get_json()['guests'].get(str(VMID + 1), []).count('vm.exec') == 1


def test_a_row_naming_the_account_opens_it_when_the_groups_are_not_read(seed, monkeypatch):
    """A row that names the account and a directory group: the account's own name decides
    without its groups, as user_can_access_vm and vm_grant_carries have it. A row that names
    only the group stays closed while the groups cannot be read."""
    named = seed.user('named', role='viewer')
    grouped = seed.user('grouped', role='viewer', directory_groups=['Team-Ops'])
    rights = ['vm.view', 'vm.console', 'vm.exec']
    seed.vm_acl(INCUS, VMID + 3, ['named'], inherit_role=False, permissions=rights, groups=['Team-Ops'])
    seed.vm_acl(INCUS, VMID + 4, [], inherit_role=False, permissions=rights, groups=['Team-Ops'])
    rbac.invalidate_vm_acls_cache()

    def unread(*a, **kw):
        raise RuntimeError('the directory groups did not load')
    monkeypatch.setattr(rbac, 'acl_group_keys', unread)
    assert may_exec(named, INCUS, VMID + 3, 'lxc')
    assert not may_exec(grouped, INCUS, VMID + 4, 'lxc')
