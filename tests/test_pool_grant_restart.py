"""A pool grant can let its holder reboot and reset the pool's VMs.

A reboot or reset asks for vm.restart, and POOL_PERMISSIONS, the list the grant endpoint
takes, never had it: a user whose only way to a VM was a pool grant could start and stop it,
but got "Permission denied: vm.restart" on a reboot, whatever the admin ticked. vm.restart can
be granted now, and a grant with vm.start and vm.stop covers it, also one saved before, since
whoever may stop and start a VM can restart it by hand anyway. MK
"""
import time

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.api.users import POOL_PERMISSIONS
from pegaprox.utils.rbac import user_can_access_vm


CLUSTER = 'cluster_1'
POOL = 'pool_1'


def _seed_pool_membership(cluster_id, mapping):
    data = {f"{vmid}:{vtype}": pool for vmid, (vtype, pool) in mapping.items()}
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[cluster_id] = {
            'data': data, 'timestamp': time.time(), 'refreshing': False,
        }


@pytest.fixture
def pool_user(api, seed, db):
    """A user whose only way to the cluster is a pool grant, made through the real endpoint."""
    seed.tenant('tenant_owner', clusters=[CLUSTER])
    seed.tenant('tenant_other', clusters=['cluster_2'])
    admin = seed.user('root_admin', role='admin')
    member = seed.user('pooled', role='user', tenant_id='tenant_other')
    mgr = api.make_fake_manager(CLUSTER, vm_action={'success': True, 'data': 'UPID:pve1:reboot'})
    api.set_manager(CLUSTER, mgr)
    _seed_pool_membership(CLUSTER, {100: ('qemu', POOL), 999: ('qemu', 'other_pool')})

    def _grant(perms):
        r = api.as_user(admin).post(
            f'/api/clusters/{CLUSTER}/pools/{POOL}/permissions',
            json={'subject_type': 'user', 'subject_id': 'pooled', 'permissions': perms})
        assert r.status_code == 200, r.get_data(as_text=True)
        return dict(member, username='pooled')

    def _reboot(action='reboot'):
        return api.as_user(member).post(f'/api/clusters/{CLUSTER}/vms/pve1/qemu/100/{action}')

    return type('PoolUser', (), {'grant': staticmethod(_grant), 'reboot': staticmethod(_reboot),
                                 'manager': mgr})


def test_restart_is_a_permission_a_pool_grant_can_carry():
    assert 'vm.restart' in POOL_PERMISSIONS


def test_a_restart_grant_alone_reboots_but_does_not_stop(pool_user):
    member = pool_user.grant(['pool.view', 'vm.restart'])
    assert user_can_access_vm(member, CLUSTER, 100, 'vm.restart') is True
    assert user_can_access_vm(member, CLUSTER, 100, 'vm.stop') is False


def test_the_reboot_goes_through_with_start_and_stop(pool_user):
    # the Operator preset of before: it never had vm.restart to tick
    member = pool_user.grant(['pool.view', 'vm.start', 'vm.stop', 'vm.console'])
    assert user_can_access_vm(member, CLUSTER, 100, 'vm.restart') is True
    for action in ('reboot', 'reset'):
        r = pool_user.reboot(action)
        assert r.status_code == 200, (action, r.get_data(as_text=True))
    assert pool_user.manager.vm_action.call_count == 2


@pytest.mark.parametrize('perms', [['pool.view', 'vm.start'], ['pool.view', 'vm.stop'], ['pool.view', 'vm.console']])
def test_start_or_stop_alone_does_not_restart(pool_user, perms):
    member = pool_user.grant(perms)
    assert user_can_access_vm(member, CLUSTER, 100, 'vm.restart') is False
    r = pool_user.reboot()
    assert r.status_code == 403 and 'vm.restart' in r.get_data(as_text=True)
    assert pool_user.manager.vm_action.call_count == 0


def test_a_restart_stops_at_the_pool_boundary(pool_user):
    member = pool_user.grant(['pool.view', 'vm.start', 'vm.stop'])
    assert user_can_access_vm(member, CLUSTER, 999, 'vm.restart') is False


def test_the_operator_presets_of_the_dialog_offer_restart():
    src = open('web/src/settings_modal.js', encoding='utf-8').read()
    assert "permissions: ['pool.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console']" in src
    assert ("permissions: ['pool.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.config', "
            "'vm.snapshot', 'vm.backup']") in src
