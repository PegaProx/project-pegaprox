"""An explicit denial of an account wins over every grant, an ACL row and a pool grant too.

get_user_permissions subtracts the denials from the role. An ACL row or a pool grant never
asked, so an account with vm.stop and vm.console denied stopped and opened the console of every
guest a row or a pool named it on: power and console ask the per-VM gate alone. The snapshot
routes kept the denial, but only because they ask the role first. A grant adds, it never
un-forbids (rbac.denied_outright), and user_vm_access, which the stream and GET /resources
filter with, answers the same. MK Dec 2026
"""
import time

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.utils.rbac import user_can_access_vm, user_vm_access


CLUSTER = 'cluster_1'
DENIED = ['vm.stop', 'vm.console']


def _pool_members(mapping):
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CLUSTER] = {
            'data': {f'{vmid}:qemu': pool for vmid, pool in mapping.items()},
            'timestamp': time.time(), 'refreshing': False}


def _grant(seed, how):
    if how == 'acl row':
        seed.vm_acl(CLUSTER, 100, ['dana'])
    elif how == 'acl list':
        seed.vm_acl(CLUSTER, 100, ['dana'], inherit_role=False,
                    permissions=['vm.view', 'vm.start', 'vm.stop', 'vm.console'])
    elif how == 'pool grant':
        seed.pool(CLUSTER, 'p1', 'dana', ['pool.view', 'vm.start', 'vm.stop', 'vm.console'])
    elif how == 'pool admin':
        seed.pool(CLUSTER, 'p1', 'dana', ['pool.admin'])
    _pool_members({100: 'p1'})


GRANTS = ['acl row', 'acl list', 'pool grant', 'pool admin']


@pytest.fixture
def owner(seed):
    seed.tenant('t_own', [CLUSTER])
    seed.tenant('t_far', ['cluster_2'])


@pytest.mark.parametrize('how', GRANTS)
@pytest.mark.parametrize('tenant', ['t_own', 't_far'])
def test_a_denied_permission_stays_denied_through_a_grant(seed, owner, how, tenant):
    dana = seed.user('dana', role='user', tenant_id=tenant, denied=DENIED)
    _grant(seed, how)
    for perm in DENIED:
        assert user_can_access_vm(dana, CLUSTER, 100, perm, 'qemu') is False, perm
        assert user_vm_access(dana, CLUSTER, perm)(100, 'qemu') is False, perm
    # what the grant carries and the account does not deny still goes through it
    assert user_can_access_vm(dana, CLUSTER, 100, 'vm.start', 'qemu') is True
    assert user_vm_access(dana, CLUSTER, 'vm.start')(100, 'qemu') is True


@pytest.mark.parametrize('how', GRANTS)
def test_the_denial_of_a_tenant_override_counts_as_well(seed, owner, how):
    dana = seed.user('dana', role='user', tenant_id='t_own',
                     tenant_permissions={'t_own': {'role': 'user', 'extra': [], 'denied': ['vm.stop']}})
    _grant(seed, how)
    assert user_can_access_vm(dana, CLUSTER, 100, 'vm.stop', 'qemu') is False
    assert user_vm_access(dana, CLUSTER, 'vm.stop')(100, 'qemu') is False
    assert user_can_access_vm(dana, CLUSTER, 100, 'vm.console', 'qemu') is True


def test_an_admin_keeps_the_admin_answer(seed, owner):
    # has_permission answers an administrator past any list as well
    boss = seed.user('boss', role='admin', denied=['vm.stop'])
    assert user_can_access_vm(boss, CLUSTER, 100, 'vm.stop') is True


@pytest.mark.parametrize('how', ['acl row', 'pool grant'])
@pytest.mark.parametrize('action, perm', [('stop', 'vm.stop'), ('shutdown', 'vm.stop'),
                                          ('suspend', 'vm.stop'), ('vnc', 'vm.console')])
def test_the_routes_that_ask_the_guest_alone_refuse_it(api, seed, owner, how, action, perm):
    dana = seed.user('dana', role='user', tenant_id='t_far', denied=DENIED)
    _grant(seed, how)
    m = api.set_manager(CLUSTER, api.make_fake_manager(
        CLUSTER, vm_action={'success': True, 'data': 'UPID:pve1:x'},
        get_vnc_ticket={'success': True, 'ticket': 'x', 'port': '5900'}))
    client = api.as_user(dana)
    path = f'/api/clusters/{CLUSTER}/vms/pve1/qemu/100/{action}'
    r = client.get(path) if action == 'vnc' else client.post(path)

    assert r.status_code == 403 and perm in r.get_data(as_text=True), r.get_data(as_text=True)
    assert not m.vm_action.called and not m.get_vnc_ticket.called
    # and the start the grant carries goes through
    assert client.post(f'/api/clusters/{CLUSTER}/vms/pve1/qemu/100/start').status_code == 200
