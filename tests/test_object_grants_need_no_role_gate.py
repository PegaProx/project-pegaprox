"""A grant on a guest is enough on the per-VM routes, as in Proxmox VE; no role permission
stands in front of it.

The snapshot, backup now, config, clone and delete routes asked the account's own role for a
permission before their per-VM check. So the Admin preset of a pool (pool.admin) could never
delete on an account whose role is user, and a Power User grant or an ACL row did nothing for
snapshots, backups or the config on a viewer, while start, stop and the console worked for the
same accounts. The per-VM check asks the role and the guest's grants alike; it decides now.

backup now keeps backup.create for the role: a role with vm.backup and without it still backs
nothing up. A grant carrying vm.backup on the guest is enough there (rbac.vm_grant_carries).
A denial of the account wins over all of it (test_a_denial_wins_over_every_grant.py).
MK Dec 2026
"""
import types

import pytest

import pegaprox.utils.rbac as rbac


CLUSTER = 'cluster_1'
VM = f'/api/clusters/{CLUSTER}/vms/pve1/qemu/100'
ENDPOINTS = ('vms.create_snapshot_api', 'vms.delete_snapshot_api', 'vms.rollback_snapshot_api',
             'vms.create_vm_backup', 'vms.update_vm_config_api', 'vms.clone_vm_api',
             'vms.delete_vm_api')


def test_the_per_vm_routes_ask_no_role_permission_first(api):
    for endpoint in ENDPOINTS:
        assert api.app.view_functions[endpoint]._pp_auth == {'roles': [], 'perms': []}, endpoint


@pytest.fixture
def rig(api, seed):
    seed.tenant('t_own', [CLUSTER])
    rbac.save_custom_roles({'global': {}, 'tenants': {'t_own': {
        'keeper': {'name': 'keeper', 'permissions': ['vm.view', 'vm.backup']}}}})
    rbac.invalidate_roles_cache()
    ok = {'success': True, 'task': 'UPID:pve1:x', 'data': 'UPID:pve1:x'}
    m = api.make_fake_manager(CLUSTER, create_snapshot=ok, delete_vm=ok,
                              update_vm_config={'success': True, 'message': 'updated'},
                              get_vm_config={'success': True, 'config': {}})
    m.is_connected = True
    m.host, m.api_port = 'pve.test', 8006
    m.config.name = CLUSTER
    m._create_session.return_value.post.return_value = types.SimpleNamespace(
        status_code=200, text='', json=lambda: {'data': 'UPID:pve1:vzdump'})
    api.set_manager(CLUSTER, m)
    return types.SimpleNamespace(api=api, seed=seed, m=m)


def _backup(rig, user):
    return rig.api.as_user(user).post(f'{VM}/backups/create', json={'storage': 'local'})


def test_a_role_with_vm_backup_and_without_backup_create_backs_nothing_up(rig):
    keeper = rig.seed.user('kim', role='keeper', tenant_id='t_own')
    r = _backup(rig, keeper)
    assert r.status_code == 403 and r.get_json().get('required') == 'backup.create', r.get_json()
    assert not rig.m._create_session.return_value.post.called


def test_an_acl_row_with_vm_backup_backs_up_without_backup_create(rig):
    kim = rig.seed.user('kim', role='keeper', tenant_id='t_own')
    rig.seed.vm_acl(CLUSTER, 100, ['kim'])
    r = _backup(rig, kim)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert rig.m._create_session.return_value.post.called


def test_a_listed_acl_row_carries_what_it_lists_and_nothing_more(rig):
    """inherit_role off: the row's own list, on a viewer that holds none of it."""
    vic = rig.seed.user('vic', role='viewer', tenant_id='t_own')
    rig.seed.vm_acl(CLUSTER, 100, ['vic'], inherit_role=False,
                    permissions=['vm.view', 'vm.snapshot', 'vm.delete'])
    client = rig.api.as_user(vic)

    assert client.post(f'{VM}/snapshots', json={'snapname': 's1'}).status_code == 200
    assert client.delete(VM, json={}).status_code == 200
    assert client.put(f'{VM}/config', json={'description': 'x'}).status_code == 403
    assert _backup(rig, vic).status_code == 403
    assert not rig.m.update_vm_config.called


def test_a_guest_out_of_the_grant_stays_out(rig):
    vic = rig.seed.user('vic', role='viewer', tenant_id='t_own')
    rig.seed.vm_acl(CLUSTER, 101, ['vic'])
    client = rig.api.as_user(vic)
    assert client.post(f'{VM}/snapshots', json={'snapname': 's1'}).status_code == 403
    assert client.delete(VM, json={}).status_code == 403
    assert _backup(rig, vic).status_code == 403
    assert not rig.m.create_snapshot.called and not rig.m.delete_vm.called
