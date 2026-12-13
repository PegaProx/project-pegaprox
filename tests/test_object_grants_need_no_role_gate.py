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
             'vms.delete_vm_api',
             # and the rest of the guest's own routes (MK Dec 2026, the same day)
             'vms.restore_vm_backup', 'vms.delete_vm_backup', 'vms.migrate_vm_api',
             'vms.migrate_check_api', 'vms.resize_vm_disk_api', 'vms.add_disk_api',
             'vms.remove_disk_api', 'vms.move_disk_api', 'vms.set_cdrom_api',
             'vms.add_network_api', 'vms.update_network_api', 'vms.remove_network_api',
             'vms.toggle_network_link_api', 'vms.migration_preflight_api')
BACKUP = 'local:backup/vzdump-qemu-100-2026_12_01-00_00_00.vma.zst'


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
    m.get_vm_resources.return_value = [{'vmid': 100, 'type': 'qemu', 'node': 'pve1'},
                                       {'vmid': 101, 'type': 'qemu', 'node': 'pve1'}]
    answer = types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': 'UPID:pve1:x'})
    m._create_session.return_value.post.return_value = answer
    m._create_session.return_value.delete.return_value = answer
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


# --- restore and backup delete: backup.restore / backup.delete of the role, vm.backup of a grant

def _restore(rig, user, **extra):
    return rig.api.as_user(user).post(f'{VM}/backups/restore',
                                      json=dict({'volid': BACKUP, 'storage': 'local'}, **extra))


def test_a_role_without_backup_restore_or_delete_stays_out(rig):
    kim = rig.seed.user('kim', role='keeper', tenant_id='t_own')
    r = _restore(rig, kim)
    assert r.status_code == 403 and r.get_json().get('required') == 'backup.restore', r.get_json()
    r = rig.api.as_user(kim).delete(f'{VM}/backups/{BACKUP}')
    assert r.status_code == 403 and r.get_json().get('required') == 'backup.delete', r.get_json()
    session = rig.m._create_session.return_value
    assert not session.post.called and not session.delete.called


def test_a_grant_restores_over_its_guest_and_deletes_its_backup(rig):
    kim = rig.seed.user('kim', role='keeper', tenant_id='t_own')
    rig.seed.vm_acl(CLUSTER, 100, ['kim'])
    r = _restore(rig, kim)
    assert r.status_code == 200, r.get_data(as_text=True)
    r = rig.api.as_user(kim).delete(f'{VM}/backups/{BACKUP}')
    assert r.status_code == 200, r.get_data(as_text=True)


def test_the_migration_preflight_asks_each_guest(rig, monkeypatch):
    """The migrate dialog's preflight reads only: vm.migrate of the role, or a grant carrying it
    on every guest named; a guest the role does not reach is the 400 of _scoped_guests."""
    from pegaprox.core import preflight
    asked = []
    monkeypatch.setattr(preflight, 'intra', lambda cid, mgr, wanted, *a, **k: asked.append(wanted) or {})
    vic = rig.seed.user('vic', role='viewer', tenant_id='t_own')
    rig.seed.vm_acl(CLUSTER, 100, ['vic'])
    wes = rig.seed.user('wes', role='viewer', tenant_id='t_own')
    route = f'/api/clusters/{CLUSTER}/migration-preflight'

    assert rig.api.as_user(vic).post(route, json={'vms': [100]}).status_code == 200
    for who, vms in ((vic, [100, 101]), (wes, [100])):
        r = rig.api.as_user(who).post(route, json={'vms': vms})
        assert r.status_code == 403 and r.get_json().get('required') == 'vm.migrate', (vms, r.get_json())
    assert asked == [[100]]


def test_a_grant_restores_into_no_other_vmid(rig):
    """Another VMID is a new guest: no grant on this one reaches it, the role is asked."""
    kim = rig.seed.user('kim', role='keeper', tenant_id='t_own')
    rig.seed.vm_acl(CLUSTER, 100, ['kim'])
    r = _restore(rig, kim, target_vmid=150)
    assert r.status_code == 403 and r.get_json().get('required') == 'backup.restore', r.get_json()
    assert not rig.m._create_session.return_value.post.called
