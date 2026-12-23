"""A denied backup.create, backup.restore or backup.delete holds on a guest an ACL row or a pool
grant names.

Backup now, restore over the guest and backup delete ask the role's backup.* permission, or
a grant carrying vm.backup on the guest (vms._role_or_grant, rbac.vm_grant_carries). The
grant side only asked whether vm.backup was denied. So an account an administrator denied
backup.delete still deleted the backups of every guest a row or a pool named it on, and one
denied backup.restore restored over such a guest. A grant adds, it never un-forbids: the
denial of the role permission wins over the grant as it wins over the role.

The grant still carries what the account is not denied, and GET /guest-permissions offers
backup now exactly where the route lets it through. MK Dec 2026
"""
import time
import types

import pytest

import pegaprox.utils.rbac as rbac


CLUSTER = 'cluster_1'
VM = f'/api/clusters/{CLUSTER}/vms/pve1/qemu/100'
BACKUP = 'local:backup/vzdump-qemu-100-2026_12_01-00_00_00.vma.zst'
ALL_DENIED = ['backup.create', 'backup.restore', 'backup.delete']


@pytest.fixture
def rig(api, seed):
    seed.tenant('t_own', [CLUSTER])
    # a role with vm.backup and none of backup.*: on a guest only a grant lets it back up
    rbac.save_custom_roles({'global': {}, 'tenants': {'t_own': {
        'keeper': {'name': 'keeper', 'permissions': ['vm.view', 'vm.backup']}}}})
    rbac.invalidate_roles_cache()
    m = api.make_fake_manager(CLUSTER)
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


def _grant(seed, username, how):
    if how == 'acl row':
        seed.vm_acl(CLUSTER, 100, [username])
        return
    seed.pool(CLUSTER, 'p1', username, ['pool.view', 'vm.view', 'vm.backup'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CLUSTER] = {
            'data': {'100:qemu': 'p1'}, 'timestamp': time.time(), 'refreshing': False}


def _do(rig, user, what):
    client = rig.api.as_user(user)
    if what == 'create':
        return client.post(f'{VM}/backups/create', json={'storage': 'local'})
    if what == 'restore':
        return client.post(f'{VM}/backups/restore', json={'volid': BACKUP, 'storage': 'local'})
    return client.delete(f'{VM}/backups/{BACKUP}')


def _reached_pve(rig):
    session = rig.m._create_session.return_value
    return session.post.called or session.delete.called


@pytest.mark.parametrize('what', ['create', 'restore', 'delete'])
@pytest.mark.parametrize('how', ['acl row', 'pool grant'])
def test_a_denied_backup_permission_stays_denied_through_a_grant(rig, how, what):
    dana = rig.seed.user('dana', role='user', tenant_id='t_own', denied=list(ALL_DENIED))
    _grant(rig.seed, 'dana', how)

    r = _do(rig, dana, what)

    assert r.status_code == 403, (r.status_code, r.get_data(as_text=True)[:200])
    assert r.get_json().get('required') == f'backup.{what}', r.get_json()
    assert not _reached_pve(rig), f'the {what} of an account denied backup.{what} reached Proxmox VE'


def test_the_denial_of_a_tenant_override_counts_as_well(rig):
    dana = rig.seed.user('dana', role='user', tenant_id='t_own', tenant_permissions={
        't_own': {'role': 'user', 'extra': [], 'denied': ['backup.delete']}})
    _grant(rig.seed, 'dana', 'acl row')

    r = _do(rig, dana, 'delete')

    assert r.status_code == 403 and r.get_json().get('required') == 'backup.delete', r.get_json()
    assert not _reached_pve(rig)


@pytest.mark.parametrize('what', ['create', 'restore', 'delete'])
@pytest.mark.parametrize('how', ['acl row', 'pool grant'])
def test_a_grant_still_carries_vm_backup_for_an_account_denied_nothing(rig, how, what):
    kim = rig.seed.user('kim', role='keeper', tenant_id='t_own')
    _grant(rig.seed, 'kim', how)

    r = _do(rig, kim, what)

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _reached_pve(rig)


def test_a_denial_takes_away_only_what_it_names(rig):
    kim = rig.seed.user('kim', role='keeper', tenant_id='t_own', denied=['backup.delete'])
    _grant(rig.seed, 'kim', 'acl row')

    r = _do(rig, kim, 'delete')
    assert r.status_code == 403 and r.get_json().get('required') == 'backup.delete', r.get_json()
    assert not _reached_pve(rig)

    assert _do(rig, kim, 'create').status_code == 200
    assert _do(rig, kim, 'restore').status_code == 200


# --- the guest menus ask GET /guest-permissions, which has to say what backup now answers

def _offers_backup(rig, user):
    client = rig.api.as_user(user)
    one = client.get(f'/api/clusters/{CLUSTER}/guest-permissions?vmid=100&type=qemu').get_json()
    many = client.get(f'/api/clusters/{CLUSTER}/guest-permissions').get_json()
    in_many = 'vm.backup' in many['all'] or 'vm.backup' in many['guests'].get('100', [])
    assert ('vm.backup' in one['permissions']) == in_many, (one, many)
    return in_many


def test_the_guest_menu_offers_no_backup_to_an_account_denied_backup_create(rig):
    kim = rig.seed.user('kim', role='keeper', tenant_id='t_own', denied=['backup.create'])
    _grant(rig.seed, 'kim', 'acl row')

    assert not _offers_backup(rig, kim)
    assert _do(rig, kim, 'create').status_code == 403


def test_the_guest_menu_offers_backup_where_the_grant_carries_it(rig):
    kim = rig.seed.user('kim', role='keeper', tenant_id='t_own')
    _grant(rig.seed, 'kim', 'acl row')

    assert _offers_backup(rig, kim)
    assert _do(rig, kim, 'create').status_code == 200
