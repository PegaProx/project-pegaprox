"""GET .../guest-permissions names vm.exec on an Incus cluster (#542, phase 2, S8).

The console window of an Incus guest offers Shell only where this answer names vm.exec on the
guest (D3). It is the answer of the per-VM check of the route that opens the shell
(user_can_access_vm): an admin holds it, an explicit ACL row that lists it hands it out on its
guest, a row that inherits the role does not, the user and viewer roles do not. A Proxmox VE
cluster has no shell of this kind, and its answer stays the one it was. LW Dec 2026
"""
from pegaprox.utils import rbac

INCUS = 'inc0perm'
PVE = 'pve0perm'
VMID = 4200


def _incus_manager(api, cid=INCUS):
    rows = [{'vmid': VMID, 'type': 'lxc', 'name': 'web1', 'node': 'incus-1', 'status': 'running'},
            {'vmid': VMID + 1, 'type': 'qemu', 'name': 'vm1', 'node': 'incus-2', 'status': 'running'}]
    mgr = api.make_fake_manager(cid, cluster_type='incus', get_vm_resources=rows)
    mgr.is_connected = True
    return api.set_manager(cid, mgr)


def _pve_manager(api, cid=PVE):
    rows = [{'vmid': VMID, 'type': 'lxc', 'name': 'web01', 'node': 'pve1', 'status': 'running'}]
    mgr = api.make_fake_manager(cid, get_vm_resources=rows)
    mgr.is_connected = True
    return api.set_manager(cid, mgr)


def _route(cid, one=None):
    return f'/api/clusters/{cid}/guest-permissions' + (f'?vmid={one}&type=lxc' if one else '')


def test_an_admin_holds_it_on_an_incus_cluster_only(api, seed):
    _incus_manager(api)
    _pve_manager(api)
    admin = api.as_user(seed.user('boss', role='admin'))
    many = admin.get(_route(INCUS)).get_json()
    assert 'vm.exec' in many['all'], many
    assert 'vm.exec' in admin.get(_route(INCUS, VMID)).get_json()['permissions']
    # the Proxmox VE cluster answers as before: no shell of this kind there
    pve = admin.get(_route(PVE)).get_json()
    assert 'vm.exec' not in pve['all'] and 'vm.console' in pve['all'], pve
    assert 'vm.exec' not in admin.get(_route(PVE, VMID)).get_json()['permissions']


def test_an_explicit_row_hands_it_out_on_its_guest_and_nothing_else_does(api, seed):
    _incus_manager(api)
    seed.user('plain', role='user')
    seed.user('inherits', role='viewer')
    seed.user('listed', role='viewer')
    seed.vm_acl(INCUS, VMID, ['inherits'])
    seed.vm_acl(INCUS, VMID + 1, ['listed'], inherit_role=False, permissions=['vm.view', 'vm.console', 'vm.exec'])
    rbac.invalidate_vm_acls_cache()
    for name in ('plain', 'inherits'):
        client = api.as_user(seed.db.get_user(name) | {'username': name})
        body = client.get(_route(INCUS)).get_json()
        assert 'vm.exec' not in body['all'] and not any('vm.exec' in p for p in body['guests'].values()), (name, body)
        assert 'vm.exec' not in client.get(_route(INCUS, VMID)).get_json()['permissions'], name
    listed = api.as_user(seed.db.get_user('listed') | {'username': 'listed'})
    body = listed.get(_route(INCUS)).get_json()
    assert 'vm.exec' not in body['all'], body
    assert 'vm.exec' in body['guests'].get(str(VMID + 1), []), body
    assert 'vm.exec' not in body['guests'].get(str(VMID), []), body
    one = listed.get(f'/api/clusters/{INCUS}/guest-permissions?vmid={VMID + 1}&type=qemu').get_json()
    assert 'vm.exec' in one['permissions'] and 'vm.console' in one['permissions'], one
    assert listed.get(_route(INCUS, VMID)).get_json()['permissions'] == []
