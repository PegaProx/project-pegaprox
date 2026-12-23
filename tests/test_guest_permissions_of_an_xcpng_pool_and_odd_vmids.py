"""GET /api/clusters/<id>/guest-permissions on an XCP-ng pool, and VM IDs that are no number.

The power route of an XCP-ng pool asks xapi.vm.power for start, stop and restart alike, and
the answer checked vm.start, vm.stop and vm.restart there: a role with xapi.vm.power and
without vm.start got none of the three named, one with vm.start and without xapi.vm.power
got them named and a 403 from the route. The answer keeps its keys and asks what the route
asks. And ?vmid=² passed isdigit() and broke int(): a 500 instead of the 400.

MK Dec 2026
"""
import pytest

import pegaprox.utils.rbac as rbac

CID = 'pool1'
GUESTS = [{'vmid': 100, 'type': 'qemu', 'node': 'xen1', 'name': 'a', 'status': 'running'}]
POWER = sorted(['vm.start', 'vm.stop', 'vm.restart'])


@pytest.fixture
def pool(api):
    m = api.make_fake_manager(CID, cluster_type='xcpng', get_vm_resources=[dict(g) for g in GUESTS])
    m.is_connected = True
    return api.set_manager(CID, m)


def _role(name, perms):
    roles = rbac.load_custom_roles() if hasattr(rbac, 'load_custom_roles') else {}
    roles = roles if isinstance(roles, dict) and 'global' in roles else {'global': {}, 'tenants': {}}
    roles['global'][name] = {'name': name, 'permissions': perms}
    rbac.save_custom_roles(roles)
    rbac.invalidate_roles_cache()


@pytest.mark.parametrize('perms, named', [
    (['cluster.view', 'vm.view', 'xapi.vm.power'], POWER),
    (['cluster.view', 'vm.view', 'vm.start', 'vm.stop', 'vm.restart'], []),
], ids=['xapi-power', 'pve-names-only'])
def test_the_power_actions_of_a_pool_are_what_xapi_vm_power_says(api, seed, pool, perms, named):
    _role('poolops', perms)
    seed.tenant('t1', [CID])
    client = api.as_user(seed.user('ops', role='poolops', tenant_id='t1'))
    one = client.get(f'/api/clusters/{CID}/guest-permissions?vmid=100&type=qemu')
    assert one.status_code == 200, one.get_data(as_text=True)
    assert sorted(p for p in one.get_json()['permissions'] if p in POWER) == named
    many = client.get(f'/api/clusters/{CID}/guest-permissions').get_json()
    got = set(many['all']) | set(many['guests'].get('100', []))
    assert sorted(p for p in got if p in POWER) == named


@pytest.mark.parametrize('vmid', ['%C2%B2', '%D9%A1%D9%A2%D9%A3', '1' * 11, '-1', '1.0'])
def test_a_vmid_that_is_no_plain_number_is_a_400(api, seed, pool, vmid):
    client = api.as_user(seed.user('root', role='admin'))
    r = client.get(f'/api/clusters/{CID}/guest-permissions?vmid={vmid}')
    assert r.status_code == 400, (vmid, r.status_code, r.get_data(as_text=True)[:200])
