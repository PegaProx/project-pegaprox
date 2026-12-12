"""GET /api/clusters/<id>/guest-permissions says what the guest routes answer.

The guest menus asked the account's global list, so they hid what an ACL row or a pool grant
lets an account do on a guest and offered what a denial takes away. They ask this answer now,
which has to be the matrix: for every kind of account the permissions it names on the
account's own guest are exactly the guest actions test_role_action_matrix.py allows there,
in the answer for the cluster and in the one for that guest alone. MK Dec 2026
"""
import pytest

from test_role_action_matrix import (  # noqa: F401  (estate is a fixture)
    CLUSTER, COLUMNS, GUEST, LISTED, N, TARGET, Y, _manager, estate, expected)


# the permission the answer names, and the row of the matrix it stands for
ROW = {'vm.start': 'start', 'vm.stop': 'stop', 'vm.restart': 'reboot', 'vm.console': 'console',
       'vm.config': 'config_write', 'vm.snapshot': 'snapshot_create', 'vm.backup': 'backup_now',
       'vm.clone': 'clone', 'vm.migrate': 'migrate_check', 'vm.delete': 'vm_delete'}
ROUTE = f'/api/clusters/{CLUSTER}/guest-permissions'


@pytest.mark.parametrize('role', COLUMNS)
def test_the_answer_is_the_matrix(api, estate, role):
    _manager(api)
    client, vmid = estate[role], TARGET[role]
    many = client.get(ROUTE)
    one = client.get(f"{ROUTE}?vmid={vmid}&type={GUEST[vmid]['type']}")
    if expected('vms_list', role) == N:
        # no reach into the cluster (another tenant) or none into this API (the portal)
        assert many.status_code == 403 and one.status_code == 403
        return

    want = sorted(p for p, action in ROW.items() if expected(action, role) == Y)
    body = many.get_json()
    assert sorted(set(body['all']) | set(body['guests'].get(str(vmid), []))) == want
    assert sorted(one.get_json()['permissions']) == want
    # a guest the account may not view is not named
    assert {int(v) for v in body['guests']} <= LISTED['vms_list'][expected('vms_list', role)]


def test_a_guest_out_of_view_has_no_permissions(api, estate):
    _manager(api)
    got = estate['pool_admin'].get(f'{ROUTE}?vmid=103&type=qemu')
    assert got.status_code == 200 and got.get_json() == {'vmid': 103, 'permissions': []}


@pytest.mark.parametrize('query', ['vmid=x', 'vmid=100&type=vm'])
def test_what_is_no_guest_is_refused(api, estate, query):
    _manager(api)
    assert estate['operator'].get(f'{ROUTE}?{query}').status_code == 400
