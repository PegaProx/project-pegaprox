"""The refusal for a schedule of somebody else's guest keeps the schedule's action to itself.

PUT and DELETE /api/schedules/<id> looked at the caller's role first (does it hold the
permission the stored action needs?) and only then at whether the caller may touch the
row's guest. The first refusal spells the action out, 'vm.stop required to schedule a
stop action', and a role gains nothing from a VM ACL or a pool grant. A viewer given a
single guest on a shared cluster could so walk the ids and learn which guests of other
customers get started, stopped, rebooted or snapshotted, though GET /api/schedules shows
it none of those rows. A role user account got the same through its own viewer token.

The guest of the row is asked first now, with the permission of its action, so every row
out of reach answers alike. Who may edit or delete a row is what it was. MK Jan 2027
"""
import time

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.api.schedules import load_schedules, save_schedules

ACTIONS = {1: 'snapshot', 2: 'stop', 3: 'reboot'}


def _row(sid, vmid, action):
    return {'id': sid, 'cluster_id': 'cluster_1', 'vmid': vmid, 'vm_type': 'qemu', 'action': action,
            'schedule_type': 'daily', 'time': '02:00', 'enabled': True, 'created_by': 'bob'}


def _acl_of_another_tenant(seed):
    seed.tenant('tenant_x', clusters=[])
    seed.vm_acl('cluster_1', 100, ['mallory'])


def _acl_in_its_own_tenant(seed):
    seed.tenant('tenant_x', clusters=['cluster_1'])
    seed.vm_acl('cluster_1', 100, ['mallory'])


def _pool_grant(seed):
    seed.tenant('tenant_x', clusters=['cluster_1'])
    seed.pool('cluster_1', 'pool_1', 'mallory', ['pool.view', 'vm.stop'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache['cluster_1'] = {
            'data': {'100:qemu': 'pool_1'}, 'timestamp': time.time(), 'refreshing': False}


@pytest.fixture
def cluster(api, seed):
    """Three schedules, each with another action, all for VM 200, which no caller here holds."""
    m = api.make_fake_manager(cluster_id='cluster_1')
    m.is_connected = True
    api.set_manager('cluster_1', m)
    assert save_schedules({'actions': [_row(sid, 200, action) for sid, action in ACTIONS.items()],
                           'last_id': len(ACTIONS)})


@pytest.fixture(params=[_acl_of_another_tenant, _acl_in_its_own_tenant, _pool_grant])
def mallory(request, cluster, api, seed):
    """A viewer whose only guest is VM 100."""
    request.param(seed)
    return api.as_user(seed.user('mallory', role='viewer', tenant_id='tenant_x'))


def _answers(client, method, **kw):
    return {sid: getattr(client, method)(f'/api/schedules/{sid}', **kw) for sid in ACTIONS}


def _say_nothing(answers):
    assert {r.status_code for r in answers.values()} == {403}
    assert len({r.get_data(as_text=True) for r in answers.values()}) == 1
    for sid, action in ACTIONS.items():
        assert action not in answers[sid].get_data(as_text=True)
    assert {a['id']: a['action'] for a in load_schedules()['actions']} == ACTIONS


@pytest.mark.parametrize('method, kw', [
    ('delete', {}),
    ('put', {'json': {}}),
    ('put', {'json': {'enabled': False}}),
    ('put', {'json': {'vm_type': 'none'}}),
])
def test_the_refusal_is_the_same_whatever_the_row_does(mallory, method, kw):
    assert mallory.get('/api/schedules').get_json() == []
    _say_nothing(_answers(mallory, method, **kw))


@pytest.mark.parametrize('method, kw', [('delete', {}), ('put', {'json': {}})])
def test_a_viewer_token_of_a_confined_user_reads_no_more(cluster, api, seed, method, kw):
    # the account's role user comes with vm.start, vm.stop and so on; its own viewer token has none
    from pegaprox.utils.auth import create_api_token
    _acl_of_another_tenant(seed)
    seed.user('mallory', role='user', tenant_id='tenant_x')
    token = create_api_token('mallory', 'reader', role='viewer')
    assert 'token' in token, token
    _say_nothing(_answers(api.anon(), method, headers={'Authorization': f"Bearer {token['token']}"}, **kw))


def test_a_row_of_the_callers_own_guest_still_says_what_is_missing(mallory):
    # this guest, and vm.stop on it, came with the ACL row or the pool grant while the role
    # has no vm.stop: here the caller may be told which action it lacks the permission for
    assert save_schedules({'actions': [_row(9, 100, 'stop')], 'last_id': 9})
    r = mallory.delete('/api/schedules/9')
    assert r.status_code == 403
    assert 'vm.stop required' in r.get_json()['error']
