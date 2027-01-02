"""A schedule written through an API token runs as that token, not as the token's owner.

Every run of a scheduled action or rolling update asks its creator again (#1093). Of a
request signed by a token the row kept only the owner's name, so each run was judged as the
owner's whole account: the daily stop an administrator's token held to a tenant's role had
planned still reached the guest after that tenant lost the cluster, after the role lost
vm.stop and after the token was revoked, while the same token got 403 or 401 on a direct
request. The row keeps the token's id and role now, and a run answers to the token as each
of its requests does. A row written in a session is judged as before. MK Jan 2027
"""
import json

import pytest

import pegaprox.api.schedules as sched
from pegaprox.utils import rbac
from test_schedule_runs_as_its_creator import CL, STOP, _schedule, _sent, cluster, rolling  # noqa: F401


def _tenant_role(db, name, perms):
    db.conn.execute("INSERT INTO custom_roles (name, permissions, description, tenant_id, created_at) "
                    "VALUES (?, ?, ?, 't', '2027-01-01T00:00:00')", (name, json.dumps(perms), name))
    db.conn.commit()
    rbac.invalidate_roles_cache()


def _role_now(db, name, perms):
    db.conn.execute("UPDATE custom_roles SET permissions = ? WHERE name = ?", (json.dumps(perms), name))
    db.conn.commit()
    rbac.invalidate_roles_cache()


def _token(owner, role):
    from pegaprox.utils.auth import create_api_token
    made = create_api_token(owner, 'ci', role=role)
    assert made.get('token'), made
    return made['token_id'], {'Authorization': f"Bearer {made['token']}"}


def _stored(schedule_id):
    return next(a for a in sched.load_schedules()['actions'] if a['id'] == schedule_id)


def _by_token(api, headers, **body):
    r = api.anon().post('/api/schedules', headers=headers, json=dict({
        'cluster_id': CL, 'vmid': 100, 'vm_type': 'qemu', 'action': 'stop',
        'schedule_type': 'daily', 'time': '02:00'}, **body))
    assert r.status_code == 200, r.get_data(as_text=True)
    return _stored(r.get_json()['schedule']['id'])


@pytest.fixture
def token(seed, db, cluster):
    """(id, headers) of a token the administrator issued under the role t-ops of tenant t."""
    seed.user('root', role='admin')
    _tenant_role(db, 't-ops', ['cluster.view', 'vm.view', 'vm.stop'])
    return _token('root', 't-ops')


def _end(db, token_id, how):
    db.conn.execute({'revoked': 'UPDATE api_tokens SET revoked = 1 WHERE id = ?',
                     'expired': "UPDATE api_tokens SET expires_at = '2026-01-01T00:00:00' WHERE id = ?",
                     'deleted': 'DELETE FROM api_tokens WHERE id = ?'}[how], (token_id,))
    db.conn.commit()


def test_the_schedule_of_a_token_runs_while_the_token_may(api, token, cluster):
    row = _by_token(api, token[1])
    assert (row['created_by'], row['created_token'], row['created_role']) == ('root', token[0], 't-ops')

    sched.execute_scheduled_action(row)

    assert _sent(cluster) == [STOP]


@pytest.mark.parametrize('change', ['cluster_moved', 'lost_vm_stop', 'role_deleted'])
def test_the_schedule_of_a_token_ends_with_the_tokens_reach(api, seed, db, token, cluster, change):
    row = _by_token(api, token[1])
    if change == 'cluster_moved':
        seed.tenant('t', [])
        seed.tenant('other', [CL])
        rbac.tenants_db = {}
    elif change == 'lost_vm_stop':
        _role_now(db, 't-ops', ['cluster.view', 'vm.view'])
    else:
        db.conn.execute("DELETE FROM custom_roles WHERE name = 't-ops'")
        db.conn.commit()
        rbac.invalidate_roles_cache()

    sched.execute_scheduled_action(row)

    assert _sent(cluster) == [], f'{change}: the run was judged as the administrator who owns the token'
    refused = db.conn.execute("SELECT details FROM audit_log WHERE action = 'scheduled.refused'").fetchall()
    assert [r[0] for r in refused] and "(API token, role 't-ops')" in refused[-1][0]


@pytest.mark.parametrize('how', ['revoked', 'expired', 'deleted'])
def test_the_schedule_of_a_token_ends_with_the_token(api, db, token, cluster, how):
    row = _by_token(api, token[1])
    _end(db, token[0], how)

    sched.execute_scheduled_action(row)

    assert _sent(cluster) == []


def test_a_builtin_token_role_holds_the_run_too(api, seed, db, cluster):
    # an administrator's 'user' token reaches the guests a VM ACL gives the account, no more
    seed.user('root', role='admin')
    seed.vm_acl(CL, 100, ['root'])
    row = _by_token(api, _token('root', 'user')[1])
    db.delete_vm_acl(CL, 100)
    seed.vm_acl(CL, 200, ['root'])
    rbac._vm_acls_cache = None

    sched.execute_scheduled_action(row)

    assert _sent(cluster) == [], 'VM 100 was judged for the administrator, not for the token'


def test_an_edit_keeps_the_token_and_a_retarget_in_a_session_drops_it(api, seed, token, cluster):
    row = _by_token(api, token[1])
    root = api.as_user(seed.user('root', role='admin'))

    # a save rewrites the whole table: the token goes with the row
    assert root.put(f"/api/schedules/{row['id']}", json={'time': '03:00'}).status_code == 200
    assert (_stored(row['id'])['created_token'], _stored(row['id'])['created_role']) == (token[0], 't-ops')

    assert root.put(f"/api/schedules/{row['id']}", json={'action': 'shutdown'}).status_code == 200
    mine = _stored(row['id'])
    assert (mine['created_by'], mine['created_token'], mine['created_role']) == ('root', None, '')


def test_a_retarget_through_a_token_makes_the_row_the_tokens(api, seed, token, cluster):
    row = _schedule(api, seed.user('root', role='admin'))
    r = api.anon().put(f"/api/schedules/{row['id']}", headers=token[1], json={'action': 'shutdown'})
    assert r.status_code == 200, r.get_data(as_text=True)
    seed.tenant('t', [])
    rbac.tenants_db = {}

    sched.execute_scheduled_action(_stored(row['id']))

    assert _sent(cluster) == []


def test_a_row_of_a_session_runs_as_its_account_as_before(api, seed, cluster):
    row = _schedule(api, seed.user('root', role='admin'))
    assert (row['created_token'], row['created_role']) == (None, '')

    sched.execute_scheduled_action(row)

    assert _sent(cluster) == [STOP]


def test_the_routes_do_not_hand_out_the_token(api, seed, token, cluster):
    r = api.anon().post('/api/schedules', headers=token[1], json={
        'cluster_id': CL, 'vmid': 100, 'vm_type': 'qemu', 'action': 'stop',
        'schedule_type': 'daily', 'time': '02:00'})
    made = r.get_json()['schedule']
    root = api.as_user(seed.user('root', role='admin'))
    edited = root.put(f"/api/schedules/{made['id']}", json={'time': '03:00'}).get_json()['schedule']
    for shown in (made, edited, *root.get('/api/schedules').get_json()):
        assert shown['created_by'] == 'root'
        assert 'created_token' not in shown and 'created_role' not in shown


# -- the rolling update ------------------------------------------------------------------

@pytest.fixture
def update_token(seed, db, rolling):
    seed.user('root', role='admin')
    _tenant_role(db, 't-upd', ['cluster.view', 'node.view', 'node.update'])
    return _token('root', 't-upd')


def _arm_by_token(api, headers):
    r = api.anon().post(f'/api/clusters/{CL}/updates/schedule', headers=headers, json={
        'enabled': True, 'day': 'daily', 'time': '03:00', 'include_reboot': False})
    assert r.status_code == 200, r.get_data(as_text=True)


def test_a_rolling_update_of_a_token_starts_while_the_token_may(api, update_token, rolling):
    _arm_by_token(api, update_token[1])

    sched.check_scheduled_updates()

    assert rolling == [CL]


@pytest.mark.parametrize('change', ['cluster_moved', 'lost_node_update', 'revoked'])
def test_a_rolling_update_of_a_token_waits_for_a_token_that_may(api, seed, db, update_token, rolling, change):
    _arm_by_token(api, update_token[1])
    if change == 'cluster_moved':
        seed.tenant('t', [])
        rbac.tenants_db = {}
    elif change == 'lost_node_update':
        _role_now(db, 't-upd', ['cluster.view', 'node.view'])
    else:
        _end(db, update_token[0], 'revoked')

    sched.check_scheduled_updates()

    assert rolling == [], f'{change}: the rolling update started as the owner of the token'
