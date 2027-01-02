"""A scheduled action's id is its own for good: deleting the row does not free it.

create_schedule() numbered a new schedule last_id + 1, and load_schedules() worked last_id
out from the rows still in the table, which all tenants share. Delete the newest row and
its number went to the next schedule anybody created, while the tick or a page opened
before the delete still held it for the old one: a one-time schedule deleted in the middle
of its run switched off the schedule created after it, someone else's, and marked it as
run. The insert takes SQLite's next id now (the table is AUTOINCREMENT, never an id given
out before), last_id counts what was given out, and the tick writes only the row it ran
(test_a_schedule_called_off_during_the_pass_does_not_run).

NS Jan 2027
"""
import pytest

import pegaprox.api.schedules as sched

BODY = {'cluster_id': 'cluster_1', 'vmid': 100, 'vm_type': 'qemu', 'action': 'reboot',
        'schedule_type': 'daily', 'time': '02:00'}


@pytest.fixture
def admin(api, seed):
    for cid in ('cluster_1', 'cluster_2'):
        api.set_manager(cid, api.make_fake_manager(cid))
    return api.as_user(seed.user('root', role='admin'))


def _create(client, **over):
    r = client.post('/api/schedules', json=dict(BODY, **over))
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()['schedule']['id']


def _delete(client, sid):
    r = client.delete(f'/api/schedules/{sid}')
    assert r.status_code == 200, r.get_data(as_text=True)


def test_the_newest_id_is_not_given_again_after_its_delete(admin):
    ids = [_create(admin) for _ in range(3)]
    assert ids == sorted(ids) and len(set(ids)) == 3
    _delete(admin, ids[-1])
    assert _create(admin) == ids[-1] + 1
    assert sched.load_schedules()['last_id'] == ids[-1] + 1


def test_an_emptied_table_does_not_start_the_ids_over(admin):
    ids = [_create(admin) for _ in range(2)]
    for sid in ids:
        _delete(admin, sid)
    snapshot = sched.load_schedules()
    assert snapshot['actions'] == [] and snapshot['last_id'] == ids[-1]
    assert _create(admin) > ids[-1]


def test_the_id_of_a_schedule_that_went_with_its_guest_is_not_free_either(admin, db):
    kept = _create(admin)
    gone = _create(admin, vmid=999)
    assert db.purge_vm_grants('cluster_1', 999)['scheduled_actions'] == 1
    assert _create(admin) not in (kept, gone)


def test_a_page_opened_before_the_delete_reaches_no_newer_schedule(admin):
    """The stale edit and delete of a schedule another tenant's new one would have had the
    number of."""
    once = _create(admin, schedule_type='once', date='2026-09-06')
    _delete(admin, once)
    other = _create(admin, cluster_id='cluster_2', vmid=200, action='snapshot')
    assert other != once
    assert admin.put(f'/api/schedules/{once}', json={'enabled': False}).status_code == 404
    assert admin.delete(f'/api/schedules/{once}').status_code == 404
    row = next(a for a in sched.load_schedules()['actions'] if a['id'] == other)
    assert row['enabled'] is True and row['last_run'] is None
