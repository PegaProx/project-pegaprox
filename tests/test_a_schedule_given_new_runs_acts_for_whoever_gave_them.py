"""A schedule or snapshot policy given new runs acts for whoever gave them.

Every run asks its creator again (#1093, #1011), and an edit made the editor the creator
only when it changed the guest or the action (the target of a policy). Switching another
account's spent or disabled row back on, or turning a one-time row into a daily one, left
the old creator in place: an account of role user, or one granted just that guest, re-armed
an administrator's spent stop and was deleted, and the stop went on every night in the
administrator's name. An edit that gives the row runs its creator never asked for makes
the editor the creator now. A new time or name, or switching it off, keeps it. MK Jan 2027
"""
import pytest

import pegaprox.api.schedules as sched
from test_schedule_runs_as_its_creator import CL, _operator, _schedule, _sent, cluster  # noqa: F401 (fixture)
from test_guest_paths_low_oct2026 import _boss_policy, _mallory, _policy_cluster, _snapped, _vm


def _edited(api, row, editor, **edit):
    r = api.as_user(editor).put(f"/api/schedules/{row['id']}", json=edit)
    assert r.status_code == 200, r.get_data(as_text=True)
    return next(a for a in sched.load_schedules()['actions'] if a['id'] == row['id'])


def _once(api, seed, **kw):
    r = api.as_user(seed.user('root', role='admin')).post('/api/schedules', json=dict({
        'cluster_id': CL, 'vmid': 100, 'vm_type': 'qemu', 'action': 'stop',
        'schedule_type': 'once', 'date': '2026-10-05', 'time': '02:00'}, **kw))
    assert r.status_code == 200, r.get_data(as_text=True)
    return next(a for a in sched.load_schedules()['actions'] if a['id'] == r.get_json()['schedule']['id'])


def _spent(api, seed):
    """A one-time stop an administrator planned, after its run: still listed, and off."""
    row = _once(api, seed)
    sched._record_action_run(row['id'], '2026-10-05 02:00', disable=True)
    row = next(a for a in sched.load_schedules()['actions'] if a['id'] == row['id'])
    assert (row['created_by'], row['enabled']) == ('root', False)
    return row


@pytest.mark.parametrize('edit', [
    {'enabled': True, 'schedule_type': 'daily'},
    {'enabled': True, 'date': '2026-11-05'},
    {'enabled': 1},
])
def test_a_spent_schedule_switched_back_on_acts_for_whoever_did_it(api, seed, db, cluster, edit):
    row = _edited(api, _spent(api, seed), _operator(seed), **edit)
    assert row['enabled'] and row['created_by'] == 'alice'
    db.delete_user('alice')

    sched.execute_scheduled_action(row)

    assert _sent(cluster) == [], 'VM 100 was still stopped in the name of the first creator'


@pytest.mark.parametrize('edit', [
    {'schedule_type': 'daily'},
    {'date': '2026-11-05'},
    {'schedule_type': 'weekly', 'days': ['monday']},
])
def test_other_days_to_run_on_make_the_editor_the_creator(api, seed, cluster, edit):
    assert _edited(api, _once(api, seed), _operator(seed), **edit)['created_by'] == 'alice'


def test_an_edit_that_adds_no_run_keeps_the_creator(api, seed, cluster):
    row = _schedule(api, seed.user('root', role='admin'))
    # the dialog sends the fields it did not change back as they were stored
    same = {k: row[k] for k in ('vmid', 'vm_type', 'action', 'schedule_type', 'date', 'days', 'enabled')}
    assert _edited(api, row, _operator(seed), name='nightly', time='04:00', **same)['created_by'] == 'root'
    # switching it off, and a date on a row that does not run by one
    assert _edited(api, row, _operator(seed), enabled=False, date='2026-11-05')['created_by'] == 'root'


def test_the_days_of_a_weekly_schedule_in_another_order_keep_the_creator(api, seed, cluster):
    row = _once(api, seed, schedule_type='weekly', days=['friday', 'monday'])
    row = _edited(api, row, _operator(seed), days=['monday', 'friday'])
    assert row['created_by'] == 'root'
    assert _edited(api, row, _operator(seed), days=['monday', 'sunday'])['created_by'] == 'alice'


# -- snapshot policies -------------------------------------------------------------------

@pytest.mark.parametrize('was, edit', [
    ({'enabled': False}, {'enabled': True}),
    ({'schedule': 'once', 'run_once_at': '2026-10-05T02:00:00'}, {'schedule': 'hourly'}),
    ({'schedule': 'cron', 'schedule_cron': '0 3 1 1 *'}, {'schedule_cron': '* * * * *'}),
    ({'prune_only': True}, {'prune_only': False}),
])
def test_a_policy_given_new_runs_acts_for_whoever_gave_them(api, seed, db, was, edit):
    import pegaprox.api.snapshots as snaps
    mal = _mallory(seed)
    m = _policy_cluster(api, [_vm(100)])
    boss, pid = _boss_policy(api, seed, '100')
    r = api.as_user(boss).put(f'/api/clusters/cluster_1/snapshot-policies/{pid}', json=was)
    assert r.status_code == 200 and r.get_json()['policy']['created_by'] == 'boss'
    r = api.as_user(mal).put(f'/api/clusters/cluster_1/snapshot-policies/{pid}', json=edit)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['policy']['created_by'] == 'mallory'
    db.delete_user('mallory')

    snaps._execute_policy(pid, force=True)

    assert _snapped(m) == [], 'guest 100 was still snapshotted in the name of the first creator'


def test_a_policy_edit_that_adds_no_run_keeps_the_creator(api, seed, db):
    mal = _mallory(seed)
    _policy_cluster(api, [_vm(100)])
    _boss, pid = _boss_policy(api, seed, '100')
    # a new hour, with the rest of the form sent back as it was loaded
    r = api.as_user(mal).put(f'/api/clusters/cluster_1/snapshot-policies/{pid}', json={
        'schedule': 'daily', 'schedule_at': '04:00', 'schedule_cron': '0 3 * * *', 'enabled': True})
    assert r.status_code == 200 and r.get_json()['policy']['created_by'] == 'boss'
    r = api.as_user(mal).put(f'/api/clusters/cluster_1/snapshot-policies/{pid}',
                             json={'enabled': False, 'prune_only': True})
    assert r.status_code == 200 and r.get_json()['policy']['created_by'] == 'boss'
