"""An edit or a delete of a scheduled action writes its own row and nothing else.

update_schedule and delete_schedule read the whole table, asked user_can_access_vm (which
can wait for the cluster when the pool cache is cold, and under gevent serves other
requests meanwhile), and then handed the table as read to save_schedules, a DELETE and
every row again. A schedule another tenant deleted or switched off during that wait came
back as it was, one created meanwhile went, and a stop somebody had deleted was sent to
their node. Each request runs one UPDATE or DELETE now, on the row as its checks saw it:
one moved to another guest meanwhile is answered 409 SCHEDULE_CHANGED and left alone.

NS Jan 2027
"""
import pytest

import pegaprox.api.schedules as sched
import pegaprox.utils.rbac as rbac


def _seed(db, aid, cluster_id, vmid, action='stop', enabled=1, name=None):
    db.conn.execute(
        "INSERT INTO scheduled_actions (id, cluster_id, vmid, vm_type, action, schedule_type, "
        "schedule_time, schedule_days, enabled, name, created_by, created_at) "
        "VALUES (?, ?, ?, 'qemu', ?, 'daily', '02:00', '[]', ?, ?, 'root', '2026-01-01T00:00:00')",
        (aid, cluster_id, vmid, action, enabled, name or f'{action} {vmid}'))
    db.conn.commit()


def _row(db, aid):
    r = db.conn.execute('SELECT * FROM scheduled_actions WHERE id = ?', (aid,)).fetchone()
    return dict(r) if r else None


@pytest.fixture
def lab(api, seed, db, monkeypatch):
    """Row 1 is the caller's, row 2 another tenant's; `during` runs while the per-VM check of
    the request waits for the cluster."""
    for cid in ('cluster_1', 'cluster_2'):
        api.set_manager(cid, api.make_fake_manager(cid))
    _seed(db, 1, 'cluster_1', 100)
    _seed(db, 2, 'cluster_2', 200, action='stop')
    during = []
    real = rbac.user_can_access_vm

    def waits(*a, **kw):
        while during:
            during.pop(0)()
        return real(*a, **kw)
    monkeypatch.setattr(rbac, 'user_can_access_vm', waits)
    client = api.as_user(seed.user('root', role='admin'))

    def sql(text, *args):
        def run():
            db.conn.execute(text, args)
            db.conn.commit()
        during.append(run)
    return type('Lab', (), {'client': client, 'sql': staticmethod(sql), 'db': db})


def test_an_edit_does_not_bring_back_a_row_deleted_meanwhile(lab):
    lab.sql('DELETE FROM scheduled_actions WHERE id = 2')
    r = lab.client.put('/api/schedules/1', json={'name': 'nightly stop'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _row(lab.db, 2) is None, 'the stop another tenant deleted came back'
    assert _row(lab.db, 1)['name'] == 'nightly stop'


def test_an_edit_leaves_a_row_switched_off_meanwhile_off(lab):
    lab.sql('UPDATE scheduled_actions SET enabled = 0 WHERE id = 2')
    assert lab.client.put('/api/schedules/1', json={'time': '04:00'}).status_code == 200
    assert _row(lab.db, 2)['enabled'] == 0
    assert _row(lab.db, 1)['schedule_time'] == '04:00'


def test_a_delete_keeps_a_row_created_meanwhile(lab):
    lab.sql("INSERT INTO scheduled_actions (id, cluster_id, vmid, vm_type, action, schedule_type, "
            "schedule_time, enabled) VALUES (3, 'cluster_2', 300, 'qemu', 'start', 'daily', '06:00', 1)")
    assert lab.client.delete('/api/schedules/1').status_code == 200
    assert _row(lab.db, 1) is None and _row(lab.db, 3) is not None
    assert _row(lab.db, 2) is not None


@pytest.mark.parametrize('method', ['put', 'delete'])
def test_a_row_moved_to_another_guest_meanwhile_is_a_409_and_left_as_it_is(lab, method):
    lab.sql('UPDATE scheduled_actions SET vmid = 555 WHERE id = 1')
    r = getattr(lab.client, method)('/api/schedules/1', **({'json': {'name': 'mine'}} if method == 'put' else {}))
    assert r.status_code == 409 and r.get_json()['code'] == 'SCHEDULE_CHANGED', r.get_data(as_text=True)
    row = _row(lab.db, 1)
    assert row['vmid'] == 555 and row['name'] == 'stop 100'


def test_an_edit_writes_only_the_fields_it_sends(lab):
    lab.db.conn.execute("UPDATE scheduled_actions SET last_run = '2026-10-07 02:00' WHERE id = 1")
    lab.db.conn.commit()
    assert lab.client.put('/api/schedules/1', json={'enabled': False}).status_code == 200
    row, other = _row(lab.db, 1), _row(lab.db, 2)
    assert row['enabled'] == 0 and row['last_run'] == '2026-10-07 02:00' and row['name'] == 'stop 100'
    assert row['created_at'] == other['created_at'] == '2026-01-01T00:00:00'


def test_a_retarget_makes_the_editor_the_creator_and_a_rename_does_not(lab):
    lab.db.conn.execute("UPDATE scheduled_actions SET created_by = 'alice' WHERE id = 1")
    lab.db.conn.commit()
    assert lab.client.put('/api/schedules/1', json={'name': 'renamed'}).status_code == 200
    assert _row(lab.db, 1)['created_by'] == 'alice'
    assert lab.client.put('/api/schedules/1', json={'vmid': 101}).status_code == 200
    row = _row(lab.db, 1)
    assert row['vmid'] == 101 and row['created_by'] == 'root'
