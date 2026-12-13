"""Which copy counts, said by an admin (#806): POST .../authority {vmids, side, confirm}.

side=source undoes a failover whose copy on the target never ran (an interrupted run, a
click by mistake): the mark goes, the target copy is the job's replica again and the source
copy is released from its fence. A copy that ran is refused - that is a failback or a
discard. Marks of an earlier version land in review on the upgrade: nothing is fenced until
an admin says side=target (or source).
MK Dec 2026
"""
import json

import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence
from pegaprox.core.db import _replay_sr_failover_state

from _sr_two_sites import audit, job, pair, plan, row


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    return seed.db, a, b, clock, admin


def _marked(db, a, b, state='owed'):
    """A mark whose start never happened: the source copy fenced by the loop, the replica on
    the target untouched since and stopped."""
    g = a.add(100, status='stopped', tags='prod')
    a.add_ha(100, state='stopped')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, last_snapshot='')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_at = ?, failed_over_vmid = 9100, "
               "fence_state = ?, failback_base = 'xcincr-j100-7' WHERE vmid = 100", (sr_fence._stamp(), state))
    rep.config['tags'] = sr_fence.TAG_ACTIVE
    if state == 'owed':
        sr_fence.tick()
        assert row(db, 100)['fence_state'] == 'fenced'
    return g, rep


def _say(admin, side, **kw):
    body = {'vmids': [100], 'side': side, 'confirm': 'DR plan'}
    body.update(kw)
    return admin.post('/api/site-recovery/plans/p1/authority', json=body)


def test_a_failover_whose_copy_never_ran_is_undone(two):
    db, a, b, clock, admin = two
    g, rep = _marked(db, a, b)
    before_tags = 'prod'
    r = _say(admin, 'source')
    assert r.status_code == 200, r.get_json()
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['failback_base']) == ('', 'release', '')
    # the copy on the target is the job's replica again, with the base it had
    assert set(rep.tags) == {'pegaprox-replica', 'xcrepl-job-j100'} and rep.config['onboot'] == 0
    assert db.query_one("SELECT last_snapshot FROM cross_cluster_replications WHERE id = 'j100'")['last_snapshot'] \
        == 'xcincr-j100-7'
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == '' and g.config.get('tags') == before_tags and g.link_up() == ['net0']
    assert g.config['onboot'] == 1
    assert any('undone' in d for d in audit(db, 'site_recovery.authority'))


def test_a_copy_that_ran_on_the_target_is_not_undone(two):
    db, a, b, clock, admin = two
    g, rep = _marked(db, a, b)
    clock.pause(5)
    b.pve_start(9100)
    rep.status, rep.started_at = 'stopped', None     # ran, and was stopped again
    r = _say(admin, 'source')
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_TARGET_RAN'
    b.pve_start(9100)
    assert _say(admin, 'source').get_json()['code'] == 'SR_TARGET_RAN'
    assert row(db, 100)['failed_over'] == 'emergency'


def test_a_target_whose_tasks_cannot_be_read_changes_nothing(two, monkeypatch):
    db, a, b, clock, admin = two
    _marked(db, a, b)
    real = b._api_get

    def no_tasks(url, params=None, **kw):
        if url.endswith('/tasks'):
            raise ConnectionError('task list unreadable')
        return real(url, params=params, **kw)
    monkeypatch.setattr(b, '_api_get', no_tasks)
    r = _say(admin, 'source')
    assert r.status_code == 503 and row(db, 100)['failed_over'] == 'emergency'


def test_the_typed_name_and_the_side_are_asked(two):
    db, a, b, clock, admin = two
    _marked(db, a, b)
    assert _say(admin, 'source', confirm='DR').get_json()['code'] == 'SR_CONFIRM'
    assert _say(admin, 'both').status_code == 400
    # side=target is for a mark waiting for review only
    assert _say(admin, 'target').status_code == 409


def test_a_mark_of_an_earlier_version_waits_for_review_and_is_fenced_once_confirmed(two):
    db, a, b, clock, admin = two
    g, rep = _marked(db, a, b, state='review')
    sr_fence.tick()
    assert a.writes == [], 'a review mark was fenced without an answer'
    r = _say(admin, 'target')
    assert r.status_code == 200
    assert row(db, 100)['fence_state'] == 'owed'
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced' and g.config['onboot'] == 0


def test_a_review_mark_can_go_to_the_source_while_its_target_copy_is_stopped(two):
    db, a, b, clock, admin = two
    g, rep = _marked(db, a, b, state='review')
    # its start history is too old to be trusted: stopped and the name typed are enough
    b.tasks.clear()
    r = _say(admin, 'source')
    assert r.status_code == 200, r.get_json()
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state']) == ('', '')
    # a review copy may have run on the target long ago: its old base does not come back
    assert db.query_one("SELECT last_snapshot FROM cross_cluster_replications WHERE id = 'j100'")['last_snapshot'] == ''


def test_an_upgrade_puts_emergency_marks_into_review_and_planned_ones_to_gone(db):
    c = db.conn
    c.execute('DROP TABLE site_recovery_vms')
    c.execute("CREATE TABLE site_recovery_vms (id TEXT PRIMARY KEY, plan_id TEXT NOT NULL, vmid INTEGER NOT NULL, "
              "vm_name TEXT DEFAULT '', vm_type TEXT DEFAULT 'qemu', boot_group INTEGER DEFAULT 0, "
              "boot_delay INTEGER DEFAULT 30, replication_job_id TEXT DEFAULT '', target_vmid INTEGER, "
              "notes TEXT DEFAULT '', failed_over TEXT DEFAULT '', failed_over_at TEXT DEFAULT '', "
              "failed_over_vmid INTEGER)")
    for i, mark in enumerate(('emergency', 'planned', '')):
        c.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, failed_over) VALUES (?, 'p1', ?, ?)",
                  (f'r{i}', 100 + i, mark))
    # a plan whose last run went through was left unarmed before; the upgrade does not arm it
    for pid, status in (('done', 'completed'), ('idle', 'ready'), ('broke', 'failed')):
        c.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, status, "
                  "auto_failover) VALUES (?, 'g', ?, 'a', 'b', ?, 1)", (pid, pid, status))
    c.commit()
    db._init_db()
    got = {r['vmid']: r['fence_state'] for r in db.query('SELECT vmid, fence_state FROM site_recovery_vms')}
    assert got == {100: 'review', 101: 'gone', 102: ''}
    armed = {r['id']: r['auto_failover'] for r in db.query('SELECT id, auto_failover FROM site_recovery_plans')}
    assert armed == {'done': 0, 'idle': 1, 'broke': 1}
    idx = {r[1] for r in c.execute("PRAGMA index_list(site_recovery_vms)").fetchall()}
    assert {'idx_sr_vms_fence', 'idx_sr_vms_fovmid'} <= idx
    # a second start changes nothing
    db.execute("UPDATE site_recovery_vms SET fence_state = 'fenced' WHERE vmid = 100")
    db._init_db()
    assert db.query_one('SELECT fence_state FROM site_recovery_vms WHERE vmid = 100')['fence_state'] == 'fenced'


def test_marks_replayed_from_old_events_get_the_same_duty(db):
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster) "
               "VALUES ('p1', 'g', 'P', 'a', 'b')")
    for vmid in (100, 101):
        db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid) VALUES (?, 'p1', ?)", (f'r{vmid}', vmid))
    for i, (kind, vmid) in enumerate((('emergency', 100), ('planned', 101))):
        db.execute("INSERT INTO site_recovery_events (id, plan_id, event_type, status, started_at, completed_at, "
                   "details) VALUES (?, 'p1', ?, 'completed', ?, ?, ?)",
                   (f'e{i}', kind, f'2026-10-0{i + 1}T10:00:00', f'2026-10-0{i + 1}T10:00:00',
                    json.dumps({str(vmid): {'success': True}})))
    assert _replay_sr_failover_state(db.conn.cursor()) == 2
    db.conn.commit()
    got = {r['vmid']: (r['failed_over'], r['fence_state'])
           for r in db.query('SELECT vmid, failed_over, fence_state FROM site_recovery_vms')}
    assert got == {100: ('emergency', 'review'), 101: ('planned', 'gone')}
