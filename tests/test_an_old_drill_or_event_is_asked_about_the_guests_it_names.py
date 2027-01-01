"""A stored drill or event of a plan opens only to who may view the guests it names.

The check rows of a drill and the details of an event describe the guests the plan had at
the time of the run. The read routes authorized the caller against the plan's guests of
today (_authz_plan_vms), so as soon as an operator removed a guest from a shared plan, an
account confined to the remaining guests could read that guest's replication, HA and
failover state out of every earlier run. A drill now keeps the guests it checked, an event
names them in its details, and a guest that left the plan is asked about on its own. A drill
from before that list is for a caller not confined on the plan's clusters. MK Jan 2027
"""
import json
from datetime import datetime

import pegaprox.api.dr_drill as drill

SRC, DST = 'cluster_1', 'cluster_2'


def _plan(db, vmids=(100, 200)):
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster) "
               "VALUES ('p1', 'g1', 'web tier', ?, ?)", (SRC, DST))
    for vmid in vmids:
        db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, boot_group) "
                   "VALUES (?, 'p1', ?, ?, 0)", (f'p1-{vmid}', vmid, f'vm{vmid}'))


def _drilled(db, drill_id='d1'):
    db.execute("INSERT INTO dr_drills (id, plan_id, plan_name, started_at, status, started_by) "
               "VALUES (?, 'p1', 'web tier', ?, 'running', 'root')", (drill_id, datetime.now().isoformat()))
    drill._execute_drill(drill_id)


def _event(db, event_id, kind, details):
    db.execute("INSERT INTO site_recovery_events (id, plan_id, event_type, status, started_at, completed_at, "
               "details, triggered_by) VALUES (?, 'p1', ?, 'completed', '2026-01-01T10:00:00', "
               "'2026-01-01T10:05:00', ?, 'root')", (event_id, kind, json.dumps(details)))


def _people(seed):
    """carol, whom a VM-ACL confines to guest 100, and dave, who is not confined at all."""
    seed.tenant('acme', clusters=[SRC, DST])
    carol = seed.user('carol', role='viewer', tenant_id='acme')
    dave = seed.user('dave', role='viewer', tenant_id='acme')
    seed.vm_acl(SRC, 100, ['carol'])
    return carol, dave


def _take_out(db, vmid):
    db.execute("DELETE FROM site_recovery_vms WHERE plan_id = 'p1' AND vmid = ?", (vmid,))


def test_a_drill_notes_the_guests_it_checked(db):
    _plan(db)
    _drilled(db)
    assert json.loads(db.query_one("SELECT vms FROM dr_drills WHERE id = 'd1'")[0]) == [[100, 'qemu'], [200, 'qemu']]


def test_a_drill_stays_closed_after_its_other_guest_left_the_plan(api, seed, db):
    carol, dave = _people(seed)
    _plan(db)
    _drilled(db, 'd1')
    assert api.as_user(carol).get('/api/dr-drills/d1').status_code == 404

    _take_out(db, 200)
    _drilled(db, 'd2')      # drilled again with guest 100 as the plan's only guest

    assert api.as_user(carol).get('/api/dr-drills/d1').status_code == 404
    own = api.as_user(carol).get('/api/dr-drills/d2')
    assert own.status_code == 200 and 'vms' not in own.get_json()
    assert 'vmid 200' not in json.dumps(own.get_json())
    listed = api.as_user(carol).get('/api/site-recovery/plans/p1/drills').get_json()['drills']
    assert [d['id'] for d in listed] == ['d2'] and 'vms' not in listed[0]

    # nothing changes for the account that is not confined: both drills
    assert api.as_user(dave).get('/api/dr-drills/d1').status_code == 200
    listed = api.as_user(dave).get('/api/site-recovery/plans/p1/drills').get_json()['drills']
    assert sorted(d['id'] for d in listed) == ['d1', 'd2']


def test_a_drill_that_noted_no_guests_is_for_the_unconfined(api, seed, db):
    carol, dave = _people(seed)
    _plan(db, vmids=(100,))
    # a row as an older version wrote it: no record of the guests its checks describe
    db.execute("INSERT INTO dr_drills (id, plan_id, plan_name, started_at, status, started_by) "
               "VALUES ('old', 'p1', 'web tier', '2026-01-01', 'warned', 'root')")
    assert api.as_user(carol).get('/api/dr-drills/old').status_code == 404
    assert api.as_user(carol).get('/api/site-recovery/plans/p1/drills').get_json() == {'drills': []}
    assert api.as_user(dave).get('/api/dr-drills/old').status_code == 200


def test_an_event_stays_closed_after_its_other_guest_left_the_plan(api, seed, db):
    carol, dave = _people(seed)
    _plan(db)
    _event(db, 'e-fo', 'planned', {'100': {'success': True, 'vm_name': 'vm100'},
                                   '200': {'success': False, 'error': 'no replica', 'vm_name': 'vm200'}})
    _event(db, 'e-test', 'test', {'results': {'100': {'success': True}, '200': {'success': True}},
                                  'test_vmids': [], 'counts': {'ok': 2, 'failed': 0, 'total': 2}})
    _event(db, 'e-own', 'test', {'results': {'100': {'success': True}}, 'test_vmids': [],
                                 'counts': {'ok': 1, 'failed': 0, 'total': 1}})
    _event(db, 'e-pre', 'planned', {'preflight_issues': [], 'aborted': 'before any VM moved'})
    assert api.as_user(carol).get('/api/site-recovery/plans/p1/events').status_code == 403

    _take_out(db, 200)

    r = api.as_user(carol).get('/api/site-recovery/plans/p1/events')
    assert r.status_code == 200
    assert sorted(e['id'] for e in r.get_json()) == ['e-own', 'e-pre']
    assert 'vm200' not in r.get_data(as_text=True)
    r = api.as_user(dave).get('/api/site-recovery/plans/p1/events')
    assert sorted(e['id'] for e in r.get_json()) == ['e-fo', 'e-own', 'e-pre', 'e-test']


def test_a_database_from_before_gets_the_column(db):
    import pegaprox.core.db as dbmod
    db.conn.execute('DROP TABLE dr_drills')
    db.conn.execute("CREATE TABLE dr_drills (id TEXT PRIMARY KEY, plan_id TEXT NOT NULL, plan_name TEXT DEFAULT '', "
                    "started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL DEFAULT 'running', "
                    "summary TEXT DEFAULT '', started_by TEXT DEFAULT '', pass_count INTEGER DEFAULT 0, "
                    "warn_count INTEGER DEFAULT 0, fail_count INTEGER DEFAULT 0, "
                    "rpo_breach_seconds INTEGER DEFAULT 0, estimated_rto_seconds INTEGER DEFAULT 0)")
    db.conn.execute("INSERT INTO dr_drills (id, plan_id, started_at) VALUES ('old', 'p1', '2026-01-01')")
    db.conn.commit()
    # reopen the same file the way a restart does, so that _init_db runs on the old table
    db.conn.close()
    dbmod._db = None
    dbmod.PegaProxDB._instance = None
    db = dbmod.get_db()
    assert db.query_one("SELECT vms FROM dr_drills WHERE id = 'old'")[0] is None


def test_an_admin_still_reads_every_old_run(api, seed, db):
    _people(seed)
    root = seed.user('root', role='admin')
    _plan(db)
    _drilled(db, 'd1')
    _event(db, 'e-fo', 'planned', {'100': {'success': True}, '200': {'success': True}})
    _take_out(db, 200)
    assert api.as_user(root).get('/api/dr-drills/d1').status_code == 200
    assert [e['id'] for e in api.as_user(root).get('/api/site-recovery/plans/p1/events').get_json()] == ['e-fo']


def test_a_guest_that_left_the_plan_and_that_the_caller_may_view_keeps_the_run_open(api, seed, db):
    carol, _dave = _people(seed)
    seed.vm_acl(SRC, 200, ['carol'])
    _plan(db)
    _drilled(db, 'd1')
    _take_out(db, 200)
    assert api.as_user(carol).get('/api/dr-drills/d1').status_code == 200
