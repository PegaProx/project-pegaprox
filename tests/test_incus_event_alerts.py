"""The event alerts on an Incus cluster (background/alert_events.py, phase 4b, D19 and D20),
tick by tick against the protocol fake with a real IncusManager, the incidents in the
throwaway database and what leaves recorded at the three exits of alerts.dispatch_alert.

  * task_failed and restart_loop read the operations the manager holds: what Incus ran
    (the last listing) and what PegaProx started (kept after Incus dropped it); while
    that listing was not read or is old, no task rule changes anything
  * snapshot_age reads the snapshot list of each guest once, then again after
    SNAPSHOT_INCUS_REREAD: a snapshot deleted behind PegaProx's back leaves no task
  * backup_coverage: the job of an Incus guest is an enabled scheduled backup task of
    PegaProx; tasks that could not be read are no guest without a backup
  * incus_warning: one incident per warning, a member's heartbeat warnings as one about
    that member, one a former leader left new and that stopped counting is over; a list a
    restricted certificate may not read changes nothing; PegaProx acknowledges nothing
  * every other metric says it is not available on an Incus cluster; a confined caller
    gets the incidents of its own guests only
  * Proxmox VE and XCP-ng clusters are as before

MK Dec 2026 (#542)
"""
import json
import time
import types

import pytest

from _incus_env import lab_fake, manager_from_db, store, trusted_identity, wait_for
from _incus_parity_env import admin, tenant
from pegaprox.background import alert_events as E
from pegaprox.background import alerts as A
from pegaprox.core import incus_routes, incus_warnings as W

CID = 'inc0b4ev'
ADDRESSES = {'incus-2': '192.0.2.12:8443', 'incus-3': '192.0.2.13:8443'}
STATE = ('_tasks', '_snaps', '_backup', '_status', '_starts', '_coverage')


@pytest.fixture
def lab():
    with lab_fake(incus3='Online') as fake:
        for name, addr in ADDRESSES.items():
            fake.set_member(name, url=f'https://{addr}', _url_set=True)
            fake.members[name].pop('_node', None)
        yield fake


@pytest.fixture
def mgr(db, lab, monkeypatch):
    import pegaprox.globals as ppglobals
    for name in STATE:
        monkeypatch.setattr(E, name, {})
    monkeypatch.setattr(E, '_last_prune', [0.0])
    monkeypatch.setattr(A, '_last_eval', {})
    store(db, CID, lab, trusted_identity(lab))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    ppglobals.cluster_managers[CID] = m
    yield m
    ppglobals.cluster_managers.pop(CID, None)
    m.stop()


@pytest.fixture
def sent(monkeypatch):
    """Everything that left, at each of the three exits (as tests/test_alert_events.py)."""
    out = types.SimpleNamespace(mail=[], push=[], hooks=[])
    monkeypatch.setattr(A, '_notification_handlers', [lambda d: out.push.append(d)])
    import pegaprox.utils.webhooks as webhooks
    monkeypatch.setattr(webhooks, 'send_to_channels', lambda d, channel_ids=None: out.hooks.append((d, channel_ids)))
    monkeypatch.setattr(A, 'send_email', lambda to, subject, body, html: out.mail.append(
        (to, subject, body, html)) or (True, None))
    import pegaprox.api.helpers as helpers
    real = helpers.load_server_settings
    monkeypatch.setattr(helpers, 'load_server_settings',
                        lambda: dict(real() or {}, alert_email_recipients=['ops@example.com']))
    out.names = lambda: [d['alert_name'] for d in out.push]
    return out


def _rules(monkeypatch, *rules):
    store_ = {'alerts': [dict(r) for r in rules], 'enabled': True}
    monkeypatch.setattr(A, 'load_alerts_config', lambda: store_)
    return store_['alerts']


def _rule(metric='task_failed', rid='r1', cid=CID, **kw):
    r = {'id': rid, 'name': f'{metric} rule', 'cluster_id': cid, 'metric': metric, 'operator': 'event',
         'threshold': E._THRESHOLDS[metric][0], 'enabled': True, 'channels': ['email', 'hook1'],
         'target_type': 'cluster', 'target_id': None, 'notify_resolved': True, 'severity': 'auto'}
    if metric == 'task_failed':
        r.update(task_type='vzdump', task_status='', task_warnings=False)
    if metric == 'snapshot_age':
        r['snapshot_ignore_policy'] = True
    if metric == 'backup_coverage':
        r['backup_exclude_tags'] = ['no-backup']
    if metric == 'restart_loop':
        r['restart_window_minutes'] = 15
    r.update(kw)
    return r


def _open(db, rid=None):
    rows = [dict(r) for r in db.conn.execute("SELECT * FROM active_alerts WHERE resolved_at IS NULL").fetchall()]
    return [r for r in rows if rid is None or r['alert_id'] == rid]


def _vmid(mgr, name, project='default'):
    return mgr._cache['guest_keys'][(project, name)]


def _ran(fake, description, name, location, project='default', outcome='success', err=''):
    """An operation Incus ran and ended, which PegaProx did not start."""
    url = f'/1.0/instances/{name}' + (f'?project={project}' if project != 'default' else '')
    op = fake._new_op(project, description, {'instances': [url]}, location, None, hold=True)
    fake.finish_operation(op.id, outcome, err)
    return op


def _wall(mgr):
    off = [0.0]
    base = time.time()
    mgr._wall = lambda: base + off[0]
    return off


# --- failed tasks and restart loops ------------------------------------------------------

def test_a_failed_backup_alerts_once_and_the_next_one_that_works_resolves_it(mgr, lab, sent, monkeypatch, db):
    _rules(monkeypatch, _rule())
    off = _wall(mgr)
    now = time.time()
    _ran(lab, 'Backing up instance', 'vm1', 'incus-2', outcome='failure',
         err='Failed creating instance backup: no space left on device')
    assert mgr.refresh_now('operations')

    E.check_event_alerts(now + 30)
    vm1 = _vmid(mgr, 'vm1')
    assert sent.names() == [f'Backup of vm1 ({vm1}) failed']
    assert 'no space left on device' in sent.push[0]['message'] and 'incus-2' in sent.push[0]['message']
    (row,) = _open(db, 'r1')
    assert (row['target_type'], row['target_id'], row['object_key']) == ('vm', str(vm1), f'task:incus-2:vzdump:{vm1}')
    E.check_event_alerts(now + 90)
    assert len(sent.push) == len(sent.hooks) == len(sent.mail) == 1

    off[0] = 100
    _ran(lab, 'Backing up instance', 'vm1', 'incus-2')
    assert mgr.refresh_now('operations')
    E.check_event_alerts(now + 150)
    assert sent.names()[-1] == f'Resolved: Backup of vm1 ({vm1})' and _open(db) == []


def test_a_backup_pegaprox_started_is_seen_after_incus_dropped_it(mgr, lab, sent, monkeypatch, db):
    from pegaprox.core.incus_policy import ADMIN, Caller
    _rules(monkeypatch, _rule())
    lab.plan_operation(outcome='failure', err='Failed creating instance backup: the pool is full', duration=0)
    vm1 = _vmid(mgr, 'vm1')
    res = mgr.backup_vm('incus-2', vm1, 'qemu', caller=Caller(ADMIN, 'root', CID))
    assert res.get('success'), res
    assert lab.settle()

    def failed():
        mgr.refresh_now('operations')
        return any(t['upid'] == res['task'] and t['status'] == 'failed' for t in mgr.get_tasks())
    assert wait_for(failed), mgr.get_tasks()
    # Incus lists an ended operation a few seconds only
    lab.op_linger = 0
    lab._tick()
    assert mgr.refresh_now('operations')
    assert res['task'] not in mgr._listed_ops
    E.check_event_alerts(time.time() + 30)
    assert sent.names() == [f'Backup of vm1 ({vm1}) failed']
    assert 'the pool is full' in sent.push[0]['message']


def test_an_operation_listing_not_read_or_old_changes_no_task_rule(mgr, lab, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('restart_loop', rid='loop'))
    now = time.time()
    for _ in range(3):
        _ran(lab, 'Starting instance', 'alp1', 'incus-3')
    assert mgr.refresh_now('operations')
    E.check_event_alerts(now + 10)
    alp1 = _vmid(mgr, 'alp1')
    assert sent.names() == [f'alp1 ({alp1}) is in a restart loop']
    assert E._status[CID]['tasks']['ok'] is True

    # the listing keeps failing: a whole window later the guest is not known to be quiet
    mgr._step_ok['operations'] = mgr._mono() - 10 * mgr.stale_after('operations')
    E.check_event_alerts(now + 16 * 60)
    assert len(_open(db, 'loop')) == 1 and len(sent.push) == 1
    assert E._status[CID]['tasks']['ok'] is False and 'not listed for' in E._status[CID]['tasks']['note']
    mgr._step_ok.pop('operations')
    E.check_event_alerts(now + 17 * 60)
    assert len(_open(db, 'loop')) == 1 and len(sent.push) == 1

    # read again: quiet for a whole window, said once
    assert mgr.refresh_now('operations')
    E.check_event_alerts(now + 18 * 60)
    assert sent.names()[-1] == f'Resolved: alp1 ({alp1}) stopped restarting' and _open(db) == []


# --- snapshots ---------------------------------------------------------------------------

def test_old_snapshots_are_read_once_and_read_again_later_for_what_left_no_task(mgr, lab, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('snapshot_age', rid='snap'))
    snap = lab.add_snapshot('web1', 'old', project='tenant-a')
    snap['created_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 20 * 86400))
    lab.add_snapshot('vm1', 'fresh')
    lab.clear_calls()
    now = time.time()

    def reads():
        return [c for c in lab.calls if c.path.endswith('/snapshots') and c.method == 'GET']
    E.check_event_alerts(now)
    web1 = _vmid(mgr, 'web1', 'tenant-a')
    assert sent.names() == [f'Old snapshots on web1 ({web1})']
    assert len(reads()) == 4, 'one list per guest'
    assert {(c.path, c.query.get('project')) for c in reads()} >= {('/1.0/instances/web1/snapshots', 'tenant-a'),
                                                                   ('/1.0/instances/web1/snapshots', 'default')}

    # deleted with the CLI (or by snapshots.expiry): no task tells
    lab.instance('web1', 'tenant-a')['_snapshots'].pop('old')
    lab.clear_calls()
    E.check_event_alerts(now + 60)
    E.check_event_alerts(now + 3600)
    assert reads() == [] and len(_open(db, 'snap')) == 1
    E.check_event_alerts(now + E.SNAPSHOT_INCUS_REREAD + 1)
    assert len(reads()) == 4
    assert sent.names()[-1] == f'Resolved: old snapshots on web1 ({web1})' and _open(db) == []


# --- backup coverage ---------------------------------------------------------------------

def _scheduled(db, tid, vmid, action='backup', enabled=True, cid=CID, target_type='vm'):
    db.conn.execute(
        "INSERT INTO scheduled_tasks (id, cluster_id, name, task_type, schedule, config, enabled) "
        "VALUES (?,?,?,?,?,?,?)",
        (tid, cid, f'task {tid}', action, json.dumps({'schedule_type': 'daily', 'schedule_time': '02:00'}),
         json.dumps({'config': {}, 'action': action, 'target_type': target_type, 'target_id': str(vmid),
                     'target_node': '', 'backup_storage': 'local'}), 1 if enabled else 0))
    db.conn.commit()


def test_a_guest_in_no_scheduled_backup_task_of_pegaprox(mgr, lab, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('backup_coverage', rid='cov', threshold=0))
    web1, a_web1, vm1, alp1 = (_vmid(mgr, 'web1'), _vmid(mgr, 'web1', 'tenant-a'), _vmid(mgr, 'vm1'),
                               _vmid(mgr, 'alp1'))
    _scheduled(db, 't1', web1, target_type='lxc')
    _scheduled(db, 't2', vm1, enabled=False)
    _scheduled(db, 't3', alp1, action='snapshot')
    _scheduled(db, 't4', alp1, cid='another')
    # a container named as a VM: Incus' backup_vm refuses it, so the task covers nothing
    _scheduled(db, 't6', alp1, target_type='qemu')
    now = time.time()
    lab.clear_calls()
    E.check_event_alerts(now)
    assert sorted(sent.names()) == sorted([f'No scheduled backup covers web1 ({a_web1})',
                                           f'No scheduled backup covers vm1 ({vm1})',
                                           f'No scheduled backup covers alp1 ({alp1})'])
    assert 'no scheduled backup task of PegaProx' in sent.push[0]['message']
    assert {r['target_id'] for r in _open(db, 'cov')} == {str(a_web1), str(vm1), str(alp1)}
    assert lab.calls == [], 'the tasks are PegaProx\'s own: nothing asked of Incus'

    # tasks that cannot be read are no guest without a backup, and no guest with one
    db.conn.execute('ALTER TABLE scheduled_tasks RENAME TO scheduled_tasks_away')
    db.conn.commit()
    try:
        E.check_event_alerts(now + E.BACKUP_EVERY + 1)
    finally:
        db.conn.execute('ALTER TABLE scheduled_tasks_away RENAME TO scheduled_tasks')
        db.conn.commit()
    assert len(sent.push) == 3 and len(_open(db, 'cov')) == 3
    assert E._status[CID]['backup']['ok'] is False

    _scheduled(db, 't5', vm1)
    E.check_event_alerts(now + E.BACKUP_EVERY + 120)
    assert sent.names()[-1] == f'Resolved: vm1 ({vm1}) has a scheduled backup'
    assert {r['target_id'] for r in _open(db, 'cov')} == {str(a_web1), str(alp1)}


def test_a_task_covers_a_guest_as_the_scheduler_reads_and_runs_it(mgr, db):
    """One reading of a row for both (background/scheduler.task_of_row): an old row with
    the action in task_type and a bare config, a type of none, the guest's type, and one
    of the other type, which the backup of Incus would refuse."""
    from pegaprox.background import scheduler
    web1, vm1, alp1 = _vmid(mgr, 'web1'), _vmid(mgr, 'vm1'), _vmid(mgr, 'alp1')
    db.conn.execute(
        "INSERT INTO scheduled_tasks (id, cluster_id, name, task_type, schedule, config, enabled) "
        "VALUES (?,?,?,?,?,?,?)", ('old', CID, 'old row', 'backup', '{}', json.dumps({'target_id': str(web1)}), 1))
    db.conn.commit()
    _scheduled(db, 'a', vm1, target_type='')
    _scheduled(db, 'b', alp1, target_type='qemu')
    guests = {g['vmid']: g for g in mgr.get_vm_resources()}
    uncovered, why = E.incus_not_backed_up(CID, guests)
    assert why == ''
    assert vm1 not in uncovered and alp1 in uncovered and web1 in uncovered
    by_id = {t['id']: t for t in scheduler.load_scheduled_tasks()['tasks']}
    assert by_id['old']['target_id'] == '' and by_id['b']['target_type'] == 'qemu'
    _scheduled(db, 'c', alp1, target_type='lxc')
    assert alp1 not in E.incus_not_backed_up(CID, guests)[0]


def test_the_guests_of_a_project_incus_refuses_are_unread_not_gone(db, lab, sent, monkeypatch):
    """A restricted certificate that loses its grant on a project gets a 403 for its guests
    there: they are not read, so their open incidents stay as they are."""
    import pegaprox.globals as ppglobals
    for name in STATE:
        monkeypatch.setattr(E, name, {})
    monkeypatch.setattr(E, '_last_prune', [0.0])
    monkeypatch.setattr(A, '_last_eval', {})
    store(db, CID, lab, trusted_identity(lab, restricted=True, projects=['default', 'tenant-a']))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    ppglobals.cluster_managers[CID] = m
    try:
        _rules(monkeypatch, _rule('backup_coverage', rid='cov', threshold=0))
        a_web1, vm1 = _vmid(m, 'web1', 'tenant-a'), _vmid(m, 'vm1')
        now = time.time()
        E.check_event_alerts(now)
        assert str(a_web1) in {r['target_id'] for r in _open(db, 'cov')}
        lab.deny_project('tenant-a', m.client_fingerprint)
        assert m.refresh_now('instances')
        assert 'tenant-a' in m._projects_refused and a_web1 not in {g['vmid'] for g in m.get_vm_resources()}
        _scheduled(db, 't1', vm1)
        E.check_event_alerts(now + E.BACKUP_EVERY + 1)
        still = {r['target_id']: r for r in _open(db, 'cov')}
        assert str(a_web1) in still and str(vm1) not in still, still
        gone = db.conn.execute("SELECT COUNT(*) FROM active_alerts WHERE resolved_by = 'gone'").fetchone()[0]
        assert gone == 0
    finally:
        ppglobals.cluster_managers.pop(CID, None)
        m.stop()


# --- what Incus warns about --------------------------------------------------------------

def test_a_member_that_does_not_answer_its_heartbeat_is_one_incident_about_it(mgr, lab, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('incus_warning', rid='w'))
    lab.offline_member_warning('incus-3')                       # the leader incus-2
    lab.offline_member_warning('incus-3', reporter='incus-1')   # and another member
    assert mgr.refresh_now('warnings')
    now = time.time()
    E.check_event_alerts(now)
    assert sent.names() == ['Cluster member incus-3 does not answer the heartbeat']
    (row,) = _open(db, 'w')
    assert (row['target_type'], row['target_id'], row['object_key'], row['severity']) == \
        ('node', 'incus-3', 'incus_warning:node:incus-3:offline', 'warning')
    assert sent.hooks[0][0]['severity'] == 'warning' and '192.0.2.13:8443' not in row['object_key']

    lab.resolve_member_warnings('incus-3')
    lab.resolve_member_warnings('incus-3', reporter='incus-1')
    assert mgr.refresh_now('warnings')
    E.check_event_alerts(now + 60)
    assert sent.names()[-1] == 'Resolved: heartbeat of incus-3' and _open(db) == []
    assert lab.warning_writes == []


def test_a_heartbeat_warning_a_former_leader_left_new_is_over_once_it_stopped_counting(mgr, lab, sent,
                                                                                         monkeypatch, db):
    """The lab: the warnings two members wrote stayed new with the members back, as only
    the member that wrote one resolves it."""
    _rules(monkeypatch, _rule('incus_warning', rid='w'))
    off = [0.0]
    base = time.monotonic()
    mgr._mono = lambda: base + off[0]
    lab.offline_member_warning('incus-3', reporter='incus-1')
    assert mgr.refresh_now('warnings')
    now = time.time()
    E.check_event_alerts(now)
    assert sent.names() == ['Cluster member incus-3 does not answer the heartbeat']
    off[0] = 40
    assert mgr.refresh_now('warnings')
    E.check_event_alerts(now + 60)
    assert len(_open(db, 'w')) == 1, 'still within OFFLINE_FRESH'
    off[0] = 40 + W.OFFLINE_FRESH
    assert mgr.refresh_now('warnings')
    E.check_event_alerts(now + 120)
    assert sent.names()[-1] == 'Resolved: heartbeat of incus-3' and _open(db) == []
    assert [w['status'] for w in lab.warnings.values()] == ['new'] and lab.warning_writes == []


def test_a_warning_of_a_guest_is_about_the_guest_and_a_high_one_is_critical(mgr, lab, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('incus_warning', rid='w'), _rule('incus_warning', rid='high', threshold=2))
    a = lab.add_warning('Failed to autostart instance', 'Failed to start device "eth0"', location='incus-2',
                        project='tenant-a', entity_url='/1.0/instances/web1?project=tenant-a')
    pool = lab.add_warning('Storage pool unavailable', 'Failed mounting pool "local"', location='incus-3')
    assert mgr.refresh_now('warnings')
    E.check_event_alerts(time.time())
    web1 = _vmid(mgr, 'web1', 'tenant-a')
    rows = {(r['alert_id'], r['object_key']): r for r in _open(db)}
    assert set(rows) == {('w', f'incus_warning:vm:{web1}:{a["uuid"]}'), ('w', f'incus_warning:node:incus-3:{pool["uuid"]}'),
                         ('high', f'incus_warning:node:incus-3:{pool["uuid"]}')}
    g = rows[('w', f'incus_warning:vm:{web1}:{a["uuid"]}')]
    assert (g['target_type'], g['target_id'], g['severity']) == ('vm', str(web1), 'warning')
    assert 'Failed to start device' in g['message'] and 'incus-2' in g['message']
    p = rows[('high', f'incus_warning:node:incus-3:{pool["uuid"]}')]
    assert (p['target_type'], p['target_id'], p['severity']) == ('node', 'incus-3', 'critical')
    assert f'Incus warns about web1 ({web1}): Failed to autostart instance' in sent.names()
    assert E.object_vmid(g['object_key']) == web1 and E._target_key_of(p['object_key']) == 'node:incus-3'


def test_a_list_a_restricted_certificate_may_not_read_changes_nothing(mgr, lab, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('incus_warning', rid='w'))
    lab.add_warning('Network unavailable', 'incusbr1 is down', location='incus-2')
    assert mgr.refresh_now('warnings')
    now = time.time()
    E.check_event_alerts(now)
    assert len(_open(db, 'w')) == 1
    lab.fail('/1.0/warnings', kind='status', status=403, message='Certificate is restricted', times=None)
    lab.warnings.clear()
    mgr.refresh_now('warnings')
    E.check_event_alerts(now + 60)
    assert len(_open(db, 'w')) == 1 and len(sent.push) == 1, 'a 403 is no list without warnings'
    note = E._status[CID]['incus_warnings']
    assert note['ok'] is False and '403' in note['note']


def test_a_warning_cut_off_the_list_is_no_warning_gone(mgr, lab, sent, monkeypatch, db):
    """The list keeps WARNINGS_MAX rows, the high ones first. A rule whose severity reaches
    down to what was cut sees no whole list: it resolves nothing, the warning cut off is still
    there. A rule above the cut sees its rows whole and resolves what Incus resolved."""
    monkeypatch.setattr(W, 'WARNINGS_MAX', 2)
    _rules(monkeypatch, _rule('incus_warning', rid='w'), _rule('incus_warning', rid='high', threshold=2))
    low = lab.add_warning('Proxy bridge netfilter not enabled', 'br_netfilter is not loaded', location='incus-1',
                          severity='low')
    pool = lab.add_warning('Storage pool unavailable', 'Failed mounting pool "local"', location='incus-3',
                           severity='high')
    assert mgr.refresh_now('warnings')
    now = time.time()
    E.check_event_alerts(now)
    low_key, pool_key = f'incus_warning:node:incus-1:{low["uuid"]}', f'incus_warning:node:incus-3:{pool["uuid"]}'
    assert {r['object_key'] for r in _open(db, 'w')} == {low_key, pool_key}
    assert {r['object_key'] for r in _open(db, 'high')} == {pool_key}
    # Incus resolves the pool's, and two high ones more push the low one off the list
    lab.warnings[pool['uuid']]['status'] = 'resolved'
    for i in range(2):
        lab.add_warning('Network unavailable', f'incusbr{i} is down', location='incus-2', severity='high')
    assert mgr.refresh_now('warnings')
    rows = mgr.get_warnings()
    assert (len(rows), rows.cut, rows.cut_rank) == (2, 1, W._RANK['low'])
    E.check_event_alerts(now + 60)
    assert {low_key, pool_key} <= {r['object_key'] for r in _open(db, 'w')}
    assert pool_key not in {r['object_key'] for r in _open(db, 'high')}
    resolved = [d for d in sent.push if d['alert_name'].startswith('Resolved')]
    assert len(resolved) == 1 and 'incus-3' in resolved[0]['alert_name'], [d['alert_name'] for d in resolved]
    assert '1 more not kept' in E._status[CID]['incus_warnings']['note']


def test_every_other_rule_on_incus_says_it_is_not_available_there(mgr, lab, sent, monkeypatch, db):
    others = [m for m in E.EVENT_METRICS if m not in E.INCUS_METRICS and m != 'qnetd']
    _rules(monkeypatch, *[_rule(m, rid=f'x{i}') for i, m in enumerate(others)])
    lab.clear_calls()
    E.check_event_alerts(time.time())
    for i, m in enumerate(others):
        assert A._last_eval[f'x{i}']['reason'] == f"'{m}' is not available on an Incus cluster", m
    assert lab.calls == [] and sent.push == []


def test_an_incus_cluster_not_connected_says_only_that(mgr, lab, sent, monkeypatch, db):
    _rules(monkeypatch, _rule(), _rule('incus_warning', rid='w'))
    mgr.is_connected = False
    E.check_event_alerts(time.time())
    assert A._last_eval['r1']['reason'] == A._last_eval['w']['reason'] == f"cluster '{CID}' not connected"


def test_a_confined_caller_gets_the_incidents_of_its_own_guests_only(api, seed, mgr, lab, sent, monkeypatch, db):
    from pegaprox.core.config import save_config
    api.set_manager(CID, mgr)
    save_config()
    _rules(monkeypatch, _rule('incus_warning', rid='w'))
    lab.add_warning('Failed to autostart instance', 'a', location='incus-2', project='tenant-a',
                    entity_url='/1.0/instances/web1?project=tenant-a')
    lab.add_warning('Failed to autostart instance', 'd', location='incus-1', entity_url='/1.0/instances/web1')
    lab.add_warning('Storage pool unavailable', 'p', location='incus-3')
    lab.offline_member_warning('incus-3')
    assert mgr.refresh_now('warnings')
    E.check_event_alerts(time.time())
    assert len(_open(db, 'w')) == 4
    url = f'/api/clusters/{CID}/active-alerts'
    assert 'alerts.get_active_alerts' in incus_routes.INCUS_ENDPOINTS
    every = admin(api, seed).get(url).get_json()['active_alerts']
    assert len(every) == 4
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']}, cid=CID)
    mine = tina.get(url).get_json()['active_alerts']
    web1 = _vmid(mgr, 'web1', 'tenant-a')
    assert [i['object_key'] for i in mine] == [k for k in (r['object_key'] for r in _open(db, 'w'))
                                               if k.startswith(f'incus_warning:vm:{web1}:')]
    other = tenant(api, seed, 'otto', {'tenant-b': ['vm.view']}, cid=CID)
    assert other.get(url).get_json()['active_alerts'] == []


# --- the rule ----------------------------------------------------------------------------

def test_an_incus_warning_rule_takes_a_severity_and_watches_an_incus_cluster_only(mgr, monkeypatch):
    rule = {'cluster_id': CID, 'metric': 'incus_warning', 'target_type': 'node', 'target_id': 'incus-3'}
    assert E.normalize_rule(rule, {'threshold': 2}) is None
    assert (rule['operator'], rule['threshold'], rule['target_type'], rule['target_id']) == \
        ('event', 2, 'node', 'incus-3')
    assert 'from 0 to 2' in E.normalize_rule({'cluster_id': CID, 'metric': 'incus_warning'}, {'threshold': 3})
    import pegaprox.globals as ppglobals
    ppglobals.cluster_managers['pve1x'] = _Pve()
    try:
        assert E.normalize_rule({'cluster_id': 'pve1x', 'metric': 'incus_warning'}, {}) == \
            'an Incus warning rule watches an Incus cluster'
        # every other metric of a Proxmox VE cluster as before
        r = {'cluster_id': 'pve1x', 'metric': 'task_failed'}
        assert E.normalize_rule(r, {}) is None and r['task_type'] == 'vzdump'
    finally:
        ppglobals.cluster_managers.pop('pve1x', None)


# --- Proxmox VE and XCP-ng as before ----------------------------------------------------

class _Resp:
    def __init__(self, code, data):
        self.status_code, self._data = code, data

    def json(self):
        return {'data': self._data}


class _Pve:
    host, api_port, is_connected, cluster_type = 'pve.example', 8006, True, 'proxmox'

    def __init__(self):
        self.config = types.SimpleNamespace(name='Testi')
        self.paths, self.calls = {}, []
        self.get_warnings = self.snapshot_times = None   # nothing of Incus may be asked

    def _api_get(self, url, timeout=10):
        path = url.split('/api2/json', 1)[1]
        self.calls.append(path)
        hit = self.paths.get(path)
        return _Resp(404, None) if hit is None else _Resp(*hit)

    def get_vm_resources(self, max_age=0):
        return [{'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'running'}]


@pytest.fixture
def pve(db, monkeypatch):
    import pegaprox.globals as ppglobals
    for name in STATE:
        monkeypatch.setattr(E, name, {})
    monkeypatch.setattr(A, '_last_eval', {})
    c = _Pve()
    ppglobals.cluster_managers['c1'] = c
    yield c
    ppglobals.cluster_managers.pop('c1', None)


def test_a_proxmox_cluster_reads_and_says_what_it_did_before(pve, sent, monkeypatch, db):
    now = 1_790_000_000.0
    _rules(monkeypatch, _rule(cid='c1'), _rule('backup_coverage', rid='cov', cid='c1', threshold=0),
           _rule('incus_warning', rid='w', cid='c1'))
    pve.paths['/cluster/tasks'] = (200, [{'upid': 'U1', 'node': 'pve1', 'type': 'vzdump', 'id': '101',
                                          'starttime': now - 90, 'endtime': now - 60, 'status': 'job errors'}])
    pve.paths['/cluster/backup-info/not-backed-up'] = (200, [{'vmid': 101, 'type': 'qemu', 'name': 'web01'}])
    E.check_event_alerts(now)
    assert sorted(sent.names()) == ['Backup of web01 (101) failed', 'No backup job covers web01 (101)']
    assert pve.calls.count('/cluster/tasks') == 1 and pve.calls.count('/cluster/backup-info/not-backed-up') == 1
    assert 'is in no backup job of Testi' in [d['message'] for d in sent.push if d['metric'] == 'backup_coverage'][0]
    assert A._last_eval['w']['reason'] == 'Incus warnings are read on an Incus cluster only'
    assert {r['object_key'] for r in _open(db)} == {'task:pve1:vzdump:101', 'vm:101'}


def test_an_xcpng_cluster_keeps_its_reason(pve, sent, monkeypatch, db):
    pve.cluster_type = 'xcpng'
    _rules(monkeypatch, _rule(cid='c1'), _rule('snapshot_age', rid='s', cid='c1'))
    E.check_event_alerts(1_790_000_000.0)
    assert A._last_eval['r1']['reason'] == A._last_eval['s']['reason'] == \
        "cluster 'c1' not connected (or not Proxmox VE)"
    assert pve.calls == []


def test_the_object_keys_of_before_name_what_they_named():
    assert [E.object_vmid(k) for k in ('vm:101', 'replication:102-0', 'task:pve1:vzdump:103', 'xcrepl:104:j',
                                       'zfs:pve1:tank', 'incus_warning:node:incus-3:offline')] == \
        [101, 102, 103, 104, None, None]
    assert [E._target_key_of(k) for k in ('task:pve1:vzdump:', 'zfs:pve2:tank', 'ceph', 'incus_warning:node::x')] == \
        ['node:pve1', 'node:pve2', '', '']
