"""A cluster in maintenance can be paused: PegaProx keeps its configuration and makes no
call to it until it is resumed, and a resume brings it back as a start of PegaProx does.

The manager of a paused cluster stays in cluster_managers, built and never started: it is
not connected and never connects (the login, the API session and SSH all refuse). So the
loops that leave out a cluster that is not connected leave this one out as well, and the
lists, the RBAC and the cleanups that go by cluster_managers still find it. The tests below
hold the field's round trip, the routes, those refusals, and the loops that needed a check
of their own because "not connected" meant something else to them: an outage to the site
recovery heartbeat, a due job to the schedulers, a rule that reads the database only to the
event alerts, a node HA cluster to the reach of PegaProx's own HA.

MK Dec 2026
"""
import threading
import types

import pytest

import pegaprox.api.clusters as clusters_api
import pegaprox.globals as ppglobals
from pegaprox.core import config as config_mod
from pegaprox.core import ha
from pegaprox.core.manager import ClusterPaused, PegaProxManager, hold_paused
from pegaprox.models.tasks import PegaProxConfig

ROW = {'name': 'lab', 'host': '127.0.0.1', 'api_port': 9, 'user': 'root@pam', 'pass': 'pw',
       'ssh_key': '-----BEGIN KEY-----'}
PAUSE = {'paused': True, 'paused_by': 'alice', 'paused_at': '2026-12-02T09:00:00+00:00',
         'paused_note': 'switch swap in rack 4'}


def _mgr(cid='c1', **kw):
    return PegaProxManager(cid, PegaProxConfig(dict(ROW, **kw)))


@pytest.fixture
def managers():
    """cluster_managers as the routes and loops see it, empty before and after."""
    ppglobals.cluster_managers.clear()
    yield ppglobals.cluster_managers
    ppglobals.cluster_managers.clear()


# --- the field --------------------------------------------------------------------------

def test_the_pause_survives_a_round_trip(db, managers):
    """Save, load, the config object, the save of the running config, and a save that does
    not carry the fields (a restore from an older backup): the pause stays in each."""
    db.save_cluster('c1', dict(ROW, **PAUSE))
    for row in (db.get_cluster('c1'), db.get_all_clusters()['c1']):
        assert {k: row[k] for k in PAUSE} == PAUSE

    cfg = PegaProxConfig(db.get_cluster('c1'))
    assert (cfg.paused, cfg.paused_by, cfg.paused_at, cfg.paused_note) == tuple(PAUSE.values())

    managers['c1'] = PegaProxManager('c1', cfg)
    assert config_mod.save_config()
    assert {k: db.get_cluster('c1')[k] for k in PAUSE} == PAUSE

    db.save_cluster('c1', dict(ROW))
    assert {k: db.get_cluster('c1')[k] for k in PAUSE} == PAUSE

    # and the behaviour it is for
    assert managers['c1'].ssh_blocked_reason() == 'CLUSTER_PAUSED'


def test_an_existing_cluster_is_not_paused(db):
    db.save_cluster('c2', dict(ROW))
    row = db.get_cluster('c2')
    assert row['paused'] is False and row['paused_by'] == row['paused_note'] == ''
    assert PegaProxConfig(row).paused is False
    assert PegaProxConfig({'name': 'x', 'host': 'h', 'user': 'u', 'paused': 'yes'}).paused is False


# --- nothing goes out -----------------------------------------------------------------

def test_a_paused_cluster_is_not_logged_in_to(monkeypatch):
    import pegaprox.core.manager as mgrmod
    opened = []
    monkeypatch.setattr(mgrmod.requests, 'Session', lambda *a, **k: opened.append(1) or 1 / 0)
    m = _mgr(**PAUSE)
    assert m.connect_to_proxmox() is False
    assert opened == [] and m.is_connected is False


def test_a_pause_while_a_login_waits_tries_no_other_host(monkeypatch):
    """MK Dec 2026 - the pause landed while the login to the first host waited for an answer:
    that one timed out, and the loop went on to log in at a fallback host."""
    import requests
    import pegaprox.core.manager as mgrmod
    m = _mgr(fallback_hosts=['10.9.0.2'])
    asked = []

    class _Login:
        def __init__(self, *a, **k):
            self.verify, self.headers, self.cookies = True, {}, {}

        def mount(self, *a, **k):
            pass

        def post(self, url, data=None, timeout=None, **kw):
            asked.append(url.split('//')[1].split(':')[0])
            m.config.paused = True          # the admin paused it meanwhile
            raise requests.exceptions.ConnectTimeout('no answer')

        def get(self, url, **kw):
            return self.post(url)

        def close(self):
            pass
    monkeypatch.setattr(mgrmod.requests, 'Session', _Login)
    assert m.connect_to_proxmox() is False
    assert asked == ['127.0.0.1'] and m.is_connected is False and m._ticket is None


def test_no_api_call_leaves_for_a_paused_cluster():
    """The session every route and loop sends through refuses, as a ConnectionError, which
    every caller already takes as a cluster that does not answer."""
    m = _mgr(**PAUSE)
    with pytest.raises(ClusterPaused):
        m._create_session()
    import requests
    assert issubclass(ClusterPaused, requests.exceptions.ConnectionError)
    assert _mgr()._create_session() is not None


def test_no_ssh_to_a_paused_cluster():
    from pegaprox.utils.ssh import ssh_blocked_for
    m = _mgr(**PAUSE)
    assert m.ssh_blocked_reason() == 'CLUSTER_PAUSED'
    assert m._ssh_connect('127.0.0.1') is None
    assert m.ssh_diagnose('pve1')[0] == 'CLUSTER_PAUSED'
    # a manager without its own reason (an XCP-ng pool) answers by the config
    pool = types.SimpleNamespace(config=types.SimpleNamespace(paused=True, ssh_disabled=False))
    assert ssh_blocked_for(pool) == 'CLUSTER_PAUSED'


def test_the_node_shell_and_the_connected_check_say_paused(api):
    from pegaprox.api.helpers import get_connected_manager, node_shell_refusal, CLUSTER_PAUSED_TEXT
    m = _mgr(**PAUSE)
    assert node_shell_refusal(m) == CLUSTER_PAUSED_TEXT
    ppglobals.cluster_managers['c1'] = m
    with api.app.test_request_context('/'):
        got, (resp, code) = get_connected_manager('c1')
    assert got is None and code == 503
    assert resp.get_json()['paused'] is True and resp.get_json()['code'] == 'CLUSTER_PAUSED'


def test_hold_stops_the_threads_and_switches_nothing_off():
    """Not stop(): that one writes ha_enabled off into the config and stops the self-fence
    agents on the nodes, and the next save would keep HA off after the resume."""
    m = _mgr(ha_enabled=True, **PAUSE)
    m.hold()
    assert m.stop_event.is_set() and m.ha_heartbeat_stop.is_set()
    assert m.running is False and m.is_connected is False and m.session is None
    assert m.ha_enabled is False and m.config.ha_enabled is True


def test_a_stopped_manager_says_it_is_blocked_instead_of_raising():
    """stop() blocks the logins of the object for good (inf), and the breaker turned that
    into int(inf): an OverflowError out of connect_to_proxmox instead of False."""
    m = _mgr()
    m.stop_event.set()
    m.running = True
    m.thread = None
    m.stop_ha_monitor = lambda: None
    m.stop()
    assert m._is_auth_blocked()[0] is True
    assert m.connect_to_proxmox() is False


def test_the_reach_of_pegaprox_ha_leaves_a_paused_cluster_out(monkeypatch, managers):
    """measure_reach asks every cluster with node HA for its API. A held manager is one
    whose monitor does not run, and is left out by the filter that was there."""
    asked = []
    monkeypatch.setattr(ha, '_reaches', lambda mgr: asked.append(mgr) or True)
    m = _mgr(ha_enabled=True, **PAUSE)
    hold_paused(m)
    managers['c1'] = m
    assert ha.measure_reach() == {}
    assert asked == []


# --- a start ----------------------------------------------------------------------------

def test_a_paused_cluster_is_built_and_not_started(db, monkeypatch, managers):
    from pegaprox.app import _start_managers
    from pegaprox.core.xcpng import XcpngManager
    started = []
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: started.append(self.id))
    monkeypatch.setattr(XcpngManager, 'start', lambda self: started.append(self.id))

    _start_managers({'c1': dict(ROW, ha_enabled=True, **PAUSE),
                     'x1': dict(ROW, cluster_type='xcpng', **PAUSE)}, only=())

    assert started == []
    pve, pool = managers['c1'], managers['x1']
    assert pve.config.paused and pve.running is False and pve.stop_event.is_set()
    assert pve.ha_enabled is False and pve.config.ha_enabled is True
    assert pool.stop_event.is_set() and pool.connect() is False


# --- the routes ---------------------------------------------------------------------------

@pytest.fixture
def audited(monkeypatch):
    said = []
    monkeypatch.setattr(clusters_api, 'log_audit', lambda user, action, details=None, **kw:
                        said.append((user, action, details, kw.get('cluster'))))
    return said


@pytest.fixture
def lab(api, seed, db, managers):
    """An admin, and the cluster c1 with a manager that is built and never started."""
    admin = seed.user('root', role='admin', tenant_id='default')
    db.save_cluster('c1', dict(ROW))
    m = _mgr()
    managers['c1'] = m
    return types.SimpleNamespace(api=api, seed=seed, db=db, mgr=m, admin=api.as_user(admin))


def test_pause_holds_the_manager_and_keeps_who_when_and_why(lab, audited):
    r = lab.admin.post('/api/clusters/c1/pause', json={'note': '  switch swap  '})

    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body['paused'] is True and body['paused_by'] == 'root' and body['paused_note'] == 'switch swap'
    cfg = lab.mgr.config
    assert cfg.paused and cfg.paused_by == 'root' and cfg.paused_at == body['paused_at']
    assert lab.mgr.stop_event.is_set() and lab.mgr.is_connected is False
    row = lab.db.get_cluster('c1')
    assert row['paused'] is True and row['paused_note'] == 'switch swap' and row['paused_by'] == 'root'
    assert audited == [('root', 'cluster.paused', 'Paused cluster lab: switch swap', 'lab')]

    listed = lab.admin.get('/api/clusters').get_json()
    [c] = [c for c in listed if c['id'] == 'c1']
    assert c['paused'] is True and c['connected'] is False
    assert c['paused_by'] == 'root' and c['paused_note'] == 'switch swap'


def test_pause_without_a_body_has_no_note(lab):
    r = lab.admin.post('/api/clusters/c1/pause')
    assert r.status_code == 200 and lab.mgr.config.paused_note == ''


@pytest.mark.parametrize('note,why', [(5, 'string'), ('x' * 501, 'at most'), ('a\x00b', 'control'),
                                      ('bell\x07', 'control')])
def test_a_note_that_is_no_short_text_is_refused(lab, note, why):
    r = lab.admin.post('/api/clusters/c1/pause', json={'note': note})
    assert r.status_code == 400 and why in r.get_json()['error']
    assert lab.mgr.config.paused is False and lab.db.get_cluster('c1')['paused'] is False


def test_a_second_pause_and_a_resume_of_a_running_cluster_are_refused(lab):
    assert lab.admin.post('/api/clusters/c1/resume').get_json()['code'] == 'CLUSTER_NOT_PAUSED'
    assert lab.admin.post('/api/clusters/c1/pause').status_code == 200
    r = lab.admin.post('/api/clusters/c1/pause', json={'note': 'again'})
    assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_PAUSED'
    assert lab.mgr.config.paused_note == ''


def test_pause_and_resume_want_cluster_config(lab):
    viewer = lab.api.as_user(lab.seed.user('vic', role='viewer', tenant_id='default'))
    for verb in ('pause', 'resume'):
        assert viewer.post(f'/api/clusters/c1/{verb}').status_code == 403
    assert lab.mgr.config.paused is False


def test_pause_and_resume_want_an_unconfined_caller(lab, monkeypatch):
    import pegaprox.api.helpers as helpers
    from flask import jsonify
    seen = []

    def confined(cluster_id):
        seen.append(cluster_id)
        return jsonify({'error': 'confined'}), 403
    monkeypatch.setattr(clusters_api, 'require_unconfined', confined)
    for verb in ('pause', 'resume'):
        assert lab.admin.post(f'/api/clusters/c1/{verb}').status_code == 403
    assert seen == ['c1', 'c1'] and lab.mgr.config.paused is False
    assert helpers.require_unconfined is not confined


def test_pause_wants_the_csrf_header(lab):
    r = lab.admin._c.post('/api/clusters/c1/pause', json={},
                          headers={'X-Session-ID': lab.admin.session_id}, base_url=lab.admin._BASE)
    assert r.status_code == 403 and lab.mgr.config.paused is False


def test_resume_builds_the_manager_as_a_start_does(lab, audited, monkeypatch):
    started = []
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: started.append(self))
    assert lab.admin.post('/api/clusters/c1/pause', json={'note': 'n'}).status_code == 200

    r = lab.admin.post('/api/clusters/c1/resume')

    assert r.status_code == 200, r.get_data(as_text=True)
    new = ppglobals.cluster_managers['c1']
    assert new is not lab.mgr and started == [new]
    assert new.config.paused is False and new.config.paused_by == new.config.paused_note == ''
    assert lab.db.get_cluster('c1')['paused'] is False
    # the held object keeps its pause: whatever still holds it makes no call with it
    assert lab.mgr.config.paused and lab.mgr.connect_to_proxmox() is False
    assert [a[1] for a in audited] == ['cluster.paused', 'cluster.resumed']
    assert 'paused by root' in audited[1][2]


def test_a_resume_that_cannot_build_the_manager_leaves_it_paused(lab, monkeypatch):
    assert lab.admin.post('/api/clusters/c1/pause', json={'note': 'n'}).status_code == 200
    import pegaprox.app as app_mod
    monkeypatch.setattr(app_mod, '_start_managers', lambda *a, **k: (_ for _ in ()).throw(OSError('disk')))
    r = lab.admin.post('/api/clusters/c1/resume')
    assert r.status_code == 500
    assert ppglobals.cluster_managers['c1'] is lab.mgr and lab.mgr.config.paused
    assert lab.mgr.config.paused_note == 'n' and lab.db.get_cluster('c1')['paused'] is True


def test_reconfigure_and_the_connection_check_wait_for_the_resume(lab, monkeypatch):
    """Both log in to the cluster (re-configure starts a new manager as well)."""
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', lambda self: 1 / 0)
    assert lab.admin.post('/api/clusters/c1/pause').status_code == 200
    for path in ('/api/clusters/c1/reconfigure', '/api/clusters/c1/connection-check'):
        r = lab.admin.post(path, json={})
        assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_PAUSED', path
    assert ppglobals.cluster_managers['c1'] is lab.mgr


def test_a_body_cannot_add_a_paused_cluster(lab, monkeypatch):
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', lambda self: True)
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: None)
    import pegaprox.core.node_creds as node_creds
    monkeypatch.setattr(node_creds, 'check_in_background', lambda cid: None)
    r = lab.admin.post('/api/clusters', json=dict(ROW, name='new', paused=True, paused_by='mallory',
                                                  pve_cluster_id='not-read-here'))
    assert r.status_code == 201, r.get_data(as_text=True)
    new = ppglobals.cluster_managers[r.get_json()['id']]
    assert new.config.paused is False and new.config.paused_by == '' and new.config.pve_cluster_id == ''


# --- the loops that needed a check of their own -----------------------------------------------

def _held(cid='c1', **kw):
    m = _mgr(cid, **dict(PAUSE, **kw))
    hold_paused(m)
    return m


def test_no_event_rule_of_a_paused_cluster_is_looked_at(db, managers, monkeypatch):
    """The rules that read the database only (replication_rpo, qnetd, ocfs2_health) went on
    for a cluster that is not connected, since an outage is when they matter."""
    from pegaprox.background import alert_events as E
    from pegaprox.background import alerts as A
    managers['c1'] = _held()
    rule = {'id': 'r1', 'cluster_id': 'c1', 'metric': 'replication_rpo', 'enabled': True,
            'threshold': 60, 'operator': 'event', 'channels': [], 'target_type': 'cluster'}
    monkeypatch.setattr(A, 'load_alerts_config', lambda: {'alerts': [rule], 'enabled': True})
    read, evals = [], []
    monkeypatch.setattr(E, 'own_replications', lambda now=None: read.append(now) or [])
    monkeypatch.setattr(E, 'run_concurrent', lambda jobs, timeout=0: read.append(jobs) or [j() for j in jobs])
    monkeypatch.setattr(A, '_record_eval', lambda alert_id, **f: evals.append((alert_id, f.get('reason'))))

    E.check_event_alerts(1_790_000_000.0)

    assert read == []
    assert evals == [('r1', "cluster 'c1' is paused")]


@pytest.fixture
def heartbeat(monkeypatch):
    import pegaprox.api.site_recovery as sr_api
    import pegaprox.background.site_recovery as sr
    fired = []
    monkeypatch.setattr(sr_api, '_safe_spawn_failover', lambda fn, *a, **kw: fired.append(a))
    for tracker in (sr._last_fail_times, sr._cooldowns, sr._paused_logged):
        tracker.clear()
    yield types.SimpleNamespace(sr=sr, fired=fired)
    for tracker in (sr._last_fail_times, sr._cooldowns, sr._paused_logged):
        tracker.clear()


def _plan(db, source='prod'):
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, "
               "status, auto_failover, failover_timeout) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
               ('plan_1', 'g1', 'DR Plan', source, 'dr', 'ready', 1, 0))
    db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, "
               "enabled, last_status) VALUES (?, ?, ?, ?, ?, ?)", ('repl_1', source, 'dr', 100, 1, 'ok'))
    db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, vm_type, boot_group, "
               "replication_job_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
               ('vm_row_1', 'plan_1', 100, 'app-01', 'qemu', 0, 'repl_1'))
    return 'plan_1'


def _up(cid, connected=True):
    return types.SimpleNamespace(is_connected=connected, config=types.SimpleNamespace(name=cid))


def test_a_paused_source_starts_no_failover(db, managers, heartbeat):
    """Not connected is what an outage looks like to the heartbeat, and failover_timeout
    later it starts every replica at the DR site. A pause is no outage."""
    plan_id = _plan(db)
    managers['prod'] = _held('prod')
    managers['dr'] = _up('dr')

    heartbeat.sr._heartbeat_check()
    heartbeat.sr._heartbeat_check()

    assert heartbeat.fired == [] and plan_id not in heartbeat.sr._last_fail_times
    # resumed and then really gone: the clock starts afresh, as for any outage
    managers['prod'] = _up('prod', connected=False)
    heartbeat.sr._heartbeat_check()
    assert plan_id in heartbeat.sr._last_fail_times


def test_a_paused_cluster_is_no_sign_that_this_instance_is_cut_off(db, managers, heartbeat, monkeypatch):
    """Before a failover the heartbeat asks whether any other cluster answers; none does
    reads as "we are the isolated ones" and blocks. A paused one is not asked on purpose."""
    audits = []
    monkeypatch.setattr(heartbeat.sr, 'log_audit', lambda *a, **k: audits.append(a[1]))
    plan_id = _plan(db)
    managers['prod'] = _up('prod', connected=False)
    managers['dr'] = _up('dr')
    managers['other'] = _held('other')
    heartbeat.sr._last_fail_times[plan_id] = 1.0

    heartbeat.sr._heartbeat_check()

    assert 'site_recovery.auto_failover_blocked' not in audits
    assert heartbeat.fired, 'the outage of the source fails over as before'


@pytest.mark.parametrize('legacy', [True, False], ids=['scheduled-task', 'scheduled-action'])
def test_a_job_due_on_a_paused_cluster_is_skipped_with_a_word(managers, legacy, caplog):
    m = _held()
    calls = []
    m.create_snapshot = lambda *a, **k: calls.append(a) or {'success': True}
    m.start_vm = lambda *a, **k: calls.append(a) or {'success': True}
    managers['c1'] = m
    caplog.set_level('INFO')
    if legacy:
        from pegaprox.background.scheduler import execute_scheduled_task
        got = execute_scheduled_task({'cluster_id': 'c1', 'action': 'snapshot', 'name': 'nightly',
                                      'target_id': '100', 'target_node': 'pve1'})
        assert got == (409, 'The cluster is paused')
    else:
        from pegaprox.api.schedules import execute_scheduled_action
        execute_scheduled_action({'cluster_id': 'c1', 'action': 'start', 'vmid': 100, 'vm_type': 'qemu'})
    assert calls == []
    assert any('paused' in r.getMessage() and 'skipped' in r.getMessage() for r in caplog.records)


def test_a_rolling_update_due_on_a_paused_cluster_is_skipped_with_a_word(managers, monkeypatch, caplog):
    import pegaprox.api.schedules as S
    from datetime import datetime
    due = datetime(2026, 12, 6, 3, 0)            # a Sunday
    managers['c1'] = _held()
    monkeypatch.setattr(S, 'load_all_update_schedules', lambda: {
        'c1': {'enabled': True, 'day': 'sunday', 'time': '03:00', 'schedule_type': 'recurring'}})
    monkeypatch.setattr(S.ha, 'schedule_now', lambda: due)
    started = []
    monkeypatch.setattr(S, 'execute_scheduled_rolling_update', lambda *a: started.append(a))
    monkeypatch.setattr(S.rolling_runs, 'busy', lambda *a: started.append('busy') or '')
    caplog.set_level('INFO')

    S.check_scheduled_updates([due])

    assert started == []
    assert any('skipped' in r.getMessage() and 'paused' in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize('kind', ['once', 'recurring'])
def test_a_rolling_update_slot_skipped_while_paused_is_used_up(db, managers, monkeypatch, kind):
    """MK Dec 2026 - a one-time update did not run, stayed armed and ran on the same weekday
    and time after the resume; a recurring one kept showing the skipped slot as its next run."""
    import pegaprox.api.schedules as S
    from datetime import datetime
    due = datetime(2026, 12, 6, 3, 0)            # a Sunday
    managers['c1'] = _held()
    S.save_update_schedule('c1', {'enabled': True, 'schedule_type': kind, 'day': 'sunday', 'time': '03:00',
                                  'next_run': due.isoformat()}, user='alice')
    monkeypatch.setattr(S.ha, 'schedule_now', lambda: due)
    started = []
    monkeypatch.setattr(S, 'execute_scheduled_rolling_update', lambda *a: started.append(a))

    S.check_scheduled_updates([due])

    assert started == []
    row = db.conn.execute('SELECT enabled, last_run, next_run, created_by FROM update_schedules '
                          "WHERE cluster_id = 'c1'").fetchone()
    assert row['last_run'] is None and row['created_by'] == 'alice', dict(row)
    if kind == 'once':
        assert row['enabled'] == 0
    else:
        assert row['enabled'] == 1 and datetime.fromisoformat(row['next_run']) == datetime(2026, 12, 13, 3, 0)
    assert db.conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'update.schedule_skipped'").fetchone()[0] == 1

    # the next pass after the resume, a week on: only a recurring schedule runs
    later = datetime(2026, 12, 13, 3, 0)
    managers['c1'] = types.SimpleNamespace(config=types.SimpleNamespace(paused=False, name='lab'),
                                           is_connected=True)
    monkeypatch.setattr(S.ha, 'schedule_now', lambda: later)
    monkeypatch.setattr(S.rolling_runs, 'busy', lambda *a: '')
    monkeypatch.setattr(S, '_creator_may_update', lambda *a: True)
    S.check_scheduled_updates([later])
    assert len(started) == (0 if kind == 'once' else 1)


def test_a_snapshot_policy_due_on_a_paused_cluster_is_skipped_and_not_kept(db, managers, monkeypatch):
    import pegaprox.api.snapshots as snaps
    from test_ha_loop_gates import _drive
    db.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
               "schedule, enabled, created_at) VALUES ('p1', 'c1', 'daily', 'tag', 'web', 'once', 1, 'x')")
    managers['c1'] = _held()
    ran = []
    monkeypatch.setattr(snaps, '_is_due', lambda p, now=None: True)
    monkeypatch.setattr(snaps, '_execute_policy', lambda pid, force=False: ran.append(pid))
    monkeypatch.setattr(snaps, '_scheduler_running', True)

    _drive(monkeypatch, snaps, snaps._scheduler_loop)

    assert ran == []
    stamped = db.conn.execute("SELECT last_run_at FROM snapshot_policies WHERE id = 'p1'").fetchone()[0]
    assert stamped, 'the slot is used up, a once policy does not run after the resume'
    # MK Dec 2026 - and it says skipped, not the state of the run before it
    said = db.conn.execute("SELECT last_run_status FROM snapshot_policies WHERE id = 'p1'").fetchone()[0]
    assert said == 'skipped'


def test_a_pause_while_a_pass_runs_skips_the_rest_of_the_pass(db, managers, monkeypatch):
    """A cluster's due policies run one after another in a pass of their own. A pause that
    came while the first of them ran held back the rest of the pass only once the serial loop
    looked before each run; the pass looks before each run the same way."""
    import time
    import pegaprox.api.snapshots as snaps
    from test_ha_loop_gates import _drive
    for pid, cid in (('p1', 'c1'), ('p2', 'c1'), ('p3', 'c1'), ('q1', 'c2')):
        db.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
                   "schedule, enabled, created_at) VALUES (?, ?, 'daily', 'tag', 'web', 'daily', 1, 'x')",
                   (pid, cid))
    managers['c1'], managers['c2'] = _mgr('c1'), _mgr('c2')
    ran = []

    def execute(pid, force=False):
        ran.append(pid)
        if pid.startswith('p') and len([r for r in ran if r.startswith('p')]) == 1:
            managers['c1'] = _held('c1')      # the admin pauses c1 while its first policy runs

    monkeypatch.setattr(snaps, '_is_due', lambda p, now=None: True)
    monkeypatch.setattr(snaps, '_execute_policy', execute)
    monkeypatch.setattr(snaps, '_policy_passes', {})
    monkeypatch.setattr(snaps, '_skips_owed', {})
    monkeypatch.setattr(snaps, '_scheduler_running', True)

    _drive(monkeypatch, snaps, snaps._scheduler_loop)
    deadline = time.monotonic() + 10
    while snaps._policy_passes and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not snaps._policy_passes

    first = [pid for pid in ran if pid.startswith('p')]
    assert len(first) == 1 and 'q1' in ran, ran
    said = dict(db.conn.execute("SELECT id, last_run_status FROM snapshot_policies").fetchall())
    # the rest of the pass is used up as skipped, as a slot that came due while paused is
    assert [pid for pid in ('p1', 'p2', 'p3') if said[pid] == 'skipped'] == \
        sorted({'p1', 'p2', 'p3'} - set(first))


def test_a_skip_that_could_not_be_stored_is_stored_before_the_policy_runs_again(db, managers, monkeypatch):
    """The stamp of a skip failed: a resume before the next tick ran the slot after all,
    a 'once' policy too. The skip is owed, stored on the next tick, and nothing runs for it."""
    import pegaprox.api.snapshots as snaps
    from test_ha_loop_gates import _drive
    db.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
               "schedule, enabled, created_at) VALUES ('p1', 'c1', 'once', 'tag', 'web', 'once', 1, 'x')")
    monkeypatch.setattr(snaps, '_skips_owed', {})
    managers['c1'] = _held()

    class _Broken:
        def cursor(self):
            raise OSError('disk I/O error')
    assert snaps._skipped_while_paused(types.SimpleNamespace(conn=_Broken()), {'id': 'p1', 'cluster_id': 'c1'})
    assert db.conn.execute("SELECT last_run_at FROM snapshot_policies WHERE id = 'p1'").fetchone()[0] is None

    # resumed before the next tick, and the policy is due
    managers['c1'] = _mgr()
    ran = []
    monkeypatch.setattr(snaps, '_is_due', lambda p, now=None: True)
    monkeypatch.setattr(snaps, '_execute_policy', lambda pid, force=False: ran.append(pid))
    monkeypatch.setattr(snaps, '_scheduler_running', True)
    _drive(monkeypatch, snaps, snaps._scheduler_loop)

    assert ran == []
    at, said = db.conn.execute("SELECT last_run_at, last_run_status FROM snapshot_policies "
                               "WHERE id = 'p1'").fetchone()
    assert at and said == 'skipped' and snaps._skips_owed == {}


@pytest.mark.parametrize('side', ['source_cluster', 'target_cluster'])
def test_a_replication_job_of_a_paused_cluster_does_not_start(db, managers, monkeypatch, side, caplog):
    import pegaprox.background.cross_cluster_replication as xcrepl
    from unittest.mock import MagicMock
    from test_ha_loop_gates import _drive
    job = {'id': 'j1', 'vmid': 100, 'schedule': '0 */6 * * *', 'last_run': '',
           'source_cluster': 'c1', 'target_cluster': 'c2'}
    fake_db = MagicMock()
    fake_db.query.side_effect = lambda *a: [dict(job)]
    monkeypatch.setattr(xcrepl, 'get_db', lambda: fake_db)
    claimed = []
    monkeypatch.setattr(xcrepl, '_claim_job', lambda jid: claimed.append(jid) and False)
    monkeypatch.setattr(xcrepl, '_xcrepl_running', False)
    xcrepl._paused_logged.clear()
    managers['c1'] = _up('c1')
    managers['c2'] = _up('c2')
    managers[job[side]] = _held(job[side])
    caplog.set_level('INFO')

    _drive(monkeypatch, xcrepl, xcrepl._xcrepl_loop)

    assert claimed == []
    assert any('skipped' in r.getMessage() and 'paused' in r.getMessage() for r in caplog.records)
    xcrepl._paused_logged.clear()


def test_the_replication_loop_forgets_the_paused_mark_of_a_job_that_is_gone(db, managers, monkeypatch):
    """A job deleted or switched off while its cluster was paused kept its mark for the
    life of the process; the marks follow the jobs the loop reads."""
    import pegaprox.background.cross_cluster_replication as xcrepl
    from unittest.mock import MagicMock
    from test_ha_loop_gates import _drive
    job = {'id': 'j1', 'vmid': 100, 'schedule': '0 */6 * * *', 'last_run': '',
           'source_cluster': 'c1', 'target_cluster': 'c2'}
    fake_db = MagicMock()
    fake_db.query.side_effect = lambda *a: [dict(job)]
    monkeypatch.setattr(xcrepl, 'get_db', lambda: fake_db)
    monkeypatch.setattr(xcrepl, '_claim_job', lambda jid: False)
    monkeypatch.setattr(xcrepl, '_xcrepl_running', False)
    monkeypatch.setattr(xcrepl, '_paused_logged', {'deleted-while-paused'})
    monkeypatch.setattr(xcrepl, '_held_logged', {'deleted-while-held'})
    managers['c1'] = _held('c1')
    managers['c2'] = _up('c2')

    _drive(monkeypatch, xcrepl, xcrepl._xcrepl_loop)

    assert xcrepl._paused_logged == {'j1'}
    assert xcrepl._held_logged == set()


def test_holding_a_manager_closes_its_connections_to_the_cluster():
    from pegaprox.core.manager import PegaProxManager
    from pegaprox.models.tasks import PegaProxConfig

    class _Session:
        closed = False

        def close(self):
            self.closed = True
    m = PegaProxManager('c9', PegaProxConfig({'name': 'lab', 'host': '10.9.0.1', 'user': 'root@pam', 'pass': 'x'}))
    # MK Dec 2026 - the pool is the cached session, m.session only the connected flag
    m.session = True
    s = m._session_cache = _Session()
    m._session_auth_key = ('token', None, None, False)

    m.hold()

    assert m.session is None and s.closed
    assert m._session_cache is None and m._session_auth_key is None


def test_the_weekly_restore_tests_leave_a_paused_cluster_out(db, managers, monkeypatch):
    """Its guests, never tested, would win the pick every week and be skipped every week."""
    from pegaprox.background import restore_tests as RT
    from pegaprox.core import recovery
    from test_restore_tests_schedule import SUNDAY, POLICY
    offered = []
    monkeypatch.setattr(recovery, 'pick', lambda policy, mgrs, **kw: offered.append(sorted(mgrs)) or [])
    managers['c1'] = _held()
    managers['c2'] = _up('c2')

    RT._run_slot(SUNDAY, POLICY)

    assert offered == [['c2']]
    assert 'paused: c1' in recovery.load_state()['last_run']['reason']


def test_the_live_view_does_not_try_to_reconnect_a_paused_cluster(managers, monkeypatch):
    """The loop reconnects a cluster that is not connected every 10 s and says so in the log;
    for a paused one there is nothing to try."""
    import pegaprox.background.broadcast as bc
    m = _held()
    tried = []
    m.connect_to_proxmox = lambda: tried.append(1) or False
    managers['c1'] = m
    sent = []
    monkeypatch.setattr(bc, 'sse_clients', {'x': object()})
    monkeypatch.setattr(bc, 'broadcast_sse', lambda kind, data, cid=None: sent.append((kind, cid)))
    monkeypatch.setattr(bc, '_watched_clusters', lambda: None)

    class _Done(BaseException):
        """Ends the loop after its first pass; the loop takes every Exception itself."""

    class _OnePass(threading.Thread):
        def join(self, timeout=None):
            super().join(timeout)
            raise _Done()
    monkeypatch.setattr(bc, 'threading', types.SimpleNamespace(Thread=_OnePass))
    with pytest.raises(_Done):
        bc.broadcast_resources_loop()

    assert tried == [] and ('tasks', 'c1') in sent


# --- HA and the federation -------------------------------------------------------------------

def test_a_pause_on_the_active_rebuilds_the_manager_of_a_standby(db):
    """What a standby with the live view runs is rebuilt when the connection columns of a
    row change (ha._IDENTITY): the pause is one of them, so the standby holds as well."""
    db.save_cluster('c1', dict(ROW))
    before = ha._identity_items()
    db.save_cluster('c1', dict(ROW, **PAUSE))
    assert ha._identity_items()['cluster:c1'] != before['cluster:c1']


def test_a_sync_hands_the_cluster_id_to_the_running_manager(db, managers):
    db.save_cluster('c1', dict(ROW, pve_cluster_id='npqbcyeeaingijrjltyz'))
    m = _mgr()
    managers['c1'] = m
    ha._refresh_managers()
    assert m.config.pve_cluster_id == 'npqbcyeeaingijrjltyz'


def test_another_site_shows_the_cluster_paused_not_offline():
    from pegaprox.core import federation_relay as relay
    iid = 'a' * 32
    row = relay._list_row({'id': 'c1', 'name': 'lab', 'type': 'proxmox', 'connected': False,
                           'paused': True}, iid)
    assert row['paused'] is True and row['connected'] is False
    assert 'paused' not in relay._list_row({'id': 'c1', 'name': 'lab', 'connected': True}, iid)


def test_pause_and_resume_are_done_at_the_site_that_leads_the_cluster():
    from pegaprox.core import federation_relay as relay
    assert ('POST', '/pause') in relay._EXCLUDED['record']
    assert ('POST', '/resume') in relay._EXCLUDED['record']


def test_a_mirror_carries_the_pause_to_the_site_that_adopts_it():
    from pegaprox.core import federation
    for col in ('paused', 'paused_by', 'paused_at', 'paused_note', 'pve_cluster_id'):
        assert col in federation.CLUSTER_SYNC_COLUMNS
