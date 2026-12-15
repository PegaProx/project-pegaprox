"""The way back never ends with the guest nowhere (#806).

A failback deletes the stale copy at home and moves the copy from the DR site home under
the guest's VMID. In that order it could lose both: the copy on the DR site gone or not
movable, found out only after the delete; an offline failback that shut the DR copy down
and then failed its move; the VMID freed by the delete taken by a clone at home (PVE's next
free id is exactly that one) before the move reserved it. Now the DR copy is read first, an
offline failback shuts it down before anything at home goes, the VMID is looked at again
right before the move, a replication run's clone does not take a VMID a failback frees,
and whatever stops the way back after the shutdown starts the DR copy again.

A planned move whose end PegaProx could not read (the source lost while it ran) is no
failed move: the guest stays marked until PVE says how its task ended.
MK Dec 2026
"""
import types

import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence
import _sr_two_sites as h

from _sr_two_sites import Task, audit, done, job, pair, plan, row


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    return seed.db, a, b, clock, admin


def _failed_over(db, a, b):
    g = a.add(100, status='stopped', tags='prod')
    a.add_ha(100, state='stopped', group='prod')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, onboot=1)
    rep = b.replica_of(a, 100, 'j100', at=9100)
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    assert row(db, 100)['fence_state'] == 'fenced' and rep.status == 'running'
    return g, rep


def _home_writes(a):
    return [(m, p) for m, p, _d in a.writes if p in ('/nodes/n1/qemu/100', '/cluster/ha/resources/vm:100')]


@pytest.mark.parametrize('what', ['gone', 'node down', 'locked'])
def test_a_dr_copy_that_cannot_come_home_leaves_the_copy_at_home_alone(two, what):
    db, a, b, clock, admin = two
    g, rep = _failed_over(db, a, b)
    n = len(a.writes)
    if what == 'gone':
        del b.guests[9100]
    elif what == 'node down':
        b.node_down(rep.node)
    else:
        rep.lock = 'backup'
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
    assert r.status_code == 200, r.get_json()
    ev = done(db, 'failback')
    assert ev['status'] == 'failed'
    assert {'gone': 'is not on', 'node down': 'is offline', 'locked': 'is locked (backup)'}[what] in \
        ev['details']['100']['error']
    assert 100 in a.guests and a.writes[n:] == [] and 'vm:100' in a.ha
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['sr_phase']) == ('emergency', 'fenced', '')


def test_an_offline_failback_shuts_down_before_the_delete_and_starts_the_dr_copy_again_when_the_move_fails(
        two, monkeypatch):
    db, a, b, clock, admin = two
    g, rep = _failed_over(db, a, b)
    real = b.migrate_to
    monkeypatch.setattr(b, 'migrate_to', lambda *x, **k: real(*x, **dict(k, fail='tunnel refused')))
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan', 'offline': True})
    assert r.status_code == 200, r.get_json()
    ev = done(db, 'failback')
    assert ev['status'] == 'failed' and 'tunnel refused' in ev['details']['100']['error']
    log = [(s, m, p) for s, m, p, _d in clock.log]
    i_down = log.index(('site_b', 'POST', '/nodes/n1/qemu/9100/status/shutdown'))
    i_del = log.index(('site_a', 'DELETE', '/nodes/n1/qemu/100'))
    assert i_down < i_del
    assert ('site_b', 'POST', '/nodes/n1/qemu/9100/status/start') in log[i_del:]
    # the guest runs where it counts, nothing of it is at home
    assert rep.status == 'running' and 100 not in a.guests
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['sr_phase']) == ('emergency', 'gone', '')
    assert audit(db, 'site_recovery.failback_undone')


class _Died(BaseException):
    """PegaProx gone in the middle of the run: nothing after this line of the worker runs."""


def test_an_offline_failback_a_restart_cut_short_starts_the_dr_copy_again(two, monkeypatch):
    db, a, b, clock, admin = two
    g, rep = _failed_over(db, a, b)

    def dies(*x, **k):
        raise _Died()
    monkeypatch.setattr(srw, '_migrate_vm_cross_cluster', dies)
    assert admin.post('/api/site-recovery/plans/p1/failback',
                      json={'confirm': 'DR plan', 'offline': True}).status_code == 200
    import gevent
    for _ in range(200):
        if not srw.run_alive('p1'):
            break
        gevent.sleep(0.02)
    r = row(db, 100)
    assert r['sr_phase'] == 'failing_back' and rep.status == 'stopped' and 100 not in a.guests
    srw.recover_orphan_runs()
    sr_fence.tick()
    assert rep.status == 'running'
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('emergency', '')


@pytest.mark.parametrize('offline', [False, True])
def test_a_vmid_taken_at_home_right_after_the_delete_stops_the_failback_with_the_guest_running(
        two, monkeypatch, offline):
    db, a, b, clock, admin = two
    g, rep = _failed_over(db, a, b)
    real_do = a._do

    def clone_takes_it(method, path, parts, data, params):
        got = real_do(method, path, parts, data, params)
        if method == 'DELETE' and path == '/nodes/n1/qemu/100':
            t = a.tasks[got._data]
            gone = t.end
            # a replication run at home asks PVE for the next free id: this one
            t.end = lambda: (gone(), a.add(100, name='xcrepl-101-tmp', status='stopped'))
        return got
    monkeypatch.setattr(a, '_do', clone_takes_it)
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan', 'offline': offline})
    assert r.status_code == 200, r.get_json()
    ev = done(db, 'failback')
    assert ev['status'] == 'failed' and "was taken by another guest ('xcrepl-101-tmp')" in ev['details']['100']['error']
    assert rep.status == 'running' and 9100 in b.guests
    assert not [t for t in b.tasks.values() if t.kind == 'qmigrate']
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('emergency', '')


def test_a_replication_clone_does_not_take_a_vmid_a_failback_frees(db):
    from pegaprox.api import vms
    asked = []

    def get(url, params=None, **kw):
        asked.append(dict(params or {}))
        free = {101, 102}
        if params and params.get('vmid') is not None:
            v = int(params['vmid'])
            return types.SimpleNamespace(status_code=200 if v in free else 400, json=lambda: {'data': v})
        return types.SimpleNamespace(status_code=200, json=lambda: {'data': 100})
    mgr = types.SimpleNamespace(host='site_a.example', api_port=8006, _api_get=get)
    assert vms._next_clone_vmid(mgr, 'site_a') == 100
    plan(db, [(100, 'qemu', '')])
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', sr_phase = 'failing_back' WHERE vmid = 100")
    asked.clear()
    assert vms._next_clone_vmid(mgr, 'site_a') == 101 and asked[-1] == {'vmid': 101}
    # another cluster's failback frees nothing here
    assert vms._next_clone_vmid(mgr, 'site_c') == 100

    # MK Dec 2026 - a probe that gets no answer is a None, not a raise: the run made its
    # snapshot already, and only a None takes the way that removes it again
    import requests

    def timing_out(url, params=None):
        if params and params.get('vmid') is not None:
            raise requests.exceptions.ReadTimeout('no answer')
        return types.SimpleNamespace(status_code=200, json=lambda: {'data': 100})
    assert vms._next_clone_vmid(types.SimpleNamespace(host='site_a.example', api_port=8006,
                                                      _api_get=timing_out), 'site_a') is None

    def down(url, params=None):
        raise requests.exceptions.ConnectionError('refused')
    assert vms._next_clone_vmid(types.SimpleNamespace(host='site_a.example', api_port=8006,
                                                      _api_get=down), 'site_a') is None


def test_a_replication_clone_waits_when_the_failbacks_under_way_cannot_be_read(db, monkeypatch):
    """MK Dec 2026 - an unreadable reservation table read as "no failback": the clone took
    PVE's next id, which may be the one a failback just freed. It waits for the next run."""
    import types
    from pegaprox.api import vms
    asked = []

    def get(url, params=None, **kw):
        asked.append(dict(params or {}))
        return types.SimpleNamespace(status_code=200, json=lambda: {'data': 100})
    mgr = types.SimpleNamespace(host='site_a.example', api_port=8006, _api_get=get)

    def unreadable(cluster_id):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(sr_fence, 'being_freed', unreadable)
    assert vms._next_clone_vmid(mgr, 'site_a') is None
    # a table that reads, with nothing under way, gives PVE's next id as before
    monkeypatch.setattr(sr_fence, 'being_freed', lambda cluster_id: set())
    assert vms._next_clone_vmid(mgr, 'site_a') == 100


def test_the_failback_audits_its_deletes_and_its_end_under_the_user_who_asked(two):
    db, a, b, clock, admin = two
    _failed_over(db, a, b)
    assert admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'}).status_code == 200
    assert done(db, 'failback')['status'] == 'completed'
    who = {r['action']: r['user'] for r in db.query(
        "SELECT action, user FROM audit_log WHERE action IN ('site_recovery.stale_copy_deleted', "
        "'site_recovery.failback_guest')")}
    assert who == {'site_recovery.stale_copy_deleted': 'root', 'site_recovery.failback_guest': 'root'}


# --- a planned move whose end was not read -----------------------------------------------------

@pytest.fixture
def moving(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    g = a.add(100, status='running', onboot=1)
    a.add_ha(100, state='started', group='prod')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100)
    rep = b.replica_of(a, 100, 'j100', at=9100)
    return db, a, b, clock, g, rep


def _lost_at_the_end(monkeypatch, fail=None):
    def moved_but_unread(src, tgt, vmid, vm_type, storage_map, net_map, target_vmid=None, on_task=None, online=True):
        t, err = src.migrate_to(vmid, tgt, target_vmid, online=online, fail=fail)
        on_task(t.upid, t.node)
        while not t.done:
            t.read()
        src.go_dark()            # PegaProx lost the source before it read the end
        return False, 'The end of the migration task could not be read, see the log of the source cluster'
    monkeypatch.setattr(srw, '_migrate_vm_cross_cluster', moved_but_unread)


def test_a_planned_move_whose_end_was_not_read_stays_marked_until_pve_says_it_went(moving, monkeypatch):
    db, a, b, clock, g, rep = moving
    _lost_at_the_end(monkeypatch)
    srw.execute_failover('p1', 'planned')
    ev = done(db, 'planned')
    assert ev['status'] == 'failed' and 'read again once the source answers' in ev['details']['100']['error']
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('planned', 'failing_over')
    assert b.guests[100].status == 'running' and 100 not in a.guests
    # the emergency failover next passes it over: no second copy on the DR site
    db.execute("UPDATE site_recovery_plans SET status = 'failed' WHERE id = 'p1'")
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['details']['100']['skipped'] and rep.status == 'stopped'
    # the source answers again: the task ended OK, the guest is where the move put it
    a.come_back()
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase'], r['fence_state']) == ('planned', '', 'gone')
    assert sr_fence.TAG_ACTIVE in b.guests[100].tags and 'vm:100' not in a.ha


def test_a_planned_move_that_failed_in_pve_is_taken_back_once_that_is_read(moving, monkeypatch):
    db, a, b, clock, g, rep = moving
    _lost_at_the_end(monkeypatch, fail='storage full')
    srw.execute_failover('p1', 'planned')
    assert done(db, 'planned')['status'] == 'failed'
    assert row(db, 100)['failed_over'] == 'planned' and 100 in a.guests
    a.come_back()
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('', '')
    assert a.ha['vm:100']['group'] == 'prod'
