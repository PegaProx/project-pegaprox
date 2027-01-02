"""The way back after an emergency failover (#806): the failback.

It stays the live migration from the DR site home, now with what an emergency leaves: the
stale copy at home has to have been seen fenced, the plan's name typed to let PegaProx
delete it, a separate yes where both copies took writes. PegaProx deletes the stale copy
itself, moves the guest home with the task noted, and hands authority back only after the
move ended OK; then the guest's PVE HA resource comes back at home as it was.
MK Dec 2026
"""
import json

import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import done, job, pair, plan, row


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    return seed.db, a, b, clock, admin


def _failed_over(db, a, b, ha_group='prod'):
    """Guest 100 failed over in an emergency to its replica 9100, its copy at home fenced."""
    g = a.add(100, status='stopped', tags='prod')
    a.add_ha(100, state='stopped', group=ha_group)
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, onboot=1, last_snapshot='xcincr-j100-1')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    assert row(db, 100)['fence_state'] == 'fenced'
    return g, rep


def test_a_failback_waits_for_the_copy_at_home_to_be_seen_fenced(two):
    db, a, b, clock, admin = two
    g, rep = _failed_over(db, a, b)
    for state in ('owed', 'failed', 'review'):
        db.execute("UPDATE site_recovery_vms SET fence_state = ? WHERE vmid = 100", (state,))
        r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
        assert r.status_code == 409 and r.get_json()['code'] == 'SR_SOURCE_NOT_FENCED', (state, r.get_json())
    db.execute("UPDATE site_recovery_vms SET fence_state = 'fenced', sr_phase = 'failing_over' WHERE vmid = 100")
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_SOURCE_NOT_FENCED'
    db.execute("UPDATE site_recovery_vms SET sr_phase = '' WHERE vmid = 100")
    # the stale copy is deleted by the failback: the plan's name, typed
    for body in ({}, {'confirm': 'dr plan'}):
        r = admin.post('/api/site-recovery/plans/p1/failback', json=body)
        assert r.status_code == 400 and r.get_json()['code'] == 'SR_CONFIRM', body
    db.execute("UPDATE site_recovery_vms SET source_diverged = 1 WHERE vmid = 100")
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
    assert r.status_code == 400 and r.get_json()['code'] == 'SR_DIVERGED'
    assert 100 in a.guests and rep.status == 'running' and row(db, 100)['failed_over'] == 'emergency'
    assert db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status'] == 'completed'


def test_the_stale_copy_goes_then_the_guest_comes_home_then_authority_then_ha(two, monkeypatch):
    db, a, b, clock, admin = two
    g, rep = _failed_over(db, a, b)
    noted = []
    real_note = sr_fence.note_task
    monkeypatch.setattr(sr_fence, 'note_task', lambda row_id, upid, node=None, cluster=None, step=None:
                        noted.append((step, cluster, upid, row(db, 100)['failed_over'])) or
                        real_note(row_id, upid, node, cluster, step))
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
    assert r.status_code == 200, r.get_json()
    ev = done(db, 'failback')
    assert ev['status'] == 'completed', ev
    # the delete of the stale copy and the move, each task noted while the mark still held
    assert [(s, c, m) for s, c, _u, m in noted] == [('delete', 'site_a', 'emergency'),
                                                    ('migrate', 'site_b', 'emergency')]
    log = [(s, m, p) for s, m, p, _d in clock.log if s == 'site_a']
    i_ha = log.index(('site_a', 'DELETE', '/cluster/ha/resources/vm:100'))
    i_del = log.index(('site_a', 'DELETE', '/nodes/n1/qemu/100'))
    i_back = log.index(('site_a', 'POST', '/cluster/ha/resources'))
    assert i_ha < i_del < i_back
    # home: the guest the DR site ran (its own SMBIOS uuid), HA as it was, no active tag
    home = a.guests[100]
    assert home is not g and home.status == 'running' and 9100 not in b.guests
    assert a.ha['vm:100']['group'] == 'prod' and a.ha['vm:100']['state'] == 'stopped'
    assert sr_fence.TAG_ACTIVE not in home.tags
    r = row(db, 100)
    assert (r['failed_over'], r['failed_over_vmid'], r['fence_state'], r['sr_phase'], r['source_restore'],
            r['source_diverged']) == ('', None, '', '', '', 0)
    # the forward job runs again and seeds a new replica: its old base is gone
    j = dict(db.query_one("SELECT * FROM cross_cluster_replications WHERE id = 'j100'"))
    assert srw.replication_held_by(j) is None and j['last_snapshot'] == ''
    # and the loop does not mistake the guest come home for the stale copy
    clock.pause(sr_fence.VERIFY_EVERY)
    n = len(a.writes)
    sr_fence.tick()
    assert a.writes[n:] == [] and home.status == 'running'


def test_a_move_that_fails_leaves_the_guest_authoritative_on_the_dr_site(two, monkeypatch):
    db, a, b, clock, admin = two
    g, rep = _failed_over(db, a, b)
    real = b.migrate_to
    monkeypatch.setattr(b, 'migrate_to', lambda *x, **k: real(*x, **dict(k, fail='storage full')))
    assert admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'}).status_code == 200
    ev = done(db, 'failback')
    assert ev['status'] == 'failed' and 'storage full' in ev['details']['100']['error']
    r = row(db, 100)
    # the stale copy is gone, the guest still runs on the DR site and counts there
    assert (r['failed_over'], r['fence_state'], r['sr_phase']) == ('emergency', 'gone', '')
    assert 100 not in a.guests and rep.status == 'running'
    # again: nothing left to delete, no name to type
    monkeypatch.setattr(b, 'migrate_to', real)
    assert admin.post('/api/site-recovery/plans/p1/failback', json={}).status_code == 200
    assert done(db, 'failback', n=2)['status'] == 'completed'
    assert row(db, 100)['failed_over'] == '' and a.guests[100].status == 'running'


def test_offline_the_guest_starts_at_home_only_after_authority_came_back(two, monkeypatch):
    db, a, b, clock, admin = two
    g, rep = _failed_over(db, a, b)
    at_start = []
    real_write = a._write

    def watch(method, url, data=None, params=None):
        if method == 'POST' and url.endswith('/qemu/100/status/start'):
            at_start.append((row(db, 100)['failed_over'], 9100 in b.guests))
        return real_write(method, url, data=data, params=params)
    monkeypatch.setattr(a, '_write', watch)
    r = admin.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan', 'offline': True})
    assert r.status_code == 200
    assert done(db, 'failback')['status'] == 'completed'
    assert ('site_b', 'POST', '/nodes/n1/qemu/9100/status/shutdown') in [(s, m, p) for s, m, p, _ in clock.log]
    assert at_start == [('', False)]
    assert a.guests[100].status == 'running'


def test_the_caller_needs_vm_delete_on_the_copy_at_home(api, seed, two, monkeypatch):
    """The failback deletes the stale copy at home: the caller needs vm.delete on it,
    confined to a pool or an ACL row on the DR site or not (site_recovery.failover alone
    deletes nothing). A caller confined at home is refused the failback before that, it
    lands the guests there (test_a_failback_lands_only_where_the_caller_is_not_confined)."""
    db, a, b, clock, admin = two
    _failed_over(db, a, b)
    import pegaprox.api.helpers as helpers
    import pegaprox.api.site_recovery as srapi
    import pegaprox.utils.rbac as rbac
    user = seed.user('dr_op', role='admin', tenant_id='tenant_a')
    monkeypatch.setattr(srapi, '_authz_plan_vms', lambda plan, starts_vms=False, moves_vms=False: (True, None))
    may = {'delete': False}
    monkeypatch.setattr(rbac, 'user_can_access_vm',
                        lambda u, cid, vmid, perm, vm_type=None: perm != 'vm.delete' or may['delete'])
    confined = {'on': True}
    real_scoped = helpers.caller_is_scoped
    monkeypatch.setattr(helpers, 'caller_is_scoped',
                        lambda u, cid: confined['on'] and u.get('username') == 'dr_op' and cid == 'site_b'
                        or real_scoped(u, cid))
    client = api.as_user(user)
    for on in (True, False):
        confined['on'] = on
        r = client.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
        assert r.status_code == 403 and 'vm.delete on 100' in r.get_json()['error'], (on, r.get_json())
        assert 100 in a.guests and row(db, 100)['failed_over'] == 'emergency'
    may['delete'] = True
    r = client.post('/api/site-recovery/plans/p1/failback', json={'confirm': 'DR plan'})
    assert r.status_code == 200, r.get_json()
    assert done(db, 'failback')['status'] == 'completed'
