"""A failover is undone only once the copy on the target is a replica again.

Preparing the copy on the target for a failover takes its replica tags off, puts
pegaprox-sr-active on and gives it the source's onboot. Undoing the failover (the admin's
side=source, the worker after a start that never began, the fence loop after a restart)
writes that back: replica tags, onboot 0. When Proxmox VE refused that write, the undo went
on regardless: the mark was cleared (the replication job ran again into a guest that still
starts at boot), the copy at the source was released, and the answer said the source
counted again. Two copies could then come up as the one that counts.

Now a refused write keeps the mark, the incremental base and the source copy's fence, says
so, and the next try finishes it. And the admin's undo holds the guests while it decides,
so a pass of the fence loop on them cannot write its outcome over the undo.

MK Dec 2026
"""
import json

import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import Reply, done, job, pair, plan, row


def _refuse_the_retag(site, vmid=9100):
    """The target takes every write but the one that makes the copy a replica again."""
    def refuse(method, path, data):
        if method == 'PUT' and path.endswith(f'/qemu/{vmid}/config') and str(data.get('onboot')) == '0':
            return Reply(500, None, "VM is locked (backup)")
        return None
    site.refuse_if = refuse


def _job(db):
    return dict(db.query_one("SELECT * FROM cross_cluster_replications WHERE id = 'j100'"))


# --- the admin's undo -------------------------------------------------------------------------

@pytest.fixture
def two_api(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    db = seed.db
    g = a.add(100, status='stopped', tags='prod')
    a.add_ha(100, state='stopped')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, last_snapshot='')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_at = ?, failed_over_vmid = 9100, "
               "fence_state = 'owed', failback_base = 'xcincr-j100-7' WHERE vmid = 100", (sr_fence._stamp(),))
    rep.config['tags'] = sr_fence.TAG_ACTIVE
    rep.config['onboot'] = 1
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced'
    return db, a, b, admin, g, rep


def _undo(admin):
    return admin.post('/api/site-recovery/plans/p1/authority',
                      json={'vmids': [100], 'side': 'source', 'confirm': 'DR plan'})


def test_an_undo_the_target_refuses_keeps_the_mark_and_says_so(two_api):
    db, a, b, admin, g, rep = two_api
    _refuse_the_retag(b)
    r = _undo(admin)
    body = r.get_json()
    assert r.status_code == 503 and body['code'] == 'SR_TARGET_NOT_DEMOTED', body
    assert body['vmids'] == [100] and body['undone'] == []
    assert 'locked' not in body['error']
    r = row(db, 100)
    assert (r['failed_over'], r['fence_state'], r['failback_base']) == ('emergency', 'fenced', 'xcincr-j100-7')
    assert _job(db)['last_snapshot'] == ''
    assert rep.config['onboot'] == 1 and sr_fence.TAG_ACTIVE in rep.tags
    # the copy at the source stays held
    sr_fence.tick()
    assert g.config['onboot'] == 0 and g.status == 'stopped'
    # once the target takes the write, the same undo goes through with the base it had
    b.refuse_if = None
    r = _undo(admin)
    assert r.status_code == 200, r.get_json()
    assert row(db, 100)['failed_over'] == '' and rep.config['onboot'] == 0
    assert _job(db)['last_snapshot'] == 'xcincr-j100-7'


def test_an_undo_waits_for_a_pass_of_the_fence_loop_on_the_guest(two_api):
    db, a, b, admin, g, rep = two_api
    assert sr_fence.claim('p1-100')
    try:
        r = _undo(admin)
        assert r.status_code == 409 and r.get_json()['code'] == 'SR_FENCE_BUSY', r.get_json()
        assert row(db, 100)['failed_over'] == 'emergency' and sr_fence.TAG_ACTIVE in rep.tags
    finally:
        sr_fence.let_go('p1-100')
    r = _undo(admin)
    assert r.status_code == 200, r.get_json()
    # and the request let go of the guest again
    assert sr_fence.claim('p1-100')
    sr_fence.let_go('p1-100')


# --- the worker and the fence loop ------------------------------------------------------------

@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    return db, a, b, clock


def test_a_start_that_never_began_keeps_the_mark_while_the_target_refuses_the_retag(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='stopped', onboot=1)
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, onboot=1, last_snapshot='xcincr-j100-1', mode='incremental')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    monkeypatch.setattr(b, 'vm_action', lambda *x, **k: {'success': False, 'error': 'storage offline'})
    _refuse_the_retag(b)
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'failed' and 'could not be made a replica again' in ev['details']['100']['error']
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('emergency', 'failing_over')
    assert r['failback_base'] == 'xcincr-j100-1' and _job(db)['last_snapshot'] == ''
    assert rep.config['onboot'] == 1 and sr_fence.TAG_ACTIVE in rep.tags
    # the fence loop finishes the undo once the target takes the write
    sr_fence.tick()
    assert row(db, 100)['failed_over'] == 'emergency'
    assert row(db, 100)['fence_note'].startswith('undo: ')
    b.refuse_if = None
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase']) == ('', '')
    assert set(rep.tags) == {'pegaprox-replica', 'xcrepl-job-j100'} and rep.config['onboot'] == 0
    assert _job(db)['last_snapshot'] == 'xcincr-j100-1'


def test_the_fence_loop_does_not_take_a_mark_back_while_the_target_refuses_the_retag(two):
    db, a, b, clock = two
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, last_snapshot='')
    g = a.add(100, status='stopped')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    rep.config['tags'] = sr_fence.TAG_ACTIVE
    rep.config['onboot'] = 1
    sr_fence.fence_now(dict(sr_fence.row('p1-100'), failed_over_at=sr_fence._stamp(), failed_over_vmid=9100))
    db.execute("UPDATE site_recovery_vms SET sr_phase = 'failing_over', sr_phase_task = ?, failed_over = 'emergency', "
               "failed_over_at = ?, failed_over_vmid = 9100 WHERE vmid = 100",
               (json.dumps({'step': 'start', 'since': sr_fence._stamp(), 'cluster': 'site_b'}), sr_fence._stamp()))
    _refuse_the_retag(b)
    for _ in range(2):
        sr_fence.tick()
        r = row(db, 100)
        assert (r['failed_over'], r['sr_phase']) == ('emergency', 'failing_over')
        assert g.config['onboot'] == 0 and rep.config['onboot'] == 1
    b.refuse_if = None
    sr_fence.tick()
    r = row(db, 100)
    assert (r['failed_over'], r['sr_phase'], r['fence_state']) == ('', '', '')
    assert rep.config['onboot'] == 0 and g.config['onboot'] == 1
