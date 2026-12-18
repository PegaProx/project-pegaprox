"""Discard: the guest stays on the target for good (#806).

POST /api/site-recovery/plans/<id>/discard {vmids, mode, confirm}. The copy at the source is
deleted (mode delete) or kept stopped and detached (mode keep: tag pegaprox-sr-detached
instead of pegaprox-sr-fenced, out of PVE HA, onboot 0 and its NICs down kept); the copy on
the target is a plain guest again; the guest leaves the plan and its replication job is
switched off. A detached copy starts only when the caller confirms it.
MK Dec 2026
"""
import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import audit, done, job, pair, plan, row


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    g = a.add(100, status='stopped')
    a.add_ha(100, state='stopped')
    a.add(101, status='stopped')
    plan(db := seed.db, [(100, 'qemu', 'j100'), (101, 'qemu', 'j101')])
    job(db, 'j100', 100, target_vmid=9100)
    job(db, 'j101', 101, target_vmid=9101)
    rep = b.replica_of(a, 100, 'j100', at=9100)
    b.replica_of(a, 101, 'j101', at=9101)
    srw.execute_failover('p1', 'emergency', only_vmids=[100])
    assert done(db, 'emergency')['status'] == 'completed' and row(db, 100)['fence_state'] == 'fenced'
    return db, a, b, admin, g, rep


def _discard(admin, **body):
    body.setdefault('vmids', [100])
    body.setdefault('confirm', 'DR plan')
    return admin.post('/api/site-recovery/plans/p1/discard', json=body)


def test_delete_removes_the_copy_at_the_source_and_the_guest_leaves_the_plan(two):
    db, a, b, admin, g, rep = two
    r = _discard(admin, mode='delete')
    assert r.status_code == 200, r.get_json()
    ev = done(db, 'discard')
    assert ev['status'] == 'completed' and ev['details']['100']['success'] is True
    assert 100 not in a.guests and 'vm:100' not in a.ha
    assert row(db, 100) is None and row(db, 101) is not None
    jobs = {j['id']: j['enabled'] for j in db.query('SELECT id, enabled FROM cross_cluster_replications')}
    assert jobs == {'j100': 0, 'j101': 1}
    assert sr_fence.TAG_ACTIVE not in rep.tags and rep.status == 'running'
    assert any("was deleted" in d for d in audit(db, 'site_recovery.discard'))
    assert db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status'] == 'completed'


def test_keep_leaves_the_copy_stopped_and_detached_and_a_start_wants_a_yes(two, api):
    db, a, b, admin, g, rep = two
    assert _discard(admin, mode='keep').status_code == 200
    assert done(db, 'discard')['status'] == 'completed'
    assert 100 in a.guests and g.status == 'stopped' and 'vm:100' not in a.ha
    assert sr_fence.TAG_DETACHED in g.tags and sr_fence.TAG_FENCED not in g.tags
    assert 'detached from plan' in g.config['description'] and "'site_b' as 9100" in g.config['description']
    assert g.config['onboot'] == 0 and g.link_up() == []
    assert row(db, 100) is None
    # a start of it asks first
    path = '/api/clusters/site_a/vms/n1/qemu/100/start'
    r = admin.post(path, json={})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_DETACHED_CONFIRM'
    assert g.status == 'stopped'
    r = admin.post(path, json={'sr_confirm': True})
    assert r.status_code == 200, r.get_json()
    assert g.status == 'running'
    assert audit(db, 'vm.start_confirmed')


def test_what_a_discard_asks_before_it_starts(two):
    db, a, b, admin, g, rep = two
    assert _discard(admin, mode='keep', vmids=[101]).status_code == 409          # not failed over
    assert _discard(admin, mode='nuke').status_code == 400
    assert _discard(admin, mode='keep', confirm='nope').get_json()['code'] == 'SR_CONFIRM'
    r = admin.post('/api/site-recovery/plans/p1/discard', json={'mode': 'keep', 'confirm': 'DR plan'})
    assert r.status_code == 400                                                   # no vmids
    db.execute("UPDATE site_recovery_vms SET fence_state = 'owed' WHERE vmid = 100")
    r = _discard(admin, mode='keep')
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_SOURCE_NOT_FENCED'
    db.execute("UPDATE site_recovery_vms SET fence_state = 'fenced', source_diverged = 1 WHERE vmid = 100")
    assert _discard(admin, mode='keep').get_json()['code'] == 'SR_DIVERGED'
    # MK Dec 2026 - a yes covers the guests it names, not the whole request
    for said in ({'accept_diverged': True}, {'accept_diverged': True, 'accept_diverged_vmids': [101]},
                 {'accept_diverged_vmids': ['100']}):
        r = _discard(admin, mode='keep', **said)
        assert (r.status_code, r.get_json()['code'], r.get_json()['vmids']) == (400, 'SR_DIVERGED', [100]), said
    assert _discard(admin, mode='keep', accept_diverged=True, accept_diverged_vmids=[100]).status_code == 200
    assert done(db, 'discard')['status'] == 'completed'


def test_a_copy_that_runs_again_is_fenced_first(two):
    db, a, b, admin, g, rep = two
    a.pve_start(100)
    assert _discard(admin, mode='delete').status_code == 200
    ev = done(db, 'discard')
    assert ev['status'] == 'failed' and 'runs again' in ev['details']['100']['error']
    assert 100 in a.guests and row(db, 100)['fence_state'] == 'owed' and row(db, 100)['sr_phase'] == ''


@pytest.mark.parametrize('mode,perm', [('delete', 'vm.delete'), ('keep', 'vm.config')])
def test_a_confined_caller_needs_the_permission_the_mode_uses(two, api, seed, monkeypatch, mode, perm):
    db, a, b, admin, g, rep = two
    import pegaprox.api.helpers as helpers
    import pegaprox.api.site_recovery as srapi
    import pegaprox.utils.rbac as rbac
    user = seed.user('dr_op', role='admin', tenant_id='tenant_a')
    monkeypatch.setattr(srapi, '_authz_plan_vms', lambda plan, starts_vms=False: (True, None))
    monkeypatch.setattr(rbac, 'user_can_access_vm', lambda u, cid, vmid, p, vm_type=None: p != perm)
    real_scoped = helpers.caller_is_scoped
    monkeypatch.setattr(helpers, 'caller_is_scoped', lambda u, cid: u.get('username') == 'dr_op' or real_scoped(u, cid))
    r = _discard(api.as_user(user), mode=mode)
    assert r.status_code == 403 and perm in r.get_json()['error']
    assert row(db, 100) is not None


def test_a_user_without_site_recovery_failover_discards_nothing(two, api, seed):
    db, a, b, admin, g, rep = two
    viewer = api.as_user(seed.user('v', role='viewer', tenant_id='tenant_a'))
    assert _discard(viewer, mode='delete').status_code == 403
    assert row(db, 100) is not None and 100 in a.guests
