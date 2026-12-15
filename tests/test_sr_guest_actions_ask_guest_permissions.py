"""The Site Recovery routes that act on guests ask for the permissions on those guests.

The plan gate asks vm.view of every guest of the plan, which lets a caller see them. Three
routes did more than that with only that answer:

  * POST .../fence and POST .../authority side=target: the fence pass stops the copy at
    the source, takes it out of PVE HA, turns onboot off and cuts its NICs (vm.stop and
    vm.config on that copy).
  * POST .../authority side=source: the copy at the source gets its config and HA back,
    the copy on the target is retagged as a replica with onboot 0 (vm.config on both).
  * DELETE of a plan or of one of its guests, forced while guests are failed over: the
    copies seen fenced at the source are taken out of PVE HA and retagged (vm.config).

The caller here is a real confined account, not an admin: role viewer with the site
recovery permissions on top, and a VM ACL that grants guest 100 vm.view only. A grant of
the permissions the route uses lets it through (the counterproof).

MK Dec 2026
"""
import pytest

import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import job, pair, plan, row

SR_PERMS = ['site_recovery.view', 'site_recovery.manage', 'site_recovery.failover']


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    return seed.db, a, b, clock


def _operator(api, seed, source_perms=('vm.view',), target_perms=None):
    """dr_op: a viewer of tenant_a with the site recovery permissions, confined by a VM ACL
    to guest 100 at the source (and to its copy 9100 on the target when target_perms)."""
    user = seed.user('dr_op', role='viewer', tenant_id='tenant_a', permissions=list(SR_PERMS))
    seed.vm_acl('site_a', 100, ['dr_op'], inherit_role=False, permissions=list(source_perms))
    if target_perms is not None:
        seed.vm_acl('site_b', 9100, ['dr_op'], inherit_role=False, permissions=list(target_perms))
    # a second grant in the same test is read, not the cached first one
    from pegaprox.utils import rbac
    rbac.invalidate_vm_acls_cache()
    return api.as_user(user)


def _failed_over(db, a, b, state='owed'):
    """Guest 100 failed over to 9100, whose start never happened; the copy at the source
    fenced by the loop (state owed) or waiting for review."""
    g = a.add(100, status='running', tags='prod')
    a.add_ha(100, state='started')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, last_snapshot='')
    rep = b.replica_of(a, 100, 'j100', at=9100)
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_at = ?, failed_over_vmid = 9100, "
               "fence_state = ? WHERE vmid = 100", (sr_fence._stamp(), state))
    rep.config['tags'] = sr_fence.TAG_ACTIVE
    if state == 'owed':
        sr_fence.tick()
        assert row(db, 100)['fence_state'] == 'fenced'
    return g, rep


def _authority(client, side):
    return client.post('/api/site-recovery/plans/p1/authority',
                       json={'vmids': [100], 'side': side, 'confirm': 'DR plan'})


def test_a_viewer_of_the_guest_cannot_fence_it(two, api, seed):
    db, a, b, clock = two
    _failed_over(db, a, b)
    before = list(a.writes)
    r = _operator(api, seed).post('/api/site-recovery/plans/p1/fence', json={'vmids': [100]})
    assert r.status_code == 403 and 'vm.stop' in r.get_json()['error'], r.get_json()
    assert row(db, 100)['fence_state'] == 'fenced' and row(db, 100)['fence_note'] != 'fence asked for'
    sr_fence.tick()
    assert a.writes == before


def test_stop_alone_does_not_fence_either_config_is_asked_too(two, api, seed):
    db, a, b, clock = two
    _failed_over(db, a, b)
    r = _operator(api, seed, ('vm.view', 'vm.stop')).post('/api/site-recovery/plans/p1/fence', json={'vmids': [100]})
    assert r.status_code == 403 and 'vm.config' in r.get_json()['error'], r.get_json()


def test_a_caller_who_may_stop_and_configure_the_guest_fences_it(two, api, seed):
    db, a, b, clock = two
    _failed_over(db, a, b)
    r = _operator(api, seed, ('vm.view', 'vm.stop', 'vm.config')).post('/api/site-recovery/plans/p1/fence',
                                                                         json={'vmids': [100]})
    assert r.status_code == 200, r.get_json()
    assert row(db, 100)['fence_state'] == 'owed'


def test_a_viewer_cannot_confirm_the_target_copy_and_have_the_source_fenced(two, api, seed):
    db, a, b, clock = two
    g, rep = _failed_over(db, a, b, state='review')
    r = _authority(_operator(api, seed), 'target')
    assert r.status_code == 403 and 'vm.stop' in r.get_json()['error'], r.get_json()
    assert row(db, 100)['fence_state'] == 'review'
    sr_fence.tick()
    assert g.status == 'running' and a.writes == []
    # counterproof
    r = _authority(_operator(api, seed, ('vm.view', 'vm.stop', 'vm.config')), 'target')
    assert r.status_code == 200 and row(db, 100)['fence_state'] == 'owed', r.get_json()


def test_a_viewer_cannot_undo_a_failover(two, api, seed):
    db, a, b, clock = two
    g, rep = _failed_over(db, a, b)
    writes_b = list(b.writes)
    r = _authority(_operator(api, seed), 'source')
    assert r.status_code == 403 and 'vm.config on 100' in r.get_json()['error'], r.get_json()
    assert row(db, 100)['failed_over'] == 'emergency' and b.writes == writes_b
    assert rep.config.get('tags') == sr_fence.TAG_ACTIVE


def test_the_undo_asks_config_on_the_copy_on_the_target_as_well(two, api, seed):
    db, a, b, clock = two
    g, rep = _failed_over(db, a, b)
    writes_b = list(b.writes)
    # config on the source copy, nothing on the target copy
    r = _authority(_operator(api, seed, ('vm.view', 'vm.config'), target_perms=('vm.view',)), 'source')
    assert r.status_code == 403 and 'vm.config on 9100' in r.get_json()['error'], r.get_json()
    assert row(db, 100)['failed_over'] == 'emergency' and b.writes == writes_b


def test_config_on_both_copies_undoes_it(two, api, seed):
    db, a, b, clock = two
    g, rep = _failed_over(db, a, b)
    r = _authority(_operator(api, seed, ('vm.view', 'vm.config'), target_perms=('vm.view', 'vm.config')), 'source')
    assert r.status_code == 200, r.get_json()
    assert row(db, 100)['failed_over'] == '' and rep.config['onboot'] == 0


def test_a_forced_plan_delete_does_not_detach_copies_the_caller_may_not_configure(two, api, seed):
    db, a, b, clock = two
    g, rep = _failed_over(db, a, b)
    writes_a = list(a.writes)
    client = _operator(api, seed)
    r = client.delete('/api/site-recovery/plans/p1?force=1&confirm=DR%20plan')
    assert r.status_code == 403 and 'vm.config' in r.get_json()['error'], r.get_json()
    assert db.query_one("SELECT id FROM site_recovery_plans WHERE id = 'p1'") is not None
    assert row(db, 100)['fence_state'] == 'fenced' and a.writes == writes_a
    # nor does the removal of the one guest
    r = client.delete('/api/site-recovery/plans/p1/vms/p1-100?force=1&confirm=DR%20plan')
    assert r.status_code == 403 and 'vm.config' in r.get_json()['error'], r.get_json()
    assert row(db, 100) is not None


def test_a_forced_plan_delete_goes_through_for_a_caller_who_may_configure_the_copy(two, api, seed):
    db, a, b, clock = two
    _failed_over(db, a, b)
    client = _operator(api, seed, ('vm.view', 'vm.config'))
    r = client.delete('/api/site-recovery/plans/p1?force=1&confirm=DR%20plan')
    assert r.status_code == 200, r.get_json()
    assert db.query_one("SELECT id FROM site_recovery_plans WHERE id = 'p1'") is None
