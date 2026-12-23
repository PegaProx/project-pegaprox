"""A forced removal whose detach does not reach the source says so, and the copy stays held.

Deleting a plan (or one guest of it) by force while guests are failed over detaches their
copies at the source in the background: out of PVE HA, pegaprox-sr-fenced swapped for
pegaprox-sr-detached. When the source did not answer, or refused the write, that ended
silently, and the plan row that named the duty was gone: the copy kept its fence tag, which
nothing asked about any more, and could be started like any guest.

Now the failure is an audited warning naming the guests, and the start gate asks for the
same confirmation as for a detached copy before it starts a fenced copy no plan holds.

MK Dec 2026
"""
import gevent
import pytest

import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import audit, job, pair, plan, row


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    admin = api.as_user(seed.user('root', role='admin'))
    db = seed.db
    g = a.add(100, status='stopped')
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100)
    b.replica_of(a, 100, 'j100', at=9100)
    db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_at = ?, failed_over_vmid = 9100, "
               "fence_state = 'owed' WHERE vmid = 100", (sr_fence._stamp(),))
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced' and sr_fence.TAG_FENCED in g.tags
    return db, a, b, admin, g


def _said(db, timeout=5.0):
    for _ in range(int(timeout / 0.02)):
        got = audit(db, 'site_recovery.detach_failed')
        if got:
            return got
        gevent.sleep(0.02)
    return []


def test_a_detach_that_cannot_reach_the_source_is_said_and_the_copy_stays_held(two):
    db, a, b, admin, g = two
    a.go_dark()
    r = admin.delete('/api/site-recovery/plans/p1?force=1&confirm=DR%20plan')
    assert r.status_code == 200, r.get_json()
    said = _said(db)
    assert said and 'WARNING' in said[0] and '100' in said[0], said
    a.come_back()
    assert sr_fence.TAG_FENCED in g.tags
    code, _ = sr_fence.start_refusals('site_a', [100])[100]
    assert code == 'SR_DETACHED_CONFIRM'
    assert sr_fence.start_refusals('site_a', [100], confirmed=True) == {}


def test_a_detach_the_source_refuses_is_said(two):
    db, a, b, admin, g = two
    a.refuse[('PUT', '/qemu/100/config')] = (500, 'VM is locked (backup)')
    r = admin.delete('/api/site-recovery/plans/p1/vms/p1-100?force=1&confirm=DR%20plan')
    assert r.status_code == 200, r.get_json()
    said = _said(db)
    assert said and 'refused' in said[0] and 'locked' not in said[0], said
    assert row(db, 100) is None and sr_fence.TAG_FENCED in g.tags
    assert sr_fence.start_refusals('site_a', [100])[100][0] == 'SR_DETACHED_CONFIRM'


def test_a_detach_that_went_through_says_nothing(two):
    db, a, b, admin, g = two
    r = admin.delete('/api/site-recovery/plans/p1?force=1&confirm=DR%20plan')
    assert r.status_code == 200, r.get_json()
    for _ in range(250):
        if sr_fence.TAG_DETACHED in g.tags:
            break
        gevent.sleep(0.02)
    assert sr_fence.TAG_DETACHED in g.tags and sr_fence.TAG_FENCED not in g.tags
    assert audit(db, 'site_recovery.detach_failed') == []
