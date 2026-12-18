"""A failback that ended between the fence pass's read of the rows and its claim.

MK Dec 2026 - the pass reads the rows, then the site, and claims a guest only after that. A
failback that ended in between had the guest back at home with its HA resource on. Only the
config write read the row again, and only when it had something to write: a stopped copy gets
its HA write first, a copy whose config was already cut gets no config write at all, and the
HA resource of the guest just failed back was disabled. The row is read again before the first
write to a copy now, whichever write that is.
"""
import pytest

import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import job, pair, plan, row


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    return db, a, b, clock


def _failed_over(db, vmid):
    plan(db, [(vmid, 'qemu', '')])
    job(db, f'j{vmid}', vmid, target_vmid=9000 + vmid)
    db.execute("UPDATE site_recovery_vms SET failed_over = 'planned', failed_over_at = ?, "
               "failed_over_vmid = ?, fence_state = 'owed' WHERE vmid = ?", (sr_fence._stamp(), 9000 + vmid, vmid))


def _failback_ends_at_the_claim(db, monkeypatch, vmid):
    rid = row(db, vmid)['id']
    real = sr_fence.claim
    hit = []

    def claim(row_id):
        if row_id == rid and not hit:
            hit.append(row_id)
            db.execute("UPDATE site_recovery_vms SET failed_over = '', fence_state = '' WHERE id = ?", (rid,))
        return real(row_id)
    monkeypatch.setattr(sr_fence, 'claim', claim)
    return hit


def _ha_writes(site):
    return [w for w in site.writes if '/cluster/ha/resources/' in w[1]]


def test_an_owed_copy_failed_back_before_the_claim_keeps_its_ha_resource(two, monkeypatch):
    db, a, b, clock = two
    # stopped under HA (a started one HA would start, and a running copy has its config written first)
    g = a.add(100, status='stopped')
    sid = a.add_ha(100, state='stopped')
    _failed_over(db, 100)
    hit = _failback_ends_at_the_claim(db, monkeypatch, 100)
    sr_fence.tick()
    assert hit, 'the pass never claimed the guest'
    assert g.status == 'stopped'
    assert a.ha[sid]['state'] == 'stopped' and not _ha_writes(a), _ha_writes(a)
    assert row(db, 100)['fence_state'] == ''


def test_a_fenced_copy_failed_back_before_the_claim_keeps_its_ha_resource(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='stopped')
    sid = a.add_ha(100, state='started')
    _failed_over(db, 100)
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced' and a.ha[sid]['state'] == 'disabled'
    # the failback puts the HA resource back at home and ends right after the next read
    a.ha[sid]['state'] = 'started'
    before = len(_ha_writes(a))
    hit = _failback_ends_at_the_claim(db, monkeypatch, 100)
    clock.pause(sr_fence.VERIFY_EVERY + 1)
    sr_fence.tick()
    assert hit, 'the verify look never claimed the guest'
    assert a.ha[sid]['state'] == 'started' and len(_ha_writes(a)) == before, _ha_writes(a)[before:]
    assert row(db, 100)['fence_state'] == ''


def test_a_copy_still_owed_is_read_again_once_for_both_of_its_writes(two, monkeypatch):
    db, a, b, clock = two
    g = a.add(100, status='stopped')
    sid = a.add_ha(100, state='started')
    _failed_over(db, 100)
    real = sr_fence.row
    reads = []

    def counted(row_id):
        reads.append(row_id)
        return real(row_id)
    monkeypatch.setattr(sr_fence, 'row', counted)
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced'
    assert a.ha[sid]['state'] == 'disabled' and g.config['onboot'] == 0
    assert reads.count(row(db, 100)['id']) == 1, reads
