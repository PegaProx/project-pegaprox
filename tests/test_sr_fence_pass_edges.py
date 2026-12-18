"""Four edges of the fence pass at the source.

  * A record of what the fence changes that went into the database but not onto the disk
    stopped that pass; the next pass found the record and changed the copy without it being
    synced any more than before. It is synced again first now.
  * A pass that fenced guests stamped the verify clock of the whole cluster: a guest whose
    fence failed every pass kept every other fenced copy there from being looked at again,
    one started in PVE meanwhile included. The clock is kept per guest.
  * A copy stopped as of the pass's read was taken for stopped at the end of the pass. A
    start sent before the pass's writes (the HA stack's, an admin's) can finish after the
    read; the copy ran with its NICs down and onboot off while the row said fenced. It is
    looked at again before that.
  * A fence asked for while a pass runs (the loop is kicked) waited out a whole tick: the
    wakeup was cleared with the end of the pass.

MK Dec 2026
"""
import gevent
import pytest

import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import job, pair, plan, row


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    return db, a, b, clock


def _failed_over(db, vmids):
    plan(db, [(v, 'qemu', '') for v in vmids])
    for v in vmids:
        job(db, f'j{v}', v, target_vmid=9000 + v)
        db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_at = ?, "
                   "failed_over_vmid = ?, fence_state = 'owed' WHERE vmid = ?", (sr_fence._stamp(), 9000 + v, v))


def test_a_record_an_earlier_pass_could_not_sync_is_synced_before_the_copy_is_changed(two, monkeypatch):
    db, a, b, clock = two
    g = a.add(100, status='stopped')
    _failed_over(db, [100])
    real = sr_fence.synced
    seen = []

    def synced(what, send=True):
        seen.append((what, len(a.writes)))
        if len(seen) == 1:
            raise OSError('EIO')
        return real(what, send)
    monkeypatch.setattr(sr_fence, 'synced', synced)
    sr_fence.tick()
    r = row(db, 100)
    assert r['fence_state'] == 'failed' and 'synced to disk' in r['fence_note']
    assert r['source_restore'] and not [w for w in a.writes if w[1].endswith('/qemu/100/config')]
    before, n = len(seen), len(a.writes)
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced' and g.config['onboot'] == 0
    first = seen[before]
    assert first[1] == n, f'the copy was written to before its record was synced again: {seen[before:]}'


def test_a_guest_whose_fence_keeps_failing_does_not_hold_the_look_at_the_others(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped')
    a.add(101, status='stopped')
    _failed_over(db, [100, 101])
    a.refuse[('PUT', '/qemu/101/config')] = (500, 'VM is locked (backup)')
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced' and row(db, 101)['fence_state'] == 'failed'
    # an admin starts the fenced copy in the PVE UI
    a._start(g)
    for _ in range(4):
        clock.pause(sr_fence.VERIFY_EVERY / 2)
        sr_fence.tick()
    assert g.status == 'stopped', 'the fenced copy was never looked at again'
    assert row(db, 101)['fence_state'] == 'failed'


def test_a_copy_started_while_the_pass_fenced_it_is_stopped_before_it_counts_as_fenced(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped')
    _failed_over(db, [100])

    def start_lands(method, path, data):
        # a start sent before the pass's write (a qm start, the LRM) finishes right after it
        if method == 'PUT' and path.endswith('/qemu/100/config') and 'onboot' in data:
            a._start(g)
        return None
    a.refuse_if = start_lands
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced'
    assert g.status == 'stopped', 'marked fenced while it ran'


def test_a_kick_during_a_pass_starts_the_next_pass_at_once(monkeypatch):
    from pegaprox.core import ha
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    # the loop's globals come back as they were after the test
    monkeypatch.setattr(sr_fence, '_running', False)
    monkeypatch.setattr(sr_fence, '_wake', None)
    passes = []

    def tick():
        passes.append(1)
        if len(passes) == 1:
            sr_fence.kick()        # a fence asked for while this pass runs
            return 600
        sr_fence._running = False
        return 0
    monkeypatch.setattr(sr_fence, 'tick', tick)
    loop = gevent.spawn(sr_fence.fence_loop)
    try:
        loop.join(timeout=5)
        assert len(passes) == 2, 'the kick during the pass was lost: the loop waits out the tick'
    finally:
        sr_fence._running = False
        loop.kill()
