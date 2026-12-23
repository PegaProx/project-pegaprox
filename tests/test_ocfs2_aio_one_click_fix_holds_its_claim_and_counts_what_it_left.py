"""The one-click aio fix and its job row: the claim it holds, and what its end says.

A fix whose process died keeps no claim once its lease ran out: the next fix marks it
interrupted and starts. A running fix pushes its lease out before each guest and each write,
and writes no further guest once its row no longer holds the claim (marked interrupted, taken
over). When the deadline or a stop cuts the run short, every VM it did not reach counts as not
fixed in the job's end.

MK Nov 2026
"""
import time

import pytest

from _ocfs2_guests import GuestApi, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs, ocfs2_state
from pegaprox.globals import cluster_managers

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,size=32G'


@pytest.fixture
def rig(db, monkeypatch):
    for name, empty in (('_dirty', {}), ('_follow', []), ('_tasks_seen', {}), ('_looked', {}), ('_fixed', {}),
                        ('_waiting', {}), ('_blocked', {}), ('_guest_locks', {})):
        monkeypatch.setattr(A, name, type(empty)())
    monkeypatch.setattr(A, '_board', nodejobs.Board('ocfs2-aio-test'))
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    import pegaprox.utils.audit as audit
    import pegaprox.utils.webhooks as webhooks
    monkeypatch.setattr(audit, 'log_audit', lambda *a, **kw: None)
    monkeypatch.setattr(webhooks, 'notify_lifecycle', lambda *a, **kw: None)
    monkeypatch.setattr(A, '_channels', lambda cid: [])
    ocfs2_state.save_switch(ocfs2_state.SWITCH_ENABLED, True)
    seed_domain()
    api = GuestApi()
    for vmid in (301, 302, 303):
        api.add(vmid, config={'scsi0': DISK.format(v=vmid)})
    cluster_managers[CID] = api.manager()
    cache_domain(api)
    yield api
    cluster_managers.pop(CID, None)


def _done(job):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        row = ocfs2_state.get_job(job['id'])
        if row['state'] != 'running':
            return row
        time.sleep(0.02)
    raise AssertionError('the job did not end')


def _db():
    return ocfs2_state.get_db().conn


def test_a_dead_fix_whose_lease_ran_out_does_not_block_the_next(rig):
    old = ocfs2_state.start_job(CID, 'aio-fix', f'aio:{CID}', 'gone-instance:1', 60)
    _db().execute('UPDATE ocfs2_jobs SET lease_until = ? WHERE id = ?', (int(time.time()) - 5, old))
    _db().commit()
    row = _done(A.start_fix(CID, [], user='alice'))
    assert row['state'] == 'done'
    assert ocfs2_state.get_job(old)['state'] == 'interrupted'


def test_a_fix_whose_lease_still_runs_keeps_its_claim(rig):
    other = ocfs2_state.start_job(CID, 'aio-fix', f'aio:{CID}', 'another-instance:1', 600)
    with pytest.raises(A.FixRefused) as e:
        A.start_fix(CID, [], user='alice')
    assert e.value.status == 409 and other in e.value.message
    assert ocfs2_state.get_job(other)['state'] == 'running' and rig.puts == []


def test_a_fix_that_lost_its_claim_writes_no_further_guest(rig, monkeypatch):
    real = A.fix_guest

    def fix_then_lose_the_claim(*a, **kw):
        out = real(*a, **kw)
        # what the sweep of another job does once it took the lease for lapsed
        _db().execute("UPDATE ocfs2_jobs SET state = 'interrupted', holder = '', lease_until = 0 "
                      "WHERE kind = 'aio-fix'")
        _db().commit()
        return out
    monkeypatch.setattr(A, 'fix_guest', fix_then_lose_the_claim)
    row = _done(A.start_fix(CID, [], user='alice'))
    assert [p for p, _d in rig.puts] == ['/nodes/node1/qemu/301/config']
    assert any(s['step'] == 'stop' and 'claim' in s['message'] for s in row['steps'])


def test_the_lease_is_pushed_out_while_the_fix_runs(rig, monkeypatch):
    renewed = []
    real = ocfs2_state.renew_lease
    monkeypatch.setattr(ocfs2_state, 'renew_lease',
                        lambda job_id, holder, lease, now=None: renewed.append(lease) or real(job_id, holder, lease, now))
    row = _done(A.start_fix(CID, [], user='alice'))
    assert row['state'] == 'done'
    # before each of the three guests and before each of their writes
    assert renewed == [A.FIX_LEASE] * 6


def test_the_gate_of_a_job_refuses_once_its_row_is_no_longer_running(rig):
    job_id = ocfs2_state.start_job(CID, 'aio-fix', f'aio:{CID}', 'me:1', 60)
    gate = A._Gate(job=(job_id, 'me:1'))
    assert gate() is True
    assert A._Gate(job=(job_id, 'someone-else:2'))() is False
    ocfs2_state.finish_job(job_id, 'interrupted', 'lapsed')
    assert gate() is False and 'claim' in gate.why


def test_the_gate_refuses_when_the_lease_cannot_be_renewed(rig, monkeypatch):
    job_id = ocfs2_state.start_job(CID, 'aio-fix', f'aio:{CID}', 'me:1', 60)

    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(ocfs2_state, 'renew_lease', broken)
    gate = A._Gate(job=(job_id, 'me:1'))
    assert gate() is False and gate.why == A.LEASE_LOST


def test_the_end_counts_every_vm_the_deadline_left_out(rig, monkeypatch):
    ticks = iter([0.0, 0.0, 10 ** 6])
    monkeypatch.setattr(A, '_mono', lambda: next(ticks, 10 ** 6))
    row = _done(A.start_fix(CID, [], user='alice'))
    assert [p for p, _d in rig.puts] == ['/nodes/node1/qemu/301/config']
    steps = {s['step']: s['message'] for s in row['steps']}
    assert steps['deadline'] == '2 VM(s) left for another run'
    assert row['state'] == 'partial' and row['error'] == '2 VM(s) not fixed, see the steps'
