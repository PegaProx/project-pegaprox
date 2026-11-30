"""The copies PegaProx follows (a clone, a moved disk, a migration onto OCFS2) and the time a run
of the aio loop takes.

A copy that ended well stays queued until its aio is written, or there is nothing to write, or
the status shows why not: a guest list that could not be read, a guest that is still locked or
a write Proxmox VE did not take is tried again a little later, a bounded number of times. Each
run asks a bounded number of task states and moves the copies it asked behind the others, so a
long clone at the front never keeps a finished one waiting. A run starts no further guest once
its time is up; what is left stays for the next one.

MK Nov 2026
"""
import pytest

from _ocfs2_guests import GuestApi, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs, ocfs2_state
from pegaprox.globals import cluster_managers

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,size=32G'


def _upid(vmid):
    return f'UPID:node1:0000A1B2:0001C3D4:6700AB01:qmclone:{vmid}:root@pam:'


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
    clock = [1_000_000.0]
    monkeypatch.setattr(A, '_now', lambda: clock[0])
    seed_domain()
    api = GuestApi()
    api.clock = clock
    cluster_managers[CID] = api.manager()
    yield api
    cluster_managers.pop(CID, None)


def _clone_done(api, vmid, lock=None):
    api.add(vmid, config={'scsi0': DISK.format(v=vmid)}, lock=lock)
    assert A.follow(CID, _upid(vmid), vmid, None, 'clone')
    api.task_status[_upid(vmid)] = {'status': 'stopped', 'exitstatus': 'OK'}


def test_a_locked_clone_stays_queued_and_gets_its_aio_once_the_lock_is_gone(rig):
    _clone_done(rig, 201, lock='clone')
    A.run_once()
    assert rig.puts == [] and [f['vmid'] for f in A._follow] == [201]
    # not asked again before its retry is due
    A.run_once()
    assert rig.gets.count('/nodes/node1/qemu/201/status/current') == 1
    rig.guests[201]['lock'] = None
    rig.clock[0] += A.FOLLOW_RETRY + 1
    A.run_once()
    assert rig.guests[201]['config']['scsi0'] == DISK.format(v=201) + ',aio=native'
    assert A._follow == []
    # the task state was read once: an ended copy is not asked again
    assert cluster_managers[CID].get_task_status.call_count == 1


def test_an_unreadable_guest_list_keeps_the_copy_queued(rig):
    _clone_done(rig, 202)
    rig.fail.add('/cluster/resources?type=vm')
    A.run_once()
    assert rig.puts == [] and [f['vmid'] for f in A._follow] == [202]
    rig.fail.discard('/cluster/resources?type=vm')
    rig.clock[0] += A.FOLLOW_RETRY + 1
    A.run_once()
    assert rig.guests[202]['config']['scsi0'].endswith(',aio=native') and A._follow == []


def test_a_copy_that_never_gets_through_is_given_up_after_its_tries(rig):
    _clone_done(rig, 203, lock='backup')
    for _ in range(A.FOLLOW_TRIES + 2):
        A.run_once()
        rig.clock[0] += A.FOLLOW_RETRY * 2 ** (A.FOLLOW_TRIES - 1) + 1
    assert A._follow == [] and rig.puts == []
    assert rig.gets.count('/nodes/node1/qemu/203/status/current') == A.FOLLOW_TRIES


def test_a_failed_copy_is_dropped_at_once_and_nothing_is_written(rig):
    rig.add(204, config={'scsi0': DISK.format(v=204)})
    A.follow(CID, _upid(204), 204, None, 'clone')
    rig.task_status[_upid(204)] = {'status': 'stopped', 'exitstatus': 'clone failed'}
    A.run_once()
    assert A._follow == [] and rig.puts == []


def test_copies_behind_long_running_ones_are_asked_too(rig, monkeypatch):
    monkeypatch.setattr(A, 'FOLLOW_PER_RUN', 2)
    for vmid in (211, 212):
        rig.add(vmid, config={'scsi0': DISK.format(v=vmid)})
        A.follow(CID, _upid(vmid), vmid, None, 'clone')          # still copying
    _clone_done(rig, 213)
    A.run_once()
    assert rig.puts == []
    A.run_once()
    assert rig.guests[213]['config']['scsi0'].endswith(',aio=native')
    assert sorted(f['vmid'] for f in A._follow) == [211, 212]


def test_a_run_starts_no_guest_once_its_time_is_up(rig, monkeypatch):
    ocfs2_state.save_switch(ocfs2_state.SWITCH_ENABLED, True)
    for vmid in (221, 222, 223):
        rig.add(vmid, config={'scsi0': DISK.format(v=vmid)})
    cache_domain(rig)
    mono = [500.0]
    monkeypatch.setattr(A, '_mono', lambda: mono[0])
    real = A.fix_guest

    def slow(*a, **kw):
        mono[0] += A.RUN_SECONDS + 1        # a guest whose reads ran into their timeouts
        return real(*a, **kw)
    monkeypatch.setattr(A, 'fix_guest', slow)
    for vmid in (221, 222, 223):
        A.touch(CID, vmid)
    A.run_once()
    assert [p for p, _d in rig.puts] == ['/nodes/node1/qemu/221/config']
    # the rest waits for the next run, still marked
    assert sorted(A._dirty[CID]) == [222, 223]
    A.run_once()
    assert [p for p, _d in rig.puts][1:] == ['/nodes/node1/qemu/222/config']
