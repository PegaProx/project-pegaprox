"""The aio fix goes by the guest and the database as they are, not as they were a moment ago.

A running VM with other changes pending gets its aio as pending; one that stopped since it was
read would get those changes applied with the write, so its state is read once more right
before the write and the write is held back when it no longer reads as running. A second read
that fails says nothing about a stop: it is an error, so the copy that asked for the write stays
queued for another try. A copy that ended well stays queued while the OCFS2 datastores cannot be
read: an empty answer from a table that could not be read is no answer. A drive waiting for its guest's stop and start stays
waiting only while a look that began after the change finds that change pending; a change
reverted in Proxmox VE lists the drive as one to fix again.

MK Nov 2026
"""
import types

import pytest

import _ocfs2_node as N
from _ocfs2_guests import GuestApi, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs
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
    clock = [1_000_000.0]
    monkeypatch.setattr(A, '_now', lambda: clock[0])
    seed_domain()
    api = GuestApi()
    api.clock = clock
    cluster_managers[CID] = api.manager()
    yield api
    cluster_managers.pop(CID, None)


def _fix(vmid, gate=None):
    return A.fix_guest(cluster_managers[CID], CID, vmid, 'node1', {'ocfsdata'}, gate=gate)


def _state_reads(api, vmid):
    return api.gets.count(f'/nodes/node1/qemu/{vmid}/status/current')


# ---------------------------------------------------------------------------
# a VM that stops between the read and the write
# ---------------------------------------------------------------------------

def test_a_vm_that_stopped_since_it_was_read_does_not_get_the_write(rig):
    rig.add(620, status='running', config={'scsi0': DISK.format(v=620), 'memory': '2048'},
            pending={'memory': '4096'})

    def gate():
        # the guest shuts down while the fix asks for its go
        rig.guests[620]['status'] = 'stopped'
        return True
    res = _fix(620, gate)
    assert rig.puts == [] and res['changed'] == [] and res['error'] is None
    why = dict(res['refused'])['scsi0']
    assert 'other changes of this VM are pending (memory)' in why and 'no longer reads as running' in why
    assert rig.guests[620]['pending'] == {'memory': '4096'}


def test_a_vm_whose_state_cannot_be_read_again_does_not_get_the_write(rig):
    rig.add(621, status='running', config={'scsi0': DISK.format(v=621), 'memory': '2048'},
            pending={'memory': '4096'})

    def gate():
        rig.fail.add('/nodes/node1/qemu/621/status/current')
        return True
    res = _fix(621, gate)
    assert rig.puts == [] and res['changed'] == [] and res['refused'] == []
    assert 'could not be read again' in res['error']
    assert rig.guests[621]['pending'] == {'memory': '4096'}


def test_a_vm_still_running_gets_its_aio_as_pending_after_one_more_read(rig):
    rig.add(622, status='running', config={'scsi0': DISK.format(v=622), 'memory': '2048'},
            pending={'memory': '4096'})
    res = _fix(622)
    assert [c['state'] for c in res['changed']] == ['pending'] and res['refused'] == []
    assert _state_reads(rig, 622) == 2
    # nothing else pending: no second read
    rig.add(623, status='running', config={'scsi0': DISK.format(v=623)})
    assert [c['state'] for c in _fix(623)['changed']] == ['pending']
    assert _state_reads(rig, 623) == 1


# ---------------------------------------------------------------------------
# a copy while the datastores cannot be read
# ---------------------------------------------------------------------------

def _upid(vmid):
    return f'UPID:node1:0000A1B2:0001C3D4:6700AB01:qmclone:{vmid}:root@pam:'


def _clone_done(api, vmid, config):
    api.add(vmid, config=config)
    assert A.follow(CID, _upid(vmid), vmid, None, 'clone')
    api.task_status[_upid(vmid)] = {'status': 'stopped', 'exitstatus': 'OK'}


def _break_database(monkeypatch):
    real, broken = A._managed_storeids, [True]

    def storeids(cid):
        if broken[0]:
            raise RuntimeError('database is locked')
        return real(cid)
    monkeypatch.setattr(A, '_managed_storeids', storeids)
    return broken


def test_a_copy_stays_queued_while_the_datastores_cannot_be_read(rig, monkeypatch):
    _clone_done(rig, 630, {'scsi0': DISK.format(v=630)})
    broken = _break_database(monkeypatch)
    A.run_once()
    assert rig.puts == [] and [f['vmid'] for f in A._follow] == [630]
    broken[0] = False
    rig.clock[0] += A.FOLLOW_RETRY + 1
    A.run_once()
    assert rig.guests[630]['config']['scsi0'] == DISK.format(v=630) + ',aio=native'
    assert A._follow == []


def _second_state_read_fails(api, monkeypatch, vmid):
    """The first read of the guest's state answers, the one right before the write does not."""
    path, reads = f'/nodes/node1/qemu/{vmid}/status/current', [0]
    mgr = cluster_managers[CID]
    real = mgr._api_get.side_effect

    def get(url, timeout=None, **kw):
        if url.endswith(path):
            reads[0] += 1
            if reads[0] == 2:
                return types.SimpleNamespace(status_code=500, json=lambda: {'data': None}, text='')
        return real(url, timeout=timeout, **kw)
    mgr._api_get.side_effect = get
    return reads


def test_a_copy_stays_queued_when_the_state_cannot_be_read_again(rig, monkeypatch):
    rig.add(633, status='running', config={'scsi0': DISK.format(v=633), 'memory': '2048'},
            pending={'memory': '4096'})
    assert A.follow(CID, _upid(633), 633, None, 'clone')
    rig.task_status[_upid(633)] = {'status': 'stopped', 'exitstatus': 'OK'}
    reads = _second_state_read_fails(rig, monkeypatch, 633)
    A.run_once()
    assert reads[0] == 2 and rig.puts == []
    assert [f['vmid'] for f in A._follow] == [633]
    # nothing was refused: the drive is not blocked for a stop it never saw
    assert (633, 'scsi0') not in A._blocked.get(CID, {})
    rig.clock[0] += A.FOLLOW_RETRY + 1
    A.run_once()
    assert rig.guests[633]['pending']['scsi0'] == DISK.format(v=633) + ',aio=native'
    assert A._follow == []


def test_what_the_cache_knows_is_written_and_the_copy_is_asked_again(rig, monkeypatch):
    _clone_done(rig, 631, {'scsi0': DISK.format(v=631)})
    cache_domain(rig)
    broken = _break_database(monkeypatch)
    A.run_once()
    assert rig.guests[631]['config']['scsi0'] == DISK.format(v=631) + ',aio=native'
    assert [f['vmid'] for f in A._follow] == [631]
    broken[0] = False
    rig.clock[0] += A.FOLLOW_RETRY + 1
    A.run_once()
    assert A._follow == [] and len(rig.puts) == 1


def test_a_cluster_without_ocfs2_settles_the_copy_at_once(rig):
    from pegaprox.core import ocfs2_state
    _clone_done(rig, 632, {'scsi0': 'local-lvm:vm-632-disk-0'})
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    A.run_once()
    assert A._follow == [] and rig.puts == []


# ---------------------------------------------------------------------------
# a drive waiting for its stop and start
# ---------------------------------------------------------------------------

def _pending_fix(api, vmid, drives):
    api.add(vmid, status='running', config={d: f'ocfsdata:{vmid}/vm-{vmid}-disk-{i}.qcow2,size=8G'
                                            for i, d in enumerate(drives)})
    res = _fix(vmid)
    assert {c['drive']: c['state'] for c in res['changed']} == {d: 'pending' for d in drives}
    A._note(CID, res, 'alice', None, {'ocfsdata': N.CLUSTER})
    return A._waiting[CID][vmid]['at']


def _look(api, at, took=0.1):
    entry = cache_domain(api, checked_at=at)
    entry['duration_s'] = took
    return entry


def test_a_reverted_change_leaves_the_wait_and_the_drive_is_offered_again(rig):
    at = _pending_fix(rig, 640, ['scsi0'])
    # the change is reverted in Proxmox VE: io_uring, nothing pending
    rig.guests[640]['pending'].clear()
    _look(rig, at + 5)
    A._prune_waiting()
    assert 640 not in A._waiting[CID]
    g, = A.status(CID, N.CLUSTER)['pending']
    assert (g['drives'], g['waiting'], g['needs_restart']) == (['scsi0'], [], False)
    assert A.fixable(CID) == {640: {'scsi0'}}


def test_each_drive_waits_on_its_own(rig):
    at = _pending_fix(rig, 641, ['scsi0', 'scsi1'])
    del rig.guests[641]['pending']['scsi1']
    _look(rig, at + 5)
    A._prune_waiting()
    assert A._waiting[CID][641]['drives'] == {'scsi0': 'native'}
    g, = A.status(CID, N.CLUSTER)['pending']
    assert (g['drives'], g['waiting'], g['needs_restart']) == (['scsi1'], ['scsi0'], True)
    assert A.fixable(CID) == {641: {'scsi1'}}


def test_a_change_still_pending_keeps_waiting(rig):
    at = _pending_fix(rig, 642, ['scsi0'])
    _look(rig, at + 5)
    A._prune_waiting()
    assert A._waiting[CID][642]['drives'] == {'scsi0': 'native'}
    g, = A.status(CID, N.CLUSTER)['pending']
    assert (g['drives'], g['waiting'], g['needs_restart']) == ([], ['scsi0'], True)


def test_a_look_that_began_before_the_change_settles_nothing(rig):
    rig.add(643, status='running', config={'scsi0': DISK.format(v=643)})
    # the look read the guest before the write and was stored after it
    entry = cache_domain(rig)
    res = _fix(643)
    A._note(CID, res, 'alice', None, {'ocfsdata': N.CLUSTER})
    at = A._waiting[CID][643]['at']
    entry['checked_at'], entry['duration_s'] = at + 1, 5.0
    A._prune_waiting()
    assert A._waiting[CID][643]['drives'] == {'scsi0': 'native'}
    g, = A.status(CID, N.CLUSTER)['pending']
    assert (g['drives'], g['waiting']) == ([], ['scsi0'])


def test_a_drive_a_newer_look_finds_fine_leaves_with_its_guest(rig):
    at = _pending_fix(rig, 644, ['scsi0'])
    # stopped and started: the change applied
    g = rig.guests[644]
    g['config'].update(g['pending'])
    g['pending'].clear()
    _look(rig, at + 5)
    A._prune_waiting()
    assert 644 not in A._waiting[CID]
    assert A.status(CID, N.CLUSTER)['pending'] == []
