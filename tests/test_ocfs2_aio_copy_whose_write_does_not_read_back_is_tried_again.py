"""A copy PegaProx follows whose aio write Proxmox VE took but the config does not show.

The write answered 200, yet the pending list reads the drive as it was: the change is not
confirmed. The copy stays queued and is tried again once its retry is due; only a write that
reads back as written settles it.

MK Nov 2026
"""
import types

import pytest

from _ocfs2_guests import GuestApi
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
    monkeypatch.setattr(A, '_board', nodejobs.Board('ocfs2-aio-reread-test'))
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
    monkeypatch.setitem(cluster_managers, CID, api.manager())
    return api


def test_a_write_that_does_not_read_back_keeps_the_copy_queued_until_one_does(rig):
    vmid = 206
    rig.add(vmid, config={'scsi0': DISK.format(v=vmid)})
    upid = f'UPID:node1:0000A1B2:0001C3D4:6700AB01:qmclone:{vmid}:root@pam:'
    assert A.follow(CID, upid, vmid, None, 'clone')
    rig.task_status[upid] = {'status': 'stopped', 'exitstatus': 'OK'}
    lost = [True]

    def put(url, data=None, timeout=None, **kw):
        if lost:
            # taken, and then not there: another writer, a config read from before
            lost.pop()
            rig.puts.append((url.split('/api2/json', 1)[1], dict(data or {})))
            return types.SimpleNamespace(status_code=200, json=lambda: {'data': None}, text='')
        return rig.put(url, data=data, timeout=timeout, **kw)
    cluster_managers[CID]._api_put.side_effect = put

    A.run_once()
    assert len(rig.puts) == 1 and rig.guests[vmid]['config']['scsi0'] == DISK.format(v=vmid)
    assert [f['vmid'] for f in A._follow] == [vmid]
    # not before its retry is due
    A.run_once()
    assert len(rig.puts) == 1
    rig.clock[0] += A.FOLLOW_RETRY + 1
    A.run_once()
    assert len(rig.puts) == 2 and rig.guests[vmid]['config']['scsi0'] == DISK.format(v=vmid) + ',aio=native'
    assert A._follow == []
