"""A scheduled backup of an Incus guest (background/scheduler.py execute_scheduled_task).

A scheduled task is an admin's (api/history.py), so the backup goes out as one:
Caller(ADMIN, 'scheduler', cluster), which the manager requires of every write (incus_policy,
fail closed), with the three-day expiry of a scheduled backup and no storage, which an
Incus backup does not have. A manager without backup_vm (the backups not built) refuses the
task by name, and a manager that refuses the caller fails it, never runs it as done.

backup_vm is the one core/incus_backups.py gives (PHASE3.md section 2); a stand-in with
that signature records it, on a real IncusManager on the protocol fake.

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.background import scheduler
from pegaprox.core.incus_policy import ADMIN, Caller, caller_refusal

CID = 'inc0sbak'
OP = '00000000-0000-4000-8000-0000000005b1'


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    yield f
    f.stop()


@pytest.fixture
def mgr(db, seed, fake, monkeypatch):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    monkeypatch.setitem(ppglobals.cluster_managers, CID, m)
    yield m
    stop_incus_managers({CID: m})


class _Backups:
    def __init__(self):
        self.calls = []

    def backup_vm(self, node, vmid, vm_type='qemu', *, storage=None, caller=None, name=None, expires_in=None,
                  instance_only=False, optimized=False):
        self.calls.append(dict(node=node, vmid=vmid, vm_type=vm_type, storage=storage, caller=caller, name=name,
                               expires_in=expires_in))
        no = caller_refusal(caller, CID)
        if no is not None:
            return no.result()
        return {'success': True, 'task': OP, 'name': 'backup0'}


def _task(vmid):
    return {'cluster_id': CID, 'action': 'backup', 'target_type': 'lxc', 'target_id': str(vmid),
            'target_node': 'incus1', 'name': 'nightly', 'backup_storage': 'local'}


def _vmid(mgr):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == 'web1')


def test_a_scheduled_backup_goes_out_as_the_scheduler_with_its_expiry(mgr, fake, monkeypatch, seed):
    b = _Backups()
    monkeypatch.setattr(mgr, 'backup_vm', b.backup_vm, raising=False)
    assert scheduler.task_refusal(CID, 'backup') is None
    fake.clear_calls()
    assert scheduler.execute_scheduled_task(_task(_vmid(mgr))) is None
    (call,) = b.calls
    assert call['caller'] == Caller(ADMIN, 'scheduler', CID), call
    assert call['expires_in'] == 3 * 86400 == scheduler.INCUS_SCHEDULED_BACKUP_EXPIRY
    assert (call['node'], call['vmid'], call['vm_type'], call['storage']) == ('incus1', _vmid(mgr), 'lxc', None)
    # nothing of the Proxmox VE path: no vzdump, nothing went to Incus but through the stand-in
    assert [c for c in fake.calls if c.method != 'GET'] == []
    rows = seed.db.conn.execute("SELECT action FROM audit_log WHERE action LIKE 'scheduled_task.%'").fetchall()
    assert [r[0] for r in rows] == ['scheduled_task.executed']


def test_a_backup_the_manager_refuses_is_a_failed_task(mgr, monkeypatch, seed):
    def refused(node, vmid, vm_type='qemu', **kw):
        return caller_refusal(None).result()
    monkeypatch.setattr(mgr, 'backup_vm', refused, raising=False)
    status, why = scheduler.execute_scheduled_task(_task(_vmid(mgr)))
    assert status == 500 and 'nightly' in why, why
    rows = seed.db.conn.execute("SELECT action FROM audit_log WHERE action LIKE 'scheduled_task.%'").fetchall()
    assert [r[0] for r in rows] == ['scheduled_task.failed']


def test_without_backups_on_the_manager_the_task_is_refused_by_name(mgr, monkeypatch):
    # as before core/incus_backups.py has it: taken off whichever base defines it
    for klass in type(mgr).__mro__:
        if 'backup_vm' in vars(klass):
            monkeypatch.delattr(klass, 'backup_vm')
    assert not hasattr(mgr, 'backup_vm')
    refusal = scheduler.task_refusal(CID, 'backup')
    assert refusal and 'backup' in refusal
    status, _why = scheduler.execute_scheduled_task(_task(_vmid(mgr)))
    assert status == 400
