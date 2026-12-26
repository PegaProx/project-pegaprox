"""A guest whose disk moved to another pool is found under its own name once the task says OK.

Incus 7.0.2 moves a root disk between pools as a copy under a name of its own
(move-of-<n>), a delete of the original and a rename of the copy back. A pass of the guest
list inside that window maps the vmid to the copy's name. The task said OK as the operation
ended, before the list was read again, so the lab's Move Disk back, sent the moment the task
said stopped, got 404 "VM 111 not found" for about half a second. The task now reads the
guest list before it says OK, whether its thread follows the operation or the refresh step
sees it end. While the move runs, the copy and the original sharing the uuid is Incus' own
way and no warning; the same pair without a move of ours still is one.

MK Dec 2026 (#542, phase 4a)
"""
import logging

import pytest

from _incus_backup_env import ADMIN, lab, mgr, vmid_of  # noqa: F401
from _incus_env import wait_for
from _incus_fake import OpPlan, _set_status
from pegaprox.core import incus_tasks

COPY = 'move-of-13252550855803240333'


@pytest.fixture(autouse=True)
def second_pool(lab):
    lab.add_pool('l0pool', driver='dir', config={'source': '/var/lib/incus/storage-pools/l0pool'})


def _name(m, vmid):
    ref, _err = m.resolve_guest(vmid)
    return ref['name'] if ref else None


def _held_move(m, lab, monkeypatch):
    """A disk move of the stopped web1 whose operation the fake holds; what the guest
    resolves to the moment its task ends goes into `seen`."""
    _set_status(lab.instance('web1'), 'Stopped', lab.now())
    vmid = vmid_of(m, 'web1')
    lab.op_plans.append(OpPlan(hold=True))
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN)
    assert out['success'] and out['task'], out
    seen, after_op = [], m._after_op

    def recorded(ent, *a, **kw):
        if ent.get('upid') == out['task']:
            seen.append((ent['status'], _name(m, vmid)))
        return after_op(ent, *a, **kw)
    monkeypatch.setattr(m, '_after_op', recorded)
    return vmid, out['task'], seen


def _window(m, lab, vmid):
    """Incus inside its move: the original gone, the copy under its own name, and a pass
    of the guest list that maps the vmid to it."""
    lab.rename_instance('web1', COPY)
    assert m.refresh_cache(force=True)
    assert _name(m, vmid) == COPY, 'the pass inside the window should map the vmid to the copy'
    lab.rename_instance(COPY, 'web1')


def test_the_task_that_follows_the_move_says_ok_with_the_guest_under_its_name(mgr, lab, monkeypatch):
    vmid, task, seen = _held_move(mgr, lab, monkeypatch)
    _window(mgr, lab, vmid)
    lab.finish_operation(task)

    assert wait_for(lambda: seen, timeout=15)
    assert seen == [('OK', 'web1')], seen


def test_the_refresh_step_that_sees_the_move_end_says_ok_with_the_guest_under_its_name(mgr, lab, monkeypatch):
    """The pass reads the guest list while Incus has only the copy, and the operation ends
    before the same pass gets to its operations step."""
    # more operations at once than threads to follow them: the refresh step reads this one
    monkeypatch.setattr(incus_tasks, 'FOLLOWERS_MAX', 0)
    vmid, task, seen = _held_move(mgr, lab, monkeypatch)
    assert mgr._ops[task]['_followed'] is False
    lab.rename_instance('web1', COPY)
    step = mgr._refresh_operations

    def ends_meanwhile(client):
        assert _name(mgr, vmid) == COPY, 'the guest list of this pass should map the vmid to the copy'
        lab.rename_instance(COPY, 'web1')
        lab.finish_operation(task)
        return step(client)
    monkeypatch.setattr(mgr, '_refresh_operations', ends_meanwhile)
    assert mgr.refresh_cache(force=True)

    assert seen == [('OK', 'web1')], seen


def test_the_task_list_says_ok_no_sooner_than_the_task(mgr, lab, monkeypatch):
    """The listing of Incus had the operation as ended while the task still read the guests,
    and the list of tasks took it over: OK before the guest was found under its name."""
    import time
    vmid, task, _seen = _held_move(mgr, lab, monkeypatch)
    row = next(r for r in mgr.get_tasks() if r['upid'] == task)
    with mgr._task_lock:
        mgr._listed_ops[task] = dict(row, status='OK', exitstatus='OK', endtime=int(time.time()))
    assert next(r for r in mgr.get_tasks() if r['upid'] == task)['status'] == 'running'
    lab.finish_operation(task)
    assert wait_for(lambda: next(r for r in mgr.get_tasks() if r['upid'] == task)['status'] == 'OK', timeout=15)


def test_a_move_that_failed_reads_nothing_first(mgr, lab, monkeypatch):
    vmid, task, seen = _held_move(mgr, lab, monkeypatch)
    reads = []
    monkeypatch.setattr(mgr, '_reread_guests', lambda **kw: reads.append(kw))
    lab.finish_operation(task, outcome='failure', err='Failed moving: the fake was told to fail')

    assert wait_for(lambda: seen, timeout=15)
    assert seen[0][0] == 'failed' and reads == []


def test_the_copy_of_a_move_under_way_is_no_clash_to_warn_about(mgr, lab, monkeypatch, caplog):
    vmid, task, _seen = _held_move(mgr, lab, monkeypatch)
    _copy(lab, 'web1', COPY)
    with caplog.at_level(logging.WARNING):
        assert mgr.refresh_cache(force=True)
    assert _name(mgr, vmid) == 'web1'
    assert 'share the uuid' not in caplog.text, caplog.text
    lab.finish_operation(task)
    assert wait_for(lambda: mgr._ops[task]['status'] != 'running', timeout=15)


def test_the_same_pair_without_a_move_of_ours_is_still_said(mgr, lab, caplog):
    _copy(lab, 'web1', COPY)
    with caplog.at_level(logging.WARNING):
        assert mgr.refresh_cache(force=True)
    assert 'share the uuid' in caplog.text and COPY in caplog.text, caplog.text


def _copy(lab, name, new, project='default'):
    """A second instance with the uuid of `name`, as Incus has it during its pool move."""
    import copy
    with lab.lock:
        twin = copy.deepcopy(lab.instances[(project, name)])
        twin['name'] = new
        lab.instances[(project, new)] = twin


def _reread_fails(mgr, lab, monkeypatch):
    """A held move whose task ends while the map names the copy and the read of the guest list
    before OK fails (Incus busy, say)."""
    vmid, task, seen = _held_move(mgr, lab, monkeypatch)
    _window(mgr, lab, vmid)
    lab.fail('/1.0/instances', status=500, method='GET', exact=True)
    lab.finish_operation(task)
    assert wait_for(lambda: seen, timeout=15)
    assert seen == [('OK', COPY)], seen
    return vmid


def test_a_guest_action_while_the_map_still_names_the_copy_is_a_409_not_a_404(mgr, lab, monkeypatch):
    """The read of the guests before OK failed (the task must not stay running through an outage):
    the Move Disk back of the lab got 404 "VM 111 not found" until the next pass."""
    monkeypatch.setattr(incus_tasks, 'REREAD_RETRIES', (60.0,), raising=False)
    vmid = _reread_fails(mgr, lab, monkeypatch)
    got = mgr.move_root_pool(vmid, 'lxc', 'local', caller=ADMIN)
    assert not got['success'] and (got['http_status'], got.get('code')) == (409, 'INCUS_DISK_MOVING'), got
    assert 'ending' in got['error'], got


def test_a_failed_read_of_the_guests_after_the_move_is_read_again_soon(mgr, lab, monkeypatch):
    monkeypatch.setattr(incus_tasks, 'REREAD_RETRIES', (0.1, 0.1, 0.1), raising=False)
    vmid = _reread_fails(mgr, lab, monkeypatch)
    assert wait_for(lambda: _name(mgr, vmid) == 'web1', timeout=10)
    assert mgr.move_root_pool(vmid, 'lxc', 'local', caller=ADMIN)['success']
