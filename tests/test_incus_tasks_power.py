"""The power actions of an Incus guest and the operations they start, kept as tasks
(core/incus_guests.py vm_action, core/incus_tasks.py), on the protocol fake: what goes to
PUT /1.0/instances/<name>/state for each Proxmox VE action, the uuid checked right before,
a state the action does not go from refused before anything is sent, the task followed to
its end, a failure audited, a cancel, and the bounds of what is kept.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import manager_from_db, store, trusted_identity, wait_for
from _incus_fake import IncusFake
from pegaprox.core import incus_tasks
from pegaprox.core.incus_client import IncusResponse, valid_operation_id

CID = 'inc0powr'


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_member('incus2')
    f.add_project('tenant-a')
    f.add_instance('web1', location='incus1')
    f.add_instance('vm1', project='tenant-a', itype='virtual-machine', location='incus2', status='Stopped')
    yield f
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _row(mgr, project, name):
    return next(r for r in mgr.get_vm_resources() if (r['project'], r['name']) == (project, name))


def _state_puts(fake):
    return [c for c in fake.calls if c.method == 'PUT' and c.path.endswith('/state')]


def _ended(mgr, node, upid):
    return wait_for(lambda: (mgr.get_task_status(node, upid) or {}).get('status') == 'stopped')


@pytest.mark.parametrize('action,before,body,after,pve', [
    ('start', 'Stopped', {'action': 'start'}, 'Running', 'running'),
    ('stop', 'Running', {'action': 'stop', 'force': True}, 'Stopped', 'stopped'),
    ('shutdown', 'Running', {'action': 'stop', 'force': False, 'timeout': 600}, 'Stopped', 'stopped'),
    ('reboot', 'Running', {'action': 'restart', 'force': False, 'timeout': 600}, 'Running', 'running'),
    ('reset', 'Running', {'action': 'restart', 'force': True}, 'Running', 'running'),
    ('suspend', 'Running', {'action': 'freeze'}, 'Frozen', 'paused'),
    ('resume', 'Frozen', {'action': 'unfreeze'}, 'Running', 'running'),
])
def test_each_action_sends_what_incus_takes_and_the_list_shows_it_at_once(mgr, fake, action, before, body,
                                                                         after, pve):
    inst = fake.instance('web1')
    inst['status'] = before
    vmid = _row(mgr, 'default', 'web1')['vmid']
    got = mgr.vm_action('incus1', vmid, 'lxc', action)
    assert got['success'] is True and valid_operation_id(got['data']), got
    assert inst['_actions'][-1] == body
    # PUT on the instance of the right project, after the GET that checked its uuid
    put = _state_puts(fake)[-1]
    assert put.path == '/1.0/instances/web1/state' and put.query.get('project') == 'default'

    assert _ended(mgr, 'incus1', got['data'])
    st = mgr.get_task_status('incus1', got['data'])
    assert st['status'] == 'stopped' and st['exitstatus'] == 'OK' and st['id'] == str(vmid)
    assert st['type'] == f'vz{action}' and st['node'] == 'incus1'
    assert inst['status'] == after
    # read anew once it ended: the row says it before the next pass of the loop
    assert wait_for(lambda: _row(mgr, 'default', 'web1')['status'] == pve)
    assert _row(mgr, 'default', 'web1')['incus_status'] == after


def test_a_vm_in_another_project_and_on_another_member(mgr, fake):
    vmid = _row(mgr, 'tenant-a', 'vm1')['vmid']
    got = mgr.vm_action('whatever', vmid, 'qemu', 'start')
    assert got['success'], got
    put = _state_puts(fake)[-1]
    assert put.path == '/1.0/instances/vm1/state' and put.query.get('project') == 'tenant-a'
    task = next(t for t in mgr.get_tasks() if t['upid'] == got['data'])
    # the node of the URL is not looked at: the task is where the guest is
    assert task['node'] == 'incus2' and task['type'] == 'qmstart' and task['vmid'] == vmid
    assert task['source'] == 'pegaprox' and task['project'] == 'tenant-a' and task['name'] == 'vm1'
    assert _ended(mgr, 'incus2', got['data'])


@pytest.mark.parametrize('action,status,said', [
    ('start', 'Running', 'is already running'),
    ('start', 'Frozen', 'is paused, resume it first'),
    ('resume', 'Running', 'is not paused'),
    ('stop', 'Stopped', 'is not running'),
    ('shutdown', 'Frozen', 'is paused, resume it first'),
    ('suspend', 'Frozen', 'is paused already'),
    ('reboot', 'Starting', 'is starting right now'),
])
def test_a_guest_not_in_a_state_for_it_is_409_and_nothing_is_sent(mgr, fake, action, status, said):
    fake.instance('web1')['status'] = status
    vmid = _row(mgr, 'default', 'web1')['vmid']
    fake.clear_calls()
    got = mgr.vm_action('incus1', vmid, 'lxc', action)
    assert got == {'success': False, 'error': f'CT {vmid} {said}', 'http_status': 409}
    assert _state_puts(fake) == [] and mgr.get_tasks() == []


def test_the_uuid_is_checked_right_before_the_write(mgr, fake):
    """Deleted behind PegaProx and made again under the name: another guest, which the
    ACLs of the old vmid do not cover. Nothing goes to it."""
    vmid = _row(mgr, 'default', 'web1')['vmid']
    fake.delete_instance('web1')
    fake.add_instance('web1', location='incus1')
    fake.clear_calls()
    got = mgr.vm_action('incus1', vmid, 'lxc', 'stop')
    assert got['success'] is False and got['http_status'] == 404
    assert _state_puts(fake) == []


def test_what_is_not_a_power_action_of_this_guest(mgr, fake):
    vmid = _row(mgr, 'default', 'web1')['vmid']
    fake.clear_calls()
    assert mgr.vm_action('incus1', vmid, 'qemu', 'stop')['http_status'] == 400, 'a CT is no qemu guest'
    assert mgr.vm_action('incus1', vmid, 'lxc', 'migrate')['http_status'] == 400
    assert mgr.vm_action('incus1', vmid, 'openvz', 'stop')['http_status'] == 400
    assert mgr.vm_action('incus1', 99999, 'lxc', 'stop')['http_status'] == 404
    assert fake.calls == [], 'refused before anything went to Incus'
    # what Incus refuses: its words, a 403 as such, anything else as a bad gateway
    fake.fail('/1.0/instances/web1/state', status=403, message='User does not have permission')
    got = mgr.vm_action('incus1', vmid, 'lxc', 'stop')
    assert got['http_status'] == 403 and 'permission' in got['error']
    fake.fail('/1.0/instances/web1/state', status=500, message='boom')
    assert mgr.vm_action('incus1', vmid, 'lxc', 'stop')['http_status'] == 502
    assert len(_state_puts(fake)) == 2 and mgr.get_tasks() == []
    fake.clear_calls()
    mgr.disconnect()
    assert mgr.vm_action('incus1', vmid, 'lxc', 'stop')['http_status'] == 503
    assert fake.calls == []


def test_a_failed_operation_is_a_failed_task_and_goes_to_the_audit_log(mgr, fake, db):
    vmid = _row(mgr, 'tenant-a', 'vm1')['vmid']
    fake.plan_operation(outcome='failure', err='Failed to start device "root": no space left')
    got = mgr.vm_action('incus2', vmid, 'qemu', 'start')
    assert got['success']
    assert _ended(mgr, 'incus2', got['data'])
    st = mgr.get_task_status('incus2', got['data'])
    assert st['exitstatus'] == 'Failed to start device "root": no space left'
    row = next(t for t in mgr.get_tasks() if t['upid'] == got['data'])
    assert row['status'] == 'failed' and row['error'] == st['exitstatus'] and row['endtime']
    assert wait_for(lambda: db.get_audit_log(limit=10, action='vm.start_failed'))
    (audit,) = db.get_audit_log(limit=10, action='vm.start_failed')
    assert audit['details'].startswith(f'QEMU {vmid} on incus2 - start failed: {st["exitstatus"]}')
    assert audit['user'] == 'system'
    assert mgr.get_task_log('incus2', got['data']).endswith(f'TASK ERROR: {st["exitstatus"]}')
    # another action that fails is a warning of its own
    fake.instance('web1')['status'] = 'Running'
    fake.plan_operation(outcome='failure', err='Instance is busy')
    got = mgr.vm_action('incus1', _row(mgr, 'default', 'web1')['vmid'], 'lxc', 'shutdown')
    assert _ended(mgr, 'incus1', got['data'])
    assert wait_for(lambda: db.get_audit_log(limit=10, action='vm.shutdown_failed'))
    assert db.get_audit_log(limit=10, action='vm.shutdown_failed')[0]['severity'] == 'warning'


def test_an_operation_nobody_follows_is_seen_by_the_refresh(mgr, fake, monkeypatch):
    """More operations than FOLLOWERS_MAX at once: the refresh step asks about the rest."""
    monkeypatch.setattr(incus_tasks, 'FOLLOWERS_MAX', 0)
    vmid = _row(mgr, 'default', 'web1')['vmid']
    got = mgr.vm_action('incus1', vmid, 'lxc', 'suspend')
    assert fake.settle()
    assert next(t for t in mgr.get_tasks() if t['upid'] == got['data'])['status'] == 'running'
    assert mgr.refresh_cache(force=True)
    assert next(t for t in mgr.get_tasks() if t['upid'] == got['data'])['status'] == 'OK'
    # and one Incus forgot meanwhile is said to be gone, not left running
    fake.instance('web1')['status'] = 'Frozen'
    got = mgr.vm_action('incus1', vmid, 'lxc', 'resume')
    fake.operations.clear()
    assert mgr.refresh_cache(force=True)
    gone = next(t for t in mgr.get_tasks() if t['upid'] == got['data'])
    assert gone['status'] == 'failed' and 'outcome was not seen' in gone['error']


def test_a_cancel_goes_out_only_when_incus_allows_it(mgr, fake):
    vmid = _row(mgr, 'default', 'web1')['vmid']
    fake.plan_operation(hold=True, may_cancel=False)
    held = mgr.vm_action('incus1', vmid, 'lxc', 'shutdown')['data']
    fake.clear_calls()
    assert mgr.stop_task('incus1', held) is False
    assert fake.calls_to(f'/1.0/operations/{held}', 'DELETE') == []
    fake.finish_operation(held)
    assert _ended(mgr, 'incus1', held)

    fake.instance('web1')['status'] = 'Running'
    fake.plan_operation(hold=True, may_cancel=True)
    upid = mgr.vm_action('incus1', vmid, 'lxc', 'shutdown')['data']
    assert next(t for t in mgr.get_tasks() if t['upid'] == upid)['may_cancel'] is True
    assert mgr.stop_task('incus1', upid) is True
    assert len(fake.calls_to(f'/1.0/operations/{upid}', 'DELETE')) == 1
    assert _ended(mgr, 'incus1', upid)
    assert mgr.get_task_status('incus1', upid)['exitstatus'] == 'Cancelled'
    # over: nothing more to cancel; and no id that is not one goes into a path
    fake.clear_calls()
    assert mgr.stop_task('incus1', upid) is False
    assert mgr.stop_task('incus1', '../certificates') is False and mgr.stop_task('a/b', upid) is False
    assert fake.calls_to(None, 'DELETE') == []


def _op(upid, created='2026-12-22T10:00:00Z'):
    return IncusResponse('async', 202, 100, {'id': upid, 'created_at': created, 'description': 'Stopping instance',
                                              'may_cancel': False}, operation=upid)


def test_what_is_kept_is_bounded(mgr, monkeypatch):
    monkeypatch.setattr(incus_tasks, 'FOLLOWERS_MAX', 0)
    monkeypatch.setattr(incus_tasks, 'TASKS_KEPT', 3)
    ref = {'vmid': 100, 'uuid': 'u', 'project': 'default', 'name': 'web1', 'itype': 'container'}
    ids = [f'00000000-0000-4000-8000-00000000000{i}' for i in range(5)]
    for i, upid in enumerate(ids[:3]):
        mgr._track_op(_op(upid, f'2026-12-22T10:00:0{i}Z'), 'stop', ref, 'incus1')
    mgr._op_ended(ids[0], {'status_code': 200}, patch=False)
    mgr._track_op(_op(ids[3]), 'stop', ref, 'incus1')
    # over the bound: the oldest finished one goes, the running ones stay
    assert list(mgr._ops) == ids[1:4]
    mgr._track_op(_op(ids[4]), 'stop', ref, 'incus1')
    assert len(mgr._ops) == 3 and ids[4] in mgr._ops
    # a finished one is kept DONE_KEPT_S
    for upid in list(mgr._ops):
        mgr._op_ended(upid, {'status_code': 200, 'updated_at': '2026-12-22T10:00:00Z'}, patch=False)
    wall = mgr._wall
    mgr._wall = lambda: wall() + incus_tasks.DONE_KEPT_S + 1
    mgr._track_op(_op('00000000-0000-4000-8000-0000000000ff'), 'stop', ref, 'incus1')
    assert list(mgr._ops) == ['00000000-0000-4000-8000-0000000000ff']


def test_no_power_method_the_scheduler_would_take_for_a_working_one():
    """The scheduler asks hasattr() whether a cluster runs a power or backup task; on
    Incus it refuses them until they are wired, honestly, not as a failure. MK Dec 2026 -
    phase 2 wired the power ones (incus_schedule, tests/test_incus_scheduled_actions.py);
    a backup stays refused."""
    from pegaprox.background.scheduler import _ACTION_METHODS
    from pegaprox.core.incus import IncusManager
    for action, name in _ACTION_METHODS.items():
        if action in ('start', 'stop', 'restart', 'shutdown'):
            assert callable(getattr(IncusManager, name, None)), name
        elif action == 'backup':
            assert not hasattr(IncusManager, name), name


def test_the_operations_nobody_follows_are_asked_about_in_turn(mgr, monkeypatch):
    """MK Dec 2026 - CHECKS_PER_PASS of them a pass: always the first ones in the map, and one
    behind them was never asked about, its task shown running once Incus stopped listing it."""
    monkeypatch.setattr(incus_tasks, 'FOLLOWERS_MAX', 0)
    monkeypatch.setattr(incus_tasks, 'CHECKS_PER_PASS', 2)
    ref = {'vmid': 100, 'uuid': 'u', 'project': 'default', 'name': 'web1', 'itype': 'container'}
    ids = [f'00000000-0000-4000-8000-00000000001{i}' for i in range(5)]
    for upid in ids:
        mgr._track_op(_op(upid), 'stop', ref, 'incus1')
    asked = []

    def still_running(upid, *a, **k):
        asked.append(upid)
        return {'id': upid, 'status_code': 103}
    monkeypatch.setattr(mgr._client, 'operation', still_running)
    passes = []
    for _ in range(3):
        asked.clear()
        mgr._refresh_operations(mgr._client)
        passes.append(list(asked))
    assert all(len(p) == 2 for p in passes), passes
    assert set(passes[0] + passes[1] + passes[2]) == set(ids), passes


# -- Lab (Incus 7.0.2, 24.12.2026) ------------------------------------------------------

def test_an_operation_ends_when_it_was_seen_to_end(mgr, fake):
    """Incus 7.0.2 leaves updated_at at the start of an operation whose metadata never changed:
    every snapshot and restart task of the lab showed endtime = starttime. Ours ends when the
    follower saw it end, one from the CLI when a listing first showed it ended."""
    vmid = _row(mgr, 'tenant-a', 'vm1')['vmid']
    fake.plan_operation(hold=True)
    got = mgr.vm_action('incus2', vmid, 'qemu', 'start')
    start = next(t for t in mgr.get_tasks() if t['upid'] == got['data'])['starttime']
    mgr._wall = lambda: start + 7.4
    fake.operations[got['data']].finish('success')
    assert _ended(mgr, 'incus2', got['data'])
    assert next(t for t in mgr.get_tasks() if t['upid'] == got['data'])['endtime'] == start + 7

    fake.plan_operation(hold=True)
    cli = fake._new_op('default', 'Restarting instance', {'instances': ['/1.0/instances/web1']}, 'incus1', None)
    assert mgr.refresh_cache(force=True)
    mgr._wall = lambda: start + 30.2
    cli.finish('success')
    assert mgr.refresh_cache(force=True)
    assert next(t for t in mgr.get_tasks() if t['upid'] == cli.id)['endtime'] == start + 30
    # a later listing keeps the time it was first seen ended
    mgr._wall = lambda: start + 90
    assert mgr.refresh_cache(force=True)
    rows = [t for t in mgr.get_tasks() if t['upid'] == cli.id]
    assert not rows or rows[0]['endtime'] == start + 30


def test_the_progress_names_a_stage_once():
    """A create of Incus 7.0.2 sends create_instance_from_image_unpack_progress next to the stage
    of that name; the task said 'Unpacking image; create_instance_from_image_unpack'."""
    md = {'create_instance_from_image_unpack_progress': 'Unpacking image: 100% (1.22kB/s)',
          'progress': {'percent': '100', 'speed': '1224', 'stage': 'create_instance_from_image_unpack'}}
    assert incus_tasks.progress_of(md) == 'Unpacking image: 100% (1.22kB/s)'
    md = {'create_instance_from_image_unpack_progress': 'Unpacking image',
          'progress': {'speed': '0', 'stage': 'create_instance_from_image_unpack'}}
    assert incus_tasks.progress_of(md) == 'Unpacking image'
    # a stage no text names is kept
    md = {'download_progress': 'rootfs: 42% (3.10MB/s)', 'progress': {'stage': 'unpack', 'percent': '42'}}
    assert incus_tasks.progress_of(md) == 'rootfs: 42% (3.10MB/s); unpack 42%'
