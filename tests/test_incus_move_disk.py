"""Move Disk of an Incus guest: its root disk to another pool of its member, cold
(core/incus_migrate.py move_root_pool, behind the Incus arm of POST .../disks/<disk>/move).

On the lab fake with a second dir pool. Incus 7.0.2 moves no running container's disk and a
running VM's only with a member change (lab texts in the fake), so a running guest moves
only with restart: shut down, moved, started again where it is, also when the move failed.
The move DELETES the guest's backups (lab): one with backups is refused with their names
unless drop_backups names each of them (the names the dialog showed: a backup made after that
read is not among them, and true names none), and they are read again right before the move
goes out (one a schedule made while the guest shut down stops it); the temporary backup of a
move to another hypervisor refuses it always. A lost answer is read back, never sent again. A Proxmox VE
cluster moves its disks as before.

MK Dec 2026 (#542, phase 4a)
"""
import time
import types

import pytest

from _incus_backup_env import (ADMIN, CID, CONFINED, PORTAL, USER, _go_like_sockets, _nothing_held_after,  # noqa: F401
                               lab, manager, mgr, vmid_of, writes)
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity, wait_for
from _incus_fake import _set_status
import pegaprox.globals as ppglobals
from pegaprox.core import incus_routes

MOVE = 'move_root_pool'


@pytest.fixture(autouse=True)
def second_pool(lab):
    lab.add_pool('l0pool', driver='dir', config={'source': '/var/lib/incus/storage-pools/l0pool'})


@pytest.fixture
def m(mgr):
    assert mgr.refresh_cache(force=True)
    return mgr


def _stop(fake, name):
    _set_status(fake.instance(name), 'Stopped', fake.now())


def _pool_posts(fake, name='web1'):
    return [c.json for c in fake.calls if c.method == 'POST' and c.path == f'/1.0/instances/{name}']


def _ended(m, upid):
    """The task ended and its done-hook ran (the status is set just before the hooks, as
    test_incus_migrate.py waits for it)."""
    def done():
        ent = m._ops.get(upid, {})
        return ent.get('status') not in (None, 'running') and 'ended_on' in (ent.get('_extra') or {})
    return wait_for(done, timeout=15)


def _root_pool(fake, name):
    devs = fake._expanded(fake.instance(name))[1]
    return next(d['pool'] for d in devs.values() if d.get('type') == 'disk' and d.get('path') == '/')


def test_a_stopped_containers_root_disk_moves_and_keeps_its_uuid_and_snapshots(m, lab):
    _stop(lab, 'web1')
    lab.add_snapshot('web1', 'snap0')
    uid = lab.instance('web1')['config']['volatile.uuid']
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', caller=ADMIN)
    assert out['success'] and out['task'] and 'backups_dropped' not in out, out
    assert _pool_posts(lab) == [{'migration': True, 'pool': 'l0pool'}]
    assert [c.query.get('target') for c in lab.calls if c.method == 'POST'] == [None]
    assert _ended(m, out['task']) and m._ops[out['task']]['status'] == 'OK'
    inst = lab.instance('web1')
    assert (_root_pool(lab, 'web1'), inst['config']['volatile.uuid'], list(inst['_snapshots']),
            inst['status']) == ('l0pool', uid, ['snap0'], 'Stopped')
    assert m._ops[out['task']]['_extra']['ended_on'] == 'l0pool'


def test_a_running_guest_without_restart_is_refused_and_nothing_is_sent(m, lab):
    assert lab.instance('web1')['status'] == 'Running'
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_RUNNING', 409), out
    assert 'restart' in out['error'] and writes(lab) == []


@pytest.mark.parametrize('name, vm_type', [('vm1', 'qemu'), ('web1', 'lxc')])
def test_a_running_guest_moves_with_restart_stopped_moved_and_started_again(m, lab, name, vm_type):
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, name), vm_type, 'l0pool', restart=True, caller=ADMIN)
    assert out['success'], out
    assert _ended(m, out['task'])
    assert wait_for(lambda: lab.instance(name)['status'] == 'Running', timeout=15)
    assert _root_pool(lab, name) == 'l0pool'
    sent = [(c.method, c.path, (c.json or {}).get('action') or (c.json or {}).get('pool')) for c in writes(lab)]
    assert sent == [('PUT', f'/1.0/instances/{name}/state', 'stop'), ('POST', f'/1.0/instances/{name}', 'l0pool'),
                    ('PUT', f'/1.0/instances/{name}/state', 'start')]


def test_backups_refuse_the_move_with_their_names_unless_dropped(m, lab):
    _stop(lab, 'web1')
    lab.add_backup('web1', 'nightly')
    lab.add_backup('web1', 'weekly')
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_HAS_BACKUPS', 409), out
    assert out['backups'] == ['nightly', 'weekly'] and writes(lab) == []
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', drop_backups=['nightly', 'weekly'], caller=ADMIN)
    assert out['success'] and out['backups_dropped'] == ['nightly', 'weekly'], out
    assert any('go with the move' in w for w in out['warnings'])
    assert _ended(m, out['task']) and _root_pool(lab, 'web1') == 'l0pool' and lab.instance('web1')['_backups'] == {}


def test_a_backup_the_names_miss_refuses_the_move_and_nothing_is_sent(m, lab):
    """MK Dec 2026 - drop_backups names the backups the dialog showed: weekly, made after that
    read, is not among them and refuses the move with every name; sent with both, it goes."""
    _stop(lab, 'web1')
    lab.add_backup('web1', 'nightly')
    lab.add_backup('web1', 'weekly')
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', drop_backups=['nightly'], caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_HAS_BACKUPS', 409), out
    assert out['backups'] == ['nightly', 'weekly'] and '(weekly)' in out['error'], out
    assert writes(lab) == [] and sorted(lab.instance('web1')['_backups']) == ['nightly', 'weekly']
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', drop_backups=['weekly', 'nightly'], caller=ADMIN)
    assert out['success'] and out['backups_dropped'] == ['nightly', 'weekly'], out
    assert _ended(m, out['task']) and _root_pool(lab, 'web1') == 'l0pool'


def test_a_backup_name_is_compared_as_the_dialog_shows_it_and_whole(m, lab):
    """MK Dec 2026 - the backups were read as the tails of the URL list, as they came and cut to 64: a name with
    a ';' (escaped in that list) was refused under the name the dialog showed, and two long names that share
    their first 64 characters were one. Read as records, they are the names of the backup list, whole."""
    _stop(lab, 'web1')
    one, two = 'x' * 64 + '-one', 'x' * 64 + '-two'
    for name in ('pre;update', one, two):
        lab.add_backup('web1', name)
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', drop_backups=['pre;update', one], caller=ADMIN)
    assert not out['success'] and out['code'] == 'INCUS_HAS_BACKUPS', out
    assert sorted(out['backups']) == sorted(['pre;update', one, two]) and f'({two})' in out['error'], out
    assert writes(lab) == []
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', drop_backups=['pre;update', one, two], caller=ADMIN)
    assert out['success'] and sorted(out['backups_dropped']) == sorted(['pre;update', one, two]), out


def test_the_temporary_backup_of_a_hypervisor_move_refuses_even_with_drop_backups(m, lab):
    _stop(lab, 'web1')
    lab.add_backup('web1', 'xhm-0a1b2c3d')
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', drop_backups=['xhm-0a1b2c3d'], caller=ADMIN)
    assert not out['success'] and out['code'] == 'INCUS_XHM_BACKUP' and out['backups'] == ['xhm-0a1b2c3d'], out
    assert writes(lab) == []


def test_a_backup_made_while_the_guest_shut_down_stops_the_move_and_it_starts_again(m, lab, monkeypatch):
    real = m._mig_wait_stopped

    def stopped_and_backed_up(client, ref, upid, deadline):
        got = real(client, ref, upid, deadline)
        lab.add_backup('web1', 'scheduled')
        return got
    monkeypatch.setattr(m, '_mig_wait_stopped', stopped_and_backed_up)
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert not out['success'] and out['code'] == 'INCUS_HAS_BACKUPS' and out['backups'] == ['scheduled'], out
    assert _pool_posts(lab) == [] and _root_pool(lab, 'web1') == 'local'
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)


def test_backups_that_cannot_be_read_refuse_the_move(m, lab):
    _stop(lab, 'web1')
    lab.fail('/1.0/instances/web1/backups', status=500, method='GET')
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', drop_backups=['nightly'], caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_UNREAD', 502), out
    assert writes(lab) == []


@pytest.mark.parametrize('pool, kw, code, status', [
    ('local', {}, 'INCUS_SAME_POOL', 400),
    ('nope', {}, 'INCUS_NO_POOL', 404),
    ('a/b', {}, 'INCUS_BAD_REQUEST', 400),
    ('l0pool', {'disk': 'data'}, 'INCUS_NOT_ROOT_DISK', 400),
    ('l0pool', {'disk': 'nope'}, 'INCUS_NO_DISK', 404),
    ('l0pool', {'restart': 'yes'}, 'INCUS_BAD_REQUEST', 400),
    ('l0pool', {'drop_backups': 1}, 'INCUS_BAD_REQUEST', 400),
    # MK Dec 2026 - the backups that may go are named: true names none, and is refused
    ('l0pool', {'drop_backups': True}, 'INCUS_BAD_REQUEST', 400),
    ('l0pool', {'drop_backups': 'nightly'}, 'INCUS_BAD_REQUEST', 400),
    ('l0pool', {'drop_backups': ['']}, 'INCUS_BAD_REQUEST', 400),
])
def test_what_a_disk_move_refuses_sends_nothing(m, lab, pool, kw, code, status):
    _stop(lab, 'web1')
    lab.add_volume('local', 'data', location='incus-1')
    lab.instance('web1')['devices']['data'] = {'type': 'disk', 'pool': 'local', 'source': 'data', 'path': '/data'}
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', pool, caller=ADMIN, **kw)
    assert not out['success'] and (out.get('code'), out['http_status']) == (code, status), out
    assert writes(lab) == []


@pytest.mark.parametrize('disk', [None, 'root', 'rootfs'])
def test_the_root_disk_is_named_as_the_dialog_names_it(m, lab, disk):
    _stop(lab, 'web1')
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', disk=disk, caller=ADMIN)
    assert out['success'], out


def test_a_pool_the_member_does_not_have_is_refused(m, lab):
    lab.pools['l0pool']['_members'] = {'incus-2': {'state': 'Created', 'config': {}}}
    assert m.refresh_cache(force=True)
    _stop(lab, 'web1')
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', caller=ADMIN)
    assert not out['success'] and out['code'] == 'INCUS_POOL_NOT_ON_MEMBER', out


@pytest.mark.parametrize('caller, code', [(None, 'INCUS_NO_CALLER'), (PORTAL, 'INCUS_NO_CALLER'),
                                          (CONFINED, 'INCUS_CONFINED')])
def test_no_caller_a_portal_or_a_confined_caller_moves_no_disk(m, lab, caller, code):
    _stop(lab, 'web1')
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', caller=caller)
    assert not out['success'] and (out['code'], out['http_status']) == (code, 403), out
    assert writes(lab) == []


def test_a_user_with_the_route_rights_moves_a_disk(m, lab):
    _stop(lab, 'web1')
    assert m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', caller=USER)['success']


def test_a_lost_answer_is_followed_and_not_sent_again(m, lab):
    _stop(lab, 'web1')
    lab.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', caller=ADMIN)
    assert out['success'] and 'not sent again' in out['message'], out
    assert len(_pool_posts(lab)) == 1
    assert wait_for(lambda: _root_pool(lab, 'web1') == 'l0pool', timeout=15)


def test_an_answer_lost_on_its_way_is_said_and_the_guest_starts_again(m, lab):
    lab.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    lab.clear_calls()
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_MOVE_LOST', 504), out
    assert len(_pool_posts(lab)) == 1 and _root_pool(lab, 'web1') == 'local'
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)


def test_a_disk_move_is_pending_for_a_migration_from_its_check_until_its_operation(m, lab, monkeypatch):
    """The migration of the guest to another cluster asked for an operation of the move only:
    while the guest shut down for it (up to 120 s) there was none, and both moves started."""
    vmid = vmid_of(m, 'web1')
    seen, real = [], m._mig_wait_stopped

    def wait_stopped(client, ref, upid, deadline):
        seen.append(m.pool_move_running(vmid))
        return real(client, ref, upid, deadline)
    monkeypatch.setattr(m, '_mig_wait_stopped', wait_stopped)
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['success'] and seen == ['pending'], (out, seen)
    assert m.pool_move_running(vmid) in (out['task'], None)
    # with restart the move counts until its done-hook started the guest again, a moment
    # after the task says it ended
    assert _ended(m, out['task']) and wait_for(lambda: m.pool_move_running(vmid) is None, timeout=15)


def test_a_migration_that_started_after_the_route_checked_stops_the_disk_move(m, lab):
    _stop(lab, 'web1')
    vmid, seen = vmid_of(m, 'web1'), []

    def busy():
        seen.append(m.pool_move_running(vmid))
        return 'a1b2c3d4'
    lab.clear_calls()
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN, busy=busy)
    assert not out['success'] and (out['code'], out['http_status']) == ('XHM_SOURCE_BUSY', 409), out
    assert out['migration_id'] == 'a1b2c3d4' and seen == ['pending'] and writes(lab) == []
    assert m.pool_move_running(vmid) is None


def test_the_job_after_a_slow_shutdown_holds_the_move_pending_until_its_operation(m, lab, monkeypatch):
    import flask
    from pegaprox.core import incus_migrate as im
    monkeypatch.setattr(im, 'REQUEST_STOP_WAIT', 0.3)
    vmid = vmid_of(m, 'web1')
    lab.plan_operation(hold=True)
    with flask.Flask('t').test_request_context('/'):
        out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['success'] and out['task'] == out['stop_task'], out
    assert m.pool_move_running(vmid) == 'pending'
    lab.finish_operation(out['stop_task'])
    assert wait_for(lambda: _root_pool(lab, 'web1') == 'l0pool' and lab.instance('web1')['status'] == 'Running',
                    timeout=15)
    assert wait_for(lambda: m.pool_move_running(vmid) is None, timeout=15)


def test_a_lost_answer_while_the_guest_cannot_be_read_starts_it_once_it_can_be(m, lab, monkeypatch):
    """No answer to the move, and the read back fails too: unknown, not sent again. The guest
    was shut down for it, so a job reads it again and starts it where it is."""
    from pegaprox.core import incus_migrate as im
    from pegaprox.core.incus_client import IncusError
    monkeypatch.setattr(im, 'RECOVER_WAITS', (0.1, 0.1, 0.1, 0.1))
    vmid = vmid_of(m, 'web1')
    lab.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    real_get, misses = m._client.get, []

    def get(path, **kw):
        if path == '/1.0/instances/web1' and _pool_posts(lab) and len(misses) < 2:
            misses.append(path)
            raise IncusError('database is locked', status=500)
        return real_get(path, **kw)
    monkeypatch.setattr(m._client, 'get', get)
    lab.clear_calls()
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert (out['http_status'], out['code']) == (504, 'INCUS_MOVE_UNKNOWN') and 'starts again' in out['error'], out
    assert m.pool_move_running(vmid) == 'pending'
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)
    assert _root_pool(lab, 'web1') == 'local' and len(_pool_posts(lab)) == 1
    assert wait_for(lambda: m.pool_move_running(vmid) is None, timeout=15)


def test_the_recovery_settles_with_what_it_read_and_reads_no_more(m, lab, monkeypatch):
    """It read the guest once and handed over; the read that followed in _pool_lost failed and
    gave the guest up for good, stopped."""
    from pegaprox.core import incus_migrate as im
    monkeypatch.setattr(im, 'RECOVER_WAITS', (0.05, 0.05, 0.05, 0.05))
    vmid = vmid_of(m, 'web1')
    lab.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    real, calls = m._pool_where, []

    def where(ref, **kw):
        # the lost read and the first of the recovery fail, the next one reads, the one after fails
        calls.append(1)
        return real(ref, **kw) if len(calls) == 3 or len(calls) > 4 else None
    monkeypatch.setattr(m, '_pool_where', where)
    lab.clear_calls()
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['code'] == 'INCUS_MOVE_UNKNOWN', out
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)
    assert len(calls) == 3 and _root_pool(lab, 'web1') == 'local'


def test_a_stopped_guest_whose_move_was_taken_unread_is_followed_by_its_operation(m, lab, monkeypatch):
    """Incus took the move, its answer was lost and the guest could not be read: the hold went at
    once, and a migration could start beside the move that still ran. The operation list names
    the move, so it is followed at once, the guest held by it."""
    _stop(lab, 'web1')
    vmid = vmid_of(m, 'web1')
    lab.plan_operation(hold=True)
    lab.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    monkeypatch.setattr(m, '_pool_where', lambda ref, **kw: None)
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN)
    (op,) = [o for o in lab.operations.values() if o.description == 'Migrating instance']
    assert out['success'] and out['task'] == op.id, out
    assert m.pool_move_running(vmid) == op.id
    monkeypatch.undo()
    lab.finish_operation(op.id)
    assert wait_for(lambda: m.pool_move_running(vmid) is None and _root_pool(lab, 'web1') == 'l0pool', timeout=15)


@pytest.mark.parametrize('drop', [[], ['nightly'], ['nightly', 'scheduled']])
def test_a_backup_made_after_the_first_read_stops_a_cold_move(m, lab, monkeypatch, drop):
    """The backups were read in the plan of the move only, and Incus deleted one made after it
    with the move, also without drop_backups. The last read takes the names the first one
    found and the caller named: a name sent for a backup that only came after the first read
    does not let it go."""
    _stop(lab, 'web1')
    if drop:
        lab.add_backup('web1', 'nightly')
    vmid, real = vmid_of(m, 'web1'), m._pool_hold

    def hold(v, n, **kw):
        if n == 1:
            lab.add_backup('web1', 'scheduled')
        return real(v, n, **kw)
    monkeypatch.setattr(m, '_pool_hold', hold)
    lab.clear_calls()
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', drop_backups=drop, caller=ADMIN)
    assert not out['success'] and out['code'] == 'INCUS_HAS_BACKUPS' and 'scheduled' in out['backups'], out
    assert _pool_posts(lab) == [] and 'scheduled' in lab.instance('web1')['_backups']
    assert m.pool_move_running(vmid) is None


def test_no_backup_is_made_through_pegaprox_while_the_disk_moves(m, lab):
    _stop(lab, 'web1')
    vmid = vmid_of(m, 'web1')
    lab.plan_operation(hold=True)
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN)
    assert out['success'] and m.pool_move_running(vmid) == out['task'], out
    lab.clear_calls()
    got = m.backup_vm(None, vmid, 'lxc', caller=ADMIN)
    assert not got['success'] and (got['code'], got['http_status']) == ('INCUS_DISK_MOVING', 409), got
    assert [c for c in lab.calls if c.method == 'POST'] == []
    lab.finish_operation(out['task'])
    assert _ended(m, out['task']) and m.pool_move_running(vmid) is None
    assert m.backup_vm(None, vmid, 'lxc', caller=ADMIN)['success']


def _blind(m, monkeypatch, paths, lab):
    """GETs of `paths` fail once the move went out, while the flag is up (a database lock of
    Incus, say)."""
    from pegaprox.core.incus_client import IncusError
    flag, real = [True], m._client.get

    def get(path, **kw):
        if flag[0] and path in paths and _pool_posts(lab):
            raise IncusError('database is locked', status=500)
        return real(path, **kw)
    monkeypatch.setattr(m._client, 'get', get)
    return flag


def _starts(fake, name='web1'):
    return [c for c in fake.calls if c.method == 'PUT' and c.path == f'/1.0/instances/{name}/state'
            and (c.json or {}).get('action') == 'start']


def test_a_lost_move_that_nothing_can_be_read_of_keeps_its_hold_and_sends_no_start(m, lab, monkeypatch):
    """Every read of the recovery failed while the move ran: after two minutes the hold went and a
    migration could start beside it."""
    from pegaprox.core import incus_migrate as im
    monkeypatch.setattr(im, 'RECOVER_WAITS', (0.05, 0.05, 0.05, 0.05))
    monkeypatch.setattr(im, 'RECOVER_SLOW', 0.1)
    vmid = vmid_of(m, 'web1')
    lab.plan_operation()                    # the shutdown
    lab.plan_operation(hold=True)           # the move
    lab.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    real_where, flag = m._pool_where, [True]
    monkeypatch.setattr(m, '_pool_where', lambda ref, **kw: None if flag[0] else real_where(ref, **kw))
    blind = _blind(m, monkeypatch, {'/1.0/operations'}, lab)
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert (out['code'], out['http_status']) == ('INCUS_MOVE_UNKNOWN', 504), out
    assert 'incus operation list' in out['error'] and 'holds it meanwhile' in out['error'], out
    time.sleep(1.0)
    assert m.pool_move_running(vmid) == 'pending' and _starts(lab) == []
    assert lab.instance('web1')['status'] == 'Stopped'
    # a read settles it: the operation is followed, and its end starts the guest
    flag[0] = blind[0] = False
    (op,) = [o for o in lab.operations.values() if o.description == 'Migrating instance']
    assert wait_for(lambda: m.pool_move_running(vmid) == op.id, timeout=15)
    lab.finish_operation(op.id)
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)
    assert _root_pool(lab, 'web1') == 'l0pool' and m.pool_move_running(vmid) is None


@pytest.mark.parametrize('how', ['the list', 'no list from before'])
def test_an_operation_list_that_tells_nothing_is_no_move_that_did_not_run(m, lab, monkeypatch, how):
    """The guest reads on its old pool, which a move that was taken but has not moved yet looks
    like too: with the operation list not read (or not read before the move went out while a move
    runs), the move was said not under way, the guest started and the hold went."""
    from pegaprox.core import incus_migrate as im
    monkeypatch.setattr(im, 'RECOVER_WAITS', (0.05, 0.05, 0.05, 0.05))
    monkeypatch.setattr(im, 'RECOVER_SLOW', 0.1)
    vmid = vmid_of(m, 'web1')
    lab.plan_operation()
    lab.plan_operation(hold=True)
    lab.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    if how == 'the list':
        blind = _blind(m, monkeypatch, {'/1.0/operations'}, lab)
    else:
        # an unread list refuses the move before it goes out now (test_an_operation_list_not_read_before_
        # the_move_refuses_it): the list from before is taken away past that check
        blind = [False]
        monkeypatch.setattr(m, '_pool_last_look', lambda client, ref, extra: (None, None))
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['code'] == 'INCUS_MOVE_UNKNOWN' and 'whether a move of it runs' in out['error'], out
    time.sleep(0.5)
    assert m.pool_move_running(vmid) == 'pending' and _starts(lab) == []
    blind[0] = False
    (op,) = [o for o in lab.operations.values() if o.description == 'Migrating instance']
    lab.finish_operation(op.id)
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)
    assert _root_pool(lab, 'web1') == 'l0pool' and len(_pool_posts(lab)) == 1
    assert wait_for(lambda: m.pool_move_running(vmid) is None, timeout=15)


def test_a_guest_moved_with_restart_is_held_until_it_was_started_again(m, lab, monkeypatch):
    """The task says OK before its done-hook starts the guest: a migration found it stopped and
    moved it cold meanwhile."""
    vmid, seen = vmid_of(m, 'web1'), []
    real = m._mig_start_again

    def start_again(ref, user=None, ip=None, **kw):
        seen.append(m.pool_move_running(vmid))
        return real(ref, user, ip, **kw)
    monkeypatch.setattr(m, '_mig_start_again', start_again)
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['success'], out
    assert wait_for(lambda: seen, timeout=15) and seen == [out['task']], seen
    assert m._ops[out['task']]['status'] == 'OK'
    assert wait_for(lambda: m.pool_move_running(vmid) is None, timeout=15)


def test_a_move_with_restart_that_fails_starts_the_guest_again(m, lab):
    lab.fail_move('web1', err='Failed creating instance on target: no space left on device')
    out = m.move_root_pool(vmid_of(m, 'web1'), 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['success'], out
    assert _ended(m, out['task']) and m._ops[out['task']]['status'] == 'failed'
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)
    assert _root_pool(lab, 'web1') == 'local'


# -- through the route ---------------------------------------------------------------------

@pytest.fixture
def app_lab(api, seed, db, lab, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {'vms.move_disk_api'})
    store(db, CID, lab, trusted_identity(lab))
    mm = manager_from_db(db, CID)
    assert mm.connect(), mm.connection_error
    assert mm.refresh_cache(force=True)
    api.set_manager(CID, mm)
    yield api, mm
    stop_incus_managers(ppglobals.cluster_managers)


def _url(vmid, kind='lxc', disk='root', cid=CID, node='incus-1'):
    return f'/api/clusters/{cid}/vms/{node}/{kind}/{vmid}/disks/{disk}/move'


def test_the_route_moves_the_root_disk_and_says_the_backups_it_would_delete(app_lab, lab, seed, db):
    api, mm = app_lab
    admin = api.as_user(seed.user('root6', role='admin'))
    _stop(lab, 'web1')
    lab.add_backup('web1', 'nightly')
    vmid = vmid_of(mm, 'web1')
    r = admin.post(_url(vmid), json={'storage': 'l0pool'})
    assert r.status_code == 409 and r.get_json()['backups'] == ['nightly'], r.get_json()
    r = admin.post(_url(vmid), json={'storage': 'l0pool', 'drop_backups': True})
    assert r.status_code == 400 and r.get_json()['field'] == 'drop_backups', r.get_json()
    r = admin.post(_url(vmid), json={'storage': 'l0pool', 'drop_backups': ['nightly']})
    assert r.status_code == 200 and r.get_json()['backups_dropped'] == ['nightly'], r.get_json()
    assert wait_for(lambda: _root_pool(lab, 'web1') == 'l0pool', timeout=15)
    rows = db.get_audit_log(limit=10, action='vm.disk_moved')
    assert rows and rows[0]['user'] == 'root6' and 'l0pool' in rows[0]['details']
    _set_status(lab.instance('web1'), 'Running', lab.now())
    r = admin.post(_url(vmid), json={'storage': 'local'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_RUNNING'


def test_a_proxmox_cluster_moves_its_disks_as_before(api, seed):
    pve = api.make_fake_manager('pve6md', cluster_type='proxmox',
                                move_disk={'success': True, 'message': 'moved', 'task': 'UPID:pve1:1'})
    pve.config = types.SimpleNamespace(name='lab-pve')
    api.set_manager('pve6md', pve)
    admin = api.as_user(seed.user('root6p', role='admin'))
    r = admin.post(_url(101, 'qemu', 'scsi0', 'pve6md', 'pve1'), json={'storage': 'local-lvm', 'delete': False})
    assert r.status_code == 200, r.get_data(as_text=True)
    pve.move_disk.assert_called_once_with('pve1', 101, 'qemu', 'scsi0', 'local-lvm', False)
    assert not pve.move_root_pool.called


def test_a_disk_move_under_way_is_seen_by_a_move_of_the_guest_to_another_cluster(m, lab):
    _stop(lab, 'web1')
    vmid = vmid_of(m, 'web1')
    lab.plan_operation(hold=True)
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN)
    assert out['success'] and out['task'], out
    assert m.pool_move_running(vmid) == out['task'] and m.pool_move_running(vmid + 1) is None
    lab.finish_operation(next(i for i, o in list(lab.operations.items()) if o.plan.hold))
    assert _ended(m, out['task'])
    assert m.pool_move_running(vmid) is None


# -- follow-ups on Testing -------------------------------------------------------------------

COPY = 'move-of-13252550855803240333'


def _fast(monkeypatch):
    from pegaprox.core import incus_migrate as im
    monkeypatch.setattr(im, 'RECOVER_WAITS', (0.05, 0.05, 0.05, 0.05))
    monkeypatch.setattr(im, 'RECOVER_SLOW', 0.1)


def _twin(fake, name, new, project='default'):
    """A second instance with the uuid of `name`: the copy Incus makes while a disk moves."""
    import copy
    with fake.lock:
        twin = copy.deepcopy(fake.instances[(project, name)])
        twin['name'] = new
        fake.instances[(project, new)] = twin


def test_a_move_that_ends_while_the_guest_cannot_be_read_starts_it_once_it_can_be(m, lab, monkeypatch):
    """The move ended while every read of the guest failed: the start could not check the guest and
    sent nothing, the task counted the restart as done and the hold went. Nobody started it once
    the reads worked again."""
    _fast(monkeypatch)
    vmid = vmid_of(m, 'web1')
    lab.plan_operation()                    # the shutdown
    lab.plan_operation(hold=True)           # the move
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['success'] and out['task'], out
    guest = _blind(m, monkeypatch, {'/1.0/instances/web1'}, lab)
    ops = _blind(m, monkeypatch, {'/1.0/operations'}, lab)
    lab.finish_operation(out['task'])
    assert wait_for(lambda: m._ops[out['task']]['_extra'].get('restart_done'), timeout=15)
    time.sleep(0.5)
    assert m.pool_move_running(vmid) == 'pending' and _starts(lab) == []
    # the name holds another guest for a while, and the operation list tells nothing: no start
    uid = lab.instance('web1')['config']['volatile.uuid']
    lab.instance('web1')['config']['volatile.uuid'] = '0badc0de-0000-4000-8000-000000000000'
    guest[0] = False
    time.sleep(0.5)
    assert m.pool_move_running(vmid) == 'pending' and _starts(lab) == []
    lab.instance('web1')['config']['volatile.uuid'] = uid
    ops[0] = False
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)
    assert len(_starts(lab)) == 1 and _root_pool(lab, 'web1') == 'l0pool'
    assert wait_for(lambda: m.pool_move_running(vmid) is None, timeout=15)


def test_a_404_inside_the_move_window_is_no_guest_that_is_gone(m, lab, monkeypatch):
    """Incus deletes the original before it renames the copy back: a recovery that met the 404 of
    that window took the guest as gone, let the hold go and left it stopped."""
    _fast(monkeypatch)
    vmid = vmid_of(m, 'web1')
    lab.plan_operation()
    lab.plan_operation(hold=True)
    lab.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    blind = _blind(m, monkeypatch, {'/1.0/instances/web1', '/1.0/operations'}, lab)
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['code'] == 'INCUS_MOVE_UNKNOWN', out
    (op,) = [o for o in lab.operations.values() if o.description == 'Migrating instance']
    # inside the window: the original gone, the copy under a name of its own, the move running
    lab.rename_instance('web1', COPY)
    blind[0] = False
    assert wait_for(lambda: m.pool_move_running(vmid) == op.id, timeout=15)
    assert _starts(lab) == []
    lab.rename_instance(COPY, 'web1')
    lab.finish_operation(op.id)
    assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)
    assert len(_starts(lab)) == 1 and _root_pool(lab, 'web1') == 'l0pool' and len(_pool_posts(lab)) == 1
    assert wait_for(lambda: m.pool_move_running(vmid) is None, timeout=15)


def test_a_guest_gone_for_good_ends_the_recovery_audited_as_not_started(m, lab, monkeypatch):
    """Gone is proven by a list that names no move of it and no copy that has its uuid; a guest shut
    down for the move was left without a word (no audit of the start that never came)."""
    _fast(monkeypatch)
    vmid = vmid_of(m, 'web1')
    real, why = m._mig_not_started, []

    def not_started(ref, user, ip, text):
        why.append(text)
        return real(ref, user, ip, text)
    monkeypatch.setattr(m, '_mig_not_started', not_started)
    lab.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    blind = _blind(m, monkeypatch, {'/1.0/instances/web1', '/1.0/operations'}, lab)
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=True, caller=ADMIN)
    assert out['code'] == 'INCUS_MOVE_UNKNOWN', out
    # deleted, while a copy of its move still has its uuid: not gone yet
    _twin(lab, 'web1', COPY)
    lab.delete_instance('web1')
    blind[0] = False
    time.sleep(0.5)
    assert m.pool_move_running(vmid) == 'pending' and why == []
    lab.delete_instance(COPY)
    assert wait_for(lambda: m.pool_move_running(vmid) is None, timeout=15)
    assert len(why) == 1 and 'gone' in why[0], why
    from pegaprox.core.db import get_db
    rows = get_db().get_audit_log(limit=5, action='vm.start_failed')
    assert rows and 'did not start again' in rows[0]['details'], rows


@pytest.mark.parametrize('how', ['running', 'not known'])
def test_one_disk_move_of_a_guest_at_a_time(m, lab, monkeypatch, how):
    """A second Move Disk went out beside one whose outcome was not known yet, and a lost answer of
    it got a recovery of its own: two jobs held the guest and each could start it."""
    _stop(lab, 'web1')
    vmid = vmid_of(m, 'web1')
    lab.plan_operation(hold=True)
    if how == 'not known':
        lab.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
        monkeypatch.setattr(m, '_pool_where', lambda ref, **kw: None)
        _blind(m, monkeypatch, {'/1.0/operations'}, lab)
    first = m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN)
    assert first['success'] if how == 'running' else first['code'] == 'INCUS_MOVE_UNKNOWN', first
    held = m.pool_move_running(vmid)
    assert held == (first['task'] if how == 'running' else 'pending'), held
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_DISK_MOVING', 409), out
    assert len(_pool_posts(lab)) == 1 and m.pool_move_running(vmid) == held


def test_a_backup_between_its_check_and_its_post_is_seen_by_the_move(m, lab, monkeypatch):
    """A backup through PegaProx passed its check just before the move was held, and its POST went
    out after the last read of the move: the move deleted it."""
    import threading
    _stop(lab, 'web1')
    vmid = vmid_of(m, 'web1')
    real, entered, go, got = m._client.get, threading.Event(), threading.Event(), {}

    def get(path, **kw):
        # the backup is held between its check and its POST: in its read of the backups there
        if path == '/1.0/instances/web1/backups' and kw.get('recursion') == 1 \
                and threading.current_thread().name == 'backup' and not go.is_set():
            entered.set()
            go.wait(10)
        return real(path, **kw)
    monkeypatch.setattr(m._client, 'get', get)
    backup = threading.Thread(target=lambda: got.update(b=m.backup_vm(None, vmid, 'lxc', caller=ADMIN)),
                              name='backup')
    backup.start()
    assert entered.wait(10)
    move = threading.Thread(target=lambda: got.update(m=m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN)),
                            name='move')
    move.start()
    move.join(1.0)
    go.set()
    backup.join(15)
    move.join(15)
    assert got['b']['success'], got
    assert not got['m']['success'] and got['m']['code'] in ('INCUS_HAS_BACKUPS', 'INCUS_BACKUP_RUNNING'), got
    assert _pool_posts(lab) == [] and m.pool_move_running(vmid) is None
    assert wait_for(lambda: got['b']['name'] in lab.instance('web1')['_backups'], timeout=15)


@pytest.mark.parametrize('restart', [False, True])
def test_a_backup_that_is_being_made_stops_the_move(m, lab, restart):
    """Its operation still ran when the backups were read, so it was not listed yet, and the move
    went out and deleted it once it was made."""
    if not restart:
        _stop(lab, 'web1')
    vmid = vmid_of(m, 'web1')
    lab.plan_operation(hold=True)
    b = m.backup_vm(None, vmid, 'lxc', caller=ADMIN)
    assert b['success'] and b['task'] and lab.instance('web1')['_backups'] == {}, b
    lab.clear_calls()
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', restart=restart, caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_BACKUP_RUNNING', 409), out
    assert b['task'] in out['error'] and _pool_posts(lab) == []
    if restart:
        assert wait_for(lambda: lab.instance('web1')['status'] == 'Running', timeout=15)
    lab.finish_operation(b['task'])
    assert wait_for(lambda: b['name'] in lab.instance('web1')['_backups'], timeout=15)
    assert _root_pool(lab, 'web1') == 'local'


def test_an_operation_list_not_read_before_the_move_refuses_it(m, lab, monkeypatch):
    """Whether a backup of the guest was being made could not be told, and the move went out."""
    from pegaprox.core.incus_client import IncusError
    _stop(lab, 'web1')
    vmid, real = vmid_of(m, 'web1'), m._client.get

    def get(path, **kw):
        if path == '/1.0/operations':
            raise IncusError('database is locked', status=500)
        return real(path, **kw)
    monkeypatch.setattr(m._client, 'get', get)
    lab.clear_calls()
    out = m.move_root_pool(vmid, 'lxc', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_UNREAD', 502), out
    assert 'operation list' in out['error'] and writes(lab) == []
    assert m.pool_move_running(vmid) is None
