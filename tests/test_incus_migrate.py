"""Moves of Incus guests between members (core/incus_migrate.py) on the fake seeded as the lab:
a stopped guest moves cold and stays stopped, a running VM with migration.stateful moves live,
any other running guest only with restart (shut down, moved, started where it ended, also
after a move that failed), and what Incus would take but PegaProx does not send is refused
before anything goes out: a guest with backups, a member in maintenance (Incus takes a move
there), a disk on a local volume that does not go along. The answer is read back from Incus,
and migration_check says the same before the dialog sends anything.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import lab_fake, manager_from_db, store, trusted_identity, wait_for
from _incus_fake import _set_status
from pegaprox.core import incus_migrate as im
from pegaprox.core import incus_policy as pol

CID = 'inc0mig1'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'alice', CID)


@pytest.fixture
def fake():
    f = lab_fake(incus3='Online').start()
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _vmid(mgr, name, project='default'):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name and r['project'] == project)


def _row(mgr, vmid):
    return next(r for r in mgr.get_vm_resources() if r['vmid'] == vmid)


def _ended(mgr, upid, node='incus-1'):
    """The task ended and its done-hook ran (the status is set just before the hooks)."""
    return wait_for(lambda: (mgr.get_task_status(node, upid) or {}).get('status') == 'stopped'
                    and 'ended_on' in (_kept(mgr, upid).get('_extra') or {}))


def _kept(mgr, upid):
    with mgr._task_lock:
        return dict(mgr._ops[upid])


def _writes(fake):
    return [(c.method, c.path, c.query.get('target'), c.json) for c in fake.calls if c.method != 'GET']


def _stopped(fake, name, project='default'):
    _set_status(fake.instance(name, project), 'Stopped', fake.now())


# -- cold --------------------------------------------------------------------------------------

def test_a_stopped_container_moves_cold_and_stays_stopped(mgr, fake, db):
    _stopped(fake, 'web1')
    vmid = _vmid(mgr, 'web1')
    uid = fake.instance('web1')['config']['volatile.uuid']
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-2', online=True, options={'restart': False},
                                caller=USER)
    assert got['success'] is True and got['target'] == 'incus-2' and got['task'] == got['data'], got
    assert _writes(fake) == [('POST', '/1.0/instances/web1', 'incus-2', {'migration': True, 'live': False})]
    assert _ended(mgr, got['task'])
    task = _kept(mgr, got['task'])
    assert task['status'] == 'OK' and task['type'] == 'vzmigrate'
    # the member it ended on, read back from Incus; the vmid stays with the uuid
    assert task['_extra'] == {'from': 'incus-1', 'to': 'incus-2', 'live': False, 'restart': False,
                              'ended_on': 'incus-2'}
    inst = fake.instance('web1')
    assert inst['location'] == 'incus-2' and inst['status'] == 'Stopped'
    assert inst['config']['volatile.uuid'] == uid
    assert db.incus_get_vmid(CID, uid, 'default', 'web1', 'container', create=False) == vmid
    # the row says where it is before the next pass of the loop
    assert _row(mgr, vmid)['node'] == 'incus-2'
    assert wait_for(lambda: _row(mgr, vmid)['status'] == 'stopped')
    assert fake.moves == [{'project': 'default', 'name': 'web1', 'from': 'incus-1', 'to': 'incus-2', 'live': False,
                           'uuid': uid}]


def test_the_guest_of_the_vmid_moves_and_not_its_namesake(mgr, fake):
    """web1 is in default on incus-1 and in tenant-a on incus-2: the vmid names one."""
    _stopped(fake, 'web1', 'tenant-a')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-2', _vmid(mgr, 'web1', 'tenant-a'), 'lxc', 'incus-3', caller=ADMIN)
    assert got['success'], got
    (post,) = [c for c in fake.calls if c.method == 'POST']
    assert post.query.get('project') == 'tenant-a'
    assert _ended(mgr, got['task'], 'incus-2')
    assert fake.instance('web1', 'tenant-a')['location'] == 'incus-3'
    assert fake.instance('web1')['location'] == 'incus-1'


# -- running ----------------------------------------------------------------------------------

def test_a_running_guest_does_not_move_cold_without_restart(mgr, fake):
    """D4: refused before anything goes out (Incus would refuse it too, with a 400)."""
    web, vm = _vmid(mgr, 'web1'), _vmid(mgr, 'vm1')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', online=False, caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_RUNNING'), got
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', online=True, caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_RUNNING') and 'CRIU' in got['error'], got
    # a VM without migration.stateful does not move live
    got = mgr.migrate_vm_manual('incus-2', vm, 'qemu', 'incus-1', online=True, caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_NOT_STATEFUL'), got
    assert _writes(fake) == []


def test_a_vm_with_migration_stateful_moves_live(mgr, fake):
    fake.instance('vm1')['config']['migration.stateful'] = 'true'
    vm = _vmid(mgr, 'vm1')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-2', vm, 'qemu', 'incus-1', online=True, caller=ADMIN)
    assert got['success'] and 'Live move' in got['message'], got
    assert _writes(fake) == [('POST', '/1.0/instances/vm1', 'incus-1', {'migration': True, 'live': True})]
    assert _ended(mgr, got['task'], 'incus-2')
    assert _kept(mgr, got['task'])['type'] == 'qmigrate'
    inst = fake.instance('vm1')
    assert inst['location'] == 'incus-1' and inst['status'] == 'Running'
    assert fake.moves[-1]['live'] is True
    # asked to move it cold: it is running, so only with restart
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', vm, 'qemu', 'incus-2', online=False, caller=ADMIN)
    assert got['code'] == 'INCUS_RUNNING' and _writes(fake) == []


def test_restart_shuts_down_moves_and_starts_it_where_it_ended(mgr, fake):
    web = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', online=False, options={'restart': True},
                                caller=ADMIN)
    assert got['success'] and got['stop_task'], got
    assert _ended(mgr, got['task'])
    assert wait_for(lambda: fake.instance('web1')['status'] == 'Running')
    writes = _writes(fake)
    assert writes[0] == ('PUT', '/1.0/instances/web1/state', None,
                         {'action': 'stop', 'force': False, 'timeout': im.RESTART_SHUTDOWN})
    assert writes[1] == ('POST', '/1.0/instances/web1', 'incus-3', {'migration': True, 'live': False})
    assert writes[2] == ('PUT', '/1.0/instances/web1/state', None, {'action': 'start'})
    assert len(writes) == 3
    assert fake.instance('web1')['location'] == 'incus-3'
    assert _kept(mgr, got['task'])['_extra']['ended_on'] == 'incus-3'


def test_a_restart_move_that_fails_starts_the_guest_where_it_is(mgr, fake):
    """The take-back: it was running, PegaProx shut it down, the move failed."""
    web = _vmid(mgr, 'web1')
    fake.fail_move('web1', err='Instance move to destination failed: the disk broke')
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', online=False, options={'restart': True},
                                caller=ADMIN)
    assert got['success'], got
    assert _ended(mgr, got['task'])
    assert _kept(mgr, got['task'])['status'] == 'failed'
    assert wait_for(lambda: fake.instance('web1')['status'] == 'Running')
    assert fake.instance('web1')['location'] == 'incus-1'
    assert _kept(mgr, got['task'])['_extra']['ended_on'] == 'incus-1'


def test_a_vm_asked_live_without_migration_stateful_moves_with_restart_and_says_so(mgr, fake):
    vm = _vmid(mgr, 'vm1')
    got = mgr.migrate_vm_manual('incus-2', vm, 'qemu', 'incus-3', online=True, options={'restart': True},
                                caller=ADMIN)
    assert got['success'] and any('restart instead' in w for w in got['warnings']), got
    assert _ended(mgr, got['task'], 'incus-2')
    assert wait_for(lambda: fake.instance('vm1')['status'] == 'Running')
    assert fake.instance('vm1')['location'] == 'incus-3' and fake.moves[-1]['live'] is False


def test_a_request_waits_for_the_shutdown_only_so_long_and_the_move_follows(mgr, fake, monkeypatch):
    """A request is not held for the whole shutdown (a proxy in front of PegaProx ends it at 60 s):
    past REQUEST_STOP_WAIT the answer is the task of the stop, and the move follows in a job of
    its own once the guest is down, then it starts where it ended. The bulk run, which is no
    request, waits as before (the cases above)."""
    import time
    import flask
    monkeypatch.setattr(im, 'REQUEST_STOP_WAIT', 0.5)
    monkeypatch.setattr(im, 'RESTART_SHUTDOWN', 4)
    monkeypatch.setattr(im, 'STOP_GRACE', 1.0)
    web = _vmid(mgr, 'web1')
    fake.plan_operation(hold=True)
    fake.clear_calls()
    began = time.monotonic()
    with flask.Flask('t').test_request_context('/'):
        got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', online=False, options={'restart': True},
                                    caller=ADMIN)
    assert time.monotonic() - began < 3, 'the request was held for the shutdown'
    (stop,) = [o for o in fake.operations.values() if o.status_code < 200]
    assert got['success'] and got['task'] == got['stop_task'] == stop.id, got
    assert 'is shutting down' in got['message'] and got['target'] == 'incus-3'
    assert [w[0] for w in _writes(fake)] == ['PUT'], 'nothing moves before it is down'
    fake.finish_operation(stop.id)
    assert wait_for(lambda: fake.instance('web1')['location'] == 'incus-3'
                    and fake.instance('web1')['status'] == 'Running', timeout=15)
    writes = _writes(fake)
    assert [w[:3] for w in writes] == [('PUT', '/1.0/instances/web1/state', None),
                                       ('POST', '/1.0/instances/web1', 'incus-3'),
                                       ('PUT', '/1.0/instances/web1/state', None)], writes
    assert writes[2][3] == {'action': 'start'}


def test_nothing_moves_when_the_guest_does_not_shut_down(mgr, fake):
    web = _vmid(mgr, 'web1')
    fake.plan_operation(outcome='failure', err='Failed shutting down instance, status is "Running": timed out')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', online=False, options={'restart': True},
                                caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_STOP_FAILED') and 'timed out' in got['error'], got
    assert [w[0] for w in _writes(fake)] == ['PUT'], 'no move after a stop that failed'
    assert fake.instance('web1')['status'] == 'Running' and fake.instance('web1')['location'] == 'incus-1'


# -- what is refused before anything goes out ------------------------------------------------------

def test_a_guest_with_backups_is_refused_before_the_post(mgr, fake):
    """Incus moves no guest with a backup. Refused here, so a move with restart never shuts
    one down that cannot move."""
    _stopped(fake, 'web1')
    fake.add_backup('web1', 'backup0')
    web = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', online=False, caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_HAS_BACKUPS') and 'backup0' in got['error'], got
    assert got['blocks'][0]['code'] == 'INCUS_HAS_BACKUPS'
    _set_status(fake.instance('web1'), 'Running', fake.now())
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', online=False, options={'restart': True},
                                caller=ADMIN)
    assert got['code'] == 'INCUS_HAS_BACKUPS', got
    assert _writes(fake) == [] and fake.moves == []
    assert fake.instance('web1')['status'] == 'Running'


def test_a_member_in_maintenance_takes_no_move(mgr, fake):
    """Incus takes a move to an evacuated member (the fake does, as v7.0.2): PegaProx does
    not send one, nor to a member it has in maintenance itself."""
    _stopped(fake, 'web1')
    web = _vmid(mgr, 'web1')
    fake.set_member('incus-3', status='Evacuated')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_TARGET_MAINTENANCE'), got
    fake.set_member('incus-3', status='Online')
    from pegaprox.models.tasks import MaintenanceTask
    mgr.nodes_in_maintenance['incus-3'] = MaintenanceTask('incus-3')
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', caller=ADMIN)
    assert got['code'] == 'INCUS_TARGET_MAINTENANCE', got
    assert _writes(fake) == []


def test_the_target_is_read_now_and_checked(mgr, fake):
    _stopped(fake, 'web1')
    web = _vmid(mgr, 'web1')
    fake.clear_calls()
    # offline since the last pass: the cache still has it online
    fake.set_member('incus-3', status='Offline')
    for target, status, code in (('incus-3', 409, 'INCUS_TARGET_OFFLINE'), ('incus-1', 400, 'INCUS_SAME_MEMBER'),
                                 ('incus-9', 400, 'INCUS_NOT_A_MEMBER'), ('../x', 400, 'INCUS_NOT_A_MEMBER')):
        got = mgr.migrate_vm_manual('incus-1', web, 'lxc', target, caller=ADMIN)
        assert (got['http_status'], got['code']) == (status, code), (target, got)
    assert _writes(fake) == []


def test_a_move_needs_a_caller_and_takes_no_storage(mgr, fake):
    _stopped(fake, 'web1')
    web = _vmid(mgr, 'web1')
    fake.clear_calls()
    for caller in (None, 'root', pol.Caller(pol.ADMIN, 'root', 'another'), pol.Caller(pol.PORTAL, 'p', CID)):
        got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', caller=caller)
        assert (got['http_status'], got['code']) == (403, pol.NO_CALLER), (caller, got)
    for options, code in (({'targetstorage': 'local'}, 'INCUS_NO_TARGETSTORAGE'), ({'force': True}, pol.BAD_REQUEST),
                          ({'restart': 'yes'}, pol.BAD_REQUEST), ('restart', pol.BAD_REQUEST)):
        got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', options=options, caller=ADMIN)
        assert (got['http_status'], got['code']) == (400, code), (options, got)
    got = mgr.migrate_vm_manual('incus-1', web, 'qemu', 'incus-2', caller=ADMIN)
    assert got['http_status'] == 400, 'the vmid is a CT'
    assert _writes(fake) == []
    # with_local_disks is the bulk run's on Proxmox VE: taken, it changes nothing here
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', options={'with_local_disks': True}, caller=ADMIN)
    assert got['success'], got


def test_a_disk_on_a_local_volume_moves_only_when_it_goes_along(mgr, fake):
    inst = fake.instance('web1')
    _stopped(fake, 'web1')
    fake.add_volume('local', 'data', location='incus-1')
    inst['devices']['data'] = {'type': 'disk', 'pool': 'local', 'source': 'data', 'path': '/srv'}
    web = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_DEVICE_PINNED') and 'data' in got['error'], got
    assert _writes(fake) == []
    inst['devices']['data']['dependent'] = 'true'
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', caller=ADMIN)
    assert got['success'], got
    assert _ended(mgr, got['task'])
    assert fake.instance('web1')['location'] == 'incus-2'
    assert [v['location'] for k, v in fake.volumes.items() if k[2] == 'data'] == ['incus-2']


def test_a_volume_that_could_not_be_read_refuses_the_move(mgr, fake):
    """Incus 7.0.2 moves a stopped guest whose disk does not go along and leaves the volume
    behind (seen on Incus 7.0.2), so a volume not read is no "it goes along": nothing is sent."""
    inst = fake.instance('web1')
    _stopped(fake, 'web1')
    fake.add_volume('local', 'data', location='incus-1')
    inst['devices']['data'] = {'type': 'disk', 'pool': 'local', 'source': 'data', 'path': '/srv'}
    web = _vmid(mgr, 'web1')
    fake.fail('/1.0/storage-pools/local/volumes/custom/data', status=500, message='database is locked')
    got = mgr.migration_check(web, 'lxc', 'incus-2')
    assert getattr(got, 'unavailable', False) and 'data' in got.text, got
    fake.fail('/1.0/storage-pools/local/volumes/custom/data', status=500, message='database is locked')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', caller=ADMIN)
    assert (got['http_status'], got['code']) == (502, 'INCUS_UNREAD') and 'data' in got['error'], got
    assert _writes(fake) == []
    assert (inst['location'], [k[3] for k in fake.volumes if k[2] == 'data']) == ('incus-1', ['incus-1'])


def test_a_guest_does_not_move_to_where_one_of_its_name_runs_on_its_network(mgr, fake):
    """Incus does not start a guest on a member where a running guest of another project has
    its name on the same network (seen on Incus 7.0.2: web1 of default moved with restart to incus-2,
    next to web1 of tenant-a, ended stopped there). Running, it is refused before anything
    is sent; stopped, it moves with a warning; once the other one stops, nothing is said."""
    web = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', options={'restart': True}, caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_NETWORK_CONFLICT'), got
    # the other project's guest is not named, nor that there is one: the caller may see none of it
    assert 'conflict' in got['error'] and 'tenant-a' not in got['error'] and _writes(fake) == []
    assert 'another guest' not in got['error'].lower() and 'name' not in got['error'].lower()
    assert [b['code'] for b in mgr.migration_check(web, 'lxc', 'incus-2')['blocks']] == ['INCUS_NETWORK_CONFLICT',
                                                                                         'INCUS_RUNNING']
    assert [b['code'] for b in mgr.migration_check(web, 'lxc', 'incus-3')['blocks']] == ['INCUS_RUNNING']
    _stopped(fake, 'web1')
    got = mgr.migration_check(web, 'lxc', 'incus-2')
    assert got['blocks'] == [] and any('has a conflict there' in w for w in got['warnings']), got
    assert not any('tenant-a' in w for w in got['warnings']), got
    _stopped(fake, 'web1', 'tenant-a')
    assert mgr.migration_check(web, 'lxc', 'incus-2') == {'live_ok': False, 'blocks': [], 'warnings': []}


def test_a_member_that_went_into_maintenance_during_the_shutdown_gets_no_move(mgr, fake, monkeypatch):
    """The member was asked before the shutdown, which may take two minutes: it is asked again
    before the move goes out. One evacuated meanwhile gets nothing, and the guest starts again
    where it was."""
    web = _vmid(mgr, 'web1')
    real = mgr._mig_wait_stopped

    def wait(*a):
        got = real(*a)
        fake.set_member('incus-3', status='Evacuated')
        return got
    monkeypatch.setattr(mgr, '_mig_wait_stopped', wait)
    fake.clear_calls()
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', online=False, options={'restart': True},
                                caller=ADMIN)
    assert (got['success'], got.get('code')) == (False, 'INCUS_TARGET_MAINTENANCE'), got
    assert [w[:2] for w in _writes(fake)] == [('PUT', '/1.0/instances/web1/state')] * 2, _writes(fake)
    assert wait_for(lambda: fake.instance('web1')['status'] == 'Running')
    assert fake.instance('web1')['location'] == 'incus-1'


def test_a_restart_that_does_not_go_through_is_said_as_such(mgr, fake, monkeypatch):
    """The same refusal after the shutdown, and its start is refused too: the answer says that the
    guest stays stopped, it does not say that it starts again."""
    web = _vmid(mgr, 'web1')
    real = mgr._mig_wait_stopped

    def wait(*a):
        got = real(*a)
        fake.set_member('incus-3', status='Evacuated')
        fake.fail('/1.0/instances/web1/state', status=500, message='Failed to start', method='PUT', exact=True)
        return got
    monkeypatch.setattr(mgr, '_mig_wait_stopped', wait)
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-3', online=False, options={'restart': True},
                                caller=ADMIN)
    assert got.get('code') == 'INCUS_TARGET_MAINTENANCE' and 'stays stopped' in got['error'], got
    assert 'starts again' not in got['error'] and fake.instance('web1')['status'] == 'Stopped'


def test_the_start_after_a_move_starts_only_the_guest_that_moved(mgr, fake):
    """The start goes by name: once that name holds another guest (deleted and made again
    meanwhile), nothing is started and the failure is audited."""
    web = _vmid(mgr, 'web1')
    ref, _why = mgr.resolve_guest(web, 'lxc')
    fake.delete_instance('web1')
    fake.add_instance('web1', status='Stopped', location='incus-1')
    fake.clear_calls()
    assert mgr._mig_start_again(ref, 'root') is False
    assert _writes(fake) == [] and fake.instance('web1')['status'] == 'Stopped'


def test_a_refusal_of_incus_keeps_its_code(mgr, fake):
    """The check comes before; what Incus refuses afterwards (a backup made in between) says so."""
    _stopped(fake, 'web1')
    web = _vmid(mgr, 'web1')
    fake.fail('/1.0/instances/web1', method='POST', exact=True, status=400,
              message='Instances with backups cannot be moved')
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', caller=ADMIN)
    assert (got['http_status'], got['code']) == (409, 'INCUS_HAS_BACKUPS'), got


# -- migration_check -----------------------------------------------------------------------------

def test_the_check_says_what_the_dialog_needs(mgr, fake):
    web, vm, alp = _vmid(mgr, 'web1'), _vmid(mgr, 'vm1'), _vmid(mgr, 'alp1')
    fake.clear_calls()
    got = mgr.migration_check(web, 'lxc', 'incus-3')
    assert got['live_ok'] is False and [b['code'] for b in got['blocks']] == ['INCUS_RUNNING'], got
    got = mgr.migration_check(vm, 'qemu', None)
    assert [b['code'] for b in got['blocks']] == ['INCUS_NOT_STATEFUL'], got
    fake.instance('vm1')['config']['migration.stateful'] = 'true'
    got = mgr.migration_check(vm, 'qemu', 'incus-1')
    assert got == {'live_ok': True, 'blocks': [], 'warnings': []}, got
    # a proxy device is bound to the member: no live move, a warning for a cold one
    fake.instance('vm1')['devices']['web'] = {'type': 'proxy', 'listen': 'tcp:0.0.0.0:80',
                                              'connect': 'tcp:127.0.0.1:80'}
    got = mgr.migration_check(vm, 'qemu', 'incus-1')
    assert got['live_ok'] is False and [b['code'] for b in got['blocks']] == ['INCUS_RUNNING'], got
    assert 'web (proxy)' in got['blocks'][0]['text'] and any('bound to incus-2' in w for w in got['warnings'])
    _stopped(fake, 'alp1')
    fake.add_backup('alp1')
    fake.set_member('incus-1', status='Evacuated')
    got = mgr.migration_check(alp, 'lxc', 'incus-1')
    assert [b['code'] for b in got['blocks']] == ['INCUS_TARGET_MAINTENANCE', 'INCUS_HAS_BACKUPS'], got
    assert mgr.migration_check(alp, 'lxc', 'incus-3')['blocks'][0]['code'] == 'INCUS_SAME_MEMBER'
    assert mgr.migration_check(alp, 'lxc', 'nope')['blocks'][0]['code'] == 'INCUS_NOT_A_MEMBER'
    assert mgr.migration_check(alp, 'lxc', '../x')['blocks'][0]['code'] == 'INCUS_NOT_A_MEMBER'
    assert [c for c in fake.calls if c.method != 'GET'] == []


def test_the_check_is_unread_not_empty_when_it_cannot_read(mgr, fake):
    web = _vmid(mgr, 'web1')
    fake.fail('/1.0/instances/web1/backups', status=500, message='database is locked')
    got = mgr.migration_check(web, 'lxc', 'incus-2')
    assert getattr(got, 'unavailable', False) and 'backups' in got.text, got
    # the move is refused too: unread backups are no "it has none"
    _stopped(fake, 'web1')
    fake.fail('/1.0/instances/web1/backups', status=500, message='database is locked')
    got = mgr.migrate_vm_manual('incus-1', web, 'lxc', 'incus-2', caller=ADMIN)
    assert (got['http_status'], got['code']) == (502, 'INCUS_UNREAD'), got
    assert [c for c in fake.calls if c.method == 'POST'] == []
    mgr.disconnect()
    got = mgr.migration_check(web, 'lxc', 'incus-2')
    assert getattr(got, 'unavailable', False) and got.offline
    assert mgr.migration_check(99999, 'lxc', None) is not None


def test_a_gone_guest_is_a_404(mgr, fake):
    got = mgr.migration_check(99999, 'lxc', None)
    assert got['success'] is False and got['http_status'] == 404
    got = mgr.migrate_vm_manual('incus-1', 99999, 'lxc', 'incus-2', caller=ADMIN)
    assert got['http_status'] == 404


def test_device_kind_follows_the_canmigrate_of_incus():
    nets = {'incusbr0': ('bridge', True), 'eth0': ('physical', False)}
    k = im.device_kind
    assert k({'type': 'disk', 'path': '/', 'pool': 'local'}) == 'follows'
    assert k({'type': 'disk', 'source': 'cloud-init:config', 'path': '/x'}) == 'follows'
    assert k({'type': 'disk', 'pool': 'local', 'source': 'data', 'path': '/srv'}) == 'volume'
    assert k({'type': 'disk', 'source': '/srv/host', 'path': '/srv'}) == 'bound'
    assert k({'type': 'nic', 'network': 'incusbr0'}, nets) == 'follows'
    assert k({'type': 'nic', 'network': 'eth0'}, nets) == 'bound'
    assert k({'type': 'nic', 'nictype': 'bridged', 'parent': 'br0'}, nets) == 'bound'
    assert k({'type': 'nic', 'nictype': 'ovn'}) == 'follows'
    for t in ('proxy', 'gpu', 'usb', 'unix-char', 'pci', 'infiniband'):
        assert k({'type': t}) == 'bound', t
    assert k({'type': 'tpm'}) == 'follows' and k({'type': 'none'}) == 'follows'
