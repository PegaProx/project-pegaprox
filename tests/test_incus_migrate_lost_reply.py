"""A move of an Incus guest whose answer was lost (core/incus_migrate.py) is never sent again:
where the guest is and the operation list say what happened. A move Incus took is followed as
its task; one that ended with its operation gone already is read back; one that never
arrived is said (504) and left to the user. A guest PegaProx shut down for a move with
restart starts again when nothing moved.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import lab_fake, manager_from_db, store, trusted_identity, wait_for
from _incus_fake import _set_status
from pegaprox.core import incus_policy as pol

CID = 'inc0mig2'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)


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


def _kept(mgr, upid):
    with mgr._task_lock:
        return dict(mgr._ops[upid])


def _ended(mgr, upid):
    return wait_for(lambda: (mgr.get_task_status('incus-1', upid) or {}).get('status') == 'stopped'
                    and 'ended_on' in (_kept(mgr, upid).get('_extra') or {}))


def _moves_sent(fake, name='web1'):
    return [c for c in fake.calls if c.method == 'POST' and c.path == f'/1.0/instances/{name}']


def _stopped(fake, name):
    _set_status(fake.instance(name), 'Stopped', fake.now())


def test_a_lost_202_is_followed_from_the_operation_list_and_not_sent_again(mgr, fake):
    """Incus took the move and its answer was reset: the operation Incus lists is the task.
    A second POST would be a second operation (refused by Incus as the same member, or a
    second move while the first one runs)."""
    _stopped(fake, 'web1')
    fake.plan_operation(hold=True)
    fake.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-1', _vmid(mgr, 'web1'), 'lxc', 'incus-2', caller=ADMIN)
    assert got['success'] is True and 'not sent again' in got['message'], got
    assert len(_moves_sent(fake)) == 1, 'sent once'
    ops = [o for o in fake.operations.values() if o.description == 'Migrating instance']
    assert len(ops) == 1 and got['task'] == ops[0].id
    assert _kept(mgr, got['task'])['status'] == 'running'
    fake.finish_operation(ops[0].id)
    assert _ended(mgr, got['task'])
    task = _kept(mgr, got['task'])
    assert task['status'] == 'OK' and task['_extra']['ended_on'] == 'incus-2'
    assert len(fake.moves) == 1 and len(_moves_sent(fake)) == 1
    assert fake.instance('web1')['location'] == 'incus-2'


def test_a_lost_202_of_a_move_whose_operation_is_gone_is_read_back(mgr, fake, monkeypatch):
    """It moved and Incus lists its operation no more (a finished one stays a few seconds):
    the guest's location says it, and the done-hook runs on what was read."""
    _stopped(fake, 'web1')
    fake.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    fake.op_duration = 0.0
    monkeypatch.setattr(mgr, '_mig_find_op', lambda client, ref, since: None)
    vmid = _vmid(mgr, 'web1')
    got = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-2', caller=ADMIN)
    assert got['success'] is True and got['task'] is None and 'is on incus-2 now' in got['message'], got
    assert len(_moves_sent(fake)) == 1 and len(fake.moves) == 1
    assert next(r for r in mgr.get_vm_resources() if r['vmid'] == vmid)['node'] == 'incus-2'


def test_a_move_that_never_arrived_is_said_and_not_sent_again(mgr, fake):
    _stopped(fake, 'web1')
    fake.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-1', _vmid(mgr, 'web1'), 'lxc', 'incus-2', caller=ADMIN)
    assert (got['success'], got['http_status'], got['code']) == (False, 504, 'INCUS_MOVE_LOST'), got
    assert len(_moves_sent(fake)) == 1 and fake.moves == []
    assert fake.instance('web1')['location'] == 'incus-1'


def test_a_lost_answer_where_the_guest_cannot_be_read_says_so(mgr, fake, monkeypatch):
    """No answer, and the read back fails too: unknown, not sent again."""
    from pegaprox.core.incus_client import IncusError
    _stopped(fake, 'web1')
    vmid = _vmid(mgr, 'web1')
    fake.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    real_get = mgr._client.get

    def get(path, **kw):
        # the reads before the move answer, the ones after it do not
        if path == '/1.0/instances/web1' and _moves_sent(fake):
            raise IncusError('database is locked', status=500)
        return real_get(path, **kw)
    monkeypatch.setattr(mgr._client, 'get', get)
    got = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-2', caller=ADMIN)
    assert (got['http_status'], got['code']) == (504, 'INCUS_MOVE_UNKNOWN'), got
    assert len(_moves_sent(fake)) == 1


def test_a_restart_move_that_never_arrived_starts_the_guest_again(mgr, fake):
    """PegaProx shut it down for the move, the move got no answer and nothing moved: it was
    running, it runs again."""
    fake.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-1', _vmid(mgr, 'web1'), 'lxc', 'incus-3', online=False,
                                options={'restart': True}, caller=ADMIN)
    assert got['code'] == 'INCUS_MOVE_LOST', got
    assert len(_moves_sent(fake)) == 1
    assert wait_for(lambda: fake.instance('web1')['status'] == 'Running')
    assert fake.instance('web1')['location'] == 'incus-1'


def test_a_lost_stop_of_a_restart_move_is_read_back_and_not_sent_again(mgr, fake):
    fake.fail('/1.0/instances/web1/state', kind='lost', method='PUT', exact=True)
    got = mgr.migrate_vm_manual('incus-1', _vmid(mgr, 'web1'), 'lxc', 'incus-3', online=False,
                                options={'restart': True}, caller=ADMIN)
    assert got['success'] is True, got
    stops = [c for c in fake.calls if c.method == 'PUT' and c.json.get('action') == 'stop']
    assert len(stops) == 1
    assert wait_for(lambda: fake.instance('web1')['status'] == 'Running'
                    and fake.instance('web1')['location'] == 'incus-3')


def _made_ago(op, seconds):
    import datetime
    from _incus_fake_ws import _rfc3339
    op.created = _rfc3339(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=seconds))


def test_the_ended_operation_of_the_move_before_is_not_taken_for_a_lost_one(mgr, fake):
    """Incus lists an ended operation a few seconds more. web1 went incus-1 to incus-2, and the
    move on to incus-3 never arrived: the operation of the move before is not this move's, so
    it is said as lost (it is still on incus-2), never as taken."""
    _stopped(fake, 'web1')
    fake.op_duration, fake.op_linger = 0.0, 120.0
    vmid = _vmid(mgr, 'web1')
    first = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-2', caller=ADMIN)
    assert first['success'] and _ended(mgr, first['task']), first
    (before,) = [o for o in fake.operations.values() if o.description == 'Migrating instance']
    assert before.status_code == 200
    _made_ago(before, 30)
    fake.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-2', vmid, 'lxc', 'incus-3', caller=ADMIN)
    assert (got['success'], got.get('http_status'), got.get('code')) == (False, 504, 'INCUS_MOVE_LOST'), got
    assert fake.instance('web1')['location'] == 'incus-2' and len(_moves_sent(fake)) == 2


def test_an_ended_operation_of_this_move_is_still_its_task(mgr, fake):
    """The other side of it: a move that ended before its lost answer was read back is
    followed from the operation Incus made for it."""
    _stopped(fake, 'web1')
    fake.op_duration, fake.op_linger = 0.0, 120.0
    fake.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-1', _vmid(mgr, 'web1'), 'lxc', 'incus-2', caller=ADMIN)
    (op,) = [o for o in fake.operations.values() if o.description == 'Migrating instance']
    assert got['success'] and got['task'] == op.id, got
    assert _ended(mgr, got['task']) and _kept(mgr, got['task'])['_extra']['ended_on'] == 'incus-2'


def test_a_move_before_that_just_ended_is_not_taken_for_the_lost_one(mgr, fake):
    """The same within the clock skew the operation list is read with: the move before ended
    a moment ago and counts as made since. It left the guest on incus-2, not where this move
    went, so it is not this move's."""
    _stopped(fake, 'web1')
    fake.op_duration, fake.op_linger = 0.0, 120.0
    vmid = _vmid(mgr, 'web1')
    first = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-2', caller=ADMIN)
    assert first['success'] and _ended(mgr, first['task']), first
    (before,) = [o for o in fake.operations.values() if o.description == 'Migrating instance']
    _made_ago(before, 0)
    fake.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-2', vmid, 'lxc', 'incus-3', caller=ADMIN)
    assert (got['success'], got.get('code')) == (False, 'INCUS_MOVE_LOST'), got
    assert fake.instance('web1')['location'] == 'incus-2'


def test_a_restart_move_lost_while_the_guest_could_not_be_read_starts_it_once_it_can_be(mgr, fake, monkeypatch):
    """No answer to the move, and the read back fails too: unknown, not sent again. The guest
    was shut down for it, so a job reads it again and starts it where it is."""
    from pegaprox.core import incus_migrate as im
    from pegaprox.core.incus_client import IncusError
    monkeypatch.setattr(im, 'RECOVER_WAITS', (0.1, 0.1, 0.1, 0.1))
    vmid = _vmid(mgr, 'web1')
    fake.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    real_get, misses = mgr._client.get, []

    def get(path, **kw):
        if path == '/1.0/instances/web1' and _moves_sent(fake) and len(misses) < 2:
            misses.append(path)
            raise IncusError('database is locked', status=500)
        return real_get(path, **kw)
    monkeypatch.setattr(mgr._client, 'get', get)
    got = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-3', online=False, options={'restart': True},
                                caller=ADMIN)
    assert (got['http_status'], got['code']) == (504, 'INCUS_MOVE_UNKNOWN') and 'starts again' in got['error'], got
    assert wait_for(lambda: fake.instance('web1')['status'] == 'Running')
    assert fake.instance('web1')['location'] == 'incus-1' and len(_moves_sent(fake)) == 1


def test_the_recovery_of_a_move_settles_with_what_it_read(mgr, fake, monkeypatch):
    """The job read the guest once and handed over; _mig_lost read it once more, and that read
    failing gave a guest shut down for the move up for good."""
    import sys
    from pegaprox.core import incus_migrate as im
    monkeypatch.setattr(im, 'RECOVER_WAITS', (0.1, 0.1, 0.1, 0.1))
    vmid = _vmid(mgr, 'web1')
    fake.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    real, recovered = mgr._mig_where, []

    def where(ref):
        # once the move went out: _mig_lost reads nothing, the job reads on its second try
        caller = sys._getframe(1).f_code.co_name
        if _moves_sent(fake) and caller == '_mig_lost':
            return None
        if _moves_sent(fake) and caller == '_mig_recover':
            recovered.append(1)
            if len(recovered) < 2:
                return None
        return real(ref)
    monkeypatch.setattr(mgr, '_mig_where', where)
    got = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-3', online=False, options={'restart': True},
                                caller=ADMIN)
    assert got['code'] == 'INCUS_MOVE_UNKNOWN', got
    assert wait_for(lambda: fake.instance('web1')['status'] == 'Running')
    assert fake.instance('web1')['location'] == 'incus-1' and len(_moves_sent(fake)) == 1


def test_a_lost_answer_takes_this_moves_operation_not_the_one_of_the_move_before(mgr, fake):
    """web1 went incus-1 to incus-2 through PegaProx, then on to incus-3 with its answer lost. Both
    operations ended and are listed, the one before first: the one PegaProx followed already is
    that move's, the task of this move is the operation of this move."""
    _stopped(fake, 'web1')
    fake.op_duration, fake.op_linger = 0.0, 120.0
    vmid = _vmid(mgr, 'web1')
    first = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-2', caller=ADMIN)
    assert first['success'] and _ended(mgr, first['task']), first
    (before,) = [o for o in fake.operations.values() if o.description == 'Migrating instance']
    _made_ago(before, 0)
    fake.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-2', vmid, 'lxc', 'incus-3', caller=ADMIN)
    (this,) = [o for o in fake.operations.values() if o.description == 'Migrating instance' and o is not before]
    assert got['success'] and got['task'] == this.id != first['task'], got
    assert fake.instance('web1')['location'] == 'incus-3'


def test_a_move_of_the_cli_that_still_runs_is_not_taken_for_the_lost_one(mgr, fake):
    """A move of web1 made with the CLI still runs (PegaProx follows nothing of it) while web1 reads
    as stopped on incus-1. A move to incus-3 through PegaProx never arrived: the running operation
    was there before it went out, so it is no answer to it (504, not sent again). Then one whose
    answer is lost while the CLI move still runs: its own operation is its task."""
    _stopped(fake, 'web1')
    cli = fake._new_op('default', 'Migrating instance', {'instances': ['/1.0/instances/web1']}, 'incus-1', None,
                       hold=True)
    vmid = _vmid(mgr, 'web1')
    fake.fail('/1.0/instances/web1', kind='reset', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-3', caller=ADMIN)
    assert (got['success'], got.get('http_status'), got.get('code')) == (False, 504, 'INCUS_MOVE_LOST'), got
    assert cli.id not in mgr._ops and len(_moves_sent(fake)) == 1
    fake.plan_operation(hold=True)
    fake.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    got = mgr.migrate_vm_manual('incus-1', vmid, 'lxc', 'incus-3', caller=ADMIN)
    (this,) = [o for o in fake.operations.values() if o.description == 'Migrating instance' and o is not cli]
    assert got['success'] and got['task'] == this.id, got
    fake.finish_operation(this.id)
    fake.finish_operation(cli.id, outcome='cancelled')
    assert _ended(mgr, got['task'])
