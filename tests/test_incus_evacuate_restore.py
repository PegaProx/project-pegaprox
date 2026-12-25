"""The maintenance of an Incus member (core/incus_maintenance.py) on the fake seeded as the lab:
the evacuation goes through the member state API of Incus, and its counters come from the
guests read after the operation, never from its success: Incus stops a guest it cannot move
in place and still succeeds, which is a guest that did not move here. Refused before anything
goes out: the last online member, a member Incus is busy with, a mode outside the allowlist
and a guest Incus would move that has backups (the restore would not bring it back). The
restore brings the guests back, or with skip leaves them; wait=True says whether it went
through. A lost answer is read back, never sent again.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import lab_fake, manager_from_db, store, trusted_identity, wait_for
from _incus_fake import _set_status
from pegaprox.core import incus_maintenance as imn

CID = 'inc0mnt1'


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


def _state_posts(fake, node='incus-2'):
    return [c.json for c in fake.calls if c.method == 'POST' and c.path == f'/1.0/cluster/members/{node}/state']


def _done(task, timeout=15):
    return wait_for(lambda: task.status not in ('starting', 'evacuating', 'restoring'), timeout=timeout)


def _on(fake, node):
    return sorted(f'{p}/{n}' for (p, n), i in fake.instances.items() if i['location'] == node)


def _evacuated(mgr, fake, node='incus-2', **kw):
    task = mgr.enter_maintenance_mode(node, who='root', **kw)
    assert task.status == 'evacuating', task.to_dict()
    assert _done(task)
    return task


# -- in -----------------------------------------------------------------------------------------

def test_an_evacuation_moves_the_guests_and_counts_what_moved(mgr, fake):
    fake.clear_calls()
    task = _evacuated(mgr, fake, mode=None)
    assert _state_posts(fake) == [{'action': 'evacuate'}]
    assert task.status == 'completed', task.to_dict()
    assert (task.total_vms, task.migrated_vms, task.failed_vms) == (2, 2, [])
    assert fake.members['incus-2']['status'] == 'Evacuated' and _on(fake, 'incus-2') == []
    assert mgr.nodes_in_maintenance['incus-2'] is task
    d = mgr.get_maintenance_status('incus-2')
    assert d['status'] == 'completed' and d['incus_status'] == 'Evacuated' and d['operation'] == task.operation
    # in maintenance in the node rows as well
    assert mgr.get_node_status()['incus-2']['maintenance_mode'] is True


def test_a_guest_incus_stopped_in_place_is_not_counted_as_moved(mgr, fake):
    """Incus' auto rule stops a guest with a device bound to the member and the operation
    succeeds: trusting that success would say completed while vm1 stayed, stopped."""
    fake.instance('vm1')['devices']['web'] = {'type': 'proxy', 'listen': 'tcp:0.0.0.0:80',
                                              'connect': 'tcp:127.0.0.1:80'}
    # web1 of tenant-a goes to incus-1, where a running web1 of default would keep it from starting
    _set_status(fake.instance('web1'), 'Stopped', fake.now())
    task = _evacuated(mgr, fake)
    assert [o for o in fake.operations.values() if o.description == 'Evacuating cluster member'][0].status \
        == 'Success'
    assert task.status == 'completed_with_errors', task.to_dict()
    assert (task.total_vms, task.migrated_vms) == (2, 1)
    (failed,) = task.failed_vms
    assert failed['name'] == 'vm1' and 'stopped on incus-2' in failed['error']
    assert fake.instance('vm1')['location'] == 'incus-2' and fake.instance('vm1')['status'] == 'Stopped'


def test_a_guest_that_moved_and_did_not_start_is_failed_not_moved(mgr, fake):
    """Incus moves web1 of tenant-a to incus-1, where web1 of default runs on the same network,
    and cannot start it there (seen on Incus 7.0.2): it is down, so it is a failed guest with Incus' reason,
    and not one of the moved."""
    fake.set_member('incus-3', status='Offline')
    task = _evacuated(mgr, fake)
    assert task.status == 'failed' and task.code == 'INCUS_EVACUATION_FAILED', task.to_dict()
    web = fake.instance('web1', 'tenant-a')
    assert (web['location'], web['status']) == ('incus-1', 'Stopped')
    assert (task.total_vms, task.migrated_vms) == (2, 1), task.to_dict()
    (failed,) = task.failed_vms
    assert failed['name'] == 'web1' and 'Instance DNS name "web1" already used on network' in failed['error'], failed
    assert '(1 guest(s) did not move or start)' in task.error


def test_a_stop_mode_stops_the_guests_and_counts_none_as_failed(mgr, fake):
    task = _evacuated(mgr, fake, mode='stop')
    assert _state_posts(fake) == [{'action': 'evacuate', 'mode': 'stop'}]
    assert task.status == 'completed' and task.total_vms == 0, task.to_dict()
    assert '2 running guest(s) stop on incus-2' in task.note
    assert _on(fake, 'incus-2') == ['default/vm1', 'tenant-a/web1']


def test_a_failed_evacuation_is_failed_and_the_member_is_online_again(mgr, fake):
    fake.fail_move('vm1', err='Instance move to destination failed: the disk broke')
    _set_status(fake.instance('web1'), 'Stopped', fake.now())      # as above: no namesake runs on incus-1
    task = _evacuated(mgr, fake)
    assert task.status == 'failed' and task.code == 'INCUS_EVACUATION_FAILED', task.to_dict()
    assert fake.members['incus-2']['status'] == 'Online' and task.incus_status == 'Online'
    (failed,) = task.failed_vms
    assert failed['name'] == 'vm1' and 'the disk broke' in failed['error']
    # what moved stays moved; the error names no guest (a confined caller gets it)
    assert fake.instance('web1', 'tenant-a')['location'] != 'incus-2'
    assert 'vm1' not in task.error and 'web1' not in task.error
    # the exit restores: what left comes back
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    assert fake.instance('web1', 'tenant-a')['location'] == 'incus-2'
    assert 'incus-2' not in mgr.nodes_in_maintenance


def test_what_is_refused_sends_nothing_and_is_not_registered(mgr, fake):
    fake.clear_calls()
    for kw, code in ((dict(mode='refresh-migrate'), 'INCUS_BAD_MODE'), (dict(mode='live'), 'INCUS_BAD_MODE'),
                     (dict(skip_evacuation='yes'), 'INCUS_BAD_REQUEST')):
        task = mgr.enter_maintenance_mode('incus-2', **kw)
        assert (task.status, task.code) == ('failed', code), (kw, task.to_dict())
    assert mgr.enter_maintenance_mode('incus-9').code == 'INCUS_NOT_A_MEMBER'
    fake.set_member('incus-3', status='Offline')
    assert mgr.enter_maintenance_mode('incus-3').code == 'INCUS_MEMBER_OFFLINE'
    fake.set_member('incus-3', status='Evacuating')
    assert mgr.enter_maintenance_mode('incus-3').code == 'INCUS_MEMBER_BUSY'
    # the last online member: its guests would have nowhere to go
    fake.set_member('incus-1', status='Evacuated')
    fake.set_member('incus-3', status='Offline')
    task = mgr.enter_maintenance_mode('incus-2')
    assert task.code == 'INCUS_LAST_MEMBER' and 'last online member' in task.error, task.to_dict()
    assert [c for c in fake.calls if c.method != 'GET'] == []
    assert mgr.nodes_in_maintenance == {}


def test_a_guest_with_backups_that_would_move_refuses_the_evacuation(mgr, fake):
    """D5: Incus moves it off, and its restore refuses to bring it back."""
    fake.add_backup('web1', 'backup0', project='tenant-a')
    fake.clear_calls()
    task = mgr.enter_maintenance_mode('incus-2')
    assert (task.status, task.code) == ('failed', 'INCUS_HAS_BACKUPS'), task.to_dict()
    assert 'web1' in task.error and 'mode stop' in task.error
    assert _state_posts(fake) == [] and mgr.nodes_in_maintenance == {}
    # a mode that only stops it moves nothing: that goes
    task = _evacuated(mgr, fake, mode='stop')
    assert task.status == 'completed'
    assert fake.instance('web1', 'tenant-a')['location'] == 'incus-2'


def test_a_guest_whose_cluster_evacuate_stops_it_may_keep_its_backups(mgr, fake):
    fake.add_backup('web1', 'backup0', project='tenant-a')
    fake.instance('web1', 'tenant-a')['config']['cluster.evacuate'] = 'stop'
    task = _evacuated(mgr, fake)
    assert task.status == 'completed' and task.total_vms == 1, task.to_dict()
    assert fake.instance('web1', 'tenant-a')['location'] == 'incus-2'
    assert fake.instance('web1', 'tenant-a')['status'] == 'Stopped'


def test_skip_evacuation_is_a_maintenance_of_pegaprox_alone(mgr, fake):
    fake.clear_calls()
    task = mgr.enter_maintenance_mode('incus-2', skip_evacuation=True, who='root')
    assert task.status == 'completed' and task.skip_evacuation is True, task.to_dict()
    assert [c for c in fake.calls if c.method != 'GET'] == []
    assert fake.members['incus-2']['status'] == 'Online' and mgr.nodes_in_maintenance['incus-2'] is task
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    assert [c for c in fake.calls if c.method != 'GET'] == [] and mgr.nodes_in_maintenance == {}


def test_one_in_place_is_handed_back_and_not_sent_twice(mgr, fake):
    fake.plan_operation(hold=True)
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert task.status == 'evacuating'
    assert mgr.enter_maintenance_mode('incus-2', who='root') is task
    # the exit waits for the evacuation to end
    assert mgr.exit_maintenance_mode('incus-2', who='root') is False and 'still being evacuated' in task.error
    fake.finish_operation(task.operation)
    assert _done(task) and task.status == 'completed'
    assert len(_state_posts(fake)) == 1


def test_a_lost_answer_of_the_evacuation_is_followed_not_sent_again(mgr, fake):
    fake.plan_operation(hold=True)
    fake.fail('/1.0/cluster/members/incus-2/state', kind='lost', method='POST', exact=True)
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert task.status == 'evacuating' and task.operation, task.to_dict()
    assert len(_state_posts(fake)) == 1
    fake.finish_operation(task.operation)
    assert _done(task) and task.status == 'completed'
    assert len(_state_posts(fake)) == 1


def test_an_evacuation_that_never_arrived_is_refused_and_not_sent_again(mgr, fake):
    fake.fail('/1.0/cluster/members/incus-2/state', kind='reset', method='POST', exact=True)
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert (task.status, task.code) == ('failed', 'INCUS_EVACUATE_LOST'), task.to_dict()
    assert len(_state_posts(fake)) == 1 and mgr.nodes_in_maintenance == {}


def test_the_ended_evacuation_before_is_not_taken_for_one_that_never_arrived(mgr, fake):
    """Incus lists an ended operation a few seconds more: after an evacuation and its restore,
    a second evacuation that never arrived is not the first one (followed, it would put an
    online member into maintenance with its guests on it)."""
    import datetime
    from _incus_fake_ws import _rfc3339
    fake.op_linger = 120.0
    _evacuated(mgr, fake)
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    before = [o for o in fake.operations.values() if o.description == 'Evacuating cluster member']
    assert len(before) == 1 and before[0].status_code == 200
    before[0].created = _rfc3339(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=30))
    fake.fail('/1.0/cluster/members/incus-2/state', kind='reset', method='POST', exact=True)
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert (task.status, task.code) == ('failed', 'INCUS_EVACUATE_LOST'), task.to_dict()
    assert 'incus-2' not in mgr.nodes_in_maintenance and fake.members['incus-2']['status'] == 'Online'


# -- out ----------------------------------------------------------------------------------------

def test_the_restore_brings_the_guests_back_and_wait_says_it_went_through(mgr, fake):
    before = _on(fake, 'incus-2')
    task = _evacuated(mgr, fake)
    fake.clear_calls()
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    assert _state_posts(fake) == [{'action': 'restore'}]
    assert _on(fake, 'incus-2') == before and fake.members['incus-2']['status'] == 'Online'
    assert fake.instance('vm1')['status'] == 'Running'
    assert 'incus-2' not in mgr.nodes_in_maintenance and task._restore_ok is True


def test_restore_mode_skip_leaves_the_guests_where_they_are(mgr, fake):
    task = _evacuated(mgr, fake)
    fake.clear_calls()
    assert mgr.exit_maintenance_mode('incus-2', who='root', restore_mode='skip', wait=True) is True
    assert _state_posts(fake) == [{'action': 'restore', 'mode': 'skip'}]
    assert _on(fake, 'incus-2') == [] and fake.members['incus-2']['status'] == 'Online'
    assert mgr.exit_maintenance_mode('incus-2', restore_mode='later') is False
    assert task.restore_mode == 'skip'


def test_an_exit_without_wait_answers_once_incus_took_it(mgr, fake):
    task = _evacuated(mgr, fake)
    fake.plan_operation(hold=True)
    assert mgr.exit_maintenance_mode('incus-2', who='root') is True
    assert task.status == 'restoring' and mgr.nodes_in_maintenance['incus-2'] is task
    # a second exit meanwhile waits for the same restore, it sends none
    fake.finish_operation(task.operation)
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    assert len(_state_posts(fake)) == 2 and 'incus-2' not in mgr.nodes_in_maintenance


def test_a_restore_that_fails_keeps_the_maintenance_and_says_why(mgr, fake):
    """A backup made while the member was evacuated: Incus does not move that guest back,
    the restore fails and the member stays evacuated."""
    _evacuated(mgr, fake)
    fake.add_backup('vm1')
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is False
    task = mgr.nodes_in_maintenance['incus-2']
    assert (task.status, task.code) == ('completed_with_errors', 'INCUS_RESTORE_FAILED'), task.to_dict()
    assert fake.members['incus-2']['status'] == 'Evacuated'
    assert [f['name'] for f in task.failed_vms] == ['vm1'] and 'backups' in task.failed_vms[0]['error']
    assert 'vm1' not in task.error
    # once the backup is gone the next exit goes through
    fake.instance('vm1')['_backups'].clear()
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True


def test_a_lost_answer_of_the_restore_is_followed_not_sent_again(mgr, fake):
    _evacuated(mgr, fake)
    fake.clear_calls()
    fake.fail('/1.0/cluster/members/incus-2/state', kind='lost', method='POST', exact=True)
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    assert len(_state_posts(fake)) == 1 and fake.members['incus-2']['status'] == 'Online'


def test_an_exit_of_a_member_that_is_in_no_maintenance_is_false(mgr, fake):
    fake.clear_calls()
    assert mgr.exit_maintenance_mode('incus-2', who='root') is False
    assert mgr.exit_maintenance_mode('incus-9', who='root') is False
    assert _state_posts(fake) == []


def test_the_modes_are_the_allowlist_of_the_routes():
    from pegaprox.api import vms
    assert imn.EVACUATION_MODES == vms.INCUS_EVACUATION_MODES and imn.RESTORE_MODES == vms.INCUS_RESTORE_MODES
    assert 'refresh-migrate' not in imn.EVACUATION_MODES


def test_a_member_with_a_guest_in_two_projects_of_one_name(mgr, fake):
    """web1 of default and of tenant-a: each one is counted by its own project."""
    fake.instance('web1')['location'] = 'incus-2'
    assert mgr.refresh_cache(force=True)
    task = _evacuated(mgr, fake)
    assert task.status == 'completed' and (task.total_vms, task.migrated_vms) == (3, 3), task.to_dict()
    assert sorted((p, n) for (p, n) in task._moved) == [('default', 'vm1'), ('default', 'web1'), ('tenant-a', 'web1')]


def test_a_paused_guest_is_counted(mgr, fake):
    _set_status(fake.instance('vm1'), 'Frozen', fake.now())
    task = _evacuated(mgr, fake)
    assert task.total_vms == 2, task.to_dict()


# -- the rolling update and a refused evacuation ------------------------------------------------

def test_a_rolling_update_stops_at_once_on_an_evacuation_that_was_refused(api, seed, db, monkeypatch):
    """The refused task is not registered (nothing went out): the run says why at once,
    instead of waiting out its evacuation timeout for a maintenance that never began."""
    import pegaprox.api.settings as settings_mod
    from pegaprox.core import rolling_runs
    from test_incus_rolling_update_glue import CID as RUN_CID, _FastTime, _Incus, _over, _run, _state, _until
    rolling_runs.reset_for_tests()
    monkeypatch.setattr(settings_mod, 'time', _FastTime())

    class Refusing(_Incus):
        def enter_maintenance_mode(self, node_name, skip_evacuation=False, allow_local_disks=False, *,
                                   who='system', mode=None):
            self.calls.append(('enter', node_name, who, mode))
            return imn.IncusMaintenanceTask(node_name).refused(
                f'1 guest(s) on {node_name} have backups, and Incus does not move a guest with backups back',
                'INCUS_HAS_BACKUPS')
    cluster = Refusing()
    root = seed.user('root', role='admin')
    try:
        _run(api, root, cluster, evacuation_timeout=600)
        assert _over(cluster), _state(cluster).get('logs')
        logs = '\n'.join(_state(cluster)['logs'])
        assert 'Evacuation refused: 1 guest(s) on incus-1 have backups' in logs, logs
        assert 'timed out' not in logs
        assert [c[0] for c in cluster.calls].count('update') == 0
    finally:
        if _state(cluster).get('status') in ('running', 'paused'):
            api.as_user(root).delete(f'/api/clusters/{RUN_CID}/updates/rolling')
            _until(lambda: not rolling_runs._live)
        rolling_runs.reset_for_tests()


# -- read now, sent once ------------------------------------------------------------------------

def test_a_guest_made_on_the_member_since_the_last_pass_is_checked_too(mgr, fake):
    """The CLI made cli1 on incus-2 after the last pass, and it has a backup: the guests are read
    now, so it refuses the evacuation as a listed one would (the restore would not bring it
    back). A list that cannot be read now sends nothing."""
    fake.add_instance('cli1', location='incus-2')
    fake.add_backup('cli1')
    fake.clear_calls()
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert (task.status, task.code) == ('failed', 'INCUS_HAS_BACKUPS') and 'cli1' in task.error, task.to_dict()
    fake.fail('/1.0/instances', status=500, message='database is locked', method='GET', exact=True)
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert (task.status, task.code) == ('failed', 'INCUS_UNREAD'), task.to_dict()
    assert _state_posts(fake) == [] and mgr.nodes_in_maintenance == {}


def test_a_member_incus_shows_evacuated_is_shown_as_it_is_and_not_evacuated_again(mgr, fake):
    """Evacuated with the CLI before PegaProx read it (after a restart, say): the request finds
    it so and registers it, it sends no second evacuation."""
    fake.evacuate_member('incus-2')
    fake.clear_calls()
    task = mgr.enter_maintenance_mode('incus-2', who='root', skip_evacuation=True)
    assert task.discovered and task.status == 'completed', task.to_dict()
    assert mgr.nodes_in_maintenance['incus-2'] is task and _state_posts(fake) == []


def test_two_evacuations_at_once_leave_a_member_for_the_guests(mgr, fake, monkeypatch):
    """incus-3 is offline, incus-1 and incus-2 are asked at once and each reads the other online.
    The one asked second sees the first being evacuated and is refused: Incus gets one."""
    import threading
    fake.set_member('incus-3', status='Offline')
    assert mgr.refresh_cache(force=True)
    inside, go = threading.Event(), threading.Event()
    real = mgr._mnt_guests

    def guests(client, node):
        if node == 'incus-2':
            inside.set()
            go.wait(10)
        return real(client, node)
    monkeypatch.setattr(mgr, '_mnt_guests', guests)
    first = []
    t = threading.Thread(target=lambda: first.append(mgr.enter_maintenance_mode('incus-2', who='root')))
    t.start()
    try:
        assert inside.wait(10)
        second = mgr.enter_maintenance_mode('incus-1', who='root')
    finally:
        go.set()
        t.join(20)
    assert (second.status, second.code) == ('failed', 'INCUS_LAST_MEMBER'), second.to_dict()
    assert first and first[0].status == 'evacuating' and _done(first[0])
    assert _state_posts(fake, 'incus-1') == [] and len(_state_posts(fake)) == 1


def test_a_lost_restore_of_a_member_that_was_online_before_is_not_taken_for_one(mgr, fake):
    """After a failed evacuation the member is online again. A restore that never arrived
    leaves it online too, which says nothing: the maintenance stays, nothing is sent again."""
    fake.fail_move('vm1', err='Instance move to destination failed: the disk broke')
    _set_status(fake.instance('web1'), 'Stopped', fake.now())
    task = _evacuated(mgr, fake)
    assert task.status == 'failed' and fake.members['incus-2']['status'] == 'Online', task.to_dict()
    fake.clear_calls()
    fake.fail('/1.0/cluster/members/incus-2/state', kind='reset', method='POST', exact=True)
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is False
    assert mgr.nodes_in_maintenance.get('incus-2') is task and 'as before' in task.error, task.to_dict()
    assert len(_state_posts(fake)) == 1


def test_two_exits_at_once_send_one_restore(mgr, fake, monkeypatch):
    """Both read the member before either sent the restore: the second one follows the first."""
    import threading
    _evacuated(mgr, fake)
    fake.clear_calls()
    both, seen = threading.Barrier(2, timeout=10), []
    real = mgr._mnt_member

    def member(client, name):
        got = real(client, name)
        seen.append(name)
        if len(seen) <= 2:
            both.wait()
        return got
    monkeypatch.setattr(mgr, '_mnt_member', member)
    out = []
    t = threading.Thread(target=lambda: out.append(mgr.exit_maintenance_mode('incus-2', who='root', wait=True)))
    t.start()
    out.append(mgr.exit_maintenance_mode('incus-2', who='root', wait=True))
    t.join(20)
    assert out == [True, True] and len(_state_posts(fake)) == 1, (out, _state_posts(fake))
    assert 'incus-2' not in mgr.nodes_in_maintenance


def test_a_member_list_on_its_way_when_the_evacuation_ended_is_no_news(mgr, fake, monkeypatch):
    """A read of the members Incus answered online before the evacuation and that came back after
    PegaProx saw it end: it is as new as when it began, and the maintenance stays."""
    task = _evacuated(mgr, fake)
    real = mgr._refresh_members

    def read_of_before(client):
        fake.set_member('incus-2', status='Online')
        try:
            real(client)
        finally:
            fake.set_member('incus-2', status='Evacuated')
        task._done_at = mgr._mono()
    monkeypatch.setattr(mgr, '_refresh_members', read_of_before)
    mgr.refresh_maintenance_status()
    assert mgr.nodes_in_maintenance.get('incus-2') is task, mgr.nodes_in_maintenance


def test_an_exit_that_follows_a_restore_whose_post_failed_hears_it_at_once(mgr, fake, monkeypatch):
    """Two exits read the member before either sent the restore; the one that sends it is refused.
    The one that follows it learns that at once, not when its wait of hours runs out."""
    import threading
    import time
    monkeypatch.setattr(imn, 'OP_MAX_S', 8)
    _evacuated(mgr, fake)
    fake.clear_calls()
    fake.fail('/1.0/cluster/members/incus-2/state', status=500, message='the database is locked', method='POST',
              exact=True, times=None)
    both, seen = threading.Barrier(2, timeout=10), []
    real = mgr._mnt_member

    def member(client, name):
        got = real(client, name)
        seen.append(name)
        if len(seen) <= 2:
            both.wait()
        return got
    monkeypatch.setattr(mgr, '_mnt_member', member)
    out, began = [], time.monotonic()
    t = threading.Thread(target=lambda: out.append(mgr.exit_maintenance_mode('incus-2', who='root', wait=True)))
    t.start()
    out.append(mgr.exit_maintenance_mode('incus-2', who='root', wait=True))
    t.join(20)
    assert out == [False, False] and len(_state_posts(fake)) == 1, (out, _state_posts(fake))
    assert time.monotonic() - began < 6, 'the follower waited for its wait to run out'
    assert mgr.nodes_in_maintenance['incus-2'].status == 'completed'


def test_a_follower_of_a_failed_restore_wakes_its_own_exit_not_a_later_one(mgr, fake, monkeypatch):
    """The restore fails in Incus (a backup made meanwhile); another exit may send the next one the
    moment the task says so. The follower of the first tells the exit of the first, and leaves the
    second one's alone."""
    import threading
    import time
    monkeypatch.setattr(imn, 'OP_MAX_S', 8)
    task = _evacuated(mgr, fake)
    fake.add_backup('vm1')
    later = {'done': threading.Event(), 'ok': None}
    real = mgr._mnt_restored

    def restored(t, op):
        got = real(t, op)
        t._restore_try = later              # a second exit took the next attempt meanwhile
        return got
    monkeypatch.setattr(mgr, '_mnt_restored', restored)
    began = time.monotonic()
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is False
    assert time.monotonic() - began < 6 and not later['done'].is_set()
    assert task.status == 'completed_with_errors'


def test_the_restore_before_that_just_ended_is_not_taken_for_one_that_never_arrived(mgr, fake):
    """Restore, evacuate and restore again within a few seconds: the operation of the first restore
    is still listed, ended a moment ago. The second restore never arrived and the member stays
    evacuated: that operation is not this one's, the exit is false and the maintenance stays."""
    fake.op_linger = 120.0
    _evacuated(mgr, fake)
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    task = _evacuated(mgr, fake)
    (first,) = [o for o in fake.operations.values() if o.description == 'Restoring cluster member']
    assert first.status_code == 200
    fake.clear_calls()
    fake.fail('/1.0/cluster/members/incus-2/state', kind='reset', method='POST', exact=True)
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is False
    assert mgr.nodes_in_maintenance.get('incus-2') is task and 'not sent again' in task.error, task.to_dict()
    assert fake.members['incus-2']['status'] == 'Evacuated' and len(_state_posts(fake)) == 1


def test_the_evacuation_before_that_just_ended_is_not_taken_for_one_that_never_arrived(mgr, fake):
    """The same for an evacuation within the clock skew of the one before: it is not this one."""
    fake.op_linger = 120.0
    _evacuated(mgr, fake)
    assert mgr.exit_maintenance_mode('incus-2', who='root', wait=True) is True
    fake.fail('/1.0/cluster/members/incus-2/state', kind='reset', method='POST', exact=True)
    task = mgr.enter_maintenance_mode('incus-2', who='root')
    assert (task.status, task.code) == ('failed', 'INCUS_EVACUATE_LOST'), task.to_dict()
    assert 'incus-2' not in mgr.nodes_in_maintenance and fake.members['incus-2']['status'] == 'Online'


def test_a_lost_restore_whose_read_back_breaks_off_wakes_the_exit_that_follows_it(mgr, fake, monkeypatch):
    """Two exits read the member before either sent the restore; its answer is lost and the read back
    raises. The outcome stays unknown, nothing is sent again, and the exit that follows that attempt
    hears it at once."""
    import threading
    import time
    monkeypatch.setattr(imn, 'OP_MAX_S', 8)
    task = _evacuated(mgr, fake)
    fake.clear_calls()
    fake.fail('/1.0/cluster/members/incus-2/state', kind='reset', method='POST', exact=True)
    both, seen = threading.Barrier(2, timeout=10), []
    real = mgr._mnt_member

    def member(client, name):
        seen.append(name)
        if len(seen) > 2:
            raise ValueError("invalid literal for int() with base 10: 'soon'")
        got = real(client, name)
        both.wait()
        return got
    monkeypatch.setattr(mgr, '_mnt_member', member)
    out, began = [], time.monotonic()
    t = threading.Thread(target=lambda: out.append(mgr.exit_maintenance_mode('incus-2', who='root', wait=True)))
    t.start()
    out.append(mgr.exit_maintenance_mode('incus-2', who='root', wait=True))
    t.join(20)
    assert out == [False, False] and len(_state_posts(fake)) == 1, (out, _state_posts(fake))
    assert time.monotonic() - began < 6, 'the follower waited for its wait to run out'
    assert task.status == 'completed' and 'could not be read' in task.error, task.to_dict()


def test_an_exit_follows_the_restore_it_read_not_a_retry_made_right_after(mgr, fake, monkeypatch):
    """An exit reads the member's maintenance while a restore runs. Right after it let go of the lock,
    that restore fails and another exit sends the next one: this exit follows the restore it read,
    which failed, not the retry."""
    import threading
    import time
    monkeypatch.setattr(imn, 'OP_MAX_S', 8)
    task = _evacuated(mgr, fake)
    fake.plan_operation(hold=True)
    assert mgr.exit_maintenance_mode('incus-2', who='root') is True
    first, first_op = task._restore_try, task.operation
    real, me = mgr.maintenance_lock, {}

    class Lock:
        def __enter__(self):
            real.acquire()
            return self

        def __exit__(self, *exc):
            real.release()
            if me.get('exit') == threading.get_ident() and not me.get('done'):
                me['done'] = True
                fake.finish_operation(first_op, outcome='failure', err='Failed to restore instances:\n - x')
                assert first['done'].wait(5)
                fake.plan_operation(hold=True)
                assert mgr.exit_maintenance_mode('incus-2', who='root') is True
                me['retry'] = task._restore_try
            return False

        def acquire(self, *a, **k):
            return real.acquire(*a, **k)

        def release(self):
            real.release()
    monkeypatch.setattr(mgr, 'maintenance_lock', Lock())
    out = []

    def leave():
        me['exit'] = threading.get_ident()
        out.append(mgr.exit_maintenance_mode('incus-2', who='root', wait=True))
    began = time.monotonic()
    t = threading.Thread(target=leave)
    t.start()
    t.join(20)
    assert me.get('retry') is not None and me['retry'] is not first, me
    assert out == [False] and time.monotonic() - began < 5, (out, time.monotonic() - began)
    assert not me['retry']['done'].is_set()
    fake.finish_operation(task.operation)
    assert me['retry']['done'].wait(10) and me['retry']['ok'] is True
