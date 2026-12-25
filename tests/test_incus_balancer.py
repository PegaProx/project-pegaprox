"""The balancer of an Incus cluster (core/incus_balancer.py) on the fake seeded as the lab,
with vm1 and vm2 loading incus-2: a check proposes the move of one running stateful VM to
the lightest member, and in a dry run that is all it does; with dry_run off the VM moves
live through migrate_vm_manual (phase 3a) and the history row is written once its task
ended. Nothing moves on a standby, without the federation lease, without a confirmed step,
while Incus balances itself, with a backup, without migration.stateful, in a stale project,
to or from a member in maintenance, from a disk on a local pool unless that is allowed, or
when the move would only turn the imbalance around; one move at a time, a container never.

MK Dec 2026 (#542)
"""
import ast

import pytest

from _incus_balance_env import lab, loaded, read_twice, stateful_vm, writes
from _incus_env import wait_for
from pegaprox.core import federation, ha
from pegaprox.core import incus_balancer as ib
from pegaprox.core.db import get_db
from pegaprox.core.manager import UnreadList
from pegaprox.core.incus_client import IncusError

CID = 'inc0bal1'


@pytest.fixture
def env(db):
    fake, mgr, clock = lab(db, CID)
    mgr.config.dry_run = False
    mgr.config.auto_migrate = True
    ids = loaded(fake, mgr, clock)
    fake.clear_calls()
    yield fake, mgr, clock, ids
    mgr.stop()
    fake.settle()
    fake.stop()


def _moves(fake):
    return [w for w in writes(fake) if w[0] == 'POST' and w[1].startswith('/1.0/instances/')]


def _history(status=None):
    return [dict(r) for r in get_db().list_balancer_moves(CID, status=status, limit=20)]


def _settled(mgr):
    return wait_for(lambda: not mgr._bal_settle(), timeout=20)


# -- what a check proposes and does --------------------------------------------------------------

def test_a_dry_run_proposes_a_live_move_and_sends_nothing(env):
    fake, mgr, _clock, ids = env
    mgr.config.dry_run = True
    got = mgr.run_balance_check()
    assert got['reason'] == 'dry_run' and got['checked'], got
    assert got['proposal']['vmid'] == ids['vm1'] and got['proposal']['target'] == 'incus-3', got
    assert writes(fake) == []
    [row] = _history()
    assert (row['status'], row['vmid'], row['source_node'], row['target_node'], row['trigger']) == \
        ('dry_run', ids['vm1'], 'incus-2', 'incus-3', 'balance')
    assert mgr.last_migration_log[-1]['dry_run'] is True
    # a dry_run of no bool (an old row) is a dry run too
    mgr.config.dry_run = None
    mgr._vm_migration_cooldown.clear()
    assert mgr.run_balance_check()['reason'] == 'dry_run' and writes(fake) == []


def test_with_dry_run_off_one_vm_moves_live_and_its_row_comes_once_it_landed(env):
    fake, mgr, _clock, ids = env
    got = mgr.run_balance_check()
    assert got['reason'] == 'moved' and got['moved']['task'], got
    assert _moves(fake) == [('POST', '/1.0/instances/vm1', 'incus-3', {'migration': True, 'live': True})]
    assert _settled(mgr)
    assert fake.instance('vm1')['location'] == 'incus-3' and fake.instance('vm1')['status'] == 'Running'
    [row] = _history()
    assert (row['status'], row['vmid'], row['target_node']) == ('success', ids['vm1'], 'incus-3')
    # the move went as the balancer, an admin automation
    task = mgr._ops[got['moved']['task']]
    assert task['_extra']['live'] is True and task['_extra']['restart'] is False


def test_a_move_that_fails_is_a_failed_row(env):
    fake, mgr, _clock, ids = env
    fake.fail_move('vm1')
    got = mgr.run_balance_check()
    assert got['reason'] == 'moved', got
    assert _settled(mgr)
    [row] = _history()
    assert row['status'] == 'failed' and 'failed' in row['reason'], row


def test_one_move_at_a_time(env):
    fake, mgr, clock, ids = env
    fake.plan_operation(hold=True)
    assert mgr.run_balance_check()['reason'] == 'moved'
    assert mgr.run_balance_check(force=True)['reason'] == 'moving'
    assert len(_moves(fake)) == 1 and _history() == []
    [op] = [o for o in fake.operations.values() if o.description == 'Migrating instance']
    fake.finish_operation(op.id)
    assert _settled(mgr)
    assert [r['status'] for r in _history()] == ['success']


def test_the_cooldown_keeps_a_vm_that_was_proposed(env):
    fake, mgr, _clock, ids = env
    mgr.config.dry_run = True
    assert mgr.run_balance_check()['proposal']['vmid'] == ids['vm1']
    assert mgr.run_balance_check()['proposal']['vmid'] == ids['vm2']


# -- what holds it back -------------------------------------------------------------------------

def test_a_standby_moves_nothing_and_reads_nothing(env, monkeypatch):
    fake, mgr, _clock, _ids = env
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    fake.clear_calls()
    assert mgr.run_balance_check(force=True)['reason'] == 'standby'
    assert fake.calls == []
    mgr._balance_tick()
    assert fake.calls == [] and _history() == []


def test_no_move_without_the_federation_lease(env, monkeypatch):
    fake, mgr, _clock, _ids = env
    monkeypatch.setattr(federation, 'enabled', lambda: True)
    monkeypatch.setattr(federation, 'worker_takes_writes_for', lambda cid: False)
    assert mgr.run_balance_check(force=True)['reason'] == 'federation'
    assert writes(fake) == []


def test_no_move_when_the_step_is_not_confirmed(env, monkeypatch):
    fake, mgr, _clock, _ids = env
    asked = []
    monkeypatch.setattr(ha, 'confirm_step', lambda what, *a: asked.append(what) or False)
    got = mgr.run_balance_check()
    assert got['reason'] == 'lease' and got['proposal'] is not None, got
    assert asked and 'balancing VM' in asked[0]
    assert writes(fake) == [] and _history() == []


def test_a_lease_refused_at_the_exit_stops_the_check(env, monkeypatch):
    fake, mgr, _clock, _ids = env

    def refused(*a, **kw):
        raise federation.LeaseRefused('the federation lease ran out')
    monkeypatch.setattr(mgr, 'migrate_vm_manual', refused)
    assert mgr.run_balance_check()['reason'] == 'lease'
    assert _history() == []


# -- between the check and the move: what changed meanwhile decides --------------------------------

def _after_eligible(mgr, monkeypatch, then):
    """Run then(vmid) right after the check found a VM eligible, before the move goes out."""
    real = mgr._bal_eligible

    def hooked(row, *a):
        got = real(row, *a)
        if got[0] is None:
            then(row['vmid'])
        return got
    monkeypatch.setattr(mgr, '_bal_eligible', hooked)


def test_dry_run_switched_on_while_the_check_reads_moves_nothing(env, monkeypatch):
    """The check began with dry_run off; an admin turns it on while the candidates are read.
    The move boundary reads the setting again: a proposal, nothing sent."""
    fake, mgr, _clock, ids = env
    _after_eligible(mgr, monkeypatch, lambda vmid: setattr(mgr.config, 'dry_run', True))
    got = mgr.run_balance_check()
    assert got['reason'] == 'dry_run' and got['proposal']['vmid'] == ids['vm1'], got
    assert _moves(fake) == []
    assert [r['status'] for r in _history()] == ['dry_run']


def test_a_vm_that_stops_after_its_check_is_not_moved_cold(env, monkeypatch):
    """migrate_vm_manual moves a stopped guest cold; the balancer's call takes a live move
    or nothing, on the fresh read of the guest the executor makes."""
    from _incus_fake import _set_status
    fake, mgr, _clock, ids = env
    _after_eligible(mgr, monkeypatch, lambda vmid: _set_status(fake.instance('vm1'), 'Stopped', 0))
    got = mgr.run_balance_check()
    assert got['reason'] == 'failed' and 'does not move live' in got['text'], got
    assert _moves(fake) == []
    assert fake.instance('vm1')['location'] == 'incus-2'
    [row] = _history()
    assert row['status'] == 'failed' and row['vmid'] == ids['vm1'], row


def test_a_vm_that_left_its_member_after_its_check_is_not_moved(env, monkeypatch):
    """The loads were worked out for a move off incus-2; a VM that is on incus-1 by the time
    the executor reads it is not that move."""
    fake, mgr, _clock, ids = env
    _after_eligible(mgr, monkeypatch, lambda vmid: fake.instance('vm1').update(location='incus-1'))
    got = mgr.run_balance_check()
    assert got['reason'] == 'failed' and 'is on incus-1 now' in got['text'], got
    assert _moves(fake) == []


def test_a_candidate_that_left_the_busy_member_is_passed_over(env, monkeypatch):
    """The cached row says incus-2, the fresh read says incus-1: skipped, the next VM is looked at."""
    fake, mgr, _clock, ids = env
    real = mgr._fetch_guest

    def moved_away(vmid, *a, **kw):
        if vmid == ids['vm1']:
            fake.instance('vm1')['location'] = 'incus-1'
        return real(vmid, *a, **kw)
    monkeypatch.setattr(mgr, '_fetch_guest', moved_away)
    mgr.config.dry_run = True
    got = mgr.run_balance_check()
    assert {'vmid': ids['vm1'], 'why': 'not on incus-2 now'} in got['skipped'], got
    assert (got['proposal'] or {}).get('vmid') != ids['vm1'], got


def _held_meanwhile(mgr, how):
    from pegaprox.models.tasks import UpdateTask
    if how == 'source maintenance':
        # PegaProx' own maintenance, no evacuation: Incus keeps incus-2 Online with its guests
        task = mgr.enter_maintenance_mode('incus-2', skip_evacuation=True, who='admin')
        assert task.status == 'completed' and mgr.nodes_in_maintenance.get('incus-2') is task, task.error
    elif how == 'target updating':
        mgr.nodes_updating['incus-3'] = UpdateTask('incus-3', reboot=False)
    else:
        mgr.config.excluded_nodes = ['incus-3']


@pytest.mark.parametrize('how', ['source maintenance', 'target updating', 'target excluded'])
def test_a_member_held_while_the_check_reads_moves_nothing(env, monkeypatch, how):
    """The members took part when the check began; an admin takes incus-2 into maintenance
    without evacuation, an update of incus-3 starts or incus-3 is excluded while the candidates
    are read. The move boundary asks the two members again: nothing sent, no row. A manual
    move of an admin is not the balancer's and goes out as before."""
    from pegaprox.core import incus_policy as pol
    fake, mgr, _clock, ids = env
    _after_eligible(mgr, monkeypatch, lambda vmid: _held_meanwhile(mgr, how))
    got = mgr.run_balance_check()
    held = 'incus-2' if how == 'source maintenance' else 'incus-3'
    assert got['reason'] == 'member_held' and got['text'].startswith(held), got
    assert got['proposal']['vmid'] == ids['vm1'], got
    assert _moves(fake) == [] and _history() == []
    assert mgr.last_migration_log == []
    if how == 'source maintenance':
        moved = mgr.migrate_vm_manual('incus-2', ids['vm1'], 'qemu', 'incus-3', online=True,
                                      options={'restart': False}, caller=pol.Caller(pol.ADMIN, 'root', CID))
        assert moved.get('success'), moved
        assert [m[1:3] for m in _moves(fake)] == [('/1.0/instances/vm1', 'incus-3')]


@pytest.mark.parametrize('key,value', [('cluster.rebalance.interval', '5'), ('cluster.rebalance.threshold', '30')])
def test_nothing_moves_while_incus_balances_itself(env, key, value):
    fake, mgr, _clock, _ids = env
    fake.server_config[key] = value
    mgr._ha_forget()
    got = mgr.run_balance_check(force=True)
    assert got['reason'] == 'INCUS_SELF_BALANCING' and key in got['text'], got
    assert writes(fake) == []
    # unset, it balances again
    fake.server_config.pop(key)
    mgr._ha_forget()
    assert mgr.run_balance_check()['reason'] == 'moved'


def test_a_restricted_certificate_or_a_standalone_server_is_not_balanced(env, monkeypatch):
    fake, mgr, _clock, _ids = env
    mgr.restricted = True
    assert mgr.balance_refusal()['code'] == 'INCUS_RESTRICTED'
    mgr.restricted = False
    monkeypatch.setattr(mgr, '_clustered', lambda: False)
    assert mgr.balance_refusal()['code'] == 'INCUS_NOT_CLUSTERED'
    assert writes(fake) == []


def test_a_vm_with_a_backup_is_passed_over(env):
    fake, mgr, _clock, ids = env
    fake.add_backup('vm1')
    got = mgr.run_balance_check()
    assert got['reason'] == 'moved' and got['moved']['vmid'] == ids['vm2'], got
    assert {'vmid': ids['vm1'], 'why': 'INCUS_HAS_BACKUPS'} in got['skipped']
    assert [m[1] for m in _moves(fake)] == ['/1.0/instances/vm2']


def test_a_vm_without_migration_stateful_is_passed_over_before_anything_else_is_read(env):
    fake, mgr, _clock, ids = env
    fake.instance('vm1')['config']['migration.stateful'] = 'false'
    got = mgr.run_balance_check()
    assert got['moved']['vmid'] == ids['vm2'], got
    assert {'vmid': ids['vm1'], 'why': 'INCUS_NOT_STATEFUL'} in got['skipped']
    assert not [c for c in fake.calls if c.path == '/1.0/instances/vm1/backups']


def test_a_container_never_moves(env):
    fake, mgr, clock, ids = env
    ct = fake.instance('web1', 'tenant-a')
    ct['config']['limits.cpu'] = '4'
    ct['_load'].update(cpu=3.0, memory=64 << 20)        # the smallest guest of incus-2
    read_twice(mgr, clock)
    ct_vmid = next(r['vmid'] for r in mgr.get_vm_resources() if r['project'] == 'tenant-a')
    got = mgr.run_balance_check()
    assert got['moved']['vmid'] == ids['vm1'], got
    assert ct_vmid not in [s['vmid'] for s in got['skipped']]


def test_a_vm_of_a_stale_project_is_passed_over(env, monkeypatch):
    fake, mgr, _clock, _ids = env
    monkeypatch.setattr(mgr, 'stale_projects', lambda: ['default'])
    got = mgr.run_balance_check()
    assert got['reason'] == 'no_candidate', got
    assert writes(fake) == []


def test_no_move_to_a_member_incus_evacuated(env):
    fake, mgr, clock, ids = env
    fake.evacuate_member('incus-3')
    read_twice(mgr, clock)
    fake.clear_calls()
    got = mgr.run_balance_check()
    assert got['moved']['target'] == 'incus-1', got
    assert [m[2] for m in _moves(fake)] == ['incus-1']


@pytest.mark.parametrize('how', ['maintenance', 'updating'])
def test_no_move_from_a_member_in_maintenance_of_pegaprox_or_being_updated(env, how):
    """Incus has incus-2 Online with its guests running: PegaProx' own maintenance (no
    evacuation) or an update of it."""
    from pegaprox.models.tasks import MaintenanceTask, UpdateTask
    fake, mgr, clock, _ids = env
    if how == 'maintenance':
        mgr.nodes_in_maintenance['incus-2'] = MaintenanceTask('incus-2')
    else:
        mgr.nodes_updating['incus-2'] = UpdateTask('incus-2', reboot=False)
    assert mgr.run_balance_check()['reason'] == 'balanced'
    assert writes(fake) == []


def test_an_excluded_vm_and_an_excluded_member_are_left_alone(env):
    fake, mgr, _clock, ids = env
    assert mgr.set_vm_balancing_excluded(ids['vm1'], True, 'pinned by hand', 'root')
    assert mgr.is_vm_balancing_excluded(ids['vm1'])['excluded'] is True
    mgr.config.excluded_nodes = ['incus-3']
    got = mgr.run_balance_check()
    assert (got['moved']['vmid'], got['moved']['target']) == (ids['vm2'], 'incus-1'), got
    assert mgr.set_vm_balancing_excluded(ids['vm1'], False)
    assert mgr.get_balancing_excluded_vms() == []


def test_the_excluded_vms_not_read_are_no_none(env, monkeypatch):
    fake, mgr, _clock, _ids = env

    real = get_db()

    class _Db:
        """The table of the exclusions locked, the rest of the database as it is."""
        def query(self, sql, *a):
            if 'balancing_excluded_vms' in sql:
                raise RuntimeError('database is locked')
            return real.query(sql, *a)

        def __getattr__(self, name):
            return getattr(real, name)
    monkeypatch.setattr('pegaprox.core.db.get_db', lambda: _Db())
    got = mgr.get_balancing_excluded_vms()
    assert isinstance(got, UnreadList) and got.unavailable
    assert mgr.run_balance_check()['reason'] == 'INCUS_UNREAD'
    assert writes(fake) == []


def test_a_disk_on_a_local_pool_goes_along_and_is_said(env):
    """Incus copies it while the VM runs (the lab has local pools only); the proposal and the
    log name what is copied, a VM on a remote pool copies nothing."""
    fake, mgr, _clock, ids = env
    mgr.config.dry_run = True
    got = mgr.run_balance_check()
    assert got['proposal']['vmid'] == ids['vm1'] and got['proposal']['copies'] == ['root'], got
    fake.add_pool('ceph', driver='ceph')
    fake.instance('vm2')['devices']['root'] = {'type': 'disk', 'path': '/', 'pool': 'ceph'}
    assert mgr.refresh_cache(force=True)
    got = mgr.run_balance_check()
    assert got['proposal']['vmid'] == ids['vm2'] and got['proposal']['copies'] == [], got


def test_a_move_that_only_turns_the_imbalance_round_is_not_made(env):
    """incus-2 some 110 (vm1 5 cores, vm2 1.6 that stays: not stateful), incus-3 some 28. vm1
    moved would bring them closer (some 47 and 91) and make incus-3 the busy one by more than
    the threshold, and the next check would move it back."""
    fake, mgr, clock, ids = env
    fake.instance('vm1')['_load']['cpu'] = 5.0
    fake.instance('vm1')['config']['limits.cpu'] = '8'
    fake.instance('vm2')['_load']['cpu'] = 1.6
    fake.instance('vm2')['config']['migration.stateful'] = 'false'
    read_twice(mgr, clock)
    got = mgr.run_balance_check()
    assert got['reason'] == 'no_candidate', got
    assert [s['vmid'] for s in got['skipped']] == [ids['vm2']], got
    assert writes(fake) == []


def test_a_vm_whose_move_changes_nothing_is_not_moved(env):
    """An idle VM is the smallest of incus-2: moved, it would leave both members as they are."""
    fake, mgr, clock, ids = env
    idle = stateful_vm(fake, 'idle1', cpu=0.0, memory='256MiB')
    idle['_load']['memory'] = 0
    read_twice(mgr, clock)
    idle_vmid = next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == 'idle1')
    mgr.config.dry_run = True
    got = mgr.run_balance_check()
    assert got['proposal']['vmid'] == ids['vm1'], got
    assert idle_vmid not in [s['vmid'] for s in got['skipped']]


def test_the_load_not_read_moves_nothing(env, monkeypatch):
    fake, mgr, _clock, _ids = env
    status = {n: dict(d) for n, d in mgr.get_node_status().items()}
    status['incus-1']['load_unread'] = True
    monkeypatch.setattr(mgr, 'get_node_status', lambda: status)
    assert mgr.run_balance_check()['reason'] == 'INCUS_LOAD_UNREAD'
    assert mgr.check_balance_needed(status) == (False, None, None)
    assert writes(fake) == []


# -- check_balance_needed ------------------------------------------------------------------------

def _node(score, **more):
    return dict({'status': 'online', 'offline': False, 'maintenance_mode': False, 'incus_status': 'Online',
                 'score': score, 'load_unread': False}, **more)


def test_check_balance_needed_is_the_tuple_of_the_pve_balancer(env):
    _fake, mgr, _clock, _ids = env
    mgr.config.migration_threshold, mgr.config.migration_tolerance = 20, 10
    assert mgr.check_balance_needed({}) == (False, None, None)
    assert mgr.check_balance_needed(UnreadList('not read')) == (False, None, None)
    assert mgr.check_balance_needed({'a': _node(90)}) == (False, None, None)
    assert mgr.check_balance_needed({'a': _node(40), 'b': _node(10)}) == (False, None, None)
    assert mgr.check_balance_needed({'a': _node(41), 'b': _node(10), 'c': _node(20)}) == (True, 'a', 'b')
    assert mgr.check_balance_needed({'a': _node(90), 'b': _node(10, maintenance_mode=True), 'c': _node(50)}) == \
        (True, 'a', 'c')
    assert mgr.check_balance_needed({'a': _node(90), 'b': _node(10, incus_status='Evacuated')}) == \
        (False, None, None)
    mgr.config.excluded_nodes = ['b']
    assert mgr.check_balance_needed({'a': _node(90), 'b': _node(10), 'c': _node(70)}) == (False, None, None)


# -- the round of the loop -------------------------------------------------------------------------

def _tick(mgr):
    """A round of the loop, and the check it started (a greenlet of its own) to its end."""
    mgr._balance_tick()
    run = mgr.__dict__.get('_bal_run')
    if run is not None:
        run.join(20)


def test_the_tick_checks_once_an_interval_while_balancing_is_on(env, monkeypatch):
    _fake, mgr, clock, _ids = env
    ran = []
    monkeypatch.setattr(mgr, 'run_balance_check', lambda force=False: ran.append(force))
    mgr.config.check_interval = 300
    _tick(mgr)
    assert ran == [], 'the first check comes an interval after the start'
    clock.advance(299)
    _tick(mgr)
    assert ran == []
    clock.advance(2)
    _tick(mgr)
    _tick(mgr)
    assert ran == [False]
    clock.advance(301)
    mgr.config.auto_migrate = False
    _tick(mgr)
    mgr.config.auto_migrate, mgr.config.enabled = True, False
    _tick(mgr)
    assert ran == [False]
    mgr.config.enabled = True
    _tick(mgr)                 # switched on again: an interval from now
    clock.advance(301)
    _tick(mgr)
    assert ran == [False, False]
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    clock.advance(301)
    _tick(mgr)
    assert ran == [False, False]


def test_the_tick_settles_a_move_and_holds_the_next_check_while_it_runs(env, monkeypatch):
    fake, mgr, clock, _ids = env
    mgr.config.check_interval = 60
    fake.plan_operation(hold=True)
    assert mgr.run_balance_check()['reason'] == 'moved'
    ran = []
    real = mgr.run_balance_check
    monkeypatch.setattr(mgr, 'run_balance_check', lambda force=False: ran.append(force) or real(force))
    _tick(mgr)
    clock.advance(61)
    _tick(mgr)
    assert ran == []
    [op] = [o for o in fake.operations.values() if o.description == 'Migrating instance']
    fake.finish_operation(op.id)
    assert wait_for(lambda: mgr._ops[op.id]['status'] == 'OK')
    _tick(mgr)
    assert [r['status'] for r in _history()] == ['success'] and ran == [False]


@pytest.mark.parametrize('outcome', ['success', 'failure'])
def test_a_move_past_the_wait_limit_frees_the_balancer_and_its_end_is_still_written(env, outcome):
    """A live move that runs longer than MOVE_WAIT_MAX holds the next check no longer; once its
    task ends, how it ended still reaches the history and the last migrations."""
    fake, mgr, clock, ids = env
    fake.plan_operation(hold=True)
    assert mgr.run_balance_check()['reason'] == 'moved'
    [op] = [o for o in fake.operations.values() if o.description == 'Migrating instance']
    assert mgr._bal_settle() is True
    clock.advance(ib.MOVE_WAIT_MAX + 1)
    assert mgr._bal_settle() is False, 'the balancer still waits past the limit'
    # the next check moves the next VM, while the first move still runs
    read_twice(mgr, clock)
    resumed = mgr.run_balance_check(force=True)
    assert resumed['reason'] == 'moved' and resumed['moved']['vmid'] == ids['vm2'], resumed
    assert [r for r in _history() if r['vmid'] == ids['vm1']] == [] and \
        not [e for e in mgr.last_migration_log if e['vmid'] == ids['vm1']]
    fake.finish_operation(op.id, outcome=outcome, err='the fake was told to fail' if outcome == 'failure' else '')
    assert wait_for(lambda: mgr._ops[op.id]['status'] != 'running')
    assert (mgr._ops[op.id]['status'] == 'OK') == (outcome == 'success'), mgr._ops[op.id]
    mgr._bal_settle()
    [row] = [r for r in _history() if r['vmid'] == ids['vm1']]
    assert row['status'] == ('success' if outcome == 'success' else 'failed'), row
    [line] = [e for e in mgr.last_migration_log if e['vmid'] == ids['vm1']]
    assert line['success'] is (outcome == 'success') and line['to_node'] == 'incus-3', line
    # written once, and the second move has its row as well
    assert _settled(mgr)
    assert len([r for r in _history() if r['vmid'] == ids['vm1']]) == 1
    assert [r['status'] for r in _history() if r['vmid'] == ids['vm2']] == ['success']
    assert not mgr.__dict__.get('_bal_late')


def test_the_round_of_the_loop_does_not_wait_for_the_check(env, monkeypatch):
    """A check reads guests of the busiest member, each a GET and a migration_check, for up
    to CHECK_DEADLINE: it runs in a greenlet of its own, so the refresh of the loop goes on
    meanwhile, and a round while it runs starts no second one."""
    import gevent
    import gevent.event
    _fake, mgr, clock, _ids = env
    go, ran = gevent.event.Event(), []

    def slow(force=False):
        ran.append(force)
        go.wait(20)
    monkeypatch.setattr(mgr, 'run_balance_check', slow)
    mgr.config.check_interval = 60
    mgr._balance_tick()
    clock.advance(61)
    tick = gevent.spawn(mgr._balance_tick)
    try:
        tick.join(2)
        assert tick.dead, 'the round of the loop waits for the check'
        assert wait_for(lambda: ran == [False])
        clock.advance(61)
        mgr._balance_tick()
        gevent.sleep(0.2)
        assert ran == [False], 'a second check while the first still runs'
    finally:
        go.set()
        tick.join(20)
    assert wait_for(lambda: not mgr._bal_checking())
    _tick(mgr)
    assert ran == [False, False]


# -- the source: a confirmed step before the move, the standby gate on top -----------------------------

def test_the_move_goes_out_after_a_confirmed_step():
    from test_ha_exits import test_each_step_of_5_2_asks_for_the_lease_first as asks_first
    asks_first('pegaprox/core/incus_balancer.py', 'IncusBalancerMixin._bal_move', ['migrate_vm_manual'])


def test_a_check_asks_whether_this_instance_may_act_before_anything_else():
    from test_ha_loop_gates import _find, _parse, test_the_work_sits_behind_the_gate as behind_the_gate
    from test_ha_loop_gates import _exits_on_standby
    behind_the_gate('pegaprox/core/incus_balancer.py', 'IncusBalancerMixin.run_balance_check',
                    ['_bal_check', 'worker_takes_writes_for'], [])
    behind_the_gate('pegaprox/core/incus_balancer.py', 'IncusBalancerMixin._balance_tick',
                    ['_bal_settle', 'spawn'], [])
    behind_the_gate('pegaprox/core/incus_balancer.py', 'IncusBalancerMixin._bal_round', ['run_balance_check'], [])
    for name in ('run_balance_check', '_balance_tick', '_bal_round'):
        func = _find(_parse('pegaprox/core/incus_balancer.py'), f'IncusBalancerMixin.{name}')
        body = func.body[1:] if isinstance(func.body[0], ast.Expr) and isinstance(func.body[0].value, ast.Constant) \
            else func.body
        assert _exits_on_standby(body[0]) and isinstance(body[0].body[-1], ast.Return), name


def test_the_balancer_moves_as_an_admin_automation_named_balancer():
    src = open(ib.__file__, encoding='utf-8').read()
    assert "pol.Caller(pol.ADMIN, BALANCER_USER, self.id)" in src and ib.BALANCER_USER == 'balancer'
    assert "options={'restart': False}" in src and 'online=True' in src


def test_the_server_config_is_read_once_in_its_ttl(env):
    fake, mgr, clock, _ids = env
    mgr._ha_forget()
    fake.clear_calls()
    assert mgr.balance_refusal() is None and mgr.balance_refusal() is None
    assert [c.path for c in fake.calls] == ['/1.0']
    clock.advance(31)
    assert mgr.balance_refusal() is None
    assert [c.path for c in fake.calls] == ['/1.0', '/1.0']
    fake.fail('/1.0', exact=True, status=500, method='GET')
    clock.advance(31)
    assert mgr.balance_refusal()['code'] == 'INCUS_UNREAD'


def test_no_call_per_guest_before_the_candidates(env):
    """10k guests: the rows of the cache are filtered in memory, at most CANDIDATES_MAX guests
    are read of Incus in a check."""
    fake, mgr, clock, _ids = env
    for i in range(12):
        stateful_vm(fake, f'small{i}', cpu=0.01, memory='256MiB', **{'migration.stateful': 'false'})
    read_twice(mgr, clock)
    mgr._ha_forget()
    fake.clear_calls()
    got = mgr.run_balance_check()
    reads = {c.path for c in fake.calls if c.method == 'GET' and c.path.startswith('/1.0/instances/')
             and c.path.count('/') == 3}
    assert len(reads) <= ib.CANDIDATES_MAX, sorted(reads)
    assert got['reason'] in ('moved', 'no_candidate'), got


def test_a_check_reads_candidates_for_a_bounded_time(env, monkeypatch):
    """It runs in the loop of the manager: a slow Incus holds the refresh no longer than this."""
    fake, mgr, _clock, _ids = env
    monkeypatch.setattr(ib, 'CHECK_DEADLINE', -1.0)
    fake.clear_calls()
    got = mgr.run_balance_check()
    assert got['reason'] == 'no_candidate' and got['skipped'] == [], got
    assert not [c for c in fake.calls if c.path.startswith('/1.0/instances/')]


def test_an_incus_error_of_the_config_read_is_said(env, monkeypatch):
    _fake, mgr, _clock, _ids = env

    def broken(fresh=False):
        raise IncusError('boom', status=500)
    monkeypatch.setattr(mgr, '_ha_server', broken)
    assert mgr.balance_refusal()['code'] == 'INCUS_UNREAD'
