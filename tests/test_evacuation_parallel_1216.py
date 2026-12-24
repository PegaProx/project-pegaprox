"""Guests of a node can move off it several at a time (#1216).

The number is given to the route that puts a node into maintenance and to the route that
starts a rolling update, as `evacuation_parallel`: a whole number from 1 to the bound of the
bulk migration. 1 is how guests always moved, one after another, and what everything is that
asks for nothing. With more, as many greenlets take guests off the list one at a time and move
them; the first half of a move, the choice of the target, holds a lock, so it is done one guest
at a time whatever the number.

MK Dec 2026
"""
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import gevent
import pytest
from gevent.event import Event

import pegaprox.core.manager as mm
from pegaprox.core import ha
from pegaprox.core.manager import PegaProxManager
from pegaprox.models.tasks import MaintenanceTask
from test_rolling_options_everywhere_763_954 import _maint_fake, fast_schedule  # noqa: F401
from test_rolling_templates_affinity_763_954 import GUESTS, _cluster_manager, _finish, _start, fast  # noqa: F401

NODE = 'n1'
NODES = {n: {'status': 'online', 'score': 1} for n in ('n1', 'n2', 'n3')}
MEM = (8, 1, 5, 2, 13, 3)
BY_MEMORY = [101, 103, 105, 102, 100, 104]      # the six guests, the smallest first


def guests(n=6, **extra):
    return [dict({'vmid': 100 + i, 'node': NODE, 'status': 'running', 'type': 'qemu',
                  'name': f'web{i}', 'mem': MEM[i % len(MEM)]}, **extra) for i in range(n)]


class _Moves:
    """migrate_vm as a double that takes a moment: while a guest is on its way the other
    greenlets get their turn, and it counts how many are on their way at once. A move takes
    `moment` seconds; the guests in `hold` wait for go() before they are done; `on_move` runs
    where a guest begins to move."""

    def __init__(self, fail=(), hold=(), on_move=None, moment=0.01):
        self.now = self.most = 0
        self.started = []
        self.fail = set(fail)
        self.gate = Event()
        self.hold = set(hold)
        self.on_move = on_move
        self.moment = moment

    def go(self):
        self.gate.set()

    def __call__(self, vm, target_node, **kw):
        self.now += 1
        self.most = max(self.most, self.now)
        self.started.append(vm['vmid'])
        try:
            if self.on_move is not None:
                self.on_move(vm)
            if vm['vmid'] in self.hold:
                self.gate.wait(5)
            else:
                gevent.sleep(self.moment)
            return vm['vmid'] not in self.fail
        finally:
            self.now -= 1


@pytest.fixture
def m():
    """A Proxmox manager with nothing but what an evacuation reads, every answer a double."""
    mgr = PegaProxManager.__new__(PegaProxManager)
    mgr.logger = MagicMock()
    mgr.config = MagicMock(proxlb_pins_strict=False, excluded_nodes=[])
    mgr.maintenance_lock = threading.Lock()
    mgr.nodes_in_maintenance = {}
    mgr._rolling_update = None
    mgr._evacuation_placement = lambda *a: ({}, {})
    mgr._evacuation_allowed_nodes = lambda vm, p: None
    mgr._derive_proxlb_tag_rules = lambda vms=None: {'pins': {}, 'rules': [], 'ignored': set(), 'unresolved': []}
    mgr._count_vms_on_node = lambda node: 0
    return mgr


def _task(at_once=1, registered=False):
    task = MaintenanceTask(NODE)
    task.evacuation_parallel = at_once
    if registered:
        # as enter_maintenance_mode leaves it: an exit or a cancel takes it off the node
        task._registered = True
    return task


_RUNNING = {}


def _evacuate(mgr, guests_, at_once=1, task=None, until=None):
    """One evacuation of the guests by memory, in the manager, and its task. With `until` the
    evacuation runs in a greenlet of its own until until() came out true, and _joined() waits
    for its end."""
    task = task if task is not None else _task(at_once, registered=True)
    mgr.nodes_in_maintenance[NODE] = task
    mgr.get_vm_resources = lambda *a, **k: [dict(g) for g in guests_]
    mgr.get_node_status = lambda: dict(NODES)
    if until is None:
        mgr._evacuate_node(NODE, task)
    else:
        _RUNNING['evacuation'] = gevent.spawn(mgr._evacuate_node, NODE, task)
        until()
    return task


def _joined():
    """Waits for the evacuation that runs in a greenlet of its own; what it raised comes out."""
    return _RUNNING.pop('evacuation').get()


def _until(what, seconds=3):
    deadline = time.time() + seconds
    while time.time() < deadline and not what():
        gevent.sleep(0.002)
    return what()


# -- how many guests move at once ----------------------------------------------------------------

def test_by_default_the_guests_move_one_after_another(m):
    moves = _Moves()
    m.migrate_vm = moves
    task = _evacuate(m, guests())
    assert moves.most == 1, f'{moves.most} guests were on their way at once'
    assert moves.started == BY_MEMORY, 'not in the order of memory, the smallest first'
    assert task.migrated_vms == 6 and task.failed_vms == [] and task.pending_vms == []
    assert task.status == 'completed', task.status


@pytest.mark.parametrize('at_once', [2, 3, 5])
def test_as_many_as_asked_move_at_once_and_no_more(m, at_once):
    moves = _Moves()
    m.migrate_vm = moves
    task = _evacuate(m, guests(8), at_once)
    assert moves.most == at_once, f'{moves.most} guests were on their way at once, {at_once} asked for'
    assert task.migrated_vms == 8 and task.failed_vms == [] and task.pending_vms == []
    assert task.status == 'completed', task.status


def test_the_guests_are_taken_in_the_order_of_memory_however_many_move_at_once(m):
    moves = _Moves()
    m.migrate_vm = moves
    _evacuate(m, guests(), 3)
    # the first three off the list are the three smallest; which of them begins first is the hub's
    assert sorted(moves.started[:3]) == BY_MEMORY[:3], moves.started
    assert sorted(moves.started) == sorted(BY_MEMORY)
    assert moves.most == 3


def test_a_number_outside_the_bounds_is_held_to_them(m):
    at_once = getattr(m, '_evacuation_at_once', None)
    assert at_once is not None, 'the manager does not hold a number to its bounds'
    assert [at_once(asked) for asked in (0, -3, 99, 5, 6, True, False, None, 'three', '', 2.7, '4')] \
        == [1, 1, 5, 5, 5, 1, 1, 1, 1, 1, 2, 4]


def test_a_task_that_says_nothing_moves_the_guests_one_after_another(m):
    moves = _Moves()
    m.migrate_vm = moves
    task = MaintenanceTask(NODE)
    assert getattr(task, 'evacuation_parallel', 'nothing') == 1
    _evacuate(m, guests(), task=task)
    assert moves.most == 1 and task.migrated_vms == 6


# -- what a move comes to, with several on their way ---------------------------------------------

def test_a_guest_that_would_not_move_is_listed_and_the_others_move_on(m):
    moves = _Moves(fail={102})
    m.migrate_vm = moves
    task = _evacuate(m, guests(), 3)
    assert [(f['vmid'], f['name'], f['error']) for f in task.failed_vms] == [(102, 'web2', 'Migration failed')]
    assert task.migrated_vms == 5 and task.pending_vms == []
    assert len(moves.started) == 6


def test_a_guest_that_proxmox_ha_moves_itself_counts_as_moved(m):
    moves = _Moves(fail={101})
    m.migrate_vm = moves

    def resources(*a, **kw):
        # once its move was tried, Proxmox HA has taken web1 to n2
        return [dict(g, node='n2') if g['vmid'] == 101 and 101 in moves.started else dict(g)
                for g in guests(hastate='started')]

    task = _task(3)
    task.native_ha = True
    m.nodes_in_maintenance[NODE] = task
    m.get_vm_resources = resources
    m.get_node_status = lambda: dict(NODES)
    m._evacuate_node(NODE, task)
    assert task.failed_vms == [] and task.left_to_ha == [], task.failed_vms
    assert task.migrated_vms == 6 and task.status == 'completed', (task.migrated_vms, task.status)


def test_the_target_of_a_guest_is_chosen_one_guest_at_a_time(m):
    """Three guests are on their way at once, and the reads that pick a target never overlap."""
    moves = _Moves(moment=0.03)
    m.migrate_vm = moves
    picking = {'now': 0, 'most': 0}

    def best(**kw):
        picking['now'] += 1
        picking['most'] = max(picking['most'], picking['now'])
        gevent.sleep(0.005)
        picking['now'] -= 1
        return 'n2'

    m.get_best_target_node = best
    task = _evacuate(m, guests(), 3)
    assert moves.most == 3, 'the guests did not move at once in this run'
    assert picking['most'] == 1, f'the targets of {picking["most"]} guests were picked at once'
    assert task.migrated_vms == 6


def test_the_guest_list_is_looked_through_for_one_guest_at_a_time(m):
    """The look whether a guest is still on the node sits under the same lock."""
    moves = _Moves(moment=0.03)
    m.migrate_vm = moves
    reading = {'now': 0, 'most': 0}

    def resources(*a, **kw):
        reading['now'] += 1
        reading['most'] = max(reading['most'], reading['now'])
        gevent.sleep(0.005)
        reading['now'] -= 1
        return guests()

    m.get_vm_resources = resources
    task = _task(3)
    m.nodes_in_maintenance[NODE] = task
    m.get_node_status = lambda: dict(NODES)
    m._evacuate_node(NODE, task)
    assert moves.most == 3, 'the guests did not move at once in this run'
    assert reading['most'] == 1, f'the guest list was read for {reading["most"]} guests at once'
    assert task.migrated_vms == 6


def test_a_cancel_while_guests_are_on_their_way_starts_no_further_move(m):
    moves = _Moves(hold=BY_MEMORY[:3])
    m.migrate_vm = moves
    task = _evacuate(m, guests(), 3, until=lambda: _until(lambda: moves.most == 3))
    assert moves.most == 3, f'only {moves.most} guest was on their way: the first three were held'
    # the node leaves maintenance while the three are on their way
    m.nodes_in_maintenance.pop(NODE)
    moves.go()
    _joined()
    assert sorted(moves.started) == BY_MEMORY[:3], moves.started
    assert task.status == 'cancelled', task.status
    assert task.pending_vms == [] and task.current_vm is None
    assert task.migrated_vms == 3 and task.failed_vms == []


@pytest.mark.parametrize('at_once', [1, 3])
def test_a_cancel_while_guests_are_on_their_way_looks_at_no_further_guest(m, at_once):
    """The loop always looked, at the top of every turn, whether the evacuation was called
    off. The node leaves maintenance while guests are on their way: no further guest is
    looked for or given a target, whether the guests move one after another or several at
    a time."""
    moves = _Moves(hold=BY_MEMORY[:at_once])
    m.migrate_vm = moves
    looked, picked = [], []
    task = _evacuate(m, guests(), at_once, until=lambda: _until(lambda: moves.most == at_once))
    assert moves.most == at_once, f'only {moves.most} guest was on their way: the first were held'

    def resources(*a, **kw):
        looked.append(1)
        return guests()

    def best(**kw):
        picked.append(kw['vmid'])
        return 'n2'

    m.get_vm_resources, m.get_best_target_node = resources, best
    m.nodes_in_maintenance.pop(NODE)
    moves.go()
    _joined()
    assert sorted(moves.started) == BY_MEMORY[:at_once], moves.started
    assert looked == [] and picked == [], \
        f'after the cancel {len(looked)} look(s) at the guest list and {len(picked)} target(s) were made'
    assert task.status == 'cancelled', task.status
    assert task.migrated_vms == at_once and task.failed_vms == []


def test_an_exception_in_one_move_fails_the_evacuation_and_the_moves_under_way_end_as_theirs(m):
    def on_move(vm):
        if vm['vmid'] == 101:
            # once the other two are on their way too
            _until(lambda: len(moves.started) == 3)
            raise RuntimeError('the cluster closed the connection')

    moves = _Moves(on_move=on_move)
    m.migrate_vm = moves
    task = _task(3)
    m.nodes_in_maintenance[NODE] = task
    m.get_vm_resources = lambda *a, **k: guests()
    m.get_node_status = lambda: dict(NODES)
    m._evacuate_node(NODE, task)
    # the evacuation fails with it, as it does when the guests move one after another; the two
    # other moves that were under way ended as theirs, and no next guest was started
    assert (task.status, task.error) == ('failed', 'the cluster closed the connection')
    assert sorted(moves.started) == BY_MEMORY[:3], moves.started
    assert task.migrated_vms == 2 and task.failed_vms == []


def test_a_move_that_raises_says_its_error_once_and_prints_no_traceback(m, capsys):
    """As when the guests move one after another: the evacuation fails with the error of the
    move, and that is all. A greenlet left to end with the exception has gevent print its
    traceback before the evacuation has said what came of it."""
    def on_move(vm):
        if vm['vmid'] == 101:
            raise RuntimeError('the cluster closed the connection')

    moves = _Moves(on_move=on_move)
    m.migrate_vm = moves
    task = _evacuate(m, guests(), 3)
    assert (task.status, task.error) == ('failed', 'the cluster closed the connection')
    err = capsys.readouterr().err
    assert 'Traceback' not in err and 'failed with' not in err, err


def test_without_gevent_the_guests_move_one_after_another_and_the_log_says_so(m, monkeypatch):
    monkeypatch.setattr(mm, 'GEVENT_AVAILABLE', False)
    moves = _Moves()
    m.migrate_vm = moves
    task = _evacuate(m, guests(), 3)
    assert moves.most == 1 and task.migrated_vms == 6 and task.status == 'completed', task.status
    said = [str(call) for call in m.logger.warning.call_args_list]
    assert any('no gevent' in line and 'one after another' in line for line in said), said


def test_a_process_without_the_patches_of_gevent_moves_the_guests_one_after_another(m, monkeypatch):
    """gevent installed, the process not patched (PEGAPROX_NO_GEVENT=1): a migration waits in
    the native thread and holds up the other greenlets, and the lock of the target choice does
    not tell two greenlets of one thread apart. The guests move one after another, and the
    log says so."""
    monkeypatch.setattr(mm, 'GEVENT_PATCHED', False)
    moves = _Moves()
    m.migrate_vm = moves
    task = _evacuate(m, guests(), 3)
    assert moves.most == 1 and task.migrated_vms == 6 and task.status == 'completed', task.status
    said = [str(call) for call in m.logger.warning.call_args_list]
    assert any('no gevent' in line and 'one after another' in line for line in said), said


def test_a_guest_that_waits_for_the_target_of_another_reads_nothing_once_called_off(m):
    """Two guests at once: the target of the first is being picked, and the second waits for
    the lock of that choice. The node leaves maintenance meanwhile: the second reads and
    counts nothing more, and neither guest moves."""
    moves = _Moves()
    m.migrate_vm = moves
    gate, picking, looked = Event(), [], []

    def best(**kw):
        if 'vmid' in kw:
            picking.append(kw['vmid'])
            gate.wait(5)
        return 'n2'

    def resources(*a, **kw):
        looked.append(1)
        return guests()

    m.get_best_target_node, m.get_vm_resources = best, resources
    m.get_node_status = lambda: dict(NODES)
    task = _task(2, registered=True)
    m.nodes_in_maintenance[NODE] = task
    run = gevent.spawn(m._evacuate_node, NODE, task)
    _until(lambda: picking == [BY_MEMORY[0]])
    gevent.sleep(0.05)       # the second guest waits for the lock now
    seen = len(looked)
    m.nodes_in_maintenance.pop(NODE)
    gate.set()
    run.get(timeout=5)
    assert len(looked) == seen, 'a guest that waited for the lock read the guest list after the cancel'
    assert picking == [BY_MEMORY[0]], f'targets were picked after the cancel: {picking}'
    assert moves.started == [] and task.status == 'cancelled', (moves.started, task.status)
    assert task.migrated_vms == 0 and task.failed_vms == []


def test_a_second_move_that_raises_is_said_in_the_log(m):
    """Two moves raise: the evacuation fails with the first error, as with one guest at a
    time, and the second is said in the log instead of being lost."""
    def on_move(vm):
        if vm['vmid'] in (101, 103):
            _until(lambda: len(moves.started) == 2)
            raise RuntimeError(f'the cluster closed the connection of {vm["vmid"]}')

    moves = _Moves(on_move=on_move)
    m.migrate_vm = moves
    task = _evacuate(m, guests(), 2)
    assert task.status == 'failed' and task.error in (
        'the cluster closed the connection of 101', 'the cluster closed the connection of 103'), task.error
    other = '103' if task.error.endswith('101') else '101'
    said = [str(call) for call in m.logger.error.call_args_list]
    assert any('failed too' in line and f'connection of {other}' in line for line in said), said


def test_every_move_of_a_worker_is_carried_like_the_tasks_of_a_fan_out(m, monkeypatch):
    """In an automatic group each move sends what the evacuation may send: the workers
    run through ha.carry, as the tasks of a fan-out do. The server monkey-patches threading,
    so a greenlet of its own has none of the guard state of the evacuation; here, without
    the patch, that cannot be seen, and what wraps a move is looked at instead."""
    real = ha.carry
    through = []

    def carry(fn):
        wrapped = real(fn)

        def marked(vm):
            through.append(vm['vmid'])
            return wrapped(vm)
        return marked

    monkeypatch.setattr(ha, 'carry', carry)
    moves = _Moves()
    m.migrate_vm = moves
    task = _evacuate(m, guests(), 3)
    assert sorted(through) == sorted(BY_MEMORY), through
    assert task.migrated_vms == 6


# -- the number travels from the route to the task -----------------------------------------------

def _entering(m, monkeypatch, **kw):
    m._set_ceph_maintenance_flags = lambda node: None
    m._try_native_ha_maintenance = lambda node, task: False
    started = []
    monkeypatch.setattr(m, '_evacuate_node', lambda node, task: started.append(task), raising=False)
    monkeypatch.setattr(mm, 'get_db', lambda: SimpleNamespace(save_node_maintenance=lambda *a, **k: None))
    task = PegaProxManager.enter_maintenance_mode(m, NODE, **kw)
    deadline = time.time() + 5
    while not started and time.time() < deadline:
        time.sleep(0.01)
    return task


@pytest.mark.parametrize('asked, kept', [(3, 3), (1, 1), (99, 5), ('3', 3), (True, 1), (None, 1)])
def test_the_number_asked_for_is_kept_on_the_task_within_its_bounds(m, monkeypatch, asked, kept):
    import inspect
    assert 'evacuation_parallel' in inspect.signature(PegaProxManager.enter_maintenance_mode).parameters, \
        'the manager takes no such number'
    assert _entering(m, monkeypatch, evacuation_parallel=asked).evacuation_parallel == kept


def test_a_maintenance_asked_for_as_usually_keeps_one(m, monkeypatch):
    assert getattr(_entering(m, monkeypatch), 'evacuation_parallel', 'nothing') == 1


# -- the routes ------------------------------------------------------------------------------------

MAINT = '/api/clusters/cluster_1/nodes/pve5/maintenance'
ROLLING = '/api/clusters/cluster_1/updates/rolling'
REFUSED = 'evacuation_parallel must be a whole number from 1 to 5'
SAID = 'guests of a node move at once'


def _audit(seed, action):
    return [row[0] for row in seed.db.conn.execute(
        "SELECT details FROM audit_log WHERE action=?", (action,)).fetchall()]


def _maint_fake_with_the_number(api):
    """The maintenance fake whose task moves its guests with the number handed over, as
    enter_maintenance_mode does for a node that was not in maintenance."""
    fake = _maint_fake(api)

    def enter(node, **kw):
        task = MaintenanceTask(node)
        task.evacuation_parallel = kw.get('evacuation_parallel', 1)
        return task
    fake.enter_maintenance_mode.side_effect = enter
    return fake


def test_the_maintenance_route_carries_the_number_and_audits_it(api, seed):
    fake = _maint_fake_with_the_number(api)
    c = api.as_user(seed.user('root', role='admin'))
    r = c.put(MAINT, json={'enable': True, 'evacuation_parallel': 3})
    assert r.status_code == 200, r.data
    kw = fake.enter_maintenance_mode.call_args.kwargs
    assert 'evacuation_parallel' in kw, 'the route hands no number to the manager'
    assert kw['evacuation_parallel'] == 3
    assert _audit(seed, 'node.maintenance_entered') == [f'Node pve5 entered maintenance mode: 3 {SAID} [Testi]']
    # with the other options, on the same line
    r = c.put(MAINT, json={'enable': True, 'evacuation_parallel': 4, 'migrate_templates': True})
    assert r.status_code == 200, r.data
    assert fake.enter_maintenance_mode.call_args.kwargs.get('evacuation_parallel') == 4
    assert _audit(seed, 'node.maintenance_entered')[-1] == (
        f'Node pve5 entered maintenance mode: templates move with the evacuation; 4 {SAID} [Testi]')


def test_a_node_in_maintenance_already_is_not_audited_with_the_number_asked_for_now(api, seed):
    """The node is in maintenance with a task that moves the guests one after another: the
    manager hands back that task as it is, and the audit says what it does, not what was
    asked for now."""
    fake = _maint_fake(api)       # its task moves one guest at a time
    c = api.as_user(seed.user('root', role='admin'))
    r = c.put(MAINT, json={'enable': True, 'evacuation_parallel': 3})
    assert r.status_code == 200, r.data
    assert fake.enter_maintenance_mode.call_args.kwargs.get('evacuation_parallel') == 3
    assert _audit(seed, 'node.maintenance_entered') == ['Node pve5 entered maintenance mode [Testi]'], \
        'the audit says that 3 guests move at once while the task moves one'


def test_the_maintenance_route_passes_no_number_unless_more_than_one_was_asked_for(api, seed):
    fake = _maint_fake(api)
    c = api.as_user(seed.user('root', role='admin'))
    for body in ({'enable': True}, {'enable': True, 'evacuation_parallel': 1}, {'enable': True, 'evacuation_parallel': None},
                 {'enable': True, 'skip_evacuation': True, 'evacuation_parallel': 3}):
        fake.exit_maintenance_mode.return_value = True
        r = c.put(MAINT, json=body)
        assert r.status_code == 200, (body, r.data)
        kw = fake.enter_maintenance_mode.call_args.kwargs
        assert 'evacuation_parallel' not in kw, body
        assert kw['skip_evacuation'] is body.get('skip_evacuation', False)
        c.delete(MAINT)
    assert SAID not in ' '.join(_audit(seed, 'node.maintenance_entered'))


@pytest.mark.parametrize('asked', [0, -1, 6, 99, True, False, 2.5, '3', 'three', [3], {'n': 3}])
def test_a_number_that_is_no_whole_number_in_the_bounds_is_refused_by_the_maintenance_route(api, seed, asked):
    fake = _maint_fake(api)
    c = api.as_user(seed.user('root', role='admin'))
    r = c.put(MAINT, json={'enable': True, 'evacuation_parallel': asked})
    assert r.status_code == 400, (asked, r.data)
    assert r.get_json() == {'error': REFUSED}, (asked, r.data)
    assert fake.enter_maintenance_mode.call_count == 0


def test_an_xcpng_maintenance_gets_no_number(api, seed):
    fake = _maint_fake(api, cluster_type='xcpng')
    c = api.as_user(seed.user('root', role='admin'))
    r = c.put('/api/clusters/cluster_1/nodes/h1/maintenance', json={'enable': True, 'evacuation_parallel': 3})
    assert r.status_code == 200, r.data
    assert 'evacuation_parallel' not in fake.enter_maintenance_mode.call_args.kwargs


def test_a_rolling_update_hands_the_number_to_every_evacuation_and_audits_it(api, seed, fast):
    fake, order = _cluster_manager(api, GUESTS)
    _start(api, seed, {'evacuation_parallel': 3})
    state = _finish(fake)
    assert state['status'] == 'completed', state['logs']
    enters = [o[2] for o in order if o[0] == 'enter']
    assert len(enters) == 2 and all(kw.get('evacuation_parallel') == 3 for kw in enters), enters
    assert state.get('evacuation_parallel') == 3
    rows = seed.db.conn.execute(
        "SELECT user, details FROM audit_log WHERE action='node.rolling_update_started'").fetchall()
    assert len(rows) == 1 and rows[0][0] == 'root'
    assert rows[0][1] == f'Rolling update of 2 node(s) started: 3 {SAID} [Testi]'
    assert 'Evacuation: 3 guests of a node move at once.' in '\n'.join(state['logs']), state['logs']


def test_a_rolling_update_asked_for_as_usually_hands_over_no_number(api, seed, fast):
    fake, order = _cluster_manager(api, GUESTS)
    _start(api, seed, {'evacuation_parallel': 1})
    state = _finish(fake)
    assert state['status'] == 'completed', state['logs']
    enters = [o[2] for o in order if o[0] == 'enter']
    assert enters == [{'skip_evacuation': False, 'allow_local_disks': False}] * 2, enters
    assert state.get('evacuation_parallel', 1) == 1
    assert _audit(seed, 'node.rolling_update_started') == ['Rolling update of 2 node(s) started [Testi]']
    assert 'Evacuation:' not in '\n'.join(state['logs']), state['logs']


def test_a_rolling_update_that_skips_the_evacuation_says_no_number_and_hands_none_over(api, seed, fast):
    """A run that moves nobody, as the maintenance that skips the evacuation: the number is
    read (a bad one is refused all the same), and then it is 1."""
    fake, order = _cluster_manager(api, GUESTS)
    _start(api, seed, {'skip_evacuation': True, 'evacuation_parallel': 3})
    state = _finish(fake)
    assert state['status'] == 'completed', state['logs']
    enters = [o[2] for o in order if o[0] == 'enter']
    assert len(enters) == 2 and all('evacuation_parallel' not in kw for kw in enters), enters
    assert state.get('evacuation_parallel', 1) == 1
    assert _audit(seed, 'node.rolling_update_started') == ['Rolling update of 2 node(s) started [Testi]']
    assert 'Evacuation:' not in '\n'.join(state['logs']), state['logs']


@pytest.mark.parametrize('asked', [0, 6, -1, 99, True, 2.5, '3', 'three', [3]])
def test_a_rolling_update_with_a_number_outside_the_bounds_starts_not(api, seed, fast, asked):
    fake, order = _cluster_manager(api, GUESTS)
    c = api.as_user(seed.user('root', role='admin'))
    r = c.post(ROLLING, json={'include_reboot': False, 'skip_up_to_date': False, 'evacuation_parallel': asked})
    assert r.status_code == 400, (asked, r.data)
    assert r.get_json() == {'error': REFUSED}, (asked, r.data)
    assert fake.enter_maintenance_mode.call_count == 0 and order == []
    assert not (fake._rolling_update or {}).get('nodes')


def test_a_rolling_update_on_xcpng_hands_over_no_number(api, seed, fast):
    fake, order = _cluster_manager(api, GUESTS, cluster_type='xcpng')
    _start(api, seed, {'evacuation_parallel': 3})
    state = _finish(fake)
    assert all('evacuation_parallel' not in o[2] for o in order if o[0] == 'enter')
    assert state.get('evacuation_parallel', 1) == 1
    assert _audit(seed, 'node.rolling_update_started') == ['Rolling update of 2 node(s) started [Testi]']


def test_a_scheduled_run_moves_the_guests_one_after_another(api, seed, fast_schedule):
    """A schedule has no field for the number: its runs are as they were."""
    from test_rolling_options_everywhere_763_954 import _run_scheduled, _scheduled_fake
    fake, order = _scheduled_fake(api)
    state = _run_scheduled(fast_schedule, fake, evacuation_parallel=4)
    assert state['status'] == 'completed', state['logs']
    assert all('evacuation_parallel' not in o[2] for o in order if o[0] == 'enter')
    assert state.get('evacuation_parallel', 1) == 1


# -- the API description -----------------------------------------------------------------------------

def test_the_api_description_names_the_number_on_both_routes(api):
    import json
    import os
    from pegaprox.cli.gen_openapi import build, hand_written_parts
    from pegaprox.core import bulk_migrate
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           'docs', 'openapi.json'), encoding='utf-8') as fh:
        paths = json.load(fh)['paths']
    maintenance, rolling = '/api/clusters/{cluster_id}/nodes/{node_name}/maintenance', ROLLING.replace('cluster_1', '{cluster_id}')
    schema = paths[maintenance]['put']['requestBody']['content']['application/json']['schema']
    assert 'evacuation_parallel' in schema['properties'], 'the body of the maintenance route does not name it'
    prop = schema['properties']['evacuation_parallel']
    # null is taken as nothing asked for, and so is described
    assert prop['type'] == ['integer', 'null'] and (prop['minimum'], prop['maximum']) == (1, bulk_migrate.PARALLEL_MAX)
    assert '400' in hand_written_parts()[(maintenance, 'put')]['responses'], 'the 400 of the number is not described'
    said = paths[rolling]['post']['description']
    assert any(line.startswith('- evacuation_parallel:') for line in said.splitlines()), said
    # the committed file is what the generator writes for the two
    written = build(api.app)
    assert written[maintenance]['put'] == paths[maintenance]['put'], 'docs/openapi.json was not regenerated'
    assert written[rolling]['post'] == paths[rolling]['post'], 'docs/openapi.json was not regenerated'


@pytest.fixture(autouse=True)
def _listed_nodes(monkeypatch):
    """The maintenance route takes a node the cluster's node list holds, and asks for it first."""
    import pegaprox.api.vms as vms_api
    monkeypatch.setattr(vms_api, '_cluster_node_names', lambda mgr: ['pve5', 'h1'])
