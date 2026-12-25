"""The frame of Incus phase 3b, before its parts are built: the mixins of the projects, the
healing of Incus, the balancer and the SPICE console are bases of IncusManager, in front
of IncusCore; the blueprints of the project limits, the healing threshold and the SPICE
session are registered, and no route they get (nor the SPICE socket) lives outside
/api/clusters/<cluster_id>, where the route gate walks it; and the loop calls the
balancer's round hook (_balance_tick) once a round after the refresh, while connected, not
stopping and on the active instance, and goes on when it raises. That no two bases define
the same name is pinned for all of them by tests/test_incus_phase2_skeleton.py.

MK Dec 2026 (#542)
"""
import importlib
import logging
import threading
import time

import pytest

from _incus_fake import IncusFake
from _incus_env import trusted_identity
from pegaprox.core import ha
from pegaprox.core import incus as incus_mod
from pegaprox.core.incus import IncusCore, IncusManager
from pegaprox.models.tasks import PegaProxConfig

CID = 'inc0p3bsk'

PHASE3B_MIXINS = (
    ('pegaprox.core.incus_projects', 'IncusProjectsMixin'),
    ('pegaprox.core.incus_ha', 'IncusHaMixin'),
    ('pegaprox.core.incus_balancer', 'IncusBalancerMixin'),
    ('pegaprox.core.incus_spice', 'IncusSpiceMixin'),
)
PHASE3B_BLUEPRINTS = (
    ('pegaprox.api.incus_projects_api', 'incus_projects'),
    ('pegaprox.api.incus_cluster_api', 'incus_cluster'),
    ('pegaprox.api.incus_spice_api', 'incus_spice'),
)

GATED = '/api/clusters/<cluster_id>/'


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


def _mgr(fake, cls=IncusManager, **cfg):
    config = PegaProxConfig(dict({'name': 'lab', 'host': fake.host, 'api_port': fake.port,
                                  'user': 'pegaprox', 'cluster_type': 'incus'}, **cfg))
    return cls(CID, config, identity=trusted_identity(fake))


# -- the bases ---------------------------------------------------------------------------

def test_every_phase3b_mixin_is_a_base_of_the_manager_in_front_of_the_core():
    bases = IncusManager.__bases__
    core = bases.index(IncusCore)
    for module, name in PHASE3B_MIXINS:
        cls = getattr(importlib.import_module(module), name)
        assert cls in bases, name
        assert bases.index(cls) < core, f'{name} behind IncusCore: the core would hide what it defines'


# -- the blueprints ----------------------------------------------------------------------

class _Rule:
    def __init__(self, rule, endpoint):
        self.rule, self.endpoint = rule, endpoint


def _outside_the_gate(rules, prefix):
    """The paths of the endpoints starting with `prefix` the route gate never sees: it walks
    the cluster routes only."""
    return sorted(r.rule for r in rules if r.endpoint.startswith(prefix) and not r.rule.startswith(GATED))


def test_the_phase3b_blueprints_are_registered_and_none_of_their_routes_escapes_the_gate(api):
    rules = list(api.app.url_map.iter_rules())
    for module, name in PHASE3B_BLUEPRINTS:
        assert api.app.blueprints.get(name) is importlib.import_module(module).bp, name
        # a route outside /api/clusters/<cluster_id> would answer on an Incus cluster
        # without being listed in core/incus_routes.py, and on any other cluster too
        assert _outside_the_gate(rules, name + '.') == [], name
    # the SPICE socket goes on the sock of api/realtime.py, not on the blueprint
    assert _outside_the_gate(rules, '__flask_sock.incus_') == []

    # counterproof: a route and a socket planted outside are seen, the same under the gate
    # and one of another blueprint are not; on the real map the two settings routes of the
    # catalogue, which are outside on purpose
    planted = [_Rule('/api/incus/projects/<project>/limits', 'incus_projects.get_project_limits'),
               _Rule(GATED + 'incus/projects/<project>/limits', 'incus_projects.get_project_limits'),
               _Rule('/api/incus/spice/<sid>/ws', '__flask_sock.incus_spice_channel'),
               _Rule(GATED + 'incus/spice/<sid>/ws', '__flask_sock.incus_spice_channel'),
               _Rule('/api/incus/image-remotes', 'incus_catalog.get_image_remotes')]
    assert _outside_the_gate(planted, 'incus_projects.') == ['/api/incus/projects/<project>/limits']
    assert _outside_the_gate(planted, '__flask_sock.incus_') == ['/api/incus/spice/<sid>/ws']
    assert _outside_the_gate(rules, 'incus_catalog.') == ['/api/incus/image-remotes'] * 2


# -- the round hook of the loop ----------------------------------------------------------

class _Rounds:
    """A stop event that lets _run_loop run `n` rounds in the test's own thread: each wait
    ends at once, the last one ends the loop."""

    def __init__(self, n):
        self.left, self._set = n, False

    def is_set(self):
        return self._set

    def set(self):
        self._set = True

    def clear(self):
        self._set = False

    def wait(self, timeout=None):
        self.left -= 1
        if self.left <= 0:
            self._set = True
        return self._set


class _Ticked(IncusManager):
    """Notes each refresh pass and each tick, and what the tick saw."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.passes, self.ticks = 0, []

    def refresh_cache(self, force=False):
        self.passes += 1
        return super().refresh_cache(force)

    def _balance_tick(self):
        self.ticks.append((self.passes, self.last_run is not None))


class _Raising(_Ticked):
    def _balance_tick(self):
        super()._balance_tick()
        raise RuntimeError('balance check broke ?secret=s3cr3t-value-x')


class _NoTick(_Ticked):
    # a manager whose balancer has no round (the bare one until incus_balancer has it)
    _balance_tick = None


class _Lines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def _listen(mgr):
    lines = _Lines()
    mgr.logger.addHandler(lines)
    return lines


def _tick_lines(lines):
    return [line for line in lines.lines if line.startswith('_balance_tick failed')]


def test_the_loop_calls_the_balance_tick_once_a_round_after_the_refresh(fake):
    mgr = _mgr(fake, cls=_Ticked)
    assert mgr.connect(), mgr.connection_error
    mgr.stop_event = _Rounds(3)
    try:
        mgr._run_loop()
    finally:
        mgr.stop_event = threading.Event()
        mgr.stop()
    # each round: its refresh first, then the tick
    assert mgr.ticks == [(1, True), (2, True), (3, True)]


def test_a_tick_that_raises_stops_neither_the_loop_nor_the_refresh(fake):
    mgr = _mgr(fake, cls=_Raising)
    lines = _listen(mgr)
    assert mgr.connect(), mgr.connection_error
    mgr.stop_event = _Rounds(3)
    try:
        mgr._run_loop()         # returns: nothing the tick raised got out
    finally:
        mgr.stop_event = threading.Event()
        mgr.stop()
    assert mgr.passes == 3 and [t[0] for t in mgr.ticks] == [1, 2, 3]
    said = _tick_lines(lines)
    # once, not every round, and scrubbed
    assert said == ['_balance_tick failed: RuntimeError: balance check broke ?secret=***'], said
    assert not any('s3cr3t' in line for line in lines.lines), 'the error is scrubbed'


def test_the_running_loop_goes_on_after_a_tick_that_raises(fake, monkeypatch):
    monkeypatch.setattr(incus_mod, 'LOOP_TICK', 0.02)
    mgr = _mgr(fake, cls=_Raising)
    assert mgr.connect(), mgr.connection_error
    mgr.start()
    try:
        deadline = time.monotonic() + 10
        while len(mgr.ticks) < 4 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(mgr.ticks) >= 4, mgr.ticks
        assert mgr.thread.is_alive() and mgr.running
    finally:
        mgr.stop()
    assert not mgr.thread.is_alive()


def test_a_tick_failing_alike_is_logged_once_in_tick_log_every(fake):
    mgr = _mgr(fake, cls=_Ticked)
    lines = _listen(mgr)
    clock = [5000.0]
    mgr._mono = lambda: clock[0]
    why = ['one']

    def tick():
        raise ValueError(why[0])
    mgr._balance_tick = tick

    for _ in range(3):
        mgr._run_tick('_balance_tick')
    assert _tick_lines(lines) == ['_balance_tick failed: ValueError: one']
    # another failure is said at once
    why[0] = 'two'
    mgr._run_tick('_balance_tick')
    assert _tick_lines(lines)[-1] == '_balance_tick failed: ValueError: two' and len(_tick_lines(lines)) == 2
    # the same one again after TICK_LOG_EVERY
    clock[0] += incus_mod.TICK_LOG_EVERY - 1
    mgr._run_tick('_balance_tick')
    assert len(_tick_lines(lines)) == 2
    clock[0] += 1
    mgr._run_tick('_balance_tick')
    assert len(_tick_lines(lines)) == 3
    # a round that went through: the next failure is said at once, also an old text
    mgr._balance_tick = lambda: None
    mgr._run_tick('_balance_tick')
    assert mgr._tick_failed == {}
    mgr._balance_tick = tick
    mgr._run_tick('_balance_tick')
    assert len(_tick_lines(lines)) == 4


def test_no_tick_while_the_manager_is_not_connected(fake):
    class _Offline(_Ticked):
        def connect(self, only_if_down=False):
            self.dials = getattr(self, 'dials', 0) + 1
            return False

    mgr = _mgr(fake, cls=_Offline)
    mgr.stop_event = _Rounds(3)
    try:
        mgr._run_loop()
    finally:
        mgr.stop_event = threading.Event()
        mgr.stop()
    assert mgr.dials >= 1 and mgr.passes == 0
    assert mgr.ticks == []


def test_no_tick_once_the_manager_is_stopping(fake):
    class _StoppedMidPass(_Ticked):
        def refresh_cache(self, force=False):
            # stop() came while the pass ran
            self.stop_event.set()
            return super().refresh_cache(force)

    mgr = _mgr(fake, cls=_StoppedMidPass)
    assert mgr.connect(), mgr.connection_error
    try:
        mgr._run_loop()
    finally:
        mgr.stop()
    assert mgr.passes == 1 and mgr.ticks == []


def test_no_tick_on_a_standby(fake, monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    mgr = _mgr(fake, cls=_Ticked)
    assert mgr.connect(), mgr.connection_error
    mgr.stop_event = _Rounds(3)
    try:
        mgr._run_loop()
    finally:
        mgr.stop_event = threading.Event()
        mgr.stop()
    # a standby's managers still read, the balancer does not get its round
    assert mgr.passes == 3 and mgr.ticks == []


def test_the_tick_sits_behind_the_standby_gate_in_the_source():
    # the check tests/test_ha_loop_gates.py makes of every loop that acts (GATES)
    from test_ha_loop_gates import test_the_work_sits_behind_the_gate as behind_the_gate
    behind_the_gate('pegaprox/core/incus.py', 'IncusCore._run_loop', ['_run_tick'], ['wait'])


def test_a_manager_without_a_tick_runs_its_loop_as_before(fake):
    mgr = _mgr(fake, cls=_NoTick)
    lines = _listen(mgr)
    assert mgr.connect(), mgr.connection_error
    mgr.stop_event = _Rounds(2)
    try:
        mgr._run_loop()
    finally:
        mgr.stop_event = threading.Event()
        mgr.stop()
    assert mgr.passes == 2 and mgr.last_run is not None
    assert _tick_lines(lines) == [] and not any('Loop error' in line for line in lines.lines), lines.lines
