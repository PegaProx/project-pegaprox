"""A manager that was stopped starts no further balancer move of the cycle it is in.

Reconfiguring or deleting a cluster calls stop() on its manager, which set the stop event and
joined the daemon for 5 s. A balance cycle under way never looked at the event: up to three
moves, a predictive one, the affinity pass and the pin reconcile went on, each waiting for
its PVE task, on a cluster that was re-pointed (with the new manager's balancer beside it) or
deleted. The balancer now asks before each move (_stopping).

MK Dec 2026
"""
import logging
import threading
import types

import pytest

from pegaprox.core import federation, ha
from pegaprox.core import manager as M


@pytest.fixture
def balancer(monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    monkeypatch.setattr(ha, 'confirm_step', lambda *a, **k: True)
    monkeypatch.setattr(federation, 'enabled', lambda: False)
    monkeypatch.setattr(M, 'balance_reason', lambda *a, **k: {})
    m = M.PegaProxManager.__new__(M.PegaProxManager)
    m.logger, m.id = logging.getLogger('test-balance'), 'c1'
    m.config = types.SimpleNamespace(name='c1', migration_threshold=20, check_interval=300, dry_run=False,
                                     auto_migrate=True, excluded_nodes=[], migration_tolerance=10,
                                     predictive_balancing=False)
    nodes = {f'n{i}': {'status': 'online', 'score': 50} for i in range(8)}    # 8 nodes: 3 moves a cycle
    m.get_node_status = lambda: nodes
    m.check_balance_needed = lambda ns: (True, 'n0', 'n1')
    picked = []

    def candidate(src, tgt, exclude_vmids=None, node_status=None):
        picked.append(1)
        return {'vmid': 100 + len(picked), 'name': f'vm{len(picked)}', 'node': src, 'type': 'qemu'}
    m.find_migration_candidate = candidate
    m._vm_migration_cooldown = {}
    m._anti_affinity_held = lambda: False
    m.passes = []
    m._enforce_affinity_rules = lambda ns: m.passes.append('affinity') or 0
    m.reconcile_proxlb_pins = lambda: m.passes.append('pins') or {'migrated': []}
    m.stop_event = threading.Event()
    m.running = True
    m.stop_ha_monitor = lambda: None
    m._auth_failure_lock = threading.Lock()
    m.thread = None
    m.moves = []
    return m


def test_a_stop_during_the_first_move_ends_the_cycle_there(balancer):
    m = balancer

    def migrate(vm, target, **kw):
        m.moves.append(vm['vmid'])
        if len(m.moves) == 1:
            m.stop()            # the admin reconfigures the cluster while this task runs
        return True
    m.migrate_vm = migrate

    m.run_balance_check()

    assert m.moves == [101], f'{len(m.moves) - 1} moves started after stop()'
    assert m.passes == [], f'ran after stop(): {m.passes}'
    assert m.running is False


def test_a_cycle_that_is_not_stopped_moves_as_before(balancer):
    m = balancer
    m.migrate_vm = lambda vm, target, **kw: m.moves.append(vm['vmid']) or True

    m.run_balance_check()

    assert m.moves == [101, 102, 103]
    assert m.passes == ['affinity', 'pins']
