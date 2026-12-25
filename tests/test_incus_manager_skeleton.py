"""The IncusManager before the read path fills it in: what every route and loop reads on a
manager is there, the read methods answer empty and never raise, nothing that acts is
defined (the scheduler asks hasattr()), and the refresh hook runs the steps a mixin
implements in order, each when it is due, and takes the cluster offline after failures
or at once when the certificate changed.

MK Dec 2026 (#542)
"""
import pytest

from _incus_fake import IncusFake
from _incus_env import trusted_identity
from pegaprox.core import incus as incus_mod
from pegaprox.core.incus import IncusManager
from pegaprox.core.incus_client import IncusCertChanged, IncusError
from pegaprox.models.tasks import PegaProxConfig
from pegaprox.utils.sanitization import task_ref_ok

CID = 'inc0skel'
# what broadcast, metrics, alerts, the sidebar and the cluster routes read on any manager
CONTRACT = ('id', 'config', 'cluster_type', 'running', 'thread', 'stop_event', 'last_run', 'is_connected',
            'connection_error', 'current_host', 'logger', 'nodes_in_maintenance', 'maintenance_lock',
            'nodes_updating', 'update_lock', 'ha_enabled', 'ha_node_status', 'ha_lock',
            'ha_recovery_in_progress', 'last_migration_log', '_last_reconnect_attempt', '_cached_nodes',
            'host', 'raw_host', 'nodes')
READS = {'get_nodes': list, 'get_node_status': dict, 'get_vms': list, 'get_vm_resources': list,
         'get_storages': list, 'get_networks': list, 'get_tasks': list, 'get_cluster_status': dict}
# defined only once they work: a stub turns an honest refusal into a silent failure
# (vm_action works since the power actions, tests/test_incus_tasks_power.py; the scheduler's
# start_vm, stop_vm and shutdown_vm since phase 2, tests/test_incus_scheduled_actions.py;
# MK Dec 2026 - create_vm, delete_vm and create_snapshot too, tests/test_incus_create_guest.py)
NOT_YET = ('reboot_vm',
           # MK Dec 2026 - phase 3a: backup_vm works (tests/test_incus_backups.py)
           # MK Dec 2026 - phase 3a: migrate_vm_manual and enter_maintenance_mode work
           # (tests/test_incus_migrate.py, tests/test_incus_evacuate_restore.py)
           'get_vnc_ticket',
           # MK Dec 2026 - phase 3a: start_node_update works (tests/test_incus_node_update.py)
           # MK Dec 2026 - phase 3b: run_balance_check works (tests/test_incus_balancer.py)
           '_create_session', '_api_get', 'api_port')


@pytest.fixture
def fake():
    f = IncusFake().start()
    yield f
    f.stop()


def _mgr(fake, cls=IncusManager, **cfg):
    config = PegaProxConfig(dict({'name': 'lab', 'host': fake.host, 'api_port': fake.port,
                                  'user': 'pegaprox', 'cluster_type': 'incus'}, **cfg))
    return cls(CID, config, identity=trusted_identity(fake))


def test_the_contract_is_there_and_answers_empty(fake):
    mgr = _mgr(fake)
    for name in CONTRACT:
        assert hasattr(mgr, name), name
    assert mgr.cluster_type == 'incus' and mgr.host == fake.host
    for name, kind in READS.items():
        assert isinstance(getattr(mgr, name)(), kind), name
    assert mgr.get_cluster_status()['cluster_type'] == 'incus'
    assert mgr.member_node_ip('incus1') is None and mgr.nodes == {}
    for name in NOT_YET:
        assert not hasattr(mgr, name), name
    assert fake.calls == []


def test_an_ipv6_host_goes_into_a_url_in_brackets(fake):
    mgr = _mgr(fake, host='2001:db8::5')
    assert mgr.raw_host == '2001:db8::5' and mgr.host == '[2001:db8::5]'


def test_a_paused_or_stopped_manager_connects_no_more(fake):
    mgr = _mgr(fake, paused=True)
    assert mgr.connect() is False and mgr.connect_to_proxmox() is False
    mgr.start()
    assert mgr.running is False and mgr.thread is None
    mgr = _mgr(fake)
    mgr.stop()
    assert mgr.connect() is False and fake.calls == []


def test_the_fallback_hosts_are_tried_in_order_and_link_local_is_not(fake):
    # nothing listens on port 1: refused at once, the next one is tried
    mgr = _mgr(fake, host=fake.host, api_port=1,
               fallback_hosts=['169.254.169.254', f'{fake.host}:{fake.port}', 'junk/x'])
    assert mgr._candidates() == [(fake.host, 1), (fake.host, fake.port)]
    assert mgr.connect(), mgr.connection_error
    assert mgr.current_host == fake.host
    mgr.stop()


class _Stepper(IncusManager):
    """A read path in miniature: steps that note their run and fail on demand."""

    # the three steps stubbed below, without the real ones of the read path
    REFRESH_STEPS = IncusManager.REFRESH_STEPS[:3]

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.ran, self.fail = [], {}

    def _step(self, name):
        self.ran.append(name)
        err = self.fail.get(name)
        if err is not None:
            raise err

    def _refresh_members(self, client):
        self._step('members')

    def _refresh_instances(self, client):
        self._step('instances')

    def _refresh_metrics(self, client):
        self._step('metrics')


def test_the_refresh_hook_runs_the_steps_in_order_and_when_due(fake, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(incus_mod.time, 'monotonic', lambda: clock[0])
    mgr = _mgr(fake, cls=_Stepper)
    assert mgr.connect()
    try:
        assert mgr.refresh_cache() is True
        assert mgr.ran == ['members', 'instances', 'metrics']
        mgr.ran.clear()
        clock[0] += 9
        assert mgr.refresh_cache() and mgr.ran == ['members', 'instances']
        mgr.ran.clear()
        clock[0] += 7
        assert mgr.refresh_cache() and mgr.ran == ['metrics']
        mgr.ran.clear()
        mgr.invalidate('instances')
        assert mgr.refresh_cache() and mgr.ran == ['instances']
        mgr.ran.clear()
        assert mgr.refresh_cache(force=True) and mgr.ran == ['members', 'instances', 'metrics']

        # one step failing: the others go on, and nobody is offline for it
        mgr.ran.clear()
        mgr.fail['members'] = IncusError('boom', status=500)
        clock[0] += 100
        assert mgr.refresh_cache() and mgr.ran == ['members', 'instances', 'metrics']
        assert mgr.is_connected and mgr._step_errors == {'members': 'boom'}
    finally:
        mgr.stop()


def test_a_cluster_whose_steps_all_fail_goes_offline_and_a_new_certificate_at_once(fake, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(incus_mod.time, 'monotonic', lambda: clock[0])
    mgr = _mgr(fake, cls=_Stepper)
    assert mgr.connect()
    for name in ('members', 'instances', 'metrics'):
        mgr.fail[name] = IncusError('no answer', code='INCUS_UNREACHABLE')
    for i in range(incus_mod.FAILURES_BEFORE_OFFLINE):
        assert mgr.refresh_cache(force=True) is False
        assert mgr.is_connected, i
    assert mgr.refresh_cache(force=True) is False
    assert not mgr.is_connected and mgr.connection_error_code == 'INCUS_UNREACHABLE'

    assert mgr.connect()
    mgr.fail = {'members': IncusCertChanged('The Incus server certificate changed', 'a' * 64, 'b' * 64)}
    assert mgr.refresh_cache(force=True) is False
    assert not mgr.is_connected and mgr.connection_error_code == 'INCUS_CERT_CHANGED'
    assert mgr.ran[-1] == 'members', 'nothing after the certificate changed'
    mgr.stop()


@pytest.mark.parametrize('node,upid,ok', [
    ('incus1', '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab', True),
    ('none', '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab', True),
    ('incus1', '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab\n', False),
    ('incus1', 'UPID:pve1:00001:00002:00003:qmstart:100:root@pam:', False),
    ('incus1', '../operations', False),
    ('a/b', '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab', False),
    ('1234', '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab', False),
])
def test_an_incus_task_is_an_operation_uuid_on_a_member(node, upid, ok):
    assert task_ref_ok('incus', node, upid) is ok


def test_the_fan_out_waits_for_a_free_worker_only_until_its_deadline(fake, monkeypatch):
    """MK Dec 2026 - with every worker busy, spawn blocked until a member job ended: the step
    ran past its deadline by about one job, and the job started then was killed unused."""
    import time
    import gevent
    monkeypatch.setattr(incus_mod, 'FAN_OUT', 2)
    mgr = _mgr(fake)
    started = []

    def slow(m):
        started.append(m['name'])
        gevent.sleep(1.5)
        return m['name']
    began = time.monotonic()
    out = mgr._each_member(slow, [{'name': f'incus{i}'} for i in range(5)], deadline=0.3)
    took = time.monotonic() - began
    assert out == {} and started == ['incus0', 'incus1'], (out, started)
    assert took < 0.9, f'the fan-out took {took:.2f} s for a deadline of 0.3 s'

    # counterproof of the bound itself: quick jobs all run, more of them than workers
    out = mgr._each_member(lambda m: m['name'], [{'name': f'incus{i}'} for i in range(5)], deadline=5)
    assert out == {f'incus{i}': f'incus{i}' for i in range(5)}
