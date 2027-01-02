"""The end of an XCP-ng task reaches the streams of its pool that may view the guest.

_poll_tasks sent 'xcpng_task' without a cluster id, and broadcast_sse takes such a frame for a
global event: every open live stream, of any tenant and of one with no cluster at all, heard the
task id, the action and the outcome of every pool's tasks, while GET /api/clusters/<id>/tasks
answers the same account 403. The frame names its pool and its guest now, a non-admin gets it
only with vm.view on that guest (the 'vm_config' rule), and a frame without a pool reaches
nobody.

The real _poll_tasks and the real broadcast_sse, on client queues registered as
/api/sse/updates registers them.
"""
import json
import queue
import threading
import time
import types

import pytest

import pegaprox.globals as ppglobals
import pegaprox.utils.rbac as rbac
from pegaprox.core.xcpng import XcpngManager
from pegaprox.utils.realtime import broadcast_sse

CL = 'cluster_1'


def _pool(tasks, status='success'):
    x = XcpngManager.__new__(XcpngManager)
    x.id = CL
    x._task_lock = threading.Lock()
    x._active_tasks = dict(tasks)
    x._cached_vms = None
    task = types.SimpleNamespace(get_status=lambda ref: status, get_error_info=lambda ref: ['BOOM'])
    x._api = lambda: types.SimpleNamespace(task=task)
    return x


def _running(vmid, action='reboot_vm'):
    return {'ref': f'OpaqueRef:{vmid}', 'action': action, 'vmid': vmid,
            'started': '2026-11-01T09:00:00', 'status': 'running'}


@pytest.fixture
def stream(db, monkeypatch):
    # guest 100 is in pool_1, 101 in none
    monkeypatch.setitem(rbac._pool_membership_cache, CL,
                        {'data': {'100:qemu': 'pool_1'}, 'timestamp': time.time(), 'refreshing': False})

    def _open(user, clusters, is_admin=False):
        q = queue.Queue()
        # realtime holds a reference to this very dict: the entry goes into it
        monkeypatch.setitem(ppglobals.sse_clients, f'test-sse-{user}', {
            'queue': q, 'user': user, 'clusters': clusters, 'is_admin': is_admin,
            'connected_at': 'x', 'auth_method': 'test',
        })
        return q
    return _open


def _heard(q):
    frames = []
    while True:
        try:
            frames.append(json.loads(q.get_nowait()))
        except queue.Empty:
            return [f for f in frames if f['type'] == 'xcpng_task']


def test_another_tenant_and_a_tenant_without_a_cluster_hear_nothing(seed, stream):
    seed.tenant('tenant_a', clusters=[CL])
    seed.tenant('tenant_b', clusters=['cluster_2'])
    seed.tenant('tenant_c', clusters=[])
    seed.user('acme', role='user', tenant_id='tenant_a')
    seed.user('shop', role='viewer', tenant_id='tenant_b')
    seed.user('idle', role='viewer', tenant_id='tenant_c')
    own = stream('acme', [CL])
    other = stream('shop', ['cluster_2'])
    no_cluster = stream('idle', [])
    root = stream('root', None, is_admin=True)

    _pool({'t-ok': _running(100)})._poll_tasks()
    _pool({'t-bad': _running(100, 'migrate_vm')}, status='failure')._poll_tasks()

    assert _heard(other) == [], "a tenant without this pool heard of its tasks"
    assert _heard(no_cluster) == []
    want = [('t-ok', 'completed', 'reboot_vm'), ('t-bad', 'failed', 'migrate_vm')]
    for q in (own, root):
        got = _heard(q)
        assert [(f['data']['task_id'], f['data']['status'], f['data']['action']) for f in got] == want
        assert all(f['cluster_id'] == CL and f['data']['vmid'] == 100 for f in got)


def test_a_pool_grant_on_one_guest_hears_of_that_guest(seed, stream):
    seed.tenant('tenant_x', clusters=[CL])
    seed.user('mallory', role='viewer', tenant_id='tenant_x')
    seed.pool(CL, 'pool_1', 'mallory', ['pool.view', 'vm.view'])
    q = stream('mallory', [CL])

    _pool({'t-own': _running(100), 't-foreign': _running(101)})._poll_tasks()

    assert [f['data']['task_id'] for f in _heard(q)] == ['t-own']


def test_a_vm_acl_on_one_guest_hears_of_that_guest(seed, stream):
    seed.tenant('tenant_x', clusters=[CL])
    seed.user('carol', role='viewer', tenant_id='tenant_x')
    seed.vm_acl(CL, 101, ['carol'], inherit_role=False, permissions=['vm.view'])
    q = stream('carol', [CL])

    _pool({'t-100': _running(100), 't-101': _running(101)})._poll_tasks()

    assert [f['data']['task_id'] for f in _heard(q)] == ['t-101']


def test_the_frame_goes_out_after_the_task_lock(monkeypatch):
    # the per-guest check reads the database for every client; under _task_lock that would
    # hold up get_tasks and each power action of the pool as long
    import pegaprox.core.xcpng as xcpng_mod
    x = _pool({'t-ok': _running(100)})
    sent = []
    monkeypatch.setattr(xcpng_mod, 'broadcast_sse',
                        lambda kind, data, cluster_id=None, target_clusters=None:
                        sent.append((kind, cluster_id, x._task_lock.locked())))

    x._poll_tasks()

    assert sent == [('xcpng_task', CL, False)]
    assert x._active_tasks['t-ok']['status'] == 'completed'


def test_a_frame_without_a_pool_reaches_nobody(seed, stream):
    seed.tenant('tenant_b', clusters=['cluster_2'])
    seed.user('shop', role='viewer', tenant_id='tenant_b')
    q = stream('shop', ['cluster_2'])
    root = stream('root', None, is_admin=True)

    broadcast_sse('xcpng_task', {'task_id': 't', 'status': 'completed', 'action': 'stop_vm'})

    assert _heard(q) == [] and _heard(root) == []
