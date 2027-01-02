"""A pool master that reads an XAPI call and never answers it sends back an error, and holds
no other tenant's snapshot policies.

XenAPI.Session makes its connections with no timeout and PegaProx gave them none, so an
unanswered call waited as long as the pool kept the socket open. The snapshot scheduler ran
the due policies of every cluster one after another in one thread: one VM.snapshot without
an answer stopped the scheduled snapshots of all tenants, Proxmox VE clusters included.

Each connection of a pool session now carries XAPI_TIMEOUT (PEGAPROX_XAPI_TIMEOUT, 120 s),
the pool's own session and the one opened for a move to another pool. host.evacuate,
VDI.copy and VDI.pool_migrate, which a healthy pool answers only after long work, go out as
Async calls whose task is read till it ends. And each cluster's due policies run in a thread
of their own: a master that drips a byte now and then, which no per-read timeout ends, holds
its own cluster's policies and nobody else's.
"""
import ast
import http.client
import logging
import os
import threading
import time
import types
from socketserver import ThreadingMixIn
from xmlrpc.server import SimpleXMLRPCServer

import pytest

import pegaprox.core.xcpng as xcpng_mod
from pegaprox.core.xcpng import XcpngManager

XenAPI = pytest.importorskip('XenAPI')

XCPNG = os.path.join(os.path.dirname(__file__), '..', 'pegaprox', 'core', 'xcpng.py')


class _Pool:
    """A local pool master that answers everything but the first VM.snapshot it is sent."""

    def __init__(self):
        self.calls = []
        self.release = threading.Event()

    def _dispatch(self, method, params):
        self.calls.append(method)
        if method == 'VM.snapshot' and self.calls.count(method) == 1:
            self.release.wait(30)       # the request is read, nothing is sent, the socket stays open
        value = {'session.login_with_password': 'OpaqueRef:sess', 'VM.get_by_uuid': 'OpaqueRef:vm',
                 'VM.snapshot': 'OpaqueRef:snap'}.get(method, '')
        return {'Status': 'Success', 'Value': value}


class _Server(ThreadingMixIn, SimpleXMLRPCServer):
    daemon_threads = True


@pytest.fixture
def pool():
    p = _Pool()
    srv = _Server(('127.0.0.1', 0), logRequests=False, allow_none=True)
    srv.register_instance(p)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    p.url = f'http://127.0.0.1:{srv.server_address[1]}'
    yield p
    p.release.set()
    srv.shutdown()
    srv.server_close()


def _manager(url, monkeypatch):
    m = XcpngManager.__new__(XcpngManager)
    m.id, m.cluster_type = 'xcp1', 'xcpng'
    m.config = types.SimpleNamespace(name='pool', host=url, user='root', pass_='pw', ssl_verification=False)
    m.stop_event = threading.Event()
    m._session, m._session_lock = None, threading.Lock()
    m.is_connected, m.connection_error, m.current_host = False, None, None
    m._consecutive_failures, m._last_keepalive = 0, 0
    m.logger = logging.getLogger('test.xcpng.silent')
    monkeypatch.setattr(xcpng_mod, 'get_db',
                        lambda: types.SimpleNamespace(xcpng_resolve_vmid=lambda cid, vmid: str(vmid)))
    return m


def test_a_snapshot_the_pool_never_answers_fails_and_the_next_one_is_made(pool, monkeypatch):
    monkeypatch.setattr(xcpng_mod, 'XAPI_TIMEOUT', 0.5, raising=False)
    m = _manager(pool.url, monkeypatch)
    assert m.connect()

    began = time.monotonic()
    out = m.create_snapshot('h1', 100, 'qemu', 'nightly')
    assert 'timed out' in out.get('error', ''), out
    assert time.monotonic() - began < 10

    # the connection that timed out is dropped, the same login serves the next call, and the
    # call that timed out was not sent again behind the caller's back
    assert m.create_snapshot('h1', 100, 'qemu', 'nightly') == {'success': True}
    assert pool.calls.count('VM.snapshot') == 2
    assert pool.calls.count('session.login_with_password') == 1


def test_the_timeout_is_two_minutes_where_the_environment_sets_none():
    from pegaprox import constants
    if os.environ.get('PEGAPROX_XAPI_TIMEOUT'):
        pytest.skip('PEGAPROX_XAPI_TIMEOUT is set')
    assert constants.XAPI_TIMEOUT == 120.0


@pytest.mark.parametrize('url', ['https://xcp.example', 'http://xcp.example'])
def test_every_connection_of_a_session_gets_the_timeout(url, monkeypatch):
    monkeypatch.setattr(xcpng_mod, 'XAPI_TIMEOUT', 7)
    session = xcpng_mod._bound_xapi(XenAPI.Session(url, ignore_ssl=True))
    transport = session('transport')
    assert transport.make_connection('xcp.example').timeout == 7
    # and the next one, made once the first is gone
    transport.close()
    assert transport.make_connection('xcp.example').timeout == 7


def test_a_session_that_is_no_xmlrpc_proxy_is_handed_back_as_it_is():
    fake = types.SimpleNamespace(xenapi=None)
    assert xcpng_mod._bound_xapi(fake) is fake


def test_no_pool_session_is_opened_without_the_bounds():
    """connect() and remote_migrate_vm open one each; whoever adds a third wraps it too."""
    tree = ast.parse(open(XCPNG, encoding='utf-8').read())
    wrapped, opened = set(), []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if getattr(node.func, 'id', '') == '_bound_xapi':
            wrapped |= {id(a) for a in node.args}
        if isinstance(node.func, ast.Attribute) and node.func.attr == 'Session' \
                and getattr(node.func.value, 'id', '') == 'XenAPI':
            opened.append(node)
    assert len(opened) >= 2
    assert [n.lineno for n in opened if id(n) not in wrapped] == []


class _Tasks:
    """The task side of a pool. Statuses are handed out in the order given, the last one
    repeats; one that is an exception is raised, like a read that failed on the connection."""

    def __init__(self, *statuses, result='', error=None):
        self.statuses, self.result, self.error = list(statuses), result, error
        self.task = types.SimpleNamespace(get_status=self._status, get_result=lambda ref: self.result,
                                          get_error_info=lambda ref: self.error)

    def _status(self, ref):
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        if isinstance(status, Exception):
            raise status
        return status


@pytest.fixture
def no_wait(monkeypatch):
    monkeypatch.setattr(xcpng_mod.time, 'sleep', lambda s: None)


def test_a_task_is_read_till_it_ended_and_answers_the_reference(no_wait):
    m = XcpngManager.__new__(XcpngManager)
    api = _Tasks('pending', 'pending', 'success', result='<value>OpaqueRef:vdi-new</value>')
    assert m._task_result(api, 'OpaqueRef:task') == 'OpaqueRef:vdi-new'
    # a call with no result of its own, done at the first look
    assert m._task_result(_Tasks('success'), 'OpaqueRef:task') == ''


@pytest.mark.parametrize('status', ['failure', 'cancelled'])
def test_a_task_that_failed_raises_what_the_plain_call_raises(status, no_wait):
    m = XcpngManager.__new__(XcpngManager)
    api = _Tasks('pending', 'cancelling', status, error=['SR_FULL', '10', '5'])
    with pytest.raises(XenAPI.Failure) as e:
        m._task_result(api, 'OpaqueRef:task')
    assert e.value.details == ['SR_FULL', '10', '5']


def test_a_read_that_met_another_call_on_the_session_is_asked_again(no_wait):
    """The session's one connection is shared with the loop and the requests, and the later of
    two calls on it fails. Without another try the first such read would end a long wait."""
    busy = http.client.CannotSendRequest('Request-sent')
    m = XcpngManager.__new__(XcpngManager)
    api = _Tasks('pending', busy, 'pending', busy, busy, 'success', result='<value>OpaqueRef:vdi-new</value>')
    assert m._task_result(api, 'OpaqueRef:task') == 'OpaqueRef:vdi-new'
    # a pool that never answers again does end the wait
    with pytest.raises(http.client.CannotSendRequest):
        m._task_result(_Tasks('pending', busy), 'OpaqueRef:task')
    # an answer of the pool about the task is taken the first time
    gone = _Tasks('pending', XenAPI.Failure(['HANDLE_INVALID', 'task', 'OpaqueRef:task']), 'success')
    with pytest.raises(XenAPI.Failure):
        m._task_result(gone, 'OpaqueRef:task')
    assert gone.statuses == ['success']


def test_the_long_calls_are_asked_as_tasks():
    """As plain calls a pool busy with the work leaves them silent past the timeout."""
    tree = ast.parse(open(XCPNG, encoding='utf-8').read())

    def dotted(f):
        parts = []
        while isinstance(f, ast.Attribute):
            parts.append(f.attr)
            f = f.value
        return '.'.join(reversed(parts))

    calls = {dotted(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    for long_call in ('host.evacuate', 'VDI.copy', 'VDI.pool_migrate'):
        assert long_call not in calls, long_call
        assert 'Async.' + long_call in calls, long_call


# --- the scheduler ------------------------------------------------------------------------

def _policies(monkeypatch, rows, execute):
    import pegaprox.api.snapshots as snaps
    fake_db = types.SimpleNamespace(conn=types.SimpleNamespace(
        cursor=lambda: types.SimpleNamespace(execute=lambda *a: None, fetchall=lambda: list(rows))))
    monkeypatch.setattr(snaps, 'get_db', lambda: fake_db)
    monkeypatch.setattr(snaps, '_row_to_policy', dict)
    monkeypatch.setattr(snaps, '_is_due', lambda p: True)
    monkeypatch.setattr(snaps, '_skipped_while_paused', lambda db, p: False)
    monkeypatch.setattr(snaps.ha, 'is_active', lambda: True)
    monkeypatch.setattr(snaps, '_execute_policy', execute)
    monkeypatch.setattr(snaps, '_policy_passes', {}, raising=False)
    monkeypatch.setattr(snaps, '_skips_owed', {})
    return snaps


class _Stop(Exception):
    pass


def _one_tick(monkeypatch, snaps):
    """One pass of the scheduler loop: its first sleep ends it."""
    def nap(seconds):
        raise _Stop()
    monkeypatch.setattr(snaps, '_scheduler_running', True)
    monkeypatch.setattr(snaps, 'time', types.SimpleNamespace(sleep=nap, time=time.time,
                                                             monotonic=time.monotonic))
    with pytest.raises(_Stop):
        snaps._scheduler_loop()


def _wait_for(cond, seconds=10):
    deadline = time.monotonic() + seconds
    while not cond() and time.monotonic() < deadline:
        time.sleep(0.01)
    return cond()


def test_a_cluster_that_does_not_answer_holds_no_other_clusters_policies(monkeypatch):
    stuck, ran = threading.Event(), []

    def execute(pid):
        ran.append(pid)
        if pid == 'xcp-nightly':
            stuck.wait(30)      # the pool master read VM.snapshot and keeps silent

    rows = [{'id': 'xcp-nightly', 'cluster_id': 'xcp1'}, {'id': 'xcp-hourly', 'cluster_id': 'xcp1'},
            {'id': 'shop-nightly', 'cluster_id': 'pve2'}, {'id': 'acme-nightly', 'cluster_id': 'pve3'}]
    snaps = _policies(monkeypatch, rows, execute)
    try:
        _one_tick(monkeypatch, snaps)
        assert _wait_for(lambda: {'shop-nightly', 'acme-nightly'} <= set(ran)), ran
        # the stuck cluster's next policy waits behind its own first one, in its order
        assert 'xcp-hourly' not in ran and snaps._policy_passes == {'xcp1': True}

        # next tick: the stuck cluster gets no second pass, the others run again
        ran.clear()
        _one_tick(monkeypatch, snaps)
        assert _wait_for(lambda: {'shop-nightly', 'acme-nightly'} <= set(ran)), ran
        assert 'xcp-nightly' not in ran and 'xcp-hourly' not in ran
    finally:
        stuck.set()
    assert _wait_for(lambda: not snaps._policy_passes)
    assert 'xcp-hourly' in ran


def test_a_standby_starts_no_pass(monkeypatch):
    ran = []
    snaps = _policies(monkeypatch, [{'id': 'p1', 'cluster_id': 'c1'}], ran.append)
    monkeypatch.setattr(snaps.ha, 'is_active', lambda: False)
    _one_tick(monkeypatch, snaps)
    time.sleep(0.2)
    assert ran == [] and snaps._policy_passes == {}


def test_a_pass_that_finds_the_instance_a_standby_stops(monkeypatch):
    ran, active = [], [True, True, True, False]
    snaps = _policies(monkeypatch, [{'id': 'p1', 'cluster_id': 'c1'}, {'id': 'p2', 'cluster_id': 'c1'}],
                      ran.append)
    # the tick asks three times (p1 due, p2 due, the start), the pass before each policy
    monkeypatch.setattr(snaps.ha, 'is_active', lambda: active.pop(0) if active else False)
    _one_tick(monkeypatch, snaps)
    assert _wait_for(lambda: not snaps._policy_passes)
    assert ran == [] and active == []
