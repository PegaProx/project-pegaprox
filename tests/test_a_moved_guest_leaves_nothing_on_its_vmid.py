"""A guest that leaves its cluster leaves nothing on its VMID there, as a deleted one does.

A VM ACL, a schedule, a favourite and a balancing exclusion know a guest by cluster and
VMID only, and PVE gives the lowest free id to the next guest. delete_vm dropped them; a
remote migration that removed its source (the cross-cluster route, remote-migrate and the
federation moves through it, replication, the balancer, Site Recovery) and a move to
XCP-ng that destroyed it dropped nothing, so the next guest on the number, another
tenant's too, was open to the former ACL user: config, console, start.

remote_migrate_vm follows such a move to its end now and drops them once the task reports
OK; a failed move, a task that cannot be read and a move that keeps its source keep them.
The XCP-ng path reads the exit of `qm destroy` and drops them only after one that went.
MK Jan 2027
"""
import logging
import types

import gevent
import pytest

import pegaprox.core.manager as manager_mod
import pegaprox.core.xhm as xhm
from pegaprox.core import transfer_net
from pegaprox.core.manager import PegaProxManager
from test_sec_low_migrations import _SRC_CFG, _Ssh, _xapi

HOME, VMID = 'cluster_1', 105
UPID = 'UPID:pve1:00000001:00000001:6AF5E100:qmigrate:105:root@pam!pegaprox:'


def _acl(db, cluster, vmid):
    return db.conn.execute('SELECT 1 FROM vm_acls WHERE cluster_id=? AND vmid=?',
                           (cluster, str(vmid))).fetchone() is not None


def _schedules(db, cluster, vmid):
    return db.conn.execute('SELECT COUNT(*) FROM scheduled_actions WHERE cluster_id=? AND vmid=?',
                           (cluster, int(vmid))).fetchone()[0]


def _excluded(db, cluster, vmid):
    return db.conn.execute('SELECT 1 FROM balancing_excluded_vms WHERE cluster_id=? AND vmid=?',
                           (cluster, int(vmid))).fetchone() is not None


@pytest.fixture
def granted(db, seed, monkeypatch):
    for cluster, vmid in ((HOME, VMID), (HOME, 106), ('cluster_2', VMID)):
        seed.vm_acl(cluster, vmid, ['bert'])
        db.conn.execute("INSERT INTO scheduled_actions (cluster_id, vmid, action, schedule_type, "
                        "schedule_time, enabled) VALUES (?, ?, 'start', 'daily', '03:00', 1)", (cluster, vmid))
        db.conn.execute("INSERT INTO balancing_excluded_vms (cluster_id, vmid, reason) VALUES (?, ?, 'x')",
                        (cluster, vmid))
    db.conn.commit()
    monkeypatch.setattr(transfer_net.time, 'sleep', lambda s: gevent.sleep(0))
    return db


def _kept(db, cluster=HOME, vmid=VMID):
    return _acl(db, cluster, vmid), _schedules(db, cluster, vmid), _excluded(db, cluster, vmid)


def _others_untouched(db):
    assert _kept(db, HOME, 106) == (True, 1, True)
    assert _kept(db, 'cluster_2', VMID) == (True, 1, True)


class _Source:
    """The source cluster as the follower reads it: get_task_status answers the states in turn."""

    def __init__(self, *states):
        self.id, self.states, self.reads = HOME, list(states), 0
        self.logger = logging.getLogger('test.moved_guest')

    def get_task_status(self, node, upid):
        self.reads += 1
        st = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        if st is None:
            return None
        if st == 'running':
            return {'status': 'running'}
        return {'status': 'stopped', 'exitstatus': st}


@pytest.mark.parametrize('exit_status', ['OK', 'WARNINGS: 2'])
def test_a_move_that_went_through_drops_what_was_kept_on_the_number(granted, exit_status):
    end = transfer_net.forget_when_moved(_Source('running', 'running', exit_status), UPID, 'qemu', VMID)

    assert end == ('ok', exit_status)
    assert _kept(granted) == (False, 0, False)
    _others_untouched(granted)


def test_a_failed_move_keeps_the_guest_and_its_grants(granted):
    end = transfer_net.forget_when_moved(_Source('running', 'migration aborted'), UPID, 'qemu', VMID)

    assert end == ('failed', 'migration aborted')
    assert _kept(granted) == (True, 1, True)


def test_a_task_that_cannot_be_read_keeps_them_and_says_so(granted, monkeypatch, caplog):
    monkeypatch.setattr(transfer_net, 'TOKEN_BLIND_SECONDS', 60)
    src = _Source(None)

    with caplog.at_level(logging.WARNING, logger='test.moved_guest'):
        assert transfer_net.forget_when_moved(src, UPID, 'qemu', VMID) is None

    assert src.reads == 4
    assert _kept(granted) == (True, 1, True)
    assert any(f'VMID {VMID}' in r.getMessage() for r in caplog.records)


# --- the manager starts the follower itself, so no caller can leave it out -------------------

class _Thread:
    started = []

    def __init__(self, target, args=(), daemon=None, name=None):
        self.target, self.args = target, args

    def start(self):
        _Thread.started.append(self.args)
        self.target(*self.args)


def _manager(states):
    src = _Source(*states)
    m = PegaProxManager.__new__(PegaProxManager)
    m.id = HOME
    m.config = types.SimpleNamespace(host='10.0.0.1', api_port=8006, user='root@pam')
    m.current_host = None
    m.is_connected = True
    m.api_timeout = 10
    m._consecutive_failures = 0
    m.logger = src.logger
    posted = []
    answer = types.SimpleNamespace(status_code=200, json=lambda: {'data': UPID}, text='', reason='OK')
    m._create_session = lambda: types.SimpleNamespace(post=lambda url, **kw: posted.append(kw) or answer)
    m.get_task_status = src.get_task_status
    return m, posted


@pytest.fixture
def inline_threads(monkeypatch):
    _Thread.started = []
    monkeypatch.setattr(manager_mod.threading, 'Thread', _Thread)
    return _Thread.started


@pytest.mark.parametrize('delete_source, ends, kept', [
    (True, 'OK', (False, 0, False)),
    (True, 'migration aborted', (True, 1, True)),
    (False, 'OK', (True, 1, True)),
], ids=['moved-away', 'move-failed', 'source-kept'])
def test_remote_migrate_drops_them_once_a_move_took_the_guest_away(granted, inline_threads, monkeypatch,
                                                                     delete_source, ends, kept):
    from pegaprox.core import migration_tunnel
    monkeypatch.setattr(migration_tunnel, 'takes_allow_new_uid', lambda *a: False)
    m, posted = _manager(('running', ends))

    got = m.remote_migrate_vm('pve1', VMID, 'qemu', 'apitoken=x,host=h,fingerprint=f', 'local', 'vmbr0',
                              VMID, True, delete_source)

    assert got == {'success': True, 'task': UPID}
    assert posted and (posted[0]['data'].get('delete') == 1) is delete_source
    assert len(inline_threads) == (1 if delete_source else 0)
    assert _kept(granted) == kept
    _others_untouched(granted)


def test_a_delete_still_drops_them(granted, monkeypatch):
    m, _ = _manager(('OK',))
    m._no_agent_vms = set()
    m._wait_for_task = lambda node, upid, timeout=120: True
    answer = types.SimpleNamespace(status_code=200, json=lambda: {'data': 'UPID:pve1:1:1:1:qmdestroy:105:root@pam:'})
    stopped = types.SimpleNamespace(status_code=200, json=lambda: {'data': {'status': 'stopped'}})
    m._create_session = lambda: types.SimpleNamespace(delete=lambda url, **kw: answer,
                                                      get=lambda url, **kw: stopped)
    m.sanitize_boot_order = lambda *a, **k: {}

    got = m.delete_vm('pve1', VMID, 'qemu')

    assert got.get('success'), got
    assert _kept(granted) == (False, 0, False)
    _others_untouched(granted)


# --- a restart, or a new leader, while the move runs ---------------------------------------
# The follower is a thread of the process that started the move. The move is kept in the
# synced pegaprox_kv until the follower is done, and the start of the cluster's manager in
# the next process follows it again, where that instance acts.

class _Process:
    """threading.Thread of one PegaProx process: its followers run at once where `follows`
    says so, or end with the process before the task does; nothing else runs."""

    def __init__(self, follows):
        self.follows, self.started = follows, []

    def __call__(self, target=None, args=(), daemon=None, name=None, **kw):
        process = self

        class _T:
            def start(self):
                process.started.append(name)
                if name == 'moved-guest-grants' and process.follows:
                    target(*args)
        return _T()


def _new_process(monkeypatch, follows=True):
    """What a process knows of the moves it follows starts empty, as after a restart."""
    import threading
    monkeypatch.setattr(transfer_net, '_following', set(), raising=False)
    process = _Process(follows)
    monkeypatch.setattr(threading, 'Thread', process)
    return process


def _started(monkeypatch, states):
    """A manager of the source cluster in a new process, through start(); the task answers
    `states`. Its reads of the task are counted."""
    import threading
    from pegaprox.core import rolling_runs
    m, _ = _manager(states)
    reads = []
    status = m.get_task_status
    m.get_task_status = lambda node, upid: reads.append(upid) or status(node, upid)
    m.running = False
    m.stop_event = threading.Event()
    m.config.ha_enabled = False
    m.config.name = 'home'
    m._restore_persisted_maintenance = lambda: 0
    monkeypatch.setattr(rolling_runs, 'restore', lambda mgr: None)
    m.start()
    return m, reads


def _moving_away(monkeypatch):
    """remote_migrate_vm removes its source, and the process ends before the task does."""
    from pegaprox.core import migration_tunnel
    monkeypatch.setattr(migration_tunnel, 'takes_allow_new_uid', lambda *a: False)
    process = _new_process(monkeypatch, follows=False)
    m, _ = _manager(('running',))
    got = m.remote_migrate_vm('pve1', VMID, 'qemu', 'apitoken=x,host=h,fingerprint=f', 'local', 'vmbr0',
                              VMID, True, True)
    assert got == {'success': True, 'task': UPID}
    assert process.started == ['moved-guest-grants']


def test_a_move_whose_follower_ended_with_its_process_is_followed_at_the_next_start(granted, monkeypatch,
                                                                                      caplog):
    with caplog.at_level(logging.INFO, logger='test.moved_guest'):
        _moving_away(monkeypatch)
    said = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert _kept(granted) == (True, 1, True)

    _new_process(monkeypatch)
    _m, reads = _started(monkeypatch, ('running', 'OK'))

    assert reads == [UPID, UPID]
    assert _kept(granted) == (False, 0, False)
    _others_untouched(granted)
    # done with: the start after that follows nothing
    _new_process(monkeypatch)
    assert _started(monkeypatch, ('OK',))[1] == []
    # and the log said which task was followed for which number
    assert any(UPID in m and f'VMID {VMID}' in m for m in said), said


def test_a_standby_leaves_the_move_to_the_instance_that_leads(granted, monkeypatch):
    from pegaprox.core import ha
    _moving_away(monkeypatch)

    monkeypatch.setattr(ha, 'is_active', lambda: False)
    monkeypatch.setattr(ha, 'acting_process', lambda: False)
    _new_process(monkeypatch)
    assert _started(monkeypatch, ('OK',))[1] == []
    assert _kept(granted) == (True, 1, True)

    # promoted: its next process leads
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    monkeypatch.setattr(ha, 'acting_process', lambda: True)
    _new_process(monkeypatch)
    assert _started(monkeypatch, ('OK',))[1] == [UPID]
    assert _kept(granted) == (False, 0, False)


def test_a_move_kept_past_the_longest_wait_is_given_up_with_the_warning(granted, monkeypatch, caplog):
    _moving_away(monkeypatch)
    # a week and a minute later, as transfer_net reads the clock
    import time as _time
    monkeypatch.setattr(transfer_net, 'time', types.SimpleNamespace(
        time=lambda: _time.time() + transfer_net.TOKEN_MAX_SECONDS + 60, sleep=lambda s: gevent.sleep(0)))

    _new_process(monkeypatch)
    with caplog.at_level(logging.WARNING, logger='test.moved_guest'):
        _m, reads = _started(monkeypatch, ('OK',))

    # the week counts from the first follow: no guess after it, the number is named instead
    assert reads == []
    assert _kept(granted) == (True, 1, True)
    assert any(f'VMID {VMID}' in r.getMessage() and 'not known' in r.getMessage() for r in caplog.records)
    _new_process(monkeypatch)
    assert _started(monkeypatch, ('OK',))[1] == []


# --- the move to XCP-ng --------------------------------------------------------------------

@pytest.fixture
def pve_to_xcp(granted, monkeypatch):
    def _run(destroy_rc):
        reads = [{'success': True, 'config': {'raw': dict(_SRC_CFG)}}] * 2
        src = types.SimpleNamespace(
            is_connected=True, id=HOME, logger=logging.getLogger('test.moved_guest'),
            config=types.SimpleNamespace(ssh_user='root', ssh_key='', ssh_port=22, pass_='pw', user='root@pam'),
            get_vm_config=lambda node, vmid, kind: reads.pop(0) if reads else reads_last)
        reads_last = {'success': True, 'config': {'raw': dict(_SRC_CFG)}}
        tgt = types.SimpleNamespace(is_connected=True, id='xcp1', host='xcp', _api=_xapi,
                                    _session=types.SimpleNamespace(_session='s'),
                                    config=types.SimpleNamespace(ssl_verification=False))
        monkeypatch.setitem(xhm.cluster_managers, HOME, src)
        monkeypatch.setitem(xhm.cluster_managers, 'xcp1', tgt)

        def _node(mgr, node, cmd, timeout=600, **kw):
            if cmd.startswith('pvesm path'):
                return 0, '/dev/pve/vm-105-disk-0\n', ''
            if cmd.startswith('qm destroy'):
                return destroy_rc, '', '' if destroy_rc == 0 else 'VM is locked (migrate)'
            return 0, '', ''

        def _put(method, url, data=None, **kw):
            while data.read(1 << 20):
                pass
            return types.SimpleNamespace(status_code=200)

        monkeypatch.setattr(xhm, '_pve_node_exec', _node)
        monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda m, n: '10.0.0.9')
        monkeypatch.setattr(xhm, 'ssh_password_for', lambda c: 'pw')
        monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **k: _Ssh())
        monkeypatch.setattr(xhm.ha_transport, 'http', _put)
        monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))
        task = xhm.XHMigrationTask('t-grants', 'pve_to_xcpng', HOME, 'pve-a', str(VMID), 'xcp1', '',
                                   'sr1', config={'remove_source': True, 'start_after': True})
        xhm._run_pve_to_xcpng(task)
        return task
    return _run


def test_a_move_to_xcpng_that_destroyed_the_source_drops_them(pve_to_xcp, granted):
    task = pve_to_xcp(0)

    assert any('Source VM destroyed' in line for line in task.log_lines), task.log_lines[-5:]
    assert _kept(granted) == (False, 0, False)
    _others_untouched(granted)


def test_a_destroy_that_was_refused_keeps_them_and_is_not_called_done(pve_to_xcp, granted):
    task = pve_to_xcp(255)

    assert not any('Source VM destroyed' in line for line in task.log_lines)
    assert any('VM is locked' in line for line in task.log_lines), task.log_lines[-5:]
    assert _kept(granted) == (True, 1, True)
