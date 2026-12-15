"""A start the VM start guard refuses is said as refused, not as started (core/start_tasks.py).

In the lab a start of VM 9122 on pve1 while pve2 held its image answered 200 "start successful
for VM 9122" and was audited as vm.started. Its task failed 10 s later with "hookscript error for
9122 on pre-start: command '/var/lib/pegaprox-ocfs2/hookscripts/snippets/pegaprox-ocfs2-vmlock.sh
9122 pre-start' failed: exit code 1", the line before it in the log named the image another node
held, and nothing in PegaProx said so.

  * the start route keeps its answer, audits the start as requested and follows the task: a
    refused one is audited as vm.start_refused (a warning) with the guard's line, for the user
    who asked, and pushed to the live view; another failed one as vm.start_failed with the
    status of its task; one that went through writes nothing more
  * the start of every guest of a node reads the guests that did not start from the log of its
    task, and the guard's line from the log of the guest's own start task
  * the node HA recovery, the start of the guests a recovery moved, a scheduled start and the
    failover of a site follow their start the same way
  * the guest recovery of the datastores waits for its start itself: a refusal names the
    guard's line in its step and is audited as refused

MK Dec 2026
"""
import json
import types
from unittest.mock import MagicMock
from urllib.parse import unquote

import pytest

import _ocfs2_node as N
from _ocfs2_fake_clone import CID, QemuPve, _resp
from _ocfs2_pve import seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath as D
from pegaprox.core import ocfs2_flows as FL
from pegaprox.core import ocfs2_jobs, ocfs2_state
from pegaprox.core import start_tasks as S
from pegaprox.globals import cluster_managers

REAL_LAUNCH = S._launch

SNIPPET = '/var/lib/pegaprox-ocfs2/hookscripts/snippets/pegaprox-ocfs2-vmlock.sh'
IMG = '/mnt/pve/ocfsdata/images/{v}/vm-{v}-disk-0.qcow2'
# what Proxmox VE and the guard said in the lab, for this test's VMs
GUARD_STATUS = "hookscript error for {v} on pre-start: command '" + SNIPPET + " {v} pre-start' failed: exit code 1 "
GUARD_LINE = ('VM {v} was not started: another node holds ' + IMG + ' (waited 10 s each). It runs there, or a node '
              'that failed still holds it until o2cb evicted that node; HA tries the start again.')
DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=native,size=8G'


def guest(v, node='node1', status='stopped'):
    return {'node': node, 'status': status, 'config': {'name': f'g{v}', 'scsi0': DISK.format(v=v)}}


class GuardedPve(QemuPve):
    """QemuPve whose start tasks the VM start guard refuses for the VMs in `held` (another node
    holds their image), with the task logs Proxmox VE writes, the start of every guest of a node
    and the task list of a node."""

    def __init__(self, guests, **kw):
        super().__init__(guests, **kw)
        self.held, self.broken, self.logs = set(), {}, {}

    def get(self, url, timeout=None, params=None, **kw):
        path = url.split('/api2/json', 1)[1]
        if '/tasks/' in path and path.endswith('/log'):
            self.calls.append(('GET', path, dict(params or {})))
            upid = unquote(path.split('/tasks/', 1)[1][:-len('/log')])
            if upid not in self.logs:
                return _resp(500)
            return _resp(200, [{'n': k + 1, 't': t} for k, t in enumerate(self.logs[upid])])
        if path.startswith('/nodes/') and path.endswith('/tasks'):
            self.calls.append(('GET', path, dict(params or {})))
            node, p = path.split('/')[2], dict(params or {})
            rows = [{'upid': u} for u, st in reversed(list(self.tasks.items()))
                    if u.split(':')[1] == node and f":qmstart:{p.get('vmid')}:" in u and st['exitstatus'] != 'OK']
            return _resp(200, rows[:int(p.get('limit') or 50)])
        if path == '/cluster/resources' and (params or {}).get('type') == 'vm':
            return super().get(url + '?type=vm', timeout=timeout, **kw)
        return super().get(url, timeout=timeout, **kw)

    def _start(self, node, v):
        g = self.guests[v]
        if v in self.held:
            self.task_fails['qmstart'] = GUARD_STATUS.format(v=v)
        elif v in self.broken:
            self.task_fails['qmstart'] = self.broken[v]
        upid, ok = self._task(node, 'qmstart', v)
        if v in self.held:
            self.logs[upid] = [f'pegaprox-ocfs2-vmlock: {GUARD_LINE.format(v=v)}',
                               f'TASK ERROR: {GUARD_STATUS.format(v=v)}']
        elif not ok:
            self.logs[upid] = [f'TASK ERROR: {self.tasks[upid]["exitstatus"]}']
        else:
            g['status'] = 'running'
            self.logs[upid] = ['TASK OK']
        return upid, ok

    def write(self, method, url, data=None, params=None, **kw):
        path = url.split('/api2/json', 1)[1]
        node, vmid, rest = self._guest_path(path)
        if method == 'POST' and rest == 'status/start':
            self.calls.append((method, path, dict(data or {})))
            g = self.guests.get(vmid)
            if g is None or g['node'] != node:
                return _resp(500, message='no such VM')
            return _resp(200, self._start(node, vmid)[0])
        if method == 'POST' and path.endswith('/startall'):
            self.calls.append((method, path, dict(data or {})))
            node = path.split('/')[2]
            upid, _ok = self._task(node, 'startall', '')
            lines = []
            for v in [int(x) for x in str(data['vms']).split(',')]:
                lines.append(f'Starting VM {v}')
                _u, ok = self._start(node, v)
                if not ok:
                    lines.append(f'Starting VM {v} failed: {self.tasks[_u]["exitstatus"]}')
            self.logs[upid] = lines + ['TASK OK']
            return _resp(200, upid)
        return super().write(method, url, data=data, params=params, **kw)


@pytest.fixture
def pve(monkeypatch):
    p = GuardedPve({101: guest(101), 102: guest(102), 103: guest(103)}, storages=N.STORAGES)
    mgr = p.manager()
    mgr.get_task_status.side_effect = lambda node, upid: p.tasks.get(upid)

    def vm_action(node, vmid, vm_type, action, force=False):
        r = p.write('POST', f'https://h:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/status/{action}')
        return {'success': True, 'data': r.json()['data']} if r.status_code == 200 else {'success': False,
                                                                                         'error': r.text}
    mgr.vm_action.side_effect = vm_action
    mgr.node_guests_action.side_effect = lambda node, action, vmids, **kw: {
        'success': True, 'task': p.write('POST', f'https://h:8006/api2/json/nodes/{node}/{action}',
                                         data={'vms': ','.join(map(str, vmids))}).json()['data']}
    mgr.get_vm_resources.side_effect = lambda *a, **k: [dict(r, node=p.guests[r['vmid']]['node'])
                                                         for r in p.read('/cluster/resources?type=vm')]
    # followed where it is started, the clock moved by each wait
    clock, launched, told = [1000.0], [], []
    monkeypatch.setattr(S, '_mono', lambda: clock[0])
    monkeypatch.setattr(S, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))

    def launch(upid, target, *args, **_kw):
        launched.append(upid)
        target(*args)
        return True
    monkeypatch.setattr(S, '_launch', launch)
    import pegaprox.utils.realtime as rt
    monkeypatch.setattr(rt, 'broadcast_action', lambda *a, **k: told.append(a))
    monkeypatch.setattr(rt, 'push_immediate_update', lambda *a, **k: told.append(('push',) + a))
    return types.SimpleNamespace(p=p, mgr=mgr, clock=clock, launched=launched, told=told)


def _audit(db, action):
    return [(e['user'], e['details'], e.get('severity')) for e in db.get_audit_log(limit=50, action=action)
            if e['action'] == action]


def _start(api, seed, pve, v=101, user='alice'):
    api.set_manager(CID, pve.mgr)
    c = api.as_user(seed.user(user, role='admin'))
    return c.post(f'/api/clusters/{CID}/vms/node1/qemu/{v}/start', json={})


# --- the start route ------------------------------------------------------------------------------

def test_a_refused_start_keeps_its_answer_and_is_audited_as_refused_with_the_guards_line(api, seed, db, pve):
    pve.p.held.add(101)
    r = _start(api, seed, pve)
    # the answer is what it was: Proxmox VE took the start and gave its task
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body['message'] == 'start successful for VM 101' and body['data'].startswith('UPID:node1:')
    assert pve.launched == [body['data']]
    # asked for, never said started
    assert _audit(db, 'vm.started') == []
    assert _audit(db, 'vm.start_requested') == [('alice', f'QEMU 101 on node1 - start requested [{CID}]', 'info')]
    (refused,) = _audit(db, 'vm.start_refused')
    assert refused[0] == 'alice' and refused[2] == 'warning'
    assert refused[1] == (f'QEMU 101 on node1 - start refused by the VM start guard: {GUARD_LINE.format(v=101)} '
                          f'[{CID}]')
    assert _audit(db, 'vm.start_failed') == []
    # the live view hears of it, and gets the guest's state and the task list again
    (said,) = [t for t in pve.told if t[0] == 'start_refused']
    assert said[1:4] == ('qemu', '101', {'node': 'node1', 'upid': body['data'], 'error': GUARD_LINE.format(v=101)})
    assert said[4:] == (CID, 'alice')
    assert ('push', CID) in pve.told
    assert pve.p.guests[101]['status'] == 'stopped'


def test_a_start_that_went_through_writes_nothing_more(api, seed, db, pve):
    r = _start(api, seed, pve)
    assert r.status_code == 200 and pve.launched
    assert [a for a in ('vm.start_refused', 'vm.start_failed', 'vm.started') if _audit(db, a)] == []
    assert len(_audit(db, 'vm.start_requested')) == 1
    assert not [t for t in pve.told if t[0] in ('start_refused', 'start_failed')]
    # no log is read for it
    assert not [c for c in pve.p.calls if c[1].endswith('/log')]


def test_a_start_that_failed_otherwise_is_audited_as_failed_with_its_status(api, seed, db, pve):
    pve.p.broken[101] = "unable to find configuration file for VM 101 on node 'node1'"
    assert _start(api, seed, pve).status_code == 200
    assert _audit(db, 'vm.start_refused') == []
    (failed,) = _audit(db, 'vm.start_failed')
    assert failed[0] == 'alice' and failed[2] == 'critical'
    assert failed[1] == ("QEMU 101 on node1 - start failed: unable to find configuration file for VM 101 on node "
                         f"'node1' [{CID}]")


def test_a_refusal_whose_log_cannot_be_read_is_told_by_its_status(pve):
    pve.p.held.add(101)
    upid, _ok = pve.p._start('node1', 101)
    pve.p.logs.pop(upid)
    refused, text = S.said(pve.mgr, 'node1', upid, pve.p.tasks[upid]['exitstatus'])
    assert refused is True and text == GUARD_STATUS.format(v=101).strip()
    # a hookscript of its own that fails is no refusal of the guard
    own = "hookscript error for 101 on pre-start: command '/var/lib/vz/snippets/mine.pl 101 pre-start' failed: exit code 1"
    assert S.said(pve.mgr, 'node1', upid, own) == (False, own)
    # neither is one that ends with exit code 0 in its words
    assert S.said(pve.mgr, 'node1', upid, GUARD_STATUS.format(v=101).replace('code 1', 'code 0'))[0] is False
    # no status at all: the last line of the log, without its prefix
    pve.p.logs[upid] = ['starting', 'TASK ERROR: start failed: QEMU exited with code 1']
    assert S.said(pve.mgr, 'node1', upid, '') == (False, 'start failed: QEMU exited with code 1')


def test_only_a_task_of_proxmox_ve_is_followed_and_never_twice(pve, monkeypatch):
    for upid in (None, '', 'OpaqueRef:1234', 'UPID:node1/../x:', 42):
        assert S.follow(pve.mgr, CID, 'node1', 101, 'qemu', upid, 'alice') is False
    assert S.follow(pve.mgr, CID, 'node1', 101, 'xen', 'UPID:node1:1:2:3:qmstart:101:root@pam:', 'alice') is False
    assert S.follow(None, CID, 'node1', 101, 'qemu', 'UPID:node1:1:2:3:qmstart:101:root@pam:', 'alice') is False
    assert pve.launched == []
    # the real launcher: one thread per task, a task already followed is not taken again
    monkeypatch.setattr(S, '_launch', REAL_LAUNCH)
    started = []
    monkeypatch.setattr(S.threading, 'Thread', lambda target, **kw: types.SimpleNamespace(
        start=lambda: started.append(target)))
    upid = 'UPID:node1:1:2:3:qmstart:101:root@pam:'
    assert S.follow(pve.mgr, CID, 'node1', 101, 'qemu', upid, 'alice') is True
    assert S.follow(pve.mgr, CID, 'node1', 101, 'qemu', upid, 'alice') is False
    # the fake knows no such task: it is let go after a few reads, and taken again after that
    started[0]()
    assert S.follow(pve.mgr, CID, 'node1', 101, 'qemu', upid, 'alice') is True
    started[1]()
    assert (CID, upid) not in S._followed


def test_the_same_task_id_on_two_clusters_is_followed_on_both(pve, monkeypatch):
    """MK Dec 2026 - a UPID names no cluster: two clusters with a node of one name can give
    the same one, and the second start was never followed."""
    monkeypatch.setattr(S, '_launch', REAL_LAUNCH)
    started = []
    monkeypatch.setattr(S.threading, 'Thread', lambda target, **kw: types.SimpleNamespace(
        start=lambda: started.append(target)))
    upid = 'UPID:node1:1:2:3:qmstart:101:root@pam:'
    assert S.follow(pve.mgr, 'cluster_a', 'node1', 101, 'qemu', upid, 'alice') is True
    assert S.follow(pve.mgr, 'cluster_b', 'node1', 101, 'qemu', upid, 'alice') is True
    assert S.follow(pve.mgr, 'cluster_b', 'node1', 101, 'qemu', upid, 'alice') is False
    assert {('cluster_a', upid), ('cluster_b', upid)} <= S._followed
    S._followed.clear()


def test_a_start_too_many_to_follow_is_said_unfollowed_not_failed(pve, db, monkeypatch):
    """At the bound nothing followed the start and nothing said so: a start that failed then
    went unseen. It is audited as not followed now, and not as failed."""
    monkeypatch.setattr(S, '_launch', REAL_LAUNCH)
    monkeypatch.setattr(S, 'FOLLOW_MAX', 1)
    monkeypatch.setattr(S.threading, 'Thread', lambda target, **kw: types.SimpleNamespace(start=lambda: None))
    try:
        assert S.follow(pve.mgr, CID, 'node1', 101, 'qemu', 'UPID:node1:1:2:3:qmstart:101:root@pam:', 'alice')
        assert S.follow(pve.mgr, CID, 'node1', 102, 'qemu', 'UPID:node1:1:2:4:qmstart:102:root@pam:',
                        'alice') is False
    finally:
        S._followed.clear()
    (said,) = _audit(db, 'vm.start_unmonitored')
    assert said[0] == 'alice' and 'QEMU 102 on node1' in said[1] and 'not followed' in said[1]
    assert _audit(db, 'vm.start_failed') == [] and _audit(db, 'vm.start_refused') == []


def test_a_start_without_a_thread_to_follow_it_is_said_unfollowed(pve, db, monkeypatch):
    monkeypatch.setattr(S, '_launch', REAL_LAUNCH)

    def no_thread(target, **kw):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(S.threading, 'Thread', no_thread)
    assert S.follow(pve.mgr, CID, 'node1', 101, 'qemu', 'UPID:node1:1:2:3:qmstart:101:root@pam:', 'alice') is False
    assert S._followed == set()
    (said,) = _audit(db, 'vm.start_unmonitored')
    assert 'no thread' in said[1]


def test_a_failed_start_from_the_api_names_the_address_it_was_asked_from(api, seed, db, pve, monkeypatch):
    """The follower runs in a thread of its own, after the request: the address is taken
    with the request and handed on, or the audit said 'system'."""
    pve.p.broken[101] = 'start failed: QEMU exited with code 1'
    later = []
    monkeypatch.setattr(S, '_launch', lambda upid, target, *args, **kw: later.append((target, args)) or True)
    assert _start(api, seed, pve).status_code == 200
    for target, args in later:
        target(*args)
    (row,) = [e for e in db.get_audit_log(limit=50, action='vm.start_failed') if e['action'] == 'vm.start_failed']
    requested = [e for e in db.get_audit_log(limit=50, action='vm.start_requested')
                 if e['action'] == 'vm.start_requested']
    assert row['ip_address'] and row['ip_address'] != 'system'
    assert row['ip_address'] == requested[0]['ip_address']


def test_a_task_that_cannot_be_read_is_let_go(pve):
    pve.mgr.get_task_status.side_effect = lambda node, upid: None
    assert S._wait(pve.mgr, 'node1', 'UPID:node1:1:2:3:qmstart:101:root@pam:', S.WAIT_S) is None
    assert pve.mgr.get_task_status.call_count == S.UNREAD_MAX
    # nor is one followed for longer than its wait
    pve.mgr.get_task_status.side_effect = lambda node, upid: {'status': 'running'}
    began = pve.clock[0]
    assert S._wait(pve.mgr, 'node1', 'UPID:node1:1:2:3:qmstart:101:root@pam:', 120) is None
    assert 120 < pve.clock[0] - began <= 120 + max(S.EVERY)


# --- the start of every guest of a node ----------------------------------------------------------

def test_the_start_of_every_guest_says_each_one_that_did_not_start(api, seed, db, pve):
    pve.p.held.add(101)
    pve.p.broken[103] = 'start failed: QEMU exited with code 1'
    api.set_manager(CID, pve.mgr)
    c = api.as_user(seed.user('bob', role='admin'))
    r = c.post(f'/api/clusters/{CID}/nodes/node1/guests/startall', json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['vms'] == [101, 102, 103]
    # asked for: the guests start in tasks of their own
    rows = [(e['action'], e['details']) for e in db.get_audit_log(limit=50, action='node.guests')]
    assert rows == [('node.guests_started', f'Node node1: start requested for 3 guest(s) (101, 102, 103) [{CID}]')]
    (refused,) = _audit(db, 'vm.start_refused')
    assert refused[0] == 'bob' and refused[1] == (
        f'QEMU 101 on node1 - start refused by the VM start guard (the start of every guest of node1): '
        f'{GUARD_LINE.format(v=101)} [{CID}]')
    (failed,) = _audit(db, 'vm.start_failed')
    assert failed[1] == (f'QEMU 103 on node1 - start failed (the start of every guest of node1): start failed: QEMU '
                         f'exited with code 1 [{CID}]')
    # the guard's words come from the log of 101's own start task, looked up by its id and type
    asked = [c[2] for c in pve.p.calls if c[1] == '/nodes/node1/tasks']
    assert [(a['vmid'], a['typefilter'], a['errors']) for a in asked] == [(101, 'qmstart', 1)]
    assert pve.p.guests[102]['status'] == 'running'


# --- the other starts that are not waited for -----------------------------------------------------

def _ha_manager(pve, posts):
    from pegaprox.core.manager import PegaProxManager
    m = PegaProxManager.__new__(PegaProxManager)
    m.id, m.logger = CID, MagicMock()
    m.config = types.SimpleNamespace(user='root@pam', host='10.0.0.1', name=CID)
    m.current_host, m.ha_config, m._using_api_token = '10.0.0.1', {}, False
    session = MagicMock()

    def post(url, **kw):
        posts.append(url)
        return pve.p.write('POST', url, data=kw.get('data'))
    session.post.side_effect = post
    session.get.return_value.status_code = 500
    m._create_session = lambda: session
    m._ha_clear_vm_lock = MagicMock(return_value=True)
    m._ha_move_vm_config = MagicMock(return_value=False)
    m._ha_fence_node = MagicMock(return_value=False)
    m._ha_node_back = MagicMock(return_value=False)
    m.get_task_status = pve.mgr.get_task_status
    m._api_get = pve.mgr._api_get
    return m


def test_the_node_ha_recovery_follows_the_start_it_sent(db, pve):
    pve.p.held.add(101)
    posts = []
    m = _ha_manager(pve, posts)
    # node2 failed, the config is not moved (it is on node1 already): the start goes on
    assert m._ha_start_vm_on_node(101, 'qemu', 'node1', 'node2') is True
    assert [p.rsplit('/api2/json', 1)[1] for p in posts] == ['/nodes/node1/qemu/101/status/start']
    (refused,) = _audit(db, 'vm.start_refused')
    assert refused[0] == 'system' and refused[1].startswith(
        'QEMU 101 on node1 - start refused by the VM start guard (HA recovery): VM 101 was not started: another '
        'node holds')


def test_the_start_of_the_guests_a_recovery_moved_names_who_asked(db, pve, monkeypatch):
    pve.p.held.add(102)
    posts = []
    m = _ha_manager(pve, posts)
    m.get_vm_resources = lambda *a, **k: [{'vmid': 102, 'node': 'node1', 'type': 'qemu', 'status': 'stopped'}]
    m._ha_hold_if_back = lambda rec: None
    from pegaprox.core import ha
    monkeypatch.setattr(ha, 'recovery_drop_guests', lambda *a: None)
    monkeypatch.setattr(ha, 'recovery_forget', lambda *a: None)
    listed = [{'run': 'r1', 'node': 'node2', 'moved': [102], 'held': [], 'guests_open': []}]
    assert m.ha_start_moved_vms(listed=listed, user='carol') == {102: True}
    (refused,) = _audit(db, 'vm.start_refused')
    assert refused[0] == 'carol' and '(start of a guest a recovery moved)' in refused[1]


def test_the_route_that_starts_the_moved_guests_hands_its_user_on(api, seed, db):
    m = api.make_fake_manager(cluster_id=CID)
    m.config.name = CID
    m.ha_interrupted_recoveries.return_value = [{'run': 'r1', 'node': 'node2', 'moved': [102], 'held': [],
                                                 'held_note': '', 'guests_open': []}]
    m.ha_start_moved_vms.return_value = {102: True}
    api.set_manager(CID, m)
    c = api.as_user(seed.user('carol', role='admin'))
    r = c.post(f'/api/clusters/{CID}/ha/interrupted-recoveries/start', json={'runs': ['r1']})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.ha_start_moved_vms.call_args.kwargs['user'] == 'carol'


def test_a_scheduled_start_is_followed(api, seed, db, pve):
    import pegaprox.api.schedules as sch
    pve.p.held.add(101)
    seed.user('adm', role='admin')
    pve.mgr.is_connected = True
    pve.mgr.config.paused = False
    pve.mgr._create_session.return_value.post.side_effect = lambda url, **kw: pve.p.write('POST', url)
    api.set_manager(CID, pve.mgr)
    sch.execute_scheduled_action({'id': 1, 'cluster_id': CID, 'vmid': 101, 'vm_type': 'qemu', 'action': 'start',
                                  'created_by': 'adm'})
    (refused,) = _audit(db, 'vm.start_refused')
    assert refused[0] == 'scheduler' and '(scheduled start)' in refused[1]


def test_the_failover_of_a_site_follows_its_start(db, pve):
    from pegaprox.background import site_recovery as sr
    pve.p.held.add(103)
    pve.mgr.id = CID
    assert sr._start_replicated_vm(pve.mgr, 103) == (True, '')
    (refused,) = _audit(db, 'vm.start_refused')
    assert refused[0] == 'system' and '(site recovery failover)' in refused[1]


# --- the guest recovery of the datastores waits for its start itself -----------------------------

@pytest.fixture
def recover(db, monkeypatch, pve):
    seed_domain()
    ocfs2_state.save_switch('ocfs2_enabled', True)
    pve.p.guests[101].update(status='running')
    monkeypatch.setitem(cluster_managers, CID, pve.mgr)
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {
        # a fresh look that saw the datastore mounted on every node
        'checked_at': H._now(), 'datastores': [{'storeid': 'ocfsdata', 'mounted_on': ['node1', 'node2', 'node3']}],
        'items': [{'code': 'paths_failed', 'node': 'node1', 'wwid': N.DATA, 'severity': 'critical'}],
        'views': {}}})
    clock = [1000.0]
    monkeypatch.setattr(D, '_mono', lambda: clock[0])
    monkeypatch.setattr(D, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    return pve


def test_the_guest_recovery_says_the_guards_refusal_and_audits_it(recover, db):
    recover.p.held.add(101)
    p = FL.make_plan('guests-recover', CID, recover.mgr, {'guests': [101], 'target': 'node2'})
    assert p.ok, p.public()['refusals']
    run = ocfs2_jobs.Run(CID, 'guests-recover', domain=N.CLUSTER, digest=p.digest(), user='root', ip='192.0.2.9')
    run.start()
    FL.runners()['guests-recover'](run, p)
    row = run.row()
    assert row['state'] == 'failed', row
    said = next(s['message'] for s in row['steps'] if s['step'] == 'start-101' and s['state'] == 'failed')
    assert said == f'VM 101 did not start on node2: the VM start guard refused it: {GUARD_LINE.format(v=101)}'
    (refused,) = _audit(db, 'vm.start_refused')
    assert refused[0] == 'root' and refused[1] == (
        f'QEMU 101 on node2 - start refused by the VM start guard (guests-recover of the OCFS2 datastores): '
        f'{GUARD_LINE.format(v=101)} [{CID}]')
    assert [e['ip_address'] for e in db.get_audit_log(limit=5, action='vm.start_refused')] == ['192.0.2.9']
    assert recover.p.guests[101]['node'] == 'node2' and recover.p.guests[101]['status'] == 'stopped'


def test_a_guest_recovery_whose_start_went_through_audits_no_start(recover, db):
    p = FL.make_plan('guests-recover', CID, recover.mgr, {'guests': [101], 'target': 'node2'})
    run = ocfs2_jobs.Run(CID, 'guests-recover', domain=N.CLUSTER, digest=p.digest(), user='root')
    run.start()
    FL.runners()['guests-recover'](run, p)
    assert run.row()['state'] == 'done', run.row()
    assert _audit(db, 'vm.start_refused') == [] and _audit(db, 'vm.start_failed') == []


def test_the_guard_line_in_the_module_is_the_one_the_node_script_prints():
    # the hookscript of the guard and its holder write these words (packaging/ocfs2/ocfs2-vmlock)
    import os
    from _ocfs2_scripts import PKG
    text = open(os.path.join(PKG, 'ocfs2-vmlock'), encoding='utf-8').read()
    assert 'pegaprox-ocfs2-vmlock: VM %s was not started: another node holds %s' in text
    assert "put \"$VMID.refused\" \"VM $VMID was not started: another node holds" in text
    assert S.GUARD_LINE.search('pegaprox-ocfs2-vmlock: ' + GUARD_LINE.format(v=9122)).group(1) == GUARD_LINE.format(
        v=9122)
    assert S.GUARD_STATUS.search(GUARD_STATUS.format(v=9122))
    assert json.dumps(S.GUARD_STATUS.pattern)
