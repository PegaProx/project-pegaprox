"""The Incus arms of the phase 3a routes (api/vms.py, groups.py, nodes.py, settings.py,
schedules.py): moves, maintenance, node updates and the rolling update, backups, apt, the
system log and the node shell of a member.

A caller who is not signed in gets the 401, one without the permission (or confined where
the route wants the whole cluster) the 403, before anything reaches the manager, Incus or
SSH. One who may gets the manager method called with the PVE arguments; a write that the
policy guards (a move, a backup) with caller=, the Caller of the identity the route checked,
and the manager refuses one without it (403, fail closed). A node name that is no member is
refused before the manager dials anything.

The manager methods are those of the slices still to come (core/incus_migrate.py,
incus_maintenance.py, incus_ssh.py, incus_backups.py): a recorder stands in for each, on a
real IncusManager on the protocol fake, and the routes are let through the gate as the
integrator lists them.

MK Dec 2026 (#542)
"""
import json
import time

import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus_routes, rolling_runs
from pegaprox.core.config import save_config
from pegaprox.core.incus_policy import ADMIN, USER, Caller, caller_refusal
from pegaprox.core.manager import UnreadDict, UnreadList
from pegaprox.models.tasks import MaintenanceTask, UpdateTask
from test_ha_api import _admin

CID = 'inc0seam3'
OP = '00000000-0000-4000-8000-0000000003aa'

ENDPOINTS = {
    'vms.migrate_vm_api', 'vms.migrate_check_api', 'vms.bulk_migrate_api', 'vms.set_maintenance_mode',
    'vms.get_maintenance_status', 'vms.exit_maintenance_mode_api', 'vms.acknowledge_maintenance_warning',
    'vms.maintenance_capacity_preview_api', 'vms.maintenance_evacuation_plan', 'vms.get_node_progress',
    'vms.start_node_update', 'vms.get_update_status', 'vms.clear_update_status_api', 'vms.get_vm_backups',
    'vms.create_vm_backup', 'vms.delete_vm_backup',
    'groups.get_node_apt_updates_api', 'groups.refresh_node_apt_api',
    'settings.check_cluster_updates', 'settings.get_cluster_update_status', 'settings.start_rolling_update',
    'settings.cancel_rolling_update', 'settings.resume_rolling_update', 'settings.clear_rolling_update_status',
    'settings.get_rolling_update_history', 'settings.get_rolling_update_plan',
    'schedules.get_update_schedule', 'schedules.set_update_schedule', 'schedules.delete_update_schedule',
    'nodes.get_node_syslog_api', '__flask_sock.node_shell_websocket_proxy',
}


class Recorder:
    """A manager method as the slices build it. guarded: refuses a call without a valid
    caller with the Refusal of incus_policy, as every policy write does."""

    def __init__(self, answer=None, guarded=False):
        self.calls = []
        self.answer = answer
        self.guarded = guarded

    def __call__(self, *args, **kw):
        self.calls.append((args, kw))
        if self.guarded:
            no = caller_refusal(kw.get('caller'), CID)
            if no is not None:
                return no.result()
        answer = self.answer(*args, **kw) if callable(self.answer) else self.answer
        return {'success': True, 'task': OP} if answer is None else answer


def _maint_task(node, *a, **kw):
    t = MaintenanceTask(node)
    t.status = 'evacuating'
    return t


def _update_task(node, *a, **kw):
    t = UpdateTask(node, reboot=False)
    t.status = 'updating'
    return t


# what each manager method answers; True: a policy write, refused without a caller
STUBS = {
    'migrate_vm_manual': (None, True),
    'migration_check': ({'live_ok': False, 'blocks': [{'code': 'INCUS_RUNNING', 'text': 'It runs'}],
                         'warnings': []}, False),
    'enter_maintenance_mode': (_maint_task, False),
    'exit_maintenance_mode': (True, False),
    'refresh_maintenance_status': ({}, False),
    'get_maintenance_status': ({'maintenance_mode': True, 'status': 'evacuating'}, False),
    'start_node_update': (_update_task, False),
    'get_update_status': ({'is_updating': True, 'status': 'updating'}, False),
    'clear_update_status': (True, False),
    'get_backups': ([{'name': 'backup0', 'volid': 'backup0'}], False),
    'backup_vm': ({'success': True, 'task': OP, 'name': 'backup0'}, True),
    'delete_backup': (None, True),
    'get_node_apt_updates': ([{'Package': 'incus', 'Version': '7.0.3'}], False),
    'refresh_node_apt': ({'success': True, 'task': None}, False),
    'get_node_syslog': ([{'n': 0, 't': 'Dec 24 incus-1 incusd[1]: started'}], False),
}

# (method, path below /api/clusters/<cid>, body, the stubs it reaches, the account refused)
ROUTES = [
    ('post', '/vms/incus1/lxc/{ct}/migrate', {'target': 'incus2', 'online': False}, ['migrate_vm_manual'], 'viewer'),
    ('get', '/vms/incus1/lxc/{ct}/migrate-check?target=incus2', None, ['migration_check'], 'viewer'),
    ('post', '/vms/bulk-migrate', {'vms': [{'vmid': '{ct}', 'node': 'incus1', 'type': 'lxc'}], 'target': 'incus2',
                                   'online': False}, ['migrate_vm_manual'], 'viewer'),
    ('put', '/nodes/incus2/maintenance', {'enable': True, 'mode': 'migrate'}, ['enter_maintenance_mode'], 'viewer'),
    ('delete', '/nodes/incus2/maintenance', None, ['exit_maintenance_mode'], 'viewer'),
    ('post', '/nodes/incus2/maintenance/acknowledge', {}, [], 'viewer'),
    ('get', '/nodes/incus2/maintenance-preview', None, [], 'viewer'),
    ('get', '/nodes/incus2/maintenance-plan', None, [], 'viewer'),
    ('get', '/nodes/incus2/maintenance', None, ['get_maintenance_status'], 'confined'),
    ('get', '/node-progress', None, [], 'anon-only'),
    ('post', '/nodes/incus2/update', {'force': True, 'reboot': False}, ['start_node_update'], 'viewer'),
    ('get', '/nodes/incus2/update', None, ['get_update_status'], 'confined'),
    ('delete', '/nodes/incus2/update', None, ['clear_update_status'], 'viewer'),
    ('get', '/vms/incus1/lxc/{ct}/backups', None, ['get_backups'], 'confined'),
    ('post', '/vms/incus1/lxc/{ct}/backups/create', {}, ['backup_vm'], 'viewer'),
    ('delete', '/vms/incus1/lxc/{ct}/backups/backup0', None, ['delete_backup'], 'viewer'),
    ('get', '/nodes/incus2/apt/updates', None, ['get_node_apt_updates'], 'confined'),
    ('post', '/nodes/incus2/apt/refresh', {}, ['refresh_node_apt'], 'viewer'),
    ('get', '/nodes/incus2/syslog', None, ['get_node_syslog'], 'confined'),
    ('post', '/updates/check', {'force': True}, ['refresh_node_apt', 'get_node_apt_updates'], 'viewer'),
    ('get', '/updates/status', None, [], 'anon-only'),
    ('post', '/updates/rolling/clear', {}, [], 'viewer'),
    ('get', '/updates/rolling/history', None, [], 'anon-only'),
    ('get', '/updates/rolling/plan', None, [], 'viewer'),
    ('delete', '/updates/rolling', None, [], 'viewer'),
    ('post', '/updates/rolling/resume', {}, [], 'viewer'),
    ('get', '/updates/schedule', None, [], 'anon-only'),
    ('post', '/updates/schedule', {'enabled': False}, [], 'viewer'),
    ('delete', '/updates/schedule', None, [], 'viewer'),
]


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_member('incus2')
    f.add_instance('web1', location='incus1', status='Stopped')
    f.add_instance('vm1', itype='virtual-machine', location='incus1')
    yield f
    f.stop()


@pytest.fixture
def no_ssh(monkeypatch):
    """Nothing here may open an SSH connection: the SSH fake is the only peer of the tests."""
    import paramiko
    opened = []

    class _Refused:
        def __init__(self, *a, **k):
            opened.append(a)
            raise AssertionError('an SSH client was opened')
    monkeypatch.setattr(paramiko, 'SSHClient', _Refused)
    return opened


@pytest.fixture
def env(api, seed, db, fake, monkeypatch, no_ssh):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    import pegaprox.api.settings as settings_mod
    settings_mod._update_check_cache.clear()
    rolling_runs.reset_for_tests()
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    rows = {r['name']: r['vmid'] for r in mgr.get_vm_resources()}
    stubs = {}
    for name, (answer, guarded) in STUBS.items():
        stubs[name] = Recorder(answer, guarded)
        monkeypatch.setattr(mgr, name, stubs[name], raising=False)
    yield api, mgr, {'ct': rows['web1'], 'vm': rows['vm1']}, stubs
    _worker_gone()
    rolling_runs.reset_for_tests()
    settings_mod._update_check_cache.clear()
    stop_incus_managers(ppglobals.cluster_managers)


def _worker_gone(seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline and rolling_runs._live:
        time.sleep(0.01)


def _hit(client, method, path, body, ids):
    path = path.format(**ids)
    kw = {}
    if body is not None:
        kw['json'] = json.loads(json.dumps(body).replace('"{ct}"', str(ids['ct'])))
    return getattr(client, method)(f'/api/clusters/{CID}{path}', **kw)


def _confined(api, seed, ids):
    """A viewer that reaches the cluster through a VM ACL row on vm1 alone (incus1)."""
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    narrow = api.as_user(seed.user('narrow', role='viewer'))
    seed.vm_acl(CID, ids['vm'], ['narrow'])
    invalidate_vm_acls_cache()
    return narrow


def _calls(stubs):
    return sum(len(s.calls) for s in stubs.values())


@pytest.mark.parametrize('method,path,body,reached,refused', ROUTES, ids=[f'{r[0]} {r[1]}' for r in ROUTES])
def test_who_is_asked_before_the_manager_and_the_admin_gets_through(env, seed, fake, no_ssh, method, path, body,
                                                                     reached, refused):
    api, mgr, ids, stubs = env
    fake.clear_calls()
    r = _hit(api.anon(), method, path, body, ids)
    assert r.status_code == 401, (r.status_code, r.data)
    if refused == 'viewer':
        r = _hit(api.as_user(seed.user('looker', role='viewer')), method, path, body, ids)
        assert r.status_code == 403, (r.status_code, r.data)
    elif refused == 'confined':
        r = _hit(_confined(api, seed, ids), method, path, body, ids)
        assert r.status_code == 403, (r.status_code, r.data)
    assert _calls(stubs) == 0, {n: s.calls for n, s in stubs.items() if s.calls}
    assert [c for c in fake.calls if c.method != 'GET'] == [] and no_ssh == []

    if path.endswith('/maintenance/acknowledge'):
        mgr.nodes_in_maintenance['incus2'] = MaintenanceTask('incus2')
    r = _hit(_admin(api, seed), method, path, body, ids)
    # no route falls through to the Proxmox VE code behind its arm (it ends in a 500 here)
    got = r.get_json()
    assert r.status_code < 500 and not (isinstance(got, dict) and got.get('code') == 'NOT_ON_INCUS'), \
        (r.status_code, r.data)
    if path in ('/updates/rolling', '/updates/rolling/resume'):
        assert r.status_code == 400, r.data          # no run to cancel or continue
    else:
        assert r.status_code == 200, (r.status_code, r.data)
    for name in reached:
        assert stubs[name].calls, (name, r.get_json())
    # nothing but the stand-ins acted: no write went to Incus, nobody dialled SSH
    assert [c for c in fake.calls if c.method != 'GET'] == [] and no_ssh == []


def test_the_moves_hand_the_checked_caller_on(env, seed):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    r = admin.post(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/migrate",
                   json={'target': 'incus2', 'online': False, 'restart': True})
    assert r.status_code == 200 and r.get_json()['task'] == OP, r.data
    args, kw = stubs['migrate_vm_manual'].calls[-1]
    assert args == ('incus1', ids['ct'], 'lxc', 'incus2', False, {'restart': True})
    assert isinstance(kw['caller'], Caller) and kw['caller'].kind == ADMIN and kw['caller'].username == 'root'
    # the bulk one without a run: each move for the same caller
    r = admin.post(f'/api/clusters/{CID}/vms/bulk-migrate',
                   json={'vms': [{'vmid': ids['ct'], 'node': 'incus1', 'type': 'lxc'}], 'target': 'incus2',
                         'online': False})
    assert r.status_code == 200 and r.get_json()['successful'] == 1, r.data
    args, kw = stubs['migrate_vm_manual'].calls[-1]
    assert args[:5] == ('incus1', ids['ct'], 'lxc', 'incus2', False) and kw['caller'].kind == ADMIN
    # a plain user moves as one
    plain = api.as_user(seed.user('plain', role='user'))
    r = plain.post(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/migrate", json={'target': 'incus2'})
    assert r.status_code == 200, r.data
    assert stubs['migrate_vm_manual'].calls[-1][1]['caller'].kind == USER


def test_a_move_without_a_caller_is_the_managers_403(env, seed, monkeypatch):
    """What a route answers when it hands no caller on: the manager's refusal, never a move.
    The routes hand one on (above); this pins that the refusal goes out as it was said."""
    from pegaprox.api import vms
    api, mgr, ids, stubs = env
    monkeypatch.setattr(vms, 'incus_caller', lambda user, cid: None)
    admin = _admin(api, seed)
    r = admin.post(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/migrate", json={'target': 'incus2'})
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_NO_CALLER', r.data
    r = admin.post(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/backups/create", json={})
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_NO_CALLER', r.data
    r = admin.delete(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/backups/backup0")
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_NO_CALLER', r.data


def test_a_move_names_a_member_and_takes_no_target_storage(env, seed, fake):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    base = f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/migrate"
    r = admin.post(base, json={'target': 'pve9'})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_NOT_A_MEMBER', r.data
    r = admin.post(base, json={'target': 'incus2', 'targetstorage': 'local-lvm'})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_NO_TARGETSTORAGE', r.data
    r = admin.post(base, json={'target': 'incus2', 'restart': 'yes'})
    assert r.status_code == 400
    r = admin.post(f'/api/clusters/{CID}/vms/bulk-migrate',
                   json={'vms': [{'vmid': ids['ct'], 'node': 'incus1', 'type': 'lxc'}], 'target': 'pve9'})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_NOT_A_MEMBER', r.data
    assert stubs['migrate_vm_manual'].calls == []


def test_the_move_check_answers_what_the_manager_said(env, seed, monkeypatch):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    r = admin.get(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/migrate-check?target=incus2")
    body = r.get_json()
    assert r.status_code == 200 and body['supported'] is True and body['live_ok'] is False, body
    assert body['blocks'] == [{'code': 'INCUS_RUNNING', 'text': 'It runs'}] and body['refused'] == 'It runs'
    assert stubs['migration_check'].calls[-1][0] == (ids['ct'], 'lxc', 'incus2')
    monkeypatch.setattr(mgr, 'migration_check', Recorder(UnreadDict('the guest was not read')), raising=False)
    r = admin.get(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/migrate-check")
    assert r.status_code >= 500 and r.get_json()['code'] == 'PVE_READ_FAILED', r.data


def test_a_name_that_is_no_member_reaches_nothing(env, seed, no_ssh):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    for method, path, body in (('get', '/nodes/pve1/syslog', None), ('get', '/nodes/pve1/apt/updates', None),
                               ('post', '/nodes/pve1/apt/refresh', {}),
                               ('post', '/nodes/pve1/update', {'force': True, 'reboot': False}),
                               ('put', '/nodes/pve1/maintenance', {'enable': True}),
                               ('get', '/nodes/pve1/maintenance-preview', None)):
        r = getattr(admin, method)(f'/api/clusters/{CID}{path}', **({} if body is None else {'json': body}))
        assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NOT_A_MEMBER', (path, r.status_code, r.data)
    assert _calls(stubs) == 0 and no_ssh == []


def test_the_members_not_read_are_no_answer(env, seed, monkeypatch):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    monkeypatch.setattr(mgr, 'get_node_status', lambda: UnreadDict('the members were not read yet'))
    r = admin.get(f'/api/clusters/{CID}/nodes/incus2/syslog')
    assert r.status_code >= 500 and r.get_json()['code'] == 'PVE_READ_FAILED', r.data
    assert _calls(stubs) == 0


def test_an_unread_answer_of_a_member_is_no_empty_one(env, seed, monkeypatch):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    for name, path in (('get_node_apt_updates', '/nodes/incus2/apt/updates'), ('get_node_syslog', '/nodes/incus2/syslog'),
                       ('get_backups', f"/vms/incus1/lxc/{ids['ct']}/backups")):
        monkeypatch.setattr(mgr, name, Recorder(UnreadList('over SSH, no answer')), raising=False)
        r = admin.get(f'/api/clusters/{CID}{path}')
        assert r.status_code >= 500 and r.get_json()['code'] == 'PVE_READ_FAILED', (name, r.status_code, r.data)
    monkeypatch.setattr(mgr, 'refresh_node_apt', Recorder({'success': False, 'error': 'apt-get update failed',
                                                           'http_status': 502}), raising=False)
    r = admin.post(f'/api/clusters/{CID}/nodes/incus2/apt/refresh', json={})
    assert r.status_code == 502 and r.get_json()['error'] == 'apt-get update failed'


def test_a_refresh_of_the_package_lists_is_audited_with_who_asked(env, seed, monkeypatch):
    """It runs apt-get update on the member: who asked, from where, and how it went is in the log."""
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    assert admin.post(f'/api/clusters/{CID}/nodes/incus2/apt/refresh', json={}).status_code == 200
    monkeypatch.setattr(mgr, 'refresh_node_apt', Recorder({'success': False, 'error': 'apt-get update failed',
                                                           'http_status': 502}), raising=False)
    assert admin.post(f'/api/clusters/{CID}/nodes/incus2/apt/refresh', json={}).status_code == 502
    rows = seed.db.conn.execute("SELECT user, details, ip_address FROM audit_log WHERE action = 'node.apt_refresh' "
                                "ORDER BY id").fetchall()
    assert [r[0] for r in rows] == ['root', 'root'] and all(r[2] for r in rows), rows
    assert 'incus2 refreshed' in rows[0][1] and 'not refreshed: apt-get update failed' in rows[1][1], rows


def test_the_maintenance_mode_comes_from_the_list(env, seed):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    url = f'/api/clusters/{CID}/nodes/incus2/maintenance'
    for bad in ('refresh-migrate', 'heal', 'evacuate; rm -rf /', 3):
        r = admin.put(url, json={'enable': True, 'mode': bad})
        assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_BAD_MODE', (bad, r.data)
    assert stubs['enter_maintenance_mode'].calls == []
    r = admin.put(url, json={'enable': True, 'mode': 'live-migrate'})
    assert r.status_code == 200 and r.get_json()['task']['status'] == 'evacuating', r.data
    assert stubs['enter_maintenance_mode'].calls[-1] == (('incus2',), {'skip_evacuation': False, 'who': 'root',
                                                                      'mode': 'live-migrate'})
    # the exit: a full restore, or skip, which leaves the guests where they are
    assert admin.delete(url).status_code == 200
    assert stubs['exit_maintenance_mode'].calls[-1] == (('incus2',), {'who': 'root', 'restore_mode': None})
    assert admin.delete(url, json={'restore_mode': 'skip'}).status_code == 200
    assert stubs['exit_maintenance_mode'].calls[-1][1]['restore_mode'] == 'skip'
    assert admin.put(url, json={'enable': False, 'restore_mode': 'skip'}).status_code == 200
    assert stubs['exit_maintenance_mode'].calls[-1][1]['restore_mode'] == 'skip'
    r = admin.delete(url + '?restore_mode=move-back')
    assert r.status_code == 400 and len(stubs['exit_maintenance_mode'].calls) == 3


def test_enable_is_true_or_false_and_a_string_evacuates_nothing(env, seed):
    """{"enable": "false"} is a string that reads as true: it would evacuate the member a
    client meant to bring back. A 400, and neither the evacuation nor the restore is called."""
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    url = f'/api/clusters/{CID}/nodes/incus2/maintenance'
    for bad in ('false', '0', 'true', 1, 0, None, [], {}):
        r = admin.put(url, json={'enable': bad})
        assert r.status_code == 400 and r.get_json()['field'] == 'enable', (bad, r.data)
    assert stubs['enter_maintenance_mode'].calls == [] and stubs['exit_maintenance_mode'].calls == []
    assert admin.put(url, json={'enable': False}).status_code == 200
    assert len(stubs['exit_maintenance_mode'].calls) == 1 and stubs['enter_maintenance_mode'].calls == []


def test_an_evacuation_the_manager_refused_is_a_409(env, seed, monkeypatch):
    """The last online member, say: the task comes back failed before anything went out."""
    api, mgr, ids, stubs = env

    def refused(node, **kw):
        t = MaintenanceTask(node)
        t.status, t.error, t.code = 'failed', 'incus2 is the last online member', 'INCUS_LAST_MEMBER'
        return t
    monkeypatch.setattr(mgr, 'enter_maintenance_mode', refused, raising=False)
    r = _admin(api, seed).put(f'/api/clusters/{CID}/nodes/incus2/maintenance', json={'enable': True})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_LAST_MEMBER', r.data


def test_the_capacity_preview_of_a_member(env, seed, monkeypatch):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    status = {'incus1': {'status': 'online', 'mem_used': 1 << 30, 'mem_total': 4 << 30, 'mem_percent': 25.0},
              'incus2': {'status': 'online', 'mem_used': 3 << 30, 'mem_total': 4 << 30, 'mem_percent': 75.0}}
    guests = [{'vmid': 7, 'node': 'incus2', 'status': 'running', 'type': 'qemu', 'mem': 2 << 30},
              {'vmid': 8, 'node': 'incus2', 'status': 'stopped', 'type': 'lxc', 'mem': 0}]
    monkeypatch.setattr(mgr, 'get_node_status', lambda: status)
    monkeypatch.setattr(mgr, 'get_vm_resources', lambda *a, **k: guests)
    r = admin.get(f'/api/clusters/{CID}/nodes/incus2/maintenance-preview?threshold=70')
    body = r.get_json()
    assert r.status_code == 200 and body['guest_count'] == 1 and body['nodes'][0]['projected_pct'] == 75.0, body
    assert body['over_threshold'] == ['incus1'] and body['headroom_sufficient'] is False
    monkeypatch.setattr(mgr, 'get_vm_resources', lambda *a, **k: UnreadList('not read'))
    r = admin.get(f'/api/clusters/{CID}/nodes/incus2/maintenance-preview')
    assert r.status_code >= 500 and r.get_json()['code'] == 'PVE_READ_FAILED', r.data


def test_a_backup_takes_its_expiry_and_no_storage(env, seed):
    api, mgr, ids, stubs = env
    admin = _admin(api, seed)
    url = f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/backups/create"
    r = admin.post(url, json={'storage': 'local', 'mode': 'snapshot'})
    assert r.status_code == 200 and r.get_json() == {'success': True, 'task': OP, 'name': 'backup0'}, r.data
    args, kw = stubs['backup_vm'].calls[-1]
    assert args == ('incus1', ids['ct'], 'lxc') and kw['expires_in'] == 7 * 86400 and kw['storage'] == 'local'
    assert kw['name'] is None and kw['instance_only'] is False and kw['optimized'] is False
    r = admin.post(url, json={'name': 'before-upgrade', 'expires_in': 3600, 'instance_only': True})
    assert r.status_code == 200
    assert stubs['backup_vm'].calls[-1][1]['name'] == 'before-upgrade'
    for bad in ({'name': '../x'}, {'expires_in': 10}, {'expires_in': True}, {'optimized': 'yes'}):
        assert admin.post(url, json=bad).status_code == 400, bad
    assert len(stubs['backup_vm'].calls) == 2
    # a delete names a backup of the URL's guest, by a name Incus could have given it (x;y is one,
    # incus_backups.valid_backup_name), and none it would refuse
    for bad in ('x*y', '_x', 'x%20y'):
        r = admin.delete(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/backups/{bad}")
        assert r.status_code == 400 and stubs['delete_backup'].calls == [], bad


def test_the_node_shell_of_a_member_logs_in_at_its_address(env, seed, monkeypatch):
    """The node shell is the one of every cluster: the address is the member's from the
    manager (member_node_ip), never one the page sends, and the login the operator's."""
    import paramiko
    from urllib.parse import urlencode
    from pegaprox.utils.realtime import create_ws_token
    api, mgr, ids, stubs = env
    seed.user('root', role='admin')
    dialled = []

    class _Ssh:
        def set_missing_host_key_policy(self, *a):
            pass

        def load_host_keys(self, *a):
            pass

        def connect(self, **kw):
            dialled.append(kw)
            raise paramiko.AuthenticationException('no')

        def close(self):
            pass
    monkeypatch.setattr(paramiko, 'SSHClient', _Ssh)
    monkeypatch.setattr(mgr, 'member_node_ip', lambda node: {'incus1': '192.0.2.61', 'incus2': '192.0.2.62'}.get(node))

    class _Ws:
        def __init__(self, creds=None):
            self.sent, self.creds = [], creds

        def send(self, data):
            self.sent.append(json.loads(data))

        def receive(self, timeout=None):
            return json.dumps(self.creds)

        def close(self, *a, **k):
            pass
    view = api.app.view_functions['__flask_sock.node_shell_websocket_proxy'].__wrapped__
    q = urlencode({'token': create_ws_token('root', 'admin')})
    ws = _Ws({'username': 'debian', 'password': 'typed'})
    with api.app.test_request_context(f'/api/clusters/{CID}/nodes/incus2/shellws?{q}&ip=203.0.113.9'):
        view(ws, CID, 'incus2')
    assert [d['hostname'] for d in dialled] == ['192.0.2.62'] and dialled[0]['username'] == 'debian', ws.sent
    # a name that is no member opens nothing
    ws = _Ws({'username': 'root', 'password': 'x'})
    q = urlencode({'token': create_ws_token('root', 'admin')})
    with api.app.test_request_context(f'/api/clusters/{CID}/nodes/pve1/shellws?{q}'):
        view(ws, CID, 'pve1')
    assert len(dialled) == 1 and ws.sent[-1]['status'] == 'error', ws.sent
    # nor for one without node.shell
    seed.user('looker', role='viewer')
    ws = _Ws({'username': 'root', 'password': 'x'})
    q = urlencode({'token': create_ws_token('looker', 'viewer')})
    with api.app.test_request_context(f'/api/clusters/{CID}/nodes/incus2/shellws?{q}'):
        view(ws, CID, 'incus2')
    assert len(dialled) == 1 and ws.sent[-1] == {'status': 'error', 'message': 'Permission denied'}, ws.sent
