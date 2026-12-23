"""The power route and the task routes of an Incus cluster through the real app: a stop
answers with the operation id, the task list, a member's tasks, the log and the status of
one, a cancel, the answers for a guest that is not in a state for it, and a caller who
holds one guest only sees, reads and cancels the tasks of that one.

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity, wait_for
from _incus_fake import IncusFake
from pegaprox.core.config import save_config
from test_ha_api import _admin

CID = 'inc0task'


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_member('incus2')
    f.add_project('tenant-a')
    f.add_instance('web1', location='incus1')
    f.add_instance('vm1', project='tenant-a', itype='virtual-machine', location='incus2')
    yield f
    f.stop()


@pytest.fixture
def cluster(api, seed, db, fake):
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    yield api, _admin(api, seed), mgr
    stop_incus_managers(ppglobals.cluster_managers)


def _vmid(mgr, name):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name)


def _ok(r):
    assert r.status_code == 200, (r.status_code, r.data[:300])
    return r.get_json()


def _done(mgr, node, upid):
    return wait_for(lambda: (mgr.get_task_status(node, upid) or {}).get('status') == 'stopped')


def test_a_stop_through_the_route_and_its_task(cluster, fake, db):
    _api, admin, mgr = cluster
    web = _vmid(mgr, 'web1')
    got = _ok(admin.post(f'/api/clusters/{CID}/vms/incus1/lxc/{web}/stop', json={}))
    upid = got['data']
    assert fake.instance('web1')['_actions'] == [{'action': 'stop', 'force': True}]
    assert db.get_audit_log(limit=5, action='vm.stopped')
    assert _done(mgr, 'incus1', upid)

    tasks = _ok(admin.get(f'/api/clusters/{CID}/tasks'))
    mine = next(t for t in tasks if t['upid'] == upid)
    assert (mine['type'], mine['status'], mine['node'], mine['vmid']) == ('vzstop', 'OK', 'incus1', web)
    assert mine['pegaprox_user'] == 'root'
    on_node = _ok(admin.get(f'/api/clusters/{CID}/nodes/incus1/tasks?vmid={web}'))
    assert [t['upid'] for t in on_node] == [upid]
    assert _ok(admin.get(f'/api/clusters/{CID}/nodes/incus2/tasks?vmid={web}')) == []
    log = _ok(admin.get(f'/api/clusters/{CID}/nodes/incus1/tasks/{upid}/log'))
    assert log['lines'][0] == 'Stopping instance' and log['lines'][-1] == 'TASK OK'
    assert 'by root' in log['log']
    st = _ok(admin.get(f'/api/clusters/{CID}/nodes/incus1/tasks/{upid}/status'))
    assert st == {'status': 'stopped', 'exitstatus': 'OK', 'type': 'vzstop', 'id': str(web), 'node': 'incus1',
                  'starttime': mine['starttime'], 'upid': upid}


def test_what_the_power_route_answers_when_it_does_not_go(cluster, fake):
    _api, admin, mgr = cluster
    web, vm = _vmid(mgr, 'web1'), _vmid(mgr, 'vm1')
    r = admin.post(f'/api/clusters/{CID}/vms/incus1/lxc/{web}/start', json={})
    assert r.status_code == 409 and r.get_json()['error'] == f'CT {web} is already running'
    assert admin.post(f'/api/clusters/{CID}/vms/incus2/lxc/{vm}/stop', json={}).status_code == 400
    assert admin.post(f'/api/clusters/{CID}/vms/incus2/qemu/99999/stop', json={}).status_code == 404
    assert admin.post(f'/api/clusters/{CID}/vms/incus2/qemu/{vm}/hibernate', json={}).status_code == 400
    assert not [c for c in fake.calls if c.method == 'PUT']


def test_a_cancel_through_the_route(cluster, fake):
    _api, admin, mgr = cluster
    fake.plan_operation(hold=True, may_cancel=True)
    upid = _ok(admin.post(f'/api/clusters/{CID}/vms/incus2/qemu/{_vmid(mgr, "vm1")}/shutdown', json={}))['data']
    assert _ok(admin.delete(f'/api/clusters/{CID}/nodes/incus2/tasks/{upid}'))['success'] is True
    assert _done(mgr, 'incus2', upid)
    assert mgr.get_task_status('incus2', upid)['exitstatus'] == 'Cancelled'
    # an id that is none, or a node that is none, never reaches Incus
    fake.clear_calls()
    for bad in ('UPID:pve1:1:2:3:qmstop:100:root@pam:', '..%2Fcertificates'):
        assert admin.delete(f'/api/clusters/{CID}/nodes/incus2/tasks/{bad}').status_code == 400
    assert admin.get(f'/api/clusters/{CID}/nodes/incus2/tasks/{upid}x/log').status_code == 400
    assert fake.calls == []


def _confined(seed):
    """A user who reaches the cluster through the ACL of one guest only (tests/test_aikido_bola.py)."""
    seed.tenant('tenant_iso', clusters=['cluster_other'])
    return seed.user('alice', role='user', tenant_id='tenant_iso')


def test_a_caller_who_holds_one_guest_sees_and_cancels_its_tasks_only(cluster, fake, seed):
    api, admin, mgr = cluster
    web, vm = _vmid(mgr, 'web1'), _vmid(mgr, 'vm1')
    alice = _confined(seed)
    seed.vm_acl(CID, web, users=['alice'], inherit_role=True)
    client = api.as_user(alice)

    fake.plan_operation(hold=True, may_cancel=True)
    hers = _ok(client.post(f'/api/clusters/{CID}/vms/incus1/lxc/{web}/shutdown', json={}))['data']
    assert client.post(f'/api/clusters/{CID}/vms/incus2/qemu/{vm}/stop', json={}).status_code == 403
    fake.plan_operation(hold=True, may_cancel=True)
    theirs = _ok(admin.post(f'/api/clusters/{CID}/vms/incus2/qemu/{vm}/shutdown', json={}))['data']
    # and one of no guest, from the CLI
    fake.plan_operation(hold=True, may_cancel=True)
    image = fake._new_op('default', 'Downloading image', {}, 'incus1', None).id
    assert mgr.refresh_cache(force=True)

    assert {t['upid'] for t in _ok(admin.get(f'/api/clusters/{CID}/tasks'))} >= {hers, theirs, image}
    assert [t['upid'] for t in _ok(client.get(f'/api/clusters/{CID}/tasks'))] == [hers]
    assert [t['upid'] for t in _ok(client.get(f'/api/clusters/{CID}/nodes/incus2/tasks'))] == []
    for upid, node in ((theirs, 'incus2'), (image, 'incus1')):
        for path in ('log', 'status'):
            r = client.get(f'/api/clusters/{CID}/nodes/{node}/tasks/{upid}/{path}')
            assert r.status_code == 403, (upid, path, r.data)
    assert client.delete(f'/api/clusters/{CID}/nodes/incus2/tasks/{theirs}').status_code == 403
    assert client.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{image}').status_code == 409
    assert len(fake.calls_to(f'/1.0/operations/{theirs}', 'DELETE')) == 0
    assert len(fake.calls_to(f'/1.0/operations/{image}', 'DELETE')) == 0
    assert _ok(client.get(f'/api/clusters/{CID}/nodes/incus1/tasks/{hers}/log'))['lines'][0] == 'Stopping instance'
    assert _ok(client.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{hers}'))['success'] is True
    assert _done(mgr, 'incus1', hers)
    # counterproof: the route cancels the other guest's for a caller the whole cluster is open to
    assert _ok(admin.delete(f'/api/clusters/{CID}/nodes/incus2/tasks/{theirs}'))['success'] is True
    assert _done(mgr, 'incus2', theirs)


def test_a_task_of_no_guest_is_nobodys_to_cancel_from_here(cluster, fake, seed, monkeypatch):
    """An operation that names no guest PegaProx maps (an image download of the CLI) passes no
    check of a guest, so it is not cancelled from here, by a confined caller nor by one the
    cluster is open to; a cancel that does not ask the route the same holds in stop_task."""
    api, admin, mgr = cluster
    seed.vm_acl(CID, _vmid(mgr, 'web1'), users=['alice'], inherit_role=True)
    client = api.as_user(_confined(seed))
    fake.plan_operation(hold=True, may_cancel=True)
    image = fake._new_op('default', 'Downloading image', {}, 'incus1', None).id
    assert mgr.refresh_cache(force=True)
    import pegaprox.api.helpers as helpers
    monkeypatch.setattr(helpers, 'caller_is_scoped', lambda *a, **k: False)
    for who in (client, admin):
        r = who.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{image}')
        assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_TASK_NO_GUEST', r.data
    assert mgr.stop_task('incus1', image) is False
    assert fake.calls_to(f'/1.0/operations/{image}', 'DELETE') == []


def test_a_console_or_exec_session_is_no_task_to_cancel(cluster, fake):
    """A websocket operation on a guest is the console or the shell of whoever opened it:
    vm.stop on the guest does not end it from the task list. Counterproof: a task one on the
    same guest is cancelled."""
    _api, admin, mgr = cluster
    web = _vmid(mgr, 'web1')
    fake.plan_operation(hold=True, may_cancel=True)
    shell = fake._new_op('default', 'Executing command', {'instances': ['/1.0/instances/web1?project=default']},
                         'incus1', None)
    shell.cls = 'websocket'
    fake.plan_operation(hold=True, may_cancel=True)
    task = fake._new_op('default', 'Stopping instance', {'instances': ['/1.0/instances/web1?project=default']},
                        'incus1', None)
    assert mgr.refresh_cache(force=True)
    assert mgr.task_vmid(shell.id) == web and mgr.task_vmid(task.id) == web
    r = admin.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{shell.id}')
    assert r.status_code == 500 and fake.calls_to(f'/1.0/operations/{shell.id}', 'DELETE') == []
    assert _ok(admin.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{task.id}'))['success'] is True
    assert len(fake.calls_to(f'/1.0/operations/{task.id}', 'DELETE')) == 1
