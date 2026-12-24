"""A deleted Incus guest leaves nothing that points at its vmid (core/incus_lifecycle.py, the
done-hook of delete_vm): once Incus did it, the vmid is retired (it resolves to nothing and is
never handed out again, a guest made under the old name gets a new one), its VM ACL row, its
scheduled actions and favorites, its balancing exclusion and its search entry go. Only once it
succeeded: a delete Incus refused leaves the guest and its grants as they were. One whose
operation was not seen to end is read again by its name. The route answers with the task and
leaves the cleanup to the hook (api/vms.py delete_vm_api).

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity, wait_for
from _incus_fake import _set_status
from pegaprox.background import guest_index
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config

CID = 'inc0mk03'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)


@pytest.fixture
def fake():
    f = lab_fake().start()
    _set_status(f.instance('web1', 'tenant-a'), 'Stopped', f.now())
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _vmid(mgr, project, name):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name and r['project'] == project)


def _ended(mgr, upid):
    return wait_for(lambda: (mgr.get_task_status('incus-1', upid) or {}).get('status') == 'stopped')


def _grant(db, vmid):
    """An ACL row, a scheduled action, a favorite and a balancing exclusion of the vmid."""
    db.save_vm_acl(CID, str(vmid), {'users': ['bob'], 'groups': [], 'inherit_role': False,
                                    'permissions': ['vm.view', 'vm.console']})
    cur = db.conn.cursor()
    cur.execute("INSERT INTO scheduled_actions (cluster_id, vmid, vm_type, action, schedule_type, name, created_by) "
                "VALUES (?, ?, 'lxc', 'stop', 'daily', 'nightly stop', 'root')", (CID, vmid))
    cur.execute("INSERT INTO user_favorites (username, cluster_id, vmid, vm_type, kind) "
                "VALUES ('bob', ?, ?, 'lxc', 'vm')", (CID, vmid))
    cur.execute('INSERT INTO balancing_excluded_vms (cluster_id, vmid, reason) VALUES (?, ?, ?)', (CID, vmid, 'pinned'))
    db.conn.commit()
    guest_index.ingest(CID, 'lxc', vmid, {'hostname': 'web1', 'description': 'notes'})


def _left(db, vmid):
    cur = db.conn.cursor()
    out = {}
    for table in ('vm_acls', 'scheduled_actions', 'user_favorites', 'balancing_excluded_vms'):
        key = str(vmid) if table == 'vm_acls' else vmid
        out[table] = cur.execute(f'SELECT COUNT(*) FROM {table} WHERE cluster_id = ? AND vmid = ?',
                                 (CID, key)).fetchone()[0]
    out['index'] = int(('lxc', vmid) in guest_index.snapshot(CID))
    return out


ALL = {'vm_acls': 1, 'scheduled_actions': 1, 'user_favorites': 1, 'balancing_excluded_vms': 1, 'index': 1}
NONE = {k: 0 for k in ALL}


def test_a_delete_retires_the_vmid_and_drops_what_pointed_at_it(mgr, fake, db):
    a, d = _vmid(mgr, 'tenant-a', 'web1'), _vmid(mgr, 'default', 'web1')
    _grant(db, a)
    _grant(db, d)
    got = mgr.delete_vm('incus-2', a, 'lxc', caller=ADMIN)
    assert got['success'], got
    assert _ended(mgr, got['task'])
    # the hook runs once the task says it ended
    assert wait_for(lambda: db.incus_resolve_vmid(CID, a) is None)
    assert _left(db, a) == NONE
    # the other web1 keeps its own
    assert _left(db, d) == ALL and db.incus_resolve_vmid(CID, d)['project'] == 'default'
    # the vmid is spent: a guest made again under the name is another one, with a new vmid
    fake.add_instance('web1', project='tenant-a', status='Stopped', location='incus-2')
    assert mgr.refresh_cache(force=True)
    new = _vmid(mgr, 'tenant-a', 'web1')
    assert new != a and new > max(a, d)
    from pegaprox.utils.rbac import invalidate_vm_acls_cache, user_can_access_vm
    invalidate_vm_acls_cache()
    bob = dict(db.get_user('bob') or {'role': 'viewer'}, username='bob')
    assert not user_can_access_vm(bob, CID, new, 'vm.view', 'lxc')


def test_a_delete_incus_refused_keeps_the_guest_and_its_grants(mgr, fake, db):
    a = _vmid(mgr, 'tenant-a', 'web1')
    _grant(db, a)
    fake.plan_operation(outcome='failure', err='Failed deleting instance: device busy')
    got = mgr.delete_vm('incus-2', a, 'lxc', caller=ADMIN)
    assert got['success'], got
    assert _ended(mgr, got['task'])
    assert next(t for t in mgr.get_tasks() if t['upid'] == got['task'])['status'] == 'failed'
    fake.settle()
    assert wait_for(lambda: mgr._followers == 0)
    assert db.incus_resolve_vmid(CID, a)['name'] == 'web1' and _left(db, a) == ALL


def test_a_delete_not_seen_to_end_is_read_again_by_its_name(mgr, fake, db):
    a = _vmid(mgr, 'tenant-a', 'web1')
    ref = mgr.resolve_guest(a)[0]
    _grant(db, a)
    # still there: nothing goes
    task = {'upid': 'u1', 'status': 'failed', '_ref': dict(ref)}
    mgr._lc_delete_done(task, None)
    assert task['_ref'] and _left(db, a) == ALL and db.incus_resolve_vmid(CID, a)
    # another instance under the name, while incus-3 is down: its guests are listed without a
    # config, one of them may be this guest moved there, so nothing goes yet
    fake.delete_instance('web1', project='tenant-a')
    fake.add_instance('web1', project='tenant-a', status='Stopped', location='incus-2')
    mgr._lc_delete_done(task, None)
    assert task['_ref'] and _left(db, a) == ALL and db.incus_resolve_vmid(CID, a)
    # every member answers and no instance carries its uuid: the guest of the vmid went
    fake.set_member('incus-3', status='Online')
    mgr._lc_delete_done(task, None)
    assert task['_ref'] is None and _left(db, a) == NONE and db.incus_resolve_vmid(CID, a) is None


def test_a_part_that_does_not_go_is_audited_and_the_others_still_go(mgr, fake, db, monkeypatch):
    a = _vmid(mgr, 'tenant-a', 'web1')
    _grant(db, a)
    said = []
    monkeypatch.setattr('pegaprox.utils.audit.log_audit', lambda *x, **kw: said.append((x, kw)))

    def broken(*_a, **_kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'purge_vm_grants', broken)
    monkeypatch.setattr(db, 'delete_vm_acl', broken)
    mgr._lc_retire(mgr.resolve_guest(a)[0], 'root')
    left = _left(db, a)
    assert left['balancing_excluded_vms'] == 0 and left['index'] == 0 and db.incus_resolve_vmid(CID, a) is None
    assert left['vm_acls'] == 1
    (args, kw), = [s for s in said if s[0][1] == 'vm.acl_cleanup_failed']
    assert args[0] == 'root' and 'its grants' in args[2] and 'its VM ACL' in args[2] and kw['severity'] == 'warning'


# -- the route ------------------------------------------------------------------------------

@pytest.fixture
def env(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {'vms.delete_vm_api'})
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    yield api, m
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_route_answers_the_task_and_the_hook_drops_the_acl_row(env, seed, db, fake):
    from test_ha_api import _admin
    api, m = env
    a = _vmid(m, 'tenant-a', 'web1')
    _grant(db, a)
    admin = _admin(api, seed)
    r = admin.delete(f'/api/clusters/{CID}/vms/incus-2/lxc/{a}', json={})
    assert r.status_code == 200, r.data
    task = r.get_json()['task']
    assert task and _ended(m, task)
    assert wait_for(lambda: _left(db, a) == NONE) and db.incus_resolve_vmid(CID, a) is None
    # a running one is a 409, nothing is sent
    d = _vmid(m, 'default', 'web1')
    fake.clear_calls()
    r = admin.delete(f'/api/clusters/{CID}/vms/incus-1/lxc/{d}', json={})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_RUNNING', r.data
    assert [c for c in fake.calls if c.method != 'GET'] == []
