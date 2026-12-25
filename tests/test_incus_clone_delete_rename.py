"""Clone, rename and delete of Incus guests (core/incus_lifecycle.py) on the fake seeded as the
lab, where web1 is a guest of the project default and another one of tenant-a: each acts on
the guest its vmid names and on no other of that name. A clone is a copy in the guest's
project without its snapshots (a clone of Proxmox VE has none) and gets a vmid of its own;
a rename and a delete wait for a stopped guest and reach the vmid map in their done-hook, so
the read after the operation finds the guest by its new name and says no target changed.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import lab_fake, manager_from_db, store, trusted_identity, wait_for
from _incus_fake import _set_status
from pegaprox.core import incus_lifecycle as lc
from pegaprox.core import incus_policy as pol

CID = 'inc0mk02'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'alice', CID)
CONFINED = pol.Caller(pol.CONFINED, 'bob', CID)


@pytest.fixture
def fake():
    f = lab_fake().start()
    _set_status(f.instance('web1', 'tenant-a'), 'Stopped', f.now())
    f.add_snapshot('web1', 'snap0', project='tenant-a')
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


def _task(mgr, upid):
    return next(t for t in mgr.get_tasks(200) if t['upid'] == upid)


def _writes(fake):
    return [c for c in fake.calls if c.method != 'GET']


# -- clone --------------------------------------------------------------------------------------

def test_a_clone_copies_the_guest_of_its_vmid_in_its_project(mgr, fake, db):
    a = _vmid(mgr, 'tenant-a', 'web1')
    fake.clear_calls()
    got = mgr.clone_vm('incus-2', a, 'lxc', None, name='web1-copy', target_node='incus-1', target_storage='local',
                       description='the copy', caller=ADMIN)
    assert got['success'] is True and got['vmid'] is None, got
    (post,) = _writes(fake)
    assert post.path == '/1.0/instances' and post.query.get('project') == 'tenant-a'
    assert post.query.get('target') == 'incus-1'
    assert post.json == {'name': 'web1-copy', 'type': 'container', 'architecture': 'x86_64',
                         'source': {'type': 'copy', 'source': 'web1', 'instance_only': True},
                         'profiles': ['default'], 'description': 'the copy',
                         'devices': {'root': {'path': '/', 'pool': 'local', 'type': 'disk'}}}
    assert _ended(mgr, got['task'])
    task = _task(mgr, got['task'])
    assert task['status'] == 'OK' and task['type'] == 'vzclone' and task['project'] == 'tenant-a'
    copy = fake.instance('web1-copy', 'tenant-a')
    assert copy['_snapshots'] == {}, 'a clone has no snapshots'
    uid = copy['config']['volatile.uuid']
    new = db.incus_get_vmid(CID, uid, 'tenant-a', 'web1-copy', 'container', create=False)
    assert task['vmid'] == new and new not in (a, _vmid(mgr, 'default', 'web1'))
    assert ('default', 'web1-copy') not in fake.instances


def test_a_clone_without_a_target_stays_on_the_member_of_its_source(mgr, fake):
    fake.clear_calls()
    got = mgr.clone_vm('incus-2', _vmid(mgr, 'tenant-a', 'web1'), 'lxc', None, name='web1-here', caller=ADMIN)
    assert got['success'] and got['node'] == 'incus-2', got
    (post,) = _writes(fake)
    assert post.query.get('target') == 'incus-2' and post.json['architecture'] == 'x86_64'
    assert _ended(mgr, got['task'])
    assert fake.instance('web1-here', 'tenant-a')['location'] == 'incus-2'


def test_a_clone_is_refused_what_proxmox_ve_has_and_incus_has_not(mgr, fake):
    a = _vmid(mgr, 'default', 'web1')
    fake.clear_calls()
    for kw, status, code in ((dict(newid=200), 400, 'INCUS_NO_VMID'),
                             (dict(snapname='snap0'), 400, pol.BAD_REQUEST),
                             (dict(name='1234'), 400, pol.BAD_REQUEST),
                             (dict(name='alp1'), 409, lc.NAME_TAKEN),
                             (dict(target_node='incus-3'), 409, 'INCUS_MEMBER_OFFLINE')):
        args = dict(kw)
        newid = args.pop('newid', None)
        got = mgr.clone_vm('incus-1', a, 'lxc', newid, caller=ADMIN, **args)
        assert got['http_status'] == status and got['code'] == code, (kw, got)
    got = mgr.clone_vm('incus-1', a, 'lxc', None, caller=CONFINED)
    assert got['http_status'] == 403 and got['code'] == 'INCUS_CONFINED'
    got = mgr.clone_vm('incus-1', a, 'lxc', None, caller=None)
    assert got['http_status'] == 403 and got['code'] == pol.NO_CALLER
    assert _writes(fake) == []
    # a user clones a guest of the project default with the profile default
    got = mgr.clone_vm('incus-1', a, 'lxc', None, full=False, caller=USER)
    assert got['success'] and got['name'] == 'web1-clone' and got['warnings'], got


def test_a_user_does_not_clone_into_another_project(mgr, fake):
    # MK Dec 2026 - phase 3b (B2): a user makes guests in any project the certificate allows (the
    # owner's decision for 3b), so a clone of a tenant-a guest stays in tenant-a; what stays an
    # admin's is the profiles, which a clone takes from its source
    fake.instance('web1', 'tenant-a')['profiles'] = ['default', 'extra-nic']
    got = mgr.clone_vm('incus-2', _vmid(mgr, 'tenant-a', 'web1'), 'lxc', None, name='x1', caller=USER)
    assert got['http_status'] == 403 and got['code'] == pol.ADMIN_ONLY, got
    assert _writes(fake) == []
    fake.instance('web1', 'tenant-a')['profiles'] = ['default']
    got = mgr.clone_vm('incus-2', _vmid(mgr, 'tenant-a', 'web1'), 'lxc', None, name='x1', caller=USER)
    assert got['success'] and got['project'] == 'tenant-a', got


# -- rename -------------------------------------------------------------------------------------

def test_a_rename_follows_in_the_map_before_the_guest_is_read_again(mgr, fake, db, monkeypatch):
    a, d = _vmid(mgr, 'tenant-a', 'web1'), _vmid(mgr, 'default', 'web1')
    changed = []
    monkeypatch.setattr(mgr, '_target_changed', lambda *x: changed.append(x))
    fake.clear_calls()
    got = mgr.rename_vm('incus-2', a, 'lxc', 'web9', caller=USER)
    assert got['success'], got
    (post,) = _writes(fake)
    assert post.path == '/1.0/instances/web1' and post.query.get('project') == 'tenant-a'
    assert post.json == {'name': 'web9'}
    assert _ended(mgr, got['task'])
    assert _task(mgr, got['task'])['type'] == 'vzrename'
    assert wait_for(lambda: db.incus_resolve_vmid(CID, a)['name'] == 'web9')
    assert wait_for(lambda: mgr._followers == 0)
    assert db.incus_resolve_vmid(CID, d)['name'] == 'web1' and db.incus_resolve_vmid(CID, d)['project'] == 'default'
    assert changed == [], 'the guest was read under its new name'
    # read anew by the new name: its row shows it before the next pass
    assert [r['name'] for r in mgr.get_vm_resources() if r['vmid'] == a] == ['web9']


def test_a_rename_of_a_running_guest_or_to_a_taken_name_is_refused(mgr, fake):
    d = _vmid(mgr, 'default', 'web1')
    a = _vmid(mgr, 'tenant-a', 'web1')
    fake.clear_calls()
    got = mgr.rename_vm('incus-1', d, 'lxc', 'web9', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_RUNNING', got
    fake.add_instance('web8', project='tenant-a', status='Stopped', location='incus-2')
    got = mgr.rename_vm('incus-2', a, 'lxc', 'web8', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == lc.NAME_TAKEN, got
    got = mgr.rename_vm('incus-2', a, 'lxc', 'bad_name', caller=ADMIN)
    assert got['http_status'] == 400
    assert mgr.rename_vm('incus-2', a, 'lxc', 'web1', caller=ADMIN) == {'success': True, 'message': 'Nothing to change'}
    assert mgr.rename_vm('incus-2', a, 'lxc', 'web9', caller=None)['http_status'] == 403
    assert _writes(fake) == []


def test_a_rename_through_the_config_write_takes_this_path(mgr, fake, db):
    a = _vmid(mgr, 'tenant-a', 'web1')
    got = mgr.update_vm_config('incus-2', a, 'lxc', {'name': 'web7'}, caller=ADMIN)
    assert got['success'] and got['task'], got
    assert _ended(mgr, got['task'])
    assert wait_for(lambda: db.incus_resolve_vmid(CID, a)['name'] == 'web7')


def test_a_rename_whose_operation_was_not_seen_to_end_is_read_by_the_new_name(mgr, fake, db):
    a = _vmid(mgr, 'tenant-a', 'web1')
    ref = mgr.resolve_guest(a)[0]
    fake.rename_instance('web1', 'web6', project='tenant-a')
    task = {'upid': 'x', 'status': 'failed', '_ref': dict(ref), '_extra': {'new_name': 'web6'}}
    mgr._lc_rename_done(task, None)
    assert task['_ref']['name'] == 'web6' and db.incus_resolve_vmid(CID, a)['name'] == 'web6'
    # one that failed where Incus said so changes nothing
    task = {'upid': 'y', 'status': 'failed', '_ref': dict(ref, name='web6'), '_extra': {'new_name': 'web5'}}
    mgr._lc_rename_done(task, {'status_code': 400, 'err': 'no'})
    assert db.incus_resolve_vmid(CID, a)['name'] == 'web6'


# -- delete -------------------------------------------------------------------------------------

def test_a_delete_acts_on_the_guest_of_its_vmid_and_no_other_of_its_name(mgr, fake, db):
    a, d = _vmid(mgr, 'tenant-a', 'web1'), _vmid(mgr, 'default', 'web1')
    fake.clear_calls()
    got = mgr.delete_vm('incus-2', a, 'lxc', caller=USER)
    assert got['success'], got
    (call,) = _writes(fake)
    assert call.method == 'DELETE' and call.path == '/1.0/instances/web1' and call.query.get('project') == 'tenant-a'
    assert _ended(mgr, got['task'])
    assert _task(mgr, got['task'])['type'] == 'vzdestroy'
    assert ('tenant-a', 'web1') not in fake.instances and ('default', 'web1') in fake.instances
    assert wait_for(lambda: db.incus_resolve_vmid(CID, a) is None)
    assert db.incus_resolve_vmid(CID, a) is None and db.incus_resolve_vmid(CID, d)['project'] == 'default'
    assert a not in [r['vmid'] for r in mgr.get_vm_resources()]


def test_a_running_or_protected_guest_is_not_deleted(mgr, fake):
    d = _vmid(mgr, 'default', 'web1')
    fake.clear_calls()
    got = mgr.delete_vm('incus-1', d, 'lxc', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_RUNNING', got
    a = _vmid(mgr, 'tenant-a', 'web1')
    fake.instance('web1', 'tenant-a')['config']['security.protection.delete'] = 'true'
    got = mgr.delete_vm('incus-2', a, 'lxc', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_PROTECTED', got
    assert mgr.delete_vm('incus-2', a, 'lxc', caller=None)['http_status'] == 403
    assert _writes(fake) == []


def test_the_policy_takes_the_architecture_of_a_copy_and_nothing_odd_in_it():
    post = {'name': 'web1-copy', 'type': 'container', 'architecture': 'x86_64',
            'source': {'type': 'copy', 'source': 'web1', 'instance_only': True}, 'profiles': ['default']}
    assert pol.check_create(USER, post) is None
    for bad in ('x86 64', '../x', 7):
        got = pol.check_create(USER, dict(post, architecture=bad))
        assert got is not None and got.code == pol.BAD_REQUEST and got.http == 400, bad
