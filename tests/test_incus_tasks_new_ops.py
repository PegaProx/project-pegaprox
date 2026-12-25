"""The operations of phase 2 as tasks (core/incus_tasks.py): one that makes what has no vmid
yet (_track_new_op: a create, a clone, an image pull), the done-hooks a write hangs on its
action (on_op_done), and the kinds Incus names the new operations by.

A new guest gets its vmid once its operation succeeded, by the uuid the instance has then,
and only on the active instance (a standby hands out none, #625). A done-hook runs before
the guest is read anew: a rename or a delete has to change the map first, or the read by
the old name finds another instance there and says the target changed.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import manager_from_db, store, trusted_identity, wait_for
from _incus_fake import IncusFake
from pegaprox.core import ha, incus_tasks
from pegaprox.core.incus_client import IncusResponse

CID = 'inc0nops'


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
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


def _async(fake, description, effect=None, url=None, **plan):
    if plan:
        fake.plan_operation(**plan)
    op = fake._new_op('default', description, {'instances': [url]} if url else {}, 'incus1', effect)
    return IncusResponse('async', 202, 100, op.render(), operation=op.id)


def _ended(mgr, upid):
    return wait_for(lambda: (mgr.get_task_status('incus1', upid) or {}).get('status') == 'stopped')


def _ref(mgr, name):
    row = next(r for r in mgr.get_vm_resources() if r['name'] == name)
    return mgr.resolve_guest(row['vmid'])[0]


def test_a_new_guest_gets_its_vmid_by_its_uuid_once_it_exists(mgr, fake, db):
    resp = _async(fake, 'Creating instance', effect=lambda: fake.add_instance('new1', status='Stopped'))
    upid = mgr._track_new_op(resp, 'create', 'default', 'new1', 'container', 'incus1', user='root', ip='10.0.0.9')
    row = next(r for r in mgr.get_tasks() if r['upid'] == upid)
    assert row['vmid'] is None and row['id'] == '' and row['type'] == 'vzcreate' and row['name'] == 'new1'
    assert mgr.task_running(upid)
    assert _ended(mgr, upid)
    assert not mgr.task_running(upid)
    row = next(r for r in mgr.get_tasks() if r['upid'] == upid)
    uid = fake.instance('new1')['config']['volatile.uuid']
    assert row['vmid'] == db.incus_get_vmid(CID, uid, 'default', 'new1', 'container', create=False)
    assert row['vmid'] is not None and row['id'] == str(row['vmid'])
    assert mgr.task_vmid(upid) == row['vmid']


def test_a_standby_hands_out_no_vmid(mgr, fake, db, monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    resp = _async(fake, 'Creating instance', effect=lambda: fake.add_instance('new2', status='Stopped'))
    upid = mgr._track_new_op(resp, 'create', 'default', 'new2', 'container', 'incus1')
    assert _ended(mgr, upid)
    assert next(r for r in mgr.get_tasks() if r['upid'] == upid)['vmid'] is None
    assert db.incus_vmid_rows(CID) and all(r['name'] != 'new2' for r in db.incus_vmid_rows(CID))


def test_a_failed_create_is_audited_with_what_was_asked_for(mgr, fake, monkeypatch):
    seen = []
    monkeypatch.setattr('pegaprox.utils.audit.log_audit', lambda *a, **kw: seen.append((a, kw)))
    resp = _async(fake, 'Creating instance', outcome='failure', err='Failed creating instance from image: no space')
    upid = mgr._track_new_op(resp, 'create', 'default', 'new3', 'virtual-machine', 'incus1', user='root')
    assert _ended(mgr, upid)
    st = mgr.get_task_status('incus1', upid)
    assert st['exitstatus'].startswith('Failed creating instance') and st['type'] == 'qmcreate'
    assert seen and seen[-1][0][0] == 'root' and seen[-1][0][1] == 'vm.create_failed'
    assert 'default/new3' in seen[-1][0][2]


def test_an_image_pull_is_a_download_task_of_no_guest(mgr, fake):
    resp = _async(fake, 'Downloading image', duration=0)
    upid = mgr._track_new_op(resp, 'image download', 'default', 'debian/13/cloud', None, 'incus1')
    assert _ended(mgr, upid)
    st = mgr.get_task_status('incus1', upid)
    assert st['type'] == 'download' and st['exitstatus'] == 'OK' and st['id'] == ''


def test_the_hook_of_an_action_runs_before_the_guest_is_read_again(mgr, fake):
    ref = _ref(mgr, 'web1')
    order = []
    real = mgr._guest_landed
    mgr._guest_landed = lambda r, *a, **kw: order.append(('landed', r['name'])) or real(r, *a, **kw)

    def renamed(task, op):
        order.append(('hook', task['status'], task['_extra']['new_name'], op['status_code']))
        task['_ref'] = dict(task['_ref'], name=task['_extra']['new_name'])
    mgr.on_op_done('rename', renamed)
    mgr.on_op_done('rename', renamed)                       # once per action, however often
    url = '/1.0/instances/web1'
    resp = _async(fake, 'Renaming instance', effect=lambda: fake.rename_instance('web1', 'web9'), url=url)
    upid = mgr._track_op(resp, 'rename', ref, 'incus1', extra={'new_name': 'web9'})
    assert _ended(mgr, upid)
    assert wait_for(lambda: len(order) >= 2)
    assert order == [('hook', 'OK', 'web9', 200), ('landed', 'web9')]


def test_a_hook_that_drops_the_guest_skips_the_read_and_one_that_raises_holds_nothing_up(mgr, fake):
    ref = _ref(mgr, 'web1')
    landed, ran = [], []
    mgr._guest_landed = lambda *a, **kw: landed.append(a)

    def broken(task, op):
        ran.append('broken')
        raise RuntimeError('secret=abcdef0123 broke')

    def deleted(task, op):
        ran.append(task['status'])
        task['_ref'] = None
    mgr.on_op_done('delete', broken)
    mgr.on_op_done('destroy', deleted)          # the same action: 'delete' is PVE's 'destroy'
    resp = _async(fake, 'Deleting instance', effect=lambda: fake.delete_instance('web1'),
                  url='/1.0/instances/web1')
    upid = mgr._track_op(resp, 'delete', ref, 'incus1')
    assert _ended(mgr, upid)
    # both hooks, the one that raised first: one action, whichever name it was given
    assert wait_for(lambda: ran == ['broken', 'OK']), ran
    assert landed == [] and mgr.get_task_status('incus1', upid)['type'] == 'vzdestroy'


def test_the_hook_sees_a_failure_too_and_decides_itself(mgr, fake):
    ref = _ref(mgr, 'web1')
    ran = []
    mgr.on_op_done('delete', lambda task, op: ran.append((task['status'], task['error'])))
    resp = _async(fake, 'Deleting instance', outcome='failure', err='Instance is running')
    upid = mgr._track_op(resp, 'delete', ref, 'incus1')
    assert _ended(mgr, upid)
    assert wait_for(lambda: ran == [('failed', 'Instance is running')])


def test_hooks_are_bounded_and_callable():
    class M(incus_tasks.IncusTasksMixin):
        def __init__(self):
            import threading
            self._task_lock = threading.Lock()
    m = M()
    with pytest.raises(TypeError):
        m.on_op_done('delete', None)
    for i in range(incus_tasks.HOOKS_MAX):
        m.on_op_done('delete', lambda t, o, i=i: i)
    with pytest.raises(ValueError):
        m.on_op_done('delete', lambda t, o: None)


@pytest.mark.parametrize('description,itype,want', [
    ('Restoring snapshot', 'container', 'vzrollback'), ('Restoring snapshot', 'virtual-machine', 'qmrollback'),
    ('Renaming instance', 'container', 'vzrename'), ('Updating instance', 'virtual-machine', 'qmconfig'),
    ('Deleting snapshot', 'container', 'vzdelsnapshot'), ('Snapshotting instance', 'container', 'vzsnapshot'),
])
def test_the_new_kinds_of_a_listed_operation(mgr, fake, description, itype, want):
    if itype == 'virtual-machine':
        fake.add_instance('vm1', itype='virtual-machine')
        assert mgr.refresh_cache(force=True)
    name = 'vm1' if itype == 'virtual-machine' else 'web1'
    _async(fake, description, url=f'/1.0/instances/{name}?project=default', hold=True)
    mgr.invalidate('operations')
    assert mgr.refresh_cache(force=True)
    rows = [r for r in mgr.get_tasks() if r['description'] == description]
    assert rows and rows[0]['type'] == want, rows


def test_a_listed_image_pull_is_a_download():
    class M(incus_tasks.IncusTasksMixin):
        _cache = {}

        def node_of(self, location):
            return location
    row = M()._op_row({'id': '0b0c0d0e-0000-4000-8000-000000000002', 'class': 'task',
                       'description': 'Downloading image', 'status_code': 103, 'resources': {},
                       'location': 'incus1'})
    assert row['type'] == 'download'


def test_the_action_names_of_the_manager_map_to_the_pve_types():
    assert incus_tasks.pve_type('delete', 'container') == 'vzdestroy'
    assert incus_tasks.pve_type('restore', 'virtual-machine') == 'qmrollback'
    assert incus_tasks.pve_type('update', 'container') == 'vzconfig'
    assert incus_tasks.pve_type('clone', 'virtual-machine') == 'qmclone'
    assert incus_tasks.pve_type('image download', None) == 'download'
    assert incus_tasks.pve_type('stop', 'container') == 'vzstop'
