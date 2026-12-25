"""The operations of an Incus cluster in the task list (core/incus_tasks.py): what someone
started with the CLI shows up with its guest, a name two projects have is not given to
either, a token stays out, the metadata never goes out but its progress, a restricted
certificate lists its projects one by one, and the reads stay strict about the ids.

MK Dec 2026 (#542)
"""
import json

import pytest

from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import IncusFake

CID = 'inc0opsx'
SECRET = 'f00dfeed' * 8


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_member('incus2')
    f.add_project('tenant-a')
    f.add_instance('web1', location='incus1')
    f.add_instance('web1', project='tenant-a', location='incus2')
    f.add_instance('vm1', project='tenant-a', itype='virtual-machine', location='incus2')
    yield f
    f.stop()


def _manager(db, fake, **ident):
    store(db, CID, fake, trusted_identity(fake, **ident))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    return m


@pytest.fixture
def mgr(db, fake):
    m = _manager(db, fake)
    yield m
    m.stop()


def _cli(fake, description, url, location, project='default', hold=True, metadata=None, outcome='success',
         err=''):
    """An operation as `incus start` (or another) leaves it, which PegaProx did not start."""
    fake.plan_operation(hold=hold, outcome=outcome, err=err, metadata=metadata, duration=0)
    return fake._new_op(project, description, {'instances': [url]} if url else {}, location, None)


def _vmid(mgr, project, name):
    return next(r['vmid'] for r in mgr.get_vm_resources() if (r['project'], r['name']) == (project, name))


def _by_id(mgr):
    return {t['upid']: t for t in mgr.get_tasks()}


def test_an_operation_from_the_cli_is_a_task_with_its_guest(mgr, fake):
    op = _cli(fake, 'Starting instance', '/1.0/instances/vm1', 'incus2', project='tenant-a')
    assert mgr.get_tasks() == [], 'listed by the refresh, not asked for by the reads'
    assert mgr.refresh_cache(force=True)
    t = _by_id(mgr)[op.id]
    vmid = _vmid(mgr, 'tenant-a', 'vm1')
    assert (t['type'], t['status'], t['node'], t['vmid'], t['id']) == ('qmstart', 'running', 'incus2', vmid, str(vmid))
    assert (t['source'], t['user'], t['project'], t['name']) == ('incus', 'incus', 'tenant-a', 'vm1')
    assert t['pegaprox_user'] is None and isinstance(t['starttime'], int) and t['endtime'] is None
    assert mgr.task_vmid(op.id) == vmid
    assert mgr.get_task_status('incus2', op.id)['status'] == 'running'

    fake.finish_operation(op.id)
    assert mgr.get_task_status('incus2', op.id) == {
        'upid': op.id, 'type': 'qmstart', 'id': str(vmid), 'node': 'incus2', 'starttime': t['starttime'],
        'endtime': mgr.get_task_status('incus2', op.id)['endtime'], 'status': 'stopped', 'exitstatus': 'OK'}
    assert mgr.refresh_cache(force=True)
    assert _by_id(mgr)[op.id]['status'] == 'OK'


def test_an_operation_of_the_cli_that_ended_keeps_the_end_first_seen(mgr, fake):
    """Read again later, an ended operation PegaProx did not start says the end it was first
    seen with, not the time of each read (two reads across a second told two ends)."""
    op = _cli(fake, 'Starting instance', '/1.0/instances/vm1', 'incus2', project='tenant-a')
    assert mgr.refresh_cache(force=True)
    fake.finish_operation(op.id)
    clock = [1_900_000_000.0]
    mgr._wall = lambda: clock[0]
    first = mgr.get_task_status('incus2', op.id)
    clock[0] += 7
    again = mgr.get_task_status('incus2', op.id)
    assert first['status'] == again['status'] == 'stopped'
    assert first['endtime'] == again['endtime'] == 1_900_000_000
    assert mgr.refresh_cache(force=True)
    assert _by_id(mgr)[op.id]['endtime'] == 1_900_000_000


def test_a_name_two_projects_have_is_given_to_neither(mgr, fake):
    """A state change names its instance without the project; listed for all projects
    at once, web1 of default and web1 of tenant-a cannot be told apart."""
    op = _cli(fake, 'Stopping instance', '/1.0/instances/web1', 'incus1')
    other = _cli(fake, 'Creating instance', '/1.0/instances/web1?project=tenant-a', 'incus2', project='tenant-a')
    assert mgr.refresh_cache(force=True)
    t = _by_id(mgr)[op.id]
    assert t['vmid'] is None and t['id'] == '' and t['type'] == 'Stopping instance' and t['name'] == 'web1'
    assert mgr.task_vmid(op.id) is None
    # where the URL carries the project, it is that one
    t = _by_id(mgr)[other.id]
    assert t['vmid'] == _vmid(mgr, 'tenant-a', 'web1') and t['type'] == 'vzcreate'


def test_a_token_stays_out_and_no_metadata_goes_out_but_the_progress(mgr, fake):
    token = fake.issue_token('someone')
    tok_op = next(o for o in fake.operations.values() if o.cls == 'token')
    console = _cli(fake, 'Showing console', '/1.0/instances/vm1', 'incus2', project='tenant-a',
                   metadata={'fds': {'0': SECRET, 'control': SECRET[::-1]}, 'secret': SECRET,
                             'download_progress': 'rootfs: 42% (3.10MB/s)',
                             'progress': {'stage': 'unpack', 'percent': '42'}})
    assert mgr.refresh_cache(force=True)
    rows = _by_id(mgr)
    assert tok_op.id not in rows and console.id in rows
    assert rows[console.id]['progress'] == 'rootfs: 42% (3.10MB/s); unpack 42%'
    for read in (mgr.get_tasks(), mgr.get_task_log('incus2', console.id), mgr.get_task_status('incus2', console.id),
                 mgr.get_node_tasks('incus2')):
        text = json.dumps(read)
        assert SECRET not in text and SECRET[::-1] not in text and token not in text
    log = mgr.get_task_log('incus2', console.id)
    assert 'Progress: rootfs: 42% (3.10MB/s); unpack 42%' in log and log.splitlines()[-1].startswith('Running')
    # a token is no task: not read, not cancelled
    fake.clear_calls()
    assert mgr.get_task_status('incus1', tok_op.id) is None
    assert mgr.get_task_log('incus1', tok_op.id) == f'Task {tok_op.id} not found'
    assert mgr.stop_task('incus1', tok_op.id) is False
    assert fake.calls_to(None, 'DELETE') == []


def test_how_it_ended_and_on_which_member(mgr, fake):
    ok = _cli(fake, 'Deleting instance', '/1.0/instances/vm1', 'incus2', project='tenant-a', hold=False)
    bad = _cli(fake, 'Restarting instance', '/1.0/instances/vm1', 'incus2', project='tenant-a', hold=False,
               outcome='failure', err='Instance is not running')
    other = _cli(fake, 'Downloading image', None, 'incus1')
    assert fake.settle()
    assert mgr.refresh_cache(force=True)
    rows = _by_id(mgr)
    assert rows[ok.id]['status'] == 'OK' and rows[ok.id]['type'] == 'qmdestroy' and rows[ok.id]['endtime']
    assert (rows[bad.id]['status'], rows[bad.id]['exitstatus']) == ('failed', 'Instance is not running')
    # MK Dec 2026 - phase 2: an image pull is PVE's 'download' task, of no guest
    assert rows[other.id]['vmid'] is None and rows[other.id]['type'] == 'download'
    assert mgr.get_task_log('incus2', bad.id).splitlines()[-1] == 'TASK ERROR: Instance is not running'
    on2 = mgr.get_node_tasks('incus2')
    assert {t['upid'] for t in on2} == {ok.id, bad.id}
    assert [t['upid'] for t in mgr.get_node_tasks('incus2', errors=True)] == [bad.id]
    assert [t['upid'] for t in mgr.get_node_tasks('incus1')] == [other.id]
    assert mgr.get_node_tasks('incus2', 1, 1) == mgr.get_node_tasks('incus2')[1:2]
    assert mgr.get_node_task_log('incus2', bad.id, 1, 2) == mgr.get_task_log('incus2', bad.id).split('\n')[1:3]


@pytest.mark.parametrize('node,upid', [
    ('incus1', 'UPID:pve1:00001:00002:00003:qmstart:100:root@pam:'),
    ('incus1', '../certificates'),
    ('incus1', '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab\n'),
    ('a/b', '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab'),
    ('', '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab'),
])
def test_an_id_that_is_none_goes_nowhere(mgr, fake, node, upid):
    fake.clear_calls()
    assert mgr.get_task_status(node, upid) is None
    assert mgr.get_node_task_log(node, upid) == []
    assert mgr.stop_task(node, upid) is False
    assert mgr.task_vmid(upid) is None
    assert fake.calls == []


def test_an_operation_incus_does_not_know_is_not_known(mgr, fake):
    upid = '0e1d4e0c-1c1a-4d2d-9a5e-0123456789ab'
    assert mgr.get_task_status('incus1', upid) is None
    assert mgr.get_task_log('incus1', upid) == f'Task {upid} not found'


def test_a_restricted_certificate_lists_project_by_project(db, fake):
    fake.add_project('tenant-b')
    mgr = _manager(db, fake, restricted=True, projects=('tenant-a', 'tenant-b'))
    try:
        fake.deny_project('tenant-b')
        op = _cli(fake, 'Stopping instance', '/1.0/instances/web1', 'incus2', project='tenant-a')
        theirs = _cli(fake, 'Stopping instance', '/1.0/instances/web1', 'incus1')
        fake.clear_calls()
        assert mgr.refresh_cache(force=True)
        assert mgr._step_errors == {}, mgr._step_errors
        listed = [c for c in fake.calls if c.path == '/1.0/operations']
        assert {c.query.get('project') for c in listed} == {'tenant-a', 'tenant-b'}
        assert not [c for c in listed if c.query.get('all-projects')]
        rows = _by_id(mgr)
        # its own project tells web1 apart; the default project is not its to see
        assert rows[op.id]['vmid'] == _vmid(mgr, 'tenant-a', 'web1') and theirs.id not in rows
    finally:
        mgr.stop()


def test_the_listing_failing_keeps_the_rest_going(mgr, fake):
    op = _cli(fake, 'Starting instance', '/1.0/instances/vm1', 'incus2', project='tenant-a')
    assert mgr.refresh_cache(force=True)
    fake.fail('/1.0/operations', status=500, exact=True)
    assert mgr.refresh_cache(force=True)
    assert 'operations' in mgr._step_errors and mgr.is_connected
    assert op.id in _by_id(mgr), 'the last listing stays'
    mgr.disconnect()
    assert mgr.get_tasks() == [], 'nothing of a listing while not connected'
