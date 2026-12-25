"""The snapshots of an Incus guest (core/incus_snapshots.py) on the protocol fake: the list in
the shape of the PVE one (newest first, no 'current' row, vmstate for a stateful one, the
expiry); a snapshot taken as an operation, a stateful one refused before anything is sent
where Incus would fail it (no migration.stateful, the guest not running), a project that
blocks snapshots said as such; a delete; a rollback with If-Match that brings the RAM of a
stateful snapshot back and is not done on a guest that changed meanwhile; what a snapshot of
a guest leaves out. Writes without a caller send and read nothing.

MK Dec 2026 (#542)
"""
import time

import pytest

from _incus_env import manager_from_db, store, trusted_identity, wait_for
from _incus_fake import IncusFake, _etag
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_snapshots as snaps

CID = 'inc0mk04'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'alice', CID)


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_pool('slow', driver='dir')
    f.add_instance('web1', location='incus1')
    f.add_instance('vm1', itype='virtual-machine', location='incus1',
                   devices={'root': {'type': 'disk', 'path': '/', 'pool': 'slow'},
                            'data': {'type': 'disk', 'pool': 'local', 'source': 'data1', 'path': '/data'},
                            'host': {'type': 'disk', 'source': '/srv/x', 'path': '/x'}})
    f.add_project('tenant-b', config={'restricted': 'true', 'restricted.snapshots': 'block'})
    f.add_instance('web2', project='tenant-b', location='incus1')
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


def _vmid(mgr, name, project='default'):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name and r['project'] == project)


def _ended(mgr, upid):
    return wait_for(lambda: (mgr.get_task_status('incus1', upid) or {}).get('status') == 'stopped')


def _task(mgr, upid):
    return next(t for t in mgr.get_tasks(200) if t['upid'] == upid)


def _writes(fake):
    return [c for c in fake.calls if c.method != 'GET']


# -- the list -----------------------------------------------------------------------------------

def test_the_list_is_the_pve_one_newest_first(mgr, fake):
    fake.add_snapshot('web1', 'old')
    time.sleep(1.1)
    later = time.time() + 86400
    fake.add_snapshot('web1', 'new', stateful=True,
                      expires_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(later)))
    got = mgr.get_snapshots('incus1', _vmid(mgr, 'web1'), 'lxc')
    assert [r['name'] for r in got] == ['new', 'old'], got
    new, old = got
    assert new['vmstate'] == 1 and new['stateful'] is True and abs(new['expires_at'] - later) <= 1
    assert old['vmstate'] == 0 and old['expires_at'] is None and old['snaptime'] > 0
    assert set(new) == {'name', 'description', 'snaptime', 'vmstate', 'stateful', 'expires_at', 'size', 'created_at'}
    assert not any(r['name'] == 'current' for r in got)


def test_the_list_is_unread_while_not_connected_and_a_gone_guest_is_a_404(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    mgr.disconnect()
    got = mgr.get_snapshots('incus1', vmid, 'lxc')
    assert getattr(got, 'unavailable', False) and got.offline, got
    assert mgr.connect()
    fake.delete_instance('web1')
    fake.add_instance('web1', location='incus1')
    got = mgr.get_snapshots('incus1', vmid, 'lxc')
    assert got['success'] is False and got['http_status'] == 404, got


# -- create -------------------------------------------------------------------------------------

def test_a_snapshot_is_an_operation_of_the_guest(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.clear_calls()
    got = mgr.create_snapshot('incus1', vmid, 'lxc', 'before-upgrade', 'my notes', False, caller=USER)
    assert got['success'], got
    assert got['warnings'] == ['Incus keeps no description of a snapshot']
    (post,) = _writes(fake)
    assert post.path == '/1.0/instances/web1/snapshots' and post.json == {'name': 'before-upgrade', 'stateful': False}
    assert _ended(mgr, got['task'])
    assert _task(mgr, got['task'])['type'] == 'vzsnapshot'
    assert 'before-upgrade' in fake.instance('web1')['_snapshots']


def test_an_expiry_goes_out_as_rfc3339(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    at = int(time.time()) + 3600
    got = mgr.create_snapshot('incus1', vmid, 'lxc', 's1', caller=ADMIN, expires_at=at)
    assert got['success'], got
    (post,) = _writes(fake)
    assert post.json['expires_at'] == time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at))
    for bad in (int(time.time()) - 10, 'tomorrow', True, int(time.time()) + 11 * 365 * 86400):
        got = mgr.create_snapshot('incus1', vmid, 'lxc', 's2', caller=ADMIN, expires_at=bad)
        assert got['http_status'] == 400 and got['field'] == 'expires_at', (bad, got)


def test_what_incus_would_fail_is_refused_before_it_is_sent(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.add_snapshot('web1', 'taken')
    fake.clear_calls()
    got = mgr.create_snapshot('incus1', vmid, 'lxc', 'taken', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_SNAPSHOT_EXISTS'
    got = mgr.create_snapshot('incus1', vmid, 'lxc', 'with/slash', caller=ADMIN)
    assert got['http_status'] == 400 and got['field'] == 'snapname'
    # with RAM: migration.stateful first
    got = mgr.create_snapshot('incus1', vmid, 'lxc', 's1', '', True, caller=ADMIN)
    assert got['http_status'] == 400 and got['code'] == snaps.STATEFUL_REFUSED and 'migration.stateful' in got['error']
    fake.instance('web1')['config']['migration.stateful'] = 'true'
    fake.instance('web1')['status'] = 'Stopped'
    got = mgr.create_snapshot('incus1', vmid, 'lxc', 's1', '', True, caller=ADMIN)
    assert got['http_status'] == 400 and 'running' in got['error']
    assert _writes(fake) == []
    fake.instance('web1')['status'] = 'Running'
    got = mgr.create_snapshot('incus1', vmid, 'lxc', 's1', '', 1, caller=ADMIN)
    assert got['success'], got
    assert _writes(fake)[0].json == {'name': 's1', 'stateful': True}


def test_a_project_that_blocks_snapshots_is_said_as_such(mgr, fake):
    vmid = _vmid(mgr, 'web2', 'tenant-b')
    got = mgr.create_snapshot('incus1', vmid, 'lxc', 's1', caller=ADMIN)
    assert got['http_status'] == 403 and got['code'] == snaps.SNAPSHOTS_BLOCKED and 'tenant-b' in got['error'], got
    cap = mgr.check_snapshot_capability('incus1', vmid, 'lxc')
    assert cap['can_snapshot'] is False and 'restricted.snapshots' in cap['reason']


def test_no_caller_sends_and_reads_nothing(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.add_snapshot('web1', 'snap0')
    fake.clear_calls()
    for caller in (None, pol.Caller(pol.PORTAL, 'p', CID), pol.Caller(pol.ADMIN, 'root', 'elsewhere')):
        assert mgr.create_snapshot('incus1', vmid, 'lxc', 's1', caller=caller)['http_status'] == 403
        assert mgr.delete_snapshot('incus1', vmid, 'lxc', 'snap0', caller=caller)['http_status'] == 403
        assert mgr.rollback_snapshot('incus1', vmid, 'lxc', 'snap0', caller=caller)['http_status'] == 403
    assert fake.calls == []


# -- delete and rollback --------------------------------------------------------------------------

def test_a_snapshot_is_deleted_by_its_name(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.add_snapshot('web1', 'snap0')
    fake.clear_calls()
    got = mgr.delete_snapshot('incus1', vmid, 'lxc', 'snap0', caller=USER)
    assert got['success'], got
    (call,) = _writes(fake)
    assert call.method == 'DELETE' and call.path == '/1.0/instances/web1/snapshots/snap0'
    assert _ended(mgr, got['task']) and _task(mgr, got['task'])['type'] == 'vzdelsnapshot'
    assert 'snap0' not in fake.instance('web1')['_snapshots']
    assert mgr.delete_snapshot('incus1', vmid, 'lxc', 'snap0', caller=USER)['http_status'] == 404
    assert mgr.delete_snapshot('incus1', vmid, 'lxc', '../x', caller=USER)['http_status'] == 404


def test_a_rollback_restores_with_if_match_and_the_ram_of_a_stateful_one(mgr, fake):
    vmid = _vmid(mgr, 'web1')
    fake.instance('web1')['config']['user.mark'] = 'then'
    fake.add_snapshot('web1', 'snap0', stateful=True)
    fake.instance('web1')['config']['user.mark'] = 'now'
    tag = _etag(fake.instance('web1'))
    fake.clear_calls()
    got = mgr.rollback_snapshot('incus1', vmid, 'lxc', 'snap0', caller=USER)
    assert got['success'], got
    (put,) = _writes(fake)
    assert put.method == 'PUT' and put.path == '/1.0/instances/web1' and put.headers.get('If-Match') == f'"{tag}"'
    assert put.json == {'restore': 'snap0', 'stateful': True}
    assert _ended(mgr, got['task']) and _task(mgr, got['task'])['type'] == 'vzrollback'
    assert fake.instance('web1')['config']['user.mark'] == 'then'
    assert mgr.rollback_snapshot('incus1', vmid, 'lxc', 'nothere', caller=USER)['http_status'] == 404


def test_a_rollback_of_a_guest_that_changed_meanwhile_is_a_409(mgr, fake, monkeypatch):
    vmid = _vmid(mgr, 'web1')
    fake.add_snapshot('web1', 'snap0')
    client = mgr._client
    real = client.put

    def put(path, body=None, **kw):
        fake.instance('web1')['config']['user.other'] = 'theirs'
        return real(path, body, **kw)
    monkeypatch.setattr(client, 'put', put)
    got = mgr.rollback_snapshot('incus1', vmid, 'lxc', 'snap0', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_CHANGED', got
    assert fake.instance('web1')['config']['user.other'] == 'theirs'


# -- what a snapshot can do -------------------------------------------------------------------------

def test_the_capability_says_what_a_snapshot_leaves_out_and_whether_ram_goes(mgr, fake):
    cap = mgr.check_snapshot_capability('incus1', _vmid(mgr, 'vm1'), 'qemu')
    assert cap['can_snapshot'] is True and cap['efficient_snapshot'] == {'eligible': False}
    said = ' '.join(cap['warnings'])
    assert 'dir pool slow' in said and 'data is a custom volume' in said and 'host is a disk of the host' in said
    assert cap['vmstate'] is False and 'migration.stateful' in cap['vmstate_reason']
    fake.instance('web1')['config'].update({'migration.stateful': 'true', 'snapshots.expiry': '2w'})
    cap = mgr.check_snapshot_capability('incus1', _vmid(mgr, 'web1'), 'lxc')
    assert cap['vmstate'] is True and cap['vmstate_reason'] is None and cap['warnings'] == []
    assert cap['expiry'] == {'snapshots.expiry': '2w', 'snapshots.expiry.manual': None}
    assert cap['pattern'] == 'snap%d'


# -- the scheduled task -----------------------------------------------------------------------------

@pytest.mark.parametrize('target_type', ['lxc', 'vm'])
def test_a_scheduled_snapshot_task_runs_on_incus(mgr, fake, monkeypatch, target_type):
    """background/scheduler.py: a task is an admin's, the snapshot goes out for one (a write
    without a caller is refused, fail closed); a task of old says vm for its guest."""
    import pegaprox.globals as ppglobals
    from pegaprox.background import scheduler
    monkeypatch.setitem(ppglobals.cluster_managers, CID, mgr)
    vmid = _vmid(mgr, 'web1')
    assert scheduler.task_refusal(CID, 'snapshot') is None
    fake.clear_calls()
    got = scheduler.execute_scheduled_task({'cluster_id': CID, 'action': 'snapshot', 'target_type': target_type,
                                            'target_id': str(vmid), 'target_node': 'incus1', 'name': 'nightly'})
    assert got is None, got
    (post,) = _writes(fake)
    assert post.path == '/1.0/instances/web1/snapshots' and post.json['name'].startswith('scheduled_')


# -- the routes -------------------------------------------------------------------------------------

ENDPOINTS = {'vms.check_snapshot_capability_api', 'vms.get_snapshots_api', 'vms.create_snapshot_api',
             'vms.delete_snapshot_api', 'vms.rollback_snapshot_api'}


@pytest.fixture
def env(api, seed, db, fake, monkeypatch):
    import pegaprox.globals as ppglobals
    from _incus_env import stop_incus_managers
    from pegaprox.core import incus_routes
    from pegaprox.core.config import save_config
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    yield api, m
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_snapshot_routes_end_to_end(env, seed, fake):
    from test_ha_api import _admin
    api, m = env
    vmid = _vmid(m, 'web1')
    base = f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}'
    admin = _admin(api, seed)
    r = admin.post(f'{base}/snapshots', json={'snapname': 'r1', 'description': '', 'vmstate': False})
    assert r.status_code == 200 and r.get_json()['task'], r.data
    assert _ended(m, r.get_json()['task'])
    r = admin.get(f'{base}/snapshots')
    assert r.status_code == 200 and [s['name'] for s in r.get_json()] == ['r1'], r.data
    r = admin.get(f'{base}/snapshot-capability')
    assert r.status_code == 200 and r.get_json()['can_snapshot'] is True, r.data
    r = admin.post(f'{base}/snapshots', json={'snapname': 'r2', 'vmstate': True})
    assert r.status_code == 400 and r.get_json()['code'] == snaps.STATEFUL_REFUSED, r.data
    r = admin.post(f'{base}/snapshots/r1/rollback', json={})
    assert r.status_code == 200 and r.get_json()['task'], r.data
    assert _ended(m, r.get_json()['task'])
    r = admin.delete(f'{base}/snapshots/r1')
    assert r.status_code == 200, r.data
    assert _ended(m, r.get_json()['task'])
    assert fake.instance('web1')['_snapshots'] == {}
    # a viewer reads them, takes none
    viewer = api.as_user(seed.user('looker', role='viewer'))
    assert viewer.get(f'{base}/snapshots').status_code == 200
    fake.clear_calls()
    assert viewer.post(f'{base}/snapshots', json={'snapname': 'x'}).status_code == 403
    assert _writes(fake) == []


def test_the_route_hands_the_expiry_on(env, seed, fake):
    """expires_at of the body reaches Incus as RFC 3339; one the manager's rule refuses
    (expiry_of: past, more than ten years ahead, no time) is a 400 and nothing is sent."""
    from test_ha_api import _admin
    api, m = env
    vmid = _vmid(m, 'web1')
    base = f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}/snapshots'
    admin = _admin(api, seed)
    at = int(time.time()) + 7200
    fake.clear_calls()
    r = admin.post(base, json={'snapname': 'e1', 'expires_at': at})
    assert r.status_code == 200, r.data
    assert _ended(m, r.get_json()['task'])
    (post,) = _writes(fake)
    assert post.json['expires_at'] == time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at))
    assert fake.instance('web1')['_snapshots']['e1']['expires_at'] == post.json['expires_at']
    # without one Incus takes its own (snapshots.expiry.manual), no key goes out
    fake.clear_calls()
    r = admin.post(base, json={'snapname': 'e2'})
    assert r.status_code == 200, r.data
    assert _ended(m, r.get_json()['task'])
    (post,) = _writes(fake)
    assert 'expires_at' not in post.json
    for bad in (int(time.time()) - 60, 'next week', True, {'at': 1}, int(time.time()) + 11 * 365 * 86400):
        fake.clear_calls()
        r = admin.post(base, json={'snapname': 'e3', 'expires_at': bad})
        assert r.status_code == 400 and r.get_json()['code'] == pol.BAD_REQUEST, (bad, r.data)
        assert 'expires_at' in r.get_json()['error'] and _writes(fake) == [], bad


# -- Lab (Incus 7.0.2, 24.12.2026) ------------------------------------------------------

def test_a_snapshot_with_ram_of_a_vm_needs_room_for_its_memory_on_the_root_disk(mgr, fake):
    """The lab took a snapshot with RAM of a VM of 400 MiB without size.state and failed the
    operation of one of 512 MiB ("Stateful stop and snapshots require ... size.state"), after
    PegaProx had answered "created". Said before anything is sent, and by the capability."""
    vmid = _vmid(mgr, 'vm1')
    fake.instance('vm1')['config'].update({'migration.stateful': 'true', 'limits.memory': '512MiB'})
    fake.clear_calls()
    got = mgr.create_snapshot('incus1', vmid, 'qemu', 's1', '', True, caller=ADMIN)
    assert got['http_status'] == 400 and got['code'] == snaps.STATEFUL_REFUSED, got
    assert 'size.state of the root disk (500 MiB) is smaller than limits.memory (512 MiB)' in got['error']
    assert _writes(fake) == []
    cap = mgr.check_snapshot_capability('incus1', vmid, 'qemu')
    assert cap['vmstate'] is False and 'size.state' in cap['vmstate_reason']
    # without limits.memory a VM has 1 GiB
    del fake.instance('vm1')['config']['limits.memory']
    fake.instance('vm1')['devices']['root']['size.state'] = '768MiB'
    got = mgr.create_snapshot('incus1', vmid, 'qemu', 's1', '', True, caller=ADMIN)
    assert got['code'] == snaps.STATEFUL_REFUSED and '(768 MiB) is smaller than limits.memory (1024 MiB)' in got['error']
    # room enough: it goes, and so does a VM small enough for the 500 MiB of an unset size.state
    fake.instance('vm1')['devices']['root']['size.state'] = '1GiB'
    got = mgr.create_snapshot('incus1', vmid, 'qemu', 's1', '', True, caller=ADMIN)
    assert got['success'] and _ended(mgr, got['task']) and _task(mgr, got['task'])['status'] == 'OK', got
    del fake.instance('vm1')['devices']['root']['size.state']
    fake.instance('vm1')['config']['limits.memory'] = '400MiB'
    got = mgr.create_snapshot('incus1', vmid, 'qemu', 's2', '', True, caller=ADMIN)
    assert got['success'] and _ended(mgr, got['task']) and _task(mgr, got['task'])['status'] == 'OK', got
    # a share of the host is left to Incus
    fake.instance('vm1')['config']['limits.memory'] = '50%'
    assert mgr.check_snapshot_capability('incus1', vmid, 'qemu')['vmstate'] is True
