"""The rescan, grow, evacuate and rejoin routes and the tested kernels (api/ocfs2.py) through
the real app, the nodes faked by _ocfs2_flows.

Rescan, grow and evacuate want cluster.admin and storage.config on the whole cluster, the
rejoin cluster.admin; grow wants the password, and rescan and grow 403 grow_switched_off while
online grow is off (403 switched_off while OCFS2 changes are off). A caller confined to a pool
and one without the permission get nowhere; nothing reaches a node. Without the digest of a
plan nothing starts; with a stale one the job ends failed before its first step (the route
answers 202 once the job holds the claim, and the job reads the plan again). Evacuate moves
the disks of guests and a slot change with stop_guests shuts guests down: the caller needs on
each guest the plan names what the guest's own route asks (vm.config; vm.stop and vm.start),
else the job ends failed with the guest and the permission and nothing of it runs.

The tested kernels belong to an administrator whom no tenant or cluster list limits: the
list, adding a release or series (password, audit) and removing an added one; shipped entries
stay. A standby answers 503.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
import _ocfs2_fake_grow as G
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_kernels, ocfs2_state
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

BASE = f'/api/clusters/{CID}/ocfs2'
PASSWORD = 'C0rrect-horse-battery'
GIB = 1024 ** 3
WRITES = {
    'rescan': ('/datastores/ocfsdata/rescan', 'datastore-rescan', 'storeid=ocfsdata', 'storage.config'),
    'grow': ('/datastores/ocfsdata/grow', 'datastore-grow', 'storeid=ocfsdata', 'storage.config'),
    'evacuate': ('/datastores/ocfsdata/evacuate', 'datastore-evacuate', 'storeid=ocfsdata', 'storage.config'),
    'rejoin': ('/domain/nodes/node2/rejoin', 'maint-rejoin', 'node=node2', 'cluster.admin'),
}


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(SSH, '_auth_action_windows', {})
    seed.tenant('acme', clusters=[CID])
    seed.tenant('t_pool', clusters=[])
    seed.pool(CID, 'pool1', 'pooled', ['vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    store = ['cluster.admin', 'storage.view', 'storage.config']
    users = {
        'admin': seed.user('root', role='admin'),
        'confined': seed.user('pooled', role='user', tenant_id='t_pool', permissions=store),
        'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']),
        'storage_admin': seed.user('sanop', role='user', tenant_id='acme', permissions=store),
        # a role of the storage kind: no guest permission but those named
        'storage_only': seed.user('sanonly', role='viewer', tenant_id='acme', permissions=store),
        'mover': seed.user('mover', role='viewer', tenant_id='acme', permissions=store + ['vm.config']),
        'stopper': seed.user('stopper', role='viewer', tenant_id='acme', permissions=store + ['vm.stop', 'vm.start']),
        'tenant_admin': seed.user('tadmin', role='admin', tenant_id='acme'),
        'portal': seed.user('portaluser', role='user', tenant_id='acme', portal_only=True),
    }
    salt, digest = hash_password(PASSWORD)
    for name in ('root', 'sanop', 'tadmin', 'sanonly', 'mover', 'stopper'):
        seed.db.save_user(name, {**seed.db.get_user(name), 'password_salt': salt, 'password_hash': digest})
    c = Cluster(domain=True)
    env = make_env(monkeypatch, c, storages=[dict(s) for s in WITH_DATASTORE])
    env.pve.data['/cluster/resources?type=vm'] = []
    env.mgr.nodes_in_maintenance = {}
    env.mgr._maint_exit_held = {}
    api.set_manager(CID, env.mgr)
    db_domain()
    ocfs2_state.save_switch('ocfs2_online_grow', True)
    monkeypatch.setitem(N.SIZES, N.DATA, 100 * GIB)
    st = G.state(c)
    st['lun'] = 150 * GIB
    for g in st['nodes'].values():
        g['map'] = 150 * GIB
        for p in g['paths']:
            p['bytes'] = 150 * GIB
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.env, w.c, w.api = env, c, api
    return w


def _nothing_reached_a_node(w):
    assert [c for c in w.c.calls if c[1] not in ('probe-health', 'grow:measure', 'superblock')] == []


def _wait(job_id, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        row = ocfs2_state.get_job(job_id)
        if row and row['state'] != 'running':
            return row
        time.sleep(0.05)
    raise AssertionError(f'job {job_id} still runs')


def _plan(w, name, who='admin'):
    path, op, query, _perm = WRITES[name]
    r = w.as_[who].get(f'{BASE}/plan?op={op}&{query}')
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def _post(w, name, who='admin', **body):
    return w.as_[who].post(BASE + WRITES[name][0], json=body)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_a_caller_confined_to_a_pool_reaches_no_write(world, name):
    r = _post(world, name, 'confined', digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_the_portal_account_reaches_no_write(world, name):
    assert _post(world, name, 'portal', digest='a' * 64).status_code in (401, 403)
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', ['rescan', 'grow', 'evacuate'])
def test_cluster_admin_alone_does_not_reach_a_datastore_operation(world, name):
    r = _post(world, name, 'cluster_admin', digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403 and r.get_json().get('required') == 'storage.config'
    _nothing_reached_a_node(world)


def test_cluster_admin_reaches_the_rejoin(world):
    r = _post(world, 'rejoin', 'cluster_admin', digest='a' * 64)
    # the digest is a made-up one: the plan read again in the job refuses it
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] == R.ocfs2_flows.PLAN_CHANGED


@pytest.mark.parametrize('name', sorted(WRITES))
def test_with_ocfs2_changes_off_every_write_is_switched_off(world, name):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = _post(world, name, 'storage_admin', digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', ['rescan', 'grow'])
def test_with_online_grow_off_rescan_and_grow_are_refused(world, name):
    ocfs2_state.save_switch('ocfs2_online_grow', False)
    r = _post(world, name, 'storage_admin', digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403 and r.get_json()['code'] == 'grow_switched_off'
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_without_a_digest_nothing_starts(world, name):
    r = _post(world, name, 'storage_admin', password=PASSWORD)
    assert r.status_code == 400 and r.get_json()['code'] == 'consent_required'


def test_grow_wants_the_password(world):
    digest = _plan(world, 'grow')['digest']
    assert _post(world, 'grow', 'storage_admin', digest=digest).status_code == 401
    assert _post(world, 'grow', 'storage_admin', digest=digest, password='wrong').status_code == 401
    assert not [c for c in world.c.calls if c[1] == 'grow:tunefs']


def test_grow_with_the_plan_and_the_password_runs_the_job(world):
    digest = _plan(world, 'grow')['digest']
    r = _post(world, 'grow', 'storage_admin', digest=digest, password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'done', row
    assert ocfs2_state.list_domains(CID)[0]['datastores'][0]['size_bytes'] == 150 * GIB


def test_rescan_runs_without_a_password(world):
    digest = _plan(world, 'rescan')['digest']
    r = _post(world, 'rescan', 'storage_admin', digest=digest)
    assert r.status_code == 202, r.get_json()
    assert _wait(r.get_json()['job_id'])['state'] == 'done'


def test_a_stale_digest_ends_the_job_before_its_first_step(world):
    digest = _plan(world, 'rescan')['digest']
    G.state(world.c)['nodes']['node3']['paths'][0].update(state='failed', checker='faulty')
    r = _post(world, 'rescan', 'storage_admin', digest=digest)
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] == R.ocfs2_flows.PLAN_CHANGED
    assert [s['step'] for s in row['steps']] == ['plan', 'plan']


def _standby(r):
    # the HA layer answers before the route (api/ha.py); the route refuses as well
    return r.status_code in (409, 503) and (r.get_json().get('code') == 'HA_STANDBY' or
                                            'standby' in r.get_json()['error'])


def test_a_standby_starts_nothing(world, monkeypatch):
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    assert _standby(_post(world, 'rescan', 'storage_admin', digest='a' * 64))
    assert ocfs2_state.list_jobs(CID) == []


# --- the tested kernels ------------------------------------------------------------------

KERNELS = '/api/ocfs2/kernels'


def test_the_list_is_for_an_unconfined_admin_only(world, monkeypatch):
    r = world.as_['admin'].get(KERNELS)
    assert r.status_code == 200 and set(r.get_json()) >= {'kernels', 'shipped', 'list_version'}
    assert world.as_['storage_admin'].get(KERNELS).status_code == 403
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: False)
    r = world.as_['admin'].get(KERNELS)
    assert r.status_code == 403 and r.get_json()['code'] == 'OCFS2_ADMIN_ONLY'


def test_an_admin_adds_and_removes_a_kernel_with_the_password(world, db):
    root = world.as_['admin']
    assert root.post(KERNELS, json={'kernel': '7.0.14-26-pve', 'note': 'ran in the lab'}).status_code == 401
    r = root.post(KERNELS, json={'kernel': '7.0.14-26-pve', 'note': 'ran in the lab', 'password': PASSWORD})
    assert r.status_code == 200 and r.get_json()['success']
    assert any(k['kernel'] == '7.0.14-26-pve' and k['source'] == 'admin' and k['added_by'] == 'root'
               for k in r.get_json()['kernels'])
    r = root.post(KERNELS, json={'kernel': '7.0.14-26-pve', 'password': PASSWORD})
    assert r.status_code == 409 and r.get_json()['code'] == 'kernel_listed'
    assert root.post(KERNELS, json={'kernel': '7.1', 'password': PASSWORD}).status_code == 200
    r = root.delete(f'{KERNELS}/7.0.14-26-pve', json={'password': PASSWORD})
    assert r.status_code == 200
    assert root.delete(f'{KERNELS}/7.0.14-26-pve', json={'password': PASSWORD}).status_code == 404
    acts = [a[0] for a in db.conn.execute("SELECT action FROM audit_log WHERE action LIKE 'ocfs2.kernel.%'")]
    assert acts.count('ocfs2.kernel.accept') == 2 and acts.count('ocfs2.kernel.remove') == 1


@pytest.mark.parametrize('kernel', ['', 'x7.0', '7.0/../x', 'a' * 70, None, 7])
def test_only_a_release_or_a_series_is_taken(world, kernel):
    r = world.as_['admin'].post(KERNELS, json={'kernel': kernel, 'password': PASSWORD})
    assert r.status_code == 400
    assert ocfs2_state.list_kernels() == []


def test_a_confined_admin_changes_nothing(world, monkeypatch):
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: False)
    r = world.as_['admin'].post(KERNELS, json={'kernel': '7.0.14-26-pve', 'password': PASSWORD})
    assert r.status_code == 403 and r.get_json()['code'] == 'OCFS2_ADMIN_ONLY'
    r = world.as_['admin'].delete(f'{KERNELS}/7.1', json={'password': PASSWORD})
    assert r.status_code == 403 and r.get_json()['code'] == 'OCFS2_ADMIN_ONLY'
    assert ocfs2_state.list_kernels() == []


def test_a_shipped_kernel_is_neither_added_nor_removed(world, monkeypatch):
    shipped = ({'release': '7.0.2-6-pve', 'result': 'ok', 'checked': '2026-11-30', 'checks': ('mount', 'reboot', 'crash'),
                'note': ''},)
    monkeypatch.setattr(ocfs2_kernels, 'SHIPPED', shipped)
    root = world.as_['admin']
    r = root.post(KERNELS, json={'kernel': '7.0.2-6-pve', 'password': PASSWORD})
    assert r.status_code == 409 and r.get_json()['code'] == 'kernel_shipped'
    r = root.delete(f'{KERNELS}/7.0.2-6-pve', json={'password': PASSWORD})
    assert r.status_code == 409 and r.get_json()['code'] == 'kernel_shipped'
    assert root.get(KERNELS).get_json()['shipped'] == ['7.0.2-6-pve']


def test_a_standby_keeps_no_kernel_list(world, monkeypatch):
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    # a leader-only read: handed on to the active, or 503 when it cannot be
    assert world.as_['admin'].get(KERNELS).status_code == 503
    assert _standby(world.as_['admin'].post(KERNELS, json={'kernel': '7.1', 'password': PASSWORD}))
    assert ocfs2_state.list_kernels() == []


# --- what the status shows of each datastore ----------------------------------------------

def test_the_status_shows_each_datastore_with_its_fill_level_and_its_lun(world, monkeypatch):
    from pegaprox.core import ocfs2_fill as FI
    name = ocfs2_state.list_domains(CID)[0]['name']
    view = {'domain': name, 'managed': True, 'display_name': '', 'state': 'ok', 'items': [], 'unknown': [],
            'nodes': {}, 'checked_at': time.time(), 'age_s': 1,
            'datastores': [{'storeid': 'ocfsdata', 'storages': [], 'mounted_on': ['node1'], 'mounts_unread': [],
                            'size_bytes': 100 * GIB, 'used_bytes': 78 * GIB, 'offline': None}],
            'views': {'ocfs2_grow': {'ocfsdata': {'lun_size_bytes': 150 * GIB, 'can_grow': True}}}}
    monkeypatch.setattr(H, 'status', lambda cid: {'domains': [dict(view)], 'interval_s': 300, 'discovered_at': None,
                                                  'cycle': {}})
    monkeypatch.setattr(FI, 'levels', lambda mgr, cid, force=False: {'ocfsdata': {
        'unknown': False, 'limit': 90, 'effective_pct': 90.0, 'locked': True, 'reserve': 12 * GIB}})
    r = world.as_['admin'].get(f'{BASE}/status')
    assert r.status_code == 200, r.get_json()
    ds = r.get_json()['domains'][0]['datastores'][0]
    assert (ds['fill_limit'], ds['effective_pct'], ds['locked'], ds['reserve_bytes']) == (90, 90.0, True, 12 * GIB)
    assert ds['lun_size_bytes'] == 150 * GIB and ds['can_grow'] is True


# --- the guests a datastore operation reaches ---------------------------------------------------

def _planned(monkeypatch, op, params, key, guests):
    """The plan the job reads again, with guests under ctx[key]; the job runs on the caller's
    thread, and in place of its steps a note that they would run."""
    from pegaprox.core import ocfs2_flows as FL, ocfs2_jobs
    p = FL.Plan(op, CID, params)
    p.ctx[key] = [{'vmid': v, 'type': t} for v, t in guests]
    p.basis['guests'] = [list(g) for g in guests]
    monkeypatch.setattr(FL, 'make_plan', lambda *a, **k: p)
    started = []

    def steps(run, _plan):
        started.append(run.kind)
        run.finish('done')
    monkeypatch.setattr(FL, 'runners', lambda: {op: steps})
    monkeypatch.setattr(ocfs2_jobs, 'launch', lambda run, fn, *a: fn(run, *a))
    return p, started


def test_evacuate_wants_vm_config_on_every_guest_whose_disk_moves(world, monkeypatch):
    p, started = _planned(monkeypatch, 'datastore-evacuate', {'storeid': 'ocfsdata'}, 'moves',
                          [(100, 'qemu'), (100, 'qemu'), (101, 'lxc')])
    r = _post(world, 'evacuate', 'storage_only', digest=p.digest())
    assert r.status_code == 202, r.get_json()
    row = ocfs2_state.get_job(r.get_json()['job_id'])
    assert row['state'] == 'failed' and 'vm.config on guest 100' in row['error'] and started == []
    r = _post(world, 'evacuate', 'mover', digest=p.digest())
    assert r.status_code == 202, r.get_json()
    assert started == ['datastore-evacuate']
    assert ocfs2_state.get_job(r.get_json()['job_id'])['state'] == 'done'


def test_a_slot_change_that_stops_guests_wants_their_power_permissions(world, monkeypatch):
    params = {'storeid': 'ocfsdata', 'slots': 12, 'stop_guests': True}
    p, started = _planned(monkeypatch, 'datastore-slots', params, 'stop', [(100, 'qemu')])
    body = {'slots': 12, 'stop_guests': True, 'digest': p.digest(), 'password': PASSWORD, 'typed': ['ocfsdata']}
    r = world.as_['mover'].post(f'{BASE}/datastores/ocfsdata/slots', json=body)
    assert r.status_code == 202, r.get_json()
    row = ocfs2_state.get_job(r.get_json()['job_id'])
    assert row['state'] == 'failed' and 'vm.stop on guest 100' in row['error'] and started == []
    r = world.as_['stopper'].post(f'{BASE}/datastores/ocfsdata/slots', json=body)
    assert r.status_code == 202, r.get_json()
    assert started == ['datastore-slots']
