"""guests-recover (core/ocfs2_datapath.py): guests of a node that lost part of its SAN without
fencing, stopped through Proxmox VE, moved offline to a healthy node of the domain and
started there.

A guest starts on the target only after Proxmox VE confirms it stopped: one that does not
stop, or whose state cannot be read, stays where it is and is named - never started a
second time elsewhere. One that does not move stays stopped where it was. The plan refuses
a target outside the domain, one in maintenance or one the last look shows without the guest's datastore,
guests HA manages, locked guests and guests with a disk elsewhere. The route wants
cluster.admin and vm.migrate, on every guest vm.migrate, vm.stop and vm.start (it shuts each
down and starts it again), the plan's digest and the caller's password.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_fake_clone import CID, QemuPve
from _ocfs2_pve import seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath as D
from pegaprox.core import ocfs2_flows as FL
from pegaprox.core import ocfs2_jobs, ocfs2_state
from pegaprox.globals import cluster_managers
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=native,size=8G'


def guest(v, node='node1', status='running', **cfg):
    return {'node': node, 'status': status, 'config': dict({'name': f'g{v}', 'scsi0': DISK.format(v=v)}, **cfg)}


@pytest.fixture
def world(db, monkeypatch):
    seed_domain()
    ocfs2_state.save_switch('ocfs2_enabled', True)
    pve = QemuPve({101: guest(101), 102: guest(102), 103: guest(103, node='node2'),
                   104: guest(104, scsi1='local-lvm:vm-104-disk-1'), 105: guest(105, lock='backup')},
                  storages=N.STORAGES, ha_resources=[{'sid': 'vm:106', 'state': 'started'}])
    pve.guests[106] = dict(guest(106), pending={}, snapshots=[])
    mgr = pve.manager()
    monkeypatch.setitem(cluster_managers, CID, mgr)
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {
        # a fresh look that saw the datastore mounted on every node
        'checked_at': H._now(), 'datastores': [{'storeid': 'ocfsdata', 'mounted_on': ['node1', 'node2', 'node3']}],
        # node1 lost the LUN of the datastore, node3 runs it read-only
        'items': [{'code': 'paths_failed', 'node': 'node1', 'wwid': N.DATA, 'severity': 'critical'},
                  {'code': 'datastore_read_only', 'node': 'node3', 'storage': 'ocfsdata', 'severity': 'critical'}],
        'views': {}}})
    clock = [1000.0]
    monkeypatch.setattr(D, '_mono', lambda: clock[0])
    monkeypatch.setattr(D, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    return type('W', (), {'pve': pve, 'mgr': mgr})


def plan(w, guests, target='node2'):
    return FL.make_plan('guests-recover', CID, w.mgr, {'guests': guests, 'target': target})


def refusals(p):
    return {i['code'] for i in p.refusals}


def run(w, guests, target='node2'):
    p = plan(w, guests, target)
    assert p.ok, p.public()['refusals']
    r = ocfs2_jobs.Run(CID, 'guests-recover', domain=N.CLUSTER, digest=p.digest(), user='root')
    r.start()
    FL.runners()['guests-recover'](r, p)
    return r.row()


def steps(row):
    return [(s['step'], s['state']) for s in row['steps']]


def test_the_plan_moves_each_guest_in_three_steps_and_wants_the_password(world):
    p = plan(world, [101, 102])
    assert p.ok and [s['id'] for s in p.steps] == ['stop-101', 'move-101', 'start-101', 'stop-102', 'move-102',
                                                   'start-102']
    assert p.public()['confirm']['password'] is True and p.facts['target'] == 'node2'
    assert [g['vmid'] for g in p.facts['guests']] == [101, 102]
    # the job vets the caller on these, on the plan it runs
    assert p.ctx['guests'] == [{'vmid': 101, 'type': 'qemu'}, {'vmid': 102, 'type': 'qemu'}]


@pytest.mark.parametrize('guests,target,code', [
    ([101], 'node9', 'target_outside'),
    ([103], 'node2', 'guest_on_target'),
    ([106], 'node2', 'guest_ha_managed'),
    ([105], 'node2', 'guest_locked'),
    ([104], 'node2', 'guest_disk_elsewhere'),
    ([999], 'node2', 'guest_unknown'),
    ([101], 'node3', 'target_unhealthy'),
])
def test_the_plan_refuses_what_it_cannot_move_safely(world, guests, target, code):
    assert code in refusals(plan(world, guests, target))


def test_a_target_in_maintenance_is_refused(world):
    # it left the domain, and the status no longer names its unmounted datastores
    world.mgr.nodes_in_maintenance = {'node2': object()}
    assert 'target_in_maintenance' in refusals(plan(world, [101]))


def test_a_domain_the_status_has_not_looked_at_is_refused(world, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    assert 'target_state_unknown' in refusals(plan(world, [101]))


def test_a_stopped_guest_moves_and_starts_on_the_target(world):
    row = run(world, [101, 102])
    assert row['state'] == 'done', row
    for v in (101, 102):
        assert world.pve.guests[v]['node'] == 'node2' and world.pve.guests[v]['status'] == 'running'
    order = [(m, p.rsplit('/', 2)[-2:]) for m, p, _d in world.pve.wrote() if '/101/' in p]
    assert [p[-1] for _m, p in order] == ['stop', 'migrate', 'start']


def test_a_guest_that_does_not_stop_stays_and_is_never_started_elsewhere(world):
    world.pve.stuck.add(101)
    row = run(world, [101, 102])
    assert row['state'] == 'partial' and '101 (not stopped)' in row['error']
    g = world.pve.guests[101]
    assert g['node'] == 'node1' and g['status'] == 'running'
    assert not [p for _m, p, _d in world.pve.wrote() if '/101/migrate' in p or '/qemu/101/status/start' in p]
    assert ('stop-101', 'failed') in steps(row) and ('start-102', 'ok') in steps(row)


def test_a_guest_whose_state_cannot_be_read_after_the_stop_stays(world):
    world.pve.fail.add(('GET', '/nodes/node1/qemu/101/status/current'))
    row = run(world, [101])
    assert row['state'] == 'failed'
    assert 'not confirmed stopped' in next(s['message'] for s in row['steps'] if s['step'] == 'stop-101')
    assert not [p for _m, p, _d in world.pve.wrote() if p.endswith('/migrate') or p.endswith('/start')]


def test_a_guest_that_does_not_move_stays_stopped_where_it_was(world):
    world.pve.pinned.add(101)
    row = run(world, [101])
    assert row['state'] == 'failed' and '101 (stopped on node1)' in row['error']
    assert world.pve.guests[101]['node'] == 'node1' and world.pve.guests[101]['status'] == 'stopped'
    assert not [p for _m, p, _d in world.pve.wrote() if p.endswith('/start')]


def test_a_lost_lease_stops_before_the_next_guest_and_names_it(world, monkeypatch):
    seen = []
    real = ocfs2_jobs.Run.check

    def check(self, step):
        seen.append(step)
        if step == 'stop-102':
            raise FL.nodejobs.StepFailed(step, ocfs2_jobs.LEASE_LOST)
        return real(self, step)
    monkeypatch.setattr(ocfs2_jobs.Run, 'check', check)
    row = run(world, [101, 102])
    assert row['state'] == 'partial' and '102 (not touched)' in row['error']
    assert world.pve.guests[102]['node'] == 'node1'


# --- the route --------------------------------------------------------------------------------

PASSWORD = 'C0rrect-horse-battery'
URL = f'/api/clusters/{CID}/ocfs2/guests-recover'


@pytest.fixture
def routes(api, seed, monkeypatch):
    seed_domain()
    ocfs2_state.save_switch('ocfs2_enabled', True)
    monkeypatch.setattr(SSH, '_auth_action_windows', {})
    pve = QemuPve({101: guest(101)}, storages=N.STORAGES)
    api.set_manager(CID, pve.manager())
    seed.tenant('acme', clusters=[CID])
    users = {'admin': seed.user('root', role='admin'),
             'cluster_admin': seed.user('clusterop', role='viewer', tenant_id='acme', permissions=['cluster.admin'])}
    salt, digest = hash_password(PASSWORD)
    seed.db.save_user('root', {**seed.db.get_user('root'), 'password_salt': salt, 'password_hash': digest})
    return {k: api.as_user(u) for k, u in users.items()}


def test_the_route_wants_vm_migrate_a_digest_and_the_password(routes):
    body = {'guests': [101], 'target': 'node2', 'digest': 'a' * 64, 'password': PASSWORD}
    r = routes['cluster_admin'].post(URL, json=body)
    assert r.status_code == 403
    assert routes['admin'].post(URL, json=dict(body, guests=[])).status_code == 400
    assert routes['admin'].post(URL, json=dict(body, target='a;b')).status_code == 400
    r = routes['admin'].post(URL, json={k: v for k, v in body.items() if k != 'digest'})
    assert r.status_code == 400 and r.get_json()['code'] == 'consent_required'
    assert routes['admin'].post(URL, json=dict(body, password='wrong')).status_code == 401
    # the right password reaches the job, whose plan read again has another digest: it ends
    # before its first step
    r = routes['admin'].post(URL, json=body)
    assert r.status_code == 202, r.get_json()
    end = time.time() + 30
    while ocfs2_state.get_job(r.get_json()['job_id'])['state'] == 'running' and time.time() < end:
        time.sleep(0.05)
    row = ocfs2_state.get_job(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] == FL.PLAN_CHANGED


@pytest.mark.parametrize('lacks', ['vm.stop', 'vm.start', None])
def test_the_route_wants_the_stop_and_the_start_of_every_guest_too(routes, seed, api, lacks):
    # recovering shuts a guest down and starts it again: vm.migrate alone does not cover that
    perms = [x for x in ('cluster.admin', 'vm.migrate', 'vm.stop', 'vm.start') if x != lacks]
    who = api.as_user(seed.user('mover', role='viewer', tenant_id='acme', permissions=perms))
    r = who.post(URL, json={'guests': [101], 'target': 'node2', 'digest': 'a' * 64, 'password': PASSWORD})
    if lacks:
        assert r.status_code == 403 and r.get_json()['error'] == f'Permission denied: {lacks} on VM 101'
    else:
        # past every permission, on to the password, which is root's
        assert r.status_code == 401, r.get_json()


def test_the_job_vets_the_caller_on_the_guests_of_the_plan_it_runs(routes, monkeypatch):
    from pegaprox.api import ocfs2 as A
    seen = {}
    monkeypatch.setattr(A, '_password', lambda data, what: None)
    monkeypatch.setattr(A, '_start', lambda cid, mgr, op, params, data, vet=None: seen.update(op=op, vet=vet) or ('', 202))
    assert routes['admin'].post(URL, json={'guests': [101], 'target': 'node2', 'digest': 'a' * 64}).status_code == 202
    assert seen['op'] == 'guests-recover' and seen['vet'] is not None
    denied = []
    monkeypatch.setattr(A, 'user_can_access_vm', lambda u, cid, vmid, perm, kind: denied.append(perm) or perm != 'vm.start')
    plan = type('P', (), {'ctx': {'guests': [{'vmid': 101, 'type': 'qemu'}]}})
    assert seen['vet'](plan) == 'Permission denied: vm.start on guest 101'
    assert denied == ['vm.migrate', 'vm.stop', 'vm.start']


def test_the_route_refuses_while_ocfs2_changes_are_off(routes):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = routes['admin'].post(URL, json={'guests': [101], 'target': 'node2', 'digest': 'a' * 64, 'password': PASSWORD})
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
