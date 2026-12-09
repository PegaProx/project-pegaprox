"""The heartbeat region routes (api/ocfs2.py) through the real app, the nodes faked.

Adding, releasing and rebalancing regions changes o2cb on running nodes and can fence a whole
domain: the Admin role, like the domain itself, never a pool grant. Naming the array or the
heartbeat preference of a LUN is cluster.admin with storage.config and touches the database
only. Every one of them refuses while ocfs2_enabled is off and on a standby; the jobs start
only with the digest of the plan, the password, and for a heartbeat LUN its last WWID
characters typed. The routes plan through GET /plan with the same params.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, make_env
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_flows as FL, ocfs2_state
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

BASE = f'/api/clusters/{CID}/ocfs2'
PASSWORD = 'C0rrect-horse-battery'
WRITES = {
    'add': ('post', '/heartbeat-luns', {'wwid': N.FREE, 'typed': [N.FREE[-8:]]}),
    'release': ('post', '/heartbeat-luns/release', {'wwids': [N.HB[0]]}),
    'apply': ('post', '/regions', {'region_target': 4}),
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
    every = ['cluster.admin', 'storage.view', 'storage.create', 'storage.delete', 'storage.config']
    users = {
        'admin': seed.user('root', role='admin'),
        'confined': seed.user('pooled', role='user', tenant_id='t_pool', permissions=every),
        'storage_admin': seed.user('sanop', role='user', tenant_id='acme', permissions=every),
        'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']),
        'portal': seed.user('portaluser', role='user', tenant_id='acme', portal_only=True),
    }
    salt, digest = hash_password(PASSWORD)
    for name in ('root', 'sanop'):
        seed.db.save_user(name, {**seed.db.get_user(name), 'password_salt': salt, 'password_hash': digest})
    c = Cluster()
    env = make_env(monkeypatch, c, storages=WITH_DATASTORE)
    api.set_manager(CID, env.mgr)
    FR.seed(c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))
    FR.online_regions()
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.env, w.c = env, c
    return w


def _send(client, name, **extra):
    method, path, body = WRITES[name]
    return getattr(client, method)(BASE + path, json=dict(body, **extra))


def _quiet(w):
    assert [c for c in w.c.calls if c[1] not in ('probe-health', 'probe-full')] == []


@pytest.mark.parametrize('name', sorted(WRITES))
@pytest.mark.parametrize('who', ['storage_admin', 'cluster_admin', 'confined', 'portal'])
def test_only_the_admin_role_reaches_a_region_change(world, name, who):
    r = _send(world.as_[who], name, digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403, r.get_json()
    _quiet(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_with_the_switch_off_nothing_is_asked(world, name):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = _send(world.as_['admin'], name, digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
    _quiet(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_a_standby_refuses(world, name, monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    monkeypatch.setattr(ha, 'enabled', lambda: True, raising=False)
    r = _send(world.as_['admin'], name, digest='a' * 64, password=PASSWORD)
    assert r.status_code == 503


def test_a_change_needs_the_digest_the_password_and_for_a_new_lun_the_typed_wwid(world):
    a = world.as_['admin']
    assert _send(a, 'release', password=PASSWORD).status_code == 400
    assert _send(a, 'release', digest='a' * 64, password='wrong').status_code == 401
    assert _send(a, 'add', digest='a' * 64, password=PASSWORD, typed=['x']).status_code == 400
    # a digest no plan has: the job reads the plan under the claim and ends there
    r = _send(a, 'release', digest='a' * 64, password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    end = time.time() + 30
    while time.time() < end and ocfs2_state.get_job(r.get_json()['job_id'])['state'] == 'running':
        time.sleep(0.05)
    row = ocfs2_state.get_job(r.get_json()['job_id'])
    assert row['state'] == 'failed' and [s['step'] for s in row['steps']] == ['plan', 'plan']
    _quiet(world)


def test_the_plan_and_the_post_make_one_digest_and_the_job_runs(world):
    a = world.as_['admin']
    plan = a.get(f'{BASE}/plan?op=heartbeat-release&wwids={N.HB[0]}').get_json()
    assert plan['ok'], plan
    r = _send(a, 'release', digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    end = time.time() + 30
    while time.time() < end and ocfs2_state.get_job(r.get_json()['job_id'])['state'] == 'running':
        time.sleep(0.05)
    assert ocfs2_state.get_job(r.get_json()['job_id'])['state'] == 'done'
    assert N.HB[0] not in [x['wwid'] for x in ocfs2_state.list_domains(CID)[0]['regions']]


def test_bad_params_are_refused_before_the_plan(world):
    a = world.as_['admin']
    for q in ('op=heartbeat-release&wwids=', 'op=heartbeat-add&wwid=../x', 'op=regions-apply&region_target=7',
              'op=regions-apply&adopt=yes'):
        assert a.get(f'{BASE}/plan?{q}').status_code == 400, q
    assert _send(a, 'apply', region_target=2, digest='a' * 64, password=PASSWORD).status_code == 400


@pytest.mark.parametrize('wwids', [[{}], [[N.HB[0]]], [N.HB[0], {}], [None, []], [N.HB[0], N.HB[0]], [1, 2]],
                         ids=['object', 'list', 'object-after-a-wwid', 'null-and-list', 'twice', 'numbers'])
def test_a_release_list_of_anything_but_wwids_is_a_400_and_reaches_no_node(world, wwids):
    r = _send(world.as_['admin'], 'release', wwids=wwids, digest='a' * 64, password=PASSWORD)
    assert r.status_code == 400, (r.status_code, r.get_data(as_text=True))
    _quiet(world)


def test_the_release_params_check_each_wwid_before_they_are_compared():
    from pegaprox.core import ocfs2_regions as RG
    for bad in ([{}], [[N.HB[0]]], [None, {}], [N.HB[0], N.HB[0]], [], '', {'a': 1}):
        with pytest.raises(FL.ParamError):
            RG.params_release({'wwids': bad})
    assert RG.params_release({'wwids': [N.HB[0], N.HB[1]]}) == {'wwids': [N.HB[0], N.HB[1]], 'placement_ack': False}
    assert RG.params_release({'wwids': f'{N.HB[0]},{N.HB[1]}'})['wwids'] == [N.HB[0], N.HB[1]]


def test_a_lun_gets_its_array_and_preference_with_storage_config(world):
    path = f'{BASE}/luns/{N.HB[1]}'
    assert world.as_['cluster_admin'].put(path, json={'array': 'east'}).status_code == 403
    assert world.as_['confined'].put(path, json={'array': 'east'}).status_code == 403
    r = world.as_['storage_admin'].put(path, json={'array': 'east', 'region_pref': 'prefer'})
    assert r.status_code == 200, r.get_json()
    assert (r.get_json()['lun']['array_key'], r.get_json()['lun']['array_source']) == ('east', 'admin')
    assert world.as_['storage_admin'].put(path, json={'array': None}).get_json()['lun']['array_source'] == 'probe'
    assert world.as_['storage_admin'].put(path, json={'array': 'a,b'}).status_code == 400
    assert world.as_['storage_admin'].put(path, json={'region_pref': 'always'}).status_code == 400
    assert world.as_['storage_admin'].put(f'{BASE}/luns/{N.THICK}', json={'array': 'x'}).status_code == 404
    ocfs2_state.save_switch('ocfs2_enabled', False)
    assert world.as_['storage_admin'].put(path, json={'array': 'east'}).status_code == 403
    _quiet(world)


def test_the_region_ops_are_planned_through_the_one_plan_route():
    assert set(FL.ops()) >= {'heartbeat-add', 'heartbeat-release', 'regions-apply'}
