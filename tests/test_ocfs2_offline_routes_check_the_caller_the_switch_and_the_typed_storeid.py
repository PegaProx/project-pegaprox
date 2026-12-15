"""The routes of the offline work and of the support bundle (api/ocfs2.py) through the real app:

  * a check and a slot change want cluster.admin and storage.config on the whole cluster, the
    switch, the active instance, the plan's digest, the caller's password and, for a repair
    and a slot change, the storeid typed; a value they do not take is 400 before any login
  * a support bundle wants cluster.admin on the whole cluster and the active instance, works
    with the switch off, answers 202 with its id, then its state and its file; the file is
    audited, a bundle still collected is 409, one that is gone 404
  * both bundle reads are the leader's alone, and no route of these crosses to another site

MK Dec 2026
"""
import json
import time

import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import federation_relay as relay, ha, ocfs2_bundle as B, ocfs2_state
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

BASE = f'/api/clusters/{CID}/ocfs2'
PASSWORD = 'C0rrect-horse-battery'
WHOLE = 'affects the whole cluster'
SID = 'ocfsdata'
WRITES = {
    'fsck': (f'/datastores/{SID}/fsck', {'mode': 'check'}),
    'slots': (f'/datastores/{SID}/slots', {'slots': 12, 'typed': [SID]}),
}


class Opener:
    def __call__(self, mgr, node):
        class Shell:
            def run(self, script, data=None, timeout=None, limit=None):
                body = [B.BUNDLE_HEADER] + [ln for name, *_r in B.SECTIONS
                                            for ln in (f'~~s {name}', f'|{name}', f'~~e {name} 0')]
                return 0, '\n'.join(body + [B.BUNDLE_SENTINEL]) + '\n', ''

            def close(self):
                pass
        return Shell()


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(SSH, '_auth_action_windows', {})
    monkeypatch.setattr(B, '_bundles', {})
    monkeypatch.setattr(B, '_starts', {})
    monkeypatch.setattr(B, '_opener', Opener())
    monkeypatch.setattr(B, '_spawn', lambda fn, *args: fn(*args))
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
        'operator': seed.user('storeop', role='user', tenant_id='acme'),
        'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']),
        'storage_admin': seed.user('sanop', role='user', tenant_id='acme', permissions=store),
        'portal': seed.user('portaluser', role='user', tenant_id='acme', portal_only=True),
    }
    salt, digest = hash_password(PASSWORD)
    for name in ('root', 'sanop'):
        seed.db.save_user(name, {**seed.db.get_user(name), 'password_salt': salt, 'password_hash': digest})
    c = Cluster(domain=True)
    env = make_env(monkeypatch, c, storages=[dict(s) for s in WITH_DATASTORE])
    api.set_manager(CID, env.mgr)
    db_domain()
    O.honour_holds(monkeypatch)
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.env, w.c = env, c
    return w


def _send(client, name, **extra):
    path, body = WRITES[name]
    return client.post(BASE + path, json=dict(body, **extra))


def _nothing_reached_a_node(w):
    assert [c for c in w.c.calls if c[1] not in ('probe-health', 'probe-full')] == []
    assert w.env.pve.writes == []


def _wait(job_id, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        row = ocfs2_state.get_job(job_id)
        if row and row['state'] != 'running':
            return row
        time.sleep(0.05)
    raise AssertionError(f'job {job_id} still runs')


# --- the two jobs ---------------------------------------------------------------------------

@pytest.mark.parametrize('name', sorted(WRITES))
def test_only_cluster_admin_with_storage_config_on_the_whole_cluster_reaches_them(world, name):
    assert _send(world.as_['operator'], name).status_code == 403
    r = _send(world.as_['confined'], name)
    assert r.status_code == 403 and WHOLE in r.get_json()['error']
    r = _send(world.as_['cluster_admin'], name)
    assert r.status_code == 403 and r.get_json()['required'] == 'storage.config'
    assert _send(world.as_['portal'], name).get_json()['code'] == 'PORTAL_ONLY'
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_the_switch_off_or_a_standby_refuse_and_ask_no_node(world, monkeypatch, name):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = _send(world.as_['storage_admin'], name, digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
    ocfs2_state.save_switch('ocfs2_enabled', True)
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    r = _send(world.as_['storage_admin'], name, digest='a' * 64, password=PASSWORD)
    assert r.status_code in (409, 503)
    _nothing_reached_a_node(world)
    assert ocfs2_state.list_jobs(CID) == []


@pytest.mark.parametrize('name,body,said', [
    ('fsck', {'mode': 'force'}, 'mode'), ('fsck', {'node': 'no de'}, 'node'), ('fsck', {'remount': 1}, 'remount'),
    ('slots', {'slots': '12'}, 'slots'), ('slots', {'slots': 256}, 'slots'), ('slots', {'stop_guests': 'yes'},
                                                                              'stop_guests'),
])
def test_a_value_the_route_does_not_take_is_400_before_any_login(world, name, body, said):
    r = _send(world.as_['storage_admin'], name, **body, digest='a' * 64, password=PASSWORD)
    assert r.status_code == 400 and r.get_json()['error'].startswith(said), r.get_json()
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_without_the_password_or_the_digest_nothing_starts(world, name):
    assert _send(world.as_['storage_admin'], name, digest='a' * 64).status_code == 401
    assert _send(world.as_['storage_admin'], name, digest='a' * 64, password='wrong').status_code == 401
    r = _send(world.as_['storage_admin'], name, password=PASSWORD)
    assert r.status_code == 400 and r.get_json()['code'] == 'consent_required'
    _nothing_reached_a_node(world)


def test_a_repair_starts_only_with_the_storeid_typed_and_runs_to_its_end(world):
    client = world.as_['storage_admin']
    plan = client.get(f'{BASE}/plan?op=datastore-fsck&storeid={SID}&mode=repair').get_json()
    assert plan['ok'] and plan['confirm'] == {'password': True, 'type_text': [SID]}, plan
    r = _send(client, 'fsck', mode='repair', digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 400 and r.get_json()['code'] == 'typed'
    r = _send(client, 'fsck', mode='repair', digest=plan['digest'], password=PASSWORD, typed=[SID])
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'done' and row['kind'] == 'datastore-fsck', row
    assert all(SID in node.mounts for node in world.c.nodes.values())


def test_a_check_planned_through_the_query_starts_through_the_body(world):
    client = world.as_['storage_admin']
    plan = client.get(f'{BASE}/plan?op=datastore-fsck&storeid={SID}&node=node2&remount=0').get_json()
    assert plan['ok'] and plan['facts']['node'] == 'node2', plan
    r = _send(client, 'fsck', node='node2', remount=False, digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    assert _wait(r.get_json()['job_id'])['state'] == 'done'
    r = client.get(f'{BASE}/plan?op=datastore-fsck&storeid={SID}&remount=yes')
    assert r.status_code == 400 and r.get_json()['error'].startswith('remount')


def test_a_slot_change_planned_through_the_query_starts_with_the_storeid_typed(world):
    client = world.as_['storage_admin']
    plan = client.get(f'{BASE}/plan?op=datastore-slots&storeid={SID}&slots=12').get_json()
    assert plan['ok'] and plan['confirm']['type_text'] == [SID], plan
    r = _send(client, 'slots', digest=plan['digest'], password=PASSWORD, typed=[])
    assert r.status_code == 400 and r.get_json()['code'] == 'typed'
    r = _send(client, 'slots', digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    assert _wait(r.get_json()['job_id'])['state'] == 'done'
    assert world.c.formatted[N.DATA]['slots'] == 12


# --- support bundles ------------------------------------------------------------------------

def test_a_bundle_is_cluster_admin_on_the_whole_cluster_and_works_with_the_switch_off(world):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    body = {'domain': N.CLUSTER}
    assert world.as_['operator'].post(f'{BASE}/support-bundles', json=body).status_code == 403
    r = world.as_['confined'].post(f'{BASE}/support-bundles', json=body)
    assert r.status_code == 403 and WHOLE in r.get_json()['error']
    assert world.as_['portal'].post(f'{BASE}/support-bundles', json=body).get_json()['code'] == 'PORTAL_ONLY'
    r = world.as_['cluster_admin'].post(f'{BASE}/support-bundles', json=body)
    assert r.status_code == 202, r.get_json()
    bid = r.get_json()['bundle_id']
    for who in ('operator', 'confined'):
        assert world.as_[who].get(f'{BASE}/support-bundles/{bid}').status_code == 403
        assert world.as_[who].get(f'{BASE}/support-bundles/{bid}/download').status_code == 403
    view = world.as_['cluster_admin'].get(f'{BASE}/support-bundles/{bid}').get_json()
    assert view['state'] == 'done' and set(view['nodes']) == {'node1', 'node2', 'node3'}, view


def test_the_file_of_a_bundle_is_gzip_with_its_sha256_and_audited(world, monkeypatch):
    audits = []
    monkeypatch.setattr(R, 'log_audit', lambda user, action, text, **kw: audits.append((user, action, text)))
    bid = world.as_['admin'].post(f'{BASE}/support-bundles', json={'domain': N.CLUSTER}).get_json()['bundle_id']
    r = world.as_['admin'].get(f'{BASE}/support-bundles/{bid}/download')
    assert r.status_code == 200 and r.mimetype == 'application/gzip'
    view = B.view(CID, bid)
    assert f'filename={view["filename"]}' in r.headers['Content-Disposition'].replace('"', '')
    assert r.headers['X-Content-SHA256'] == view['sha256']
    import hashlib
    assert hashlib.sha256(r.data).hexdigest() == view['sha256']
    assert audits == [('root', 'ocfs2.bundle.download', f"OCFS2 support bundle {bid} downloaded (sha256 {view['sha256']})")]


def test_a_bundle_still_collected_is_409_one_that_is_gone_404(world, monkeypatch):
    monkeypatch.setattr(B, '_spawn', lambda fn, *args: None)
    r = world.as_['admin'].post(f'{BASE}/support-bundles', json={'domain': N.CLUSTER})
    bid = r.get_json()['bundle_id']
    r = world.as_['admin'].get(f'{BASE}/support-bundles/{bid}/download')
    assert r.status_code == 409 and r.get_json()['code'] == 'bundle_running'
    r = world.as_['admin'].post(f'{BASE}/support-bundles', json={'domain': N.CLUSTER})
    assert r.status_code == 409 and r.get_json() == {'error': r.get_json()['error'], 'code': 'bundle_running',
                                                       'bundle_id': bid}
    for path in ('', '/download'):
        r = world.as_['admin'].get(f'{BASE}/support-bundles/{"0" * 16}{path}')
        assert r.status_code == 404 and r.get_json()['code'] == 'bundle_gone'
        assert world.as_['admin'].get(f'{BASE}/support-bundles/NOTAHEXID{path}').status_code == 400


@pytest.mark.parametrize('body,status', [({'domain': 'ppzzzzzzzzzz'}, 404), ({'domain': '../x'}, 400), ({}, 400)])
def test_a_bundle_of_a_domain_that_is_none_is_refused(world, body, status):
    assert world.as_['admin'].post(f'{BASE}/support-bundles', json=body).status_code == status


def test_a_standby_collects_no_bundle(world, monkeypatch):
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    r = world.as_['admin'].post(f'{BASE}/support-bundles', json={'domain': N.CLUSTER})
    assert r.status_code in (409, 503) and B._bundles == {}


def test_the_bundle_reads_are_the_leaders_and_nothing_here_crosses_to_another_site():
    for rule in ('/api/clusters/<cluster_id>/ocfs2/support-bundles/<bundle_id>',
                 '/api/clusters/<cluster_id>/ocfs2/support-bundles/<bundle_id>/download'):
        assert rule in ha.LEADER_ONLY_READS
    san = relay._EXCLUDED['san']
    for key in (('POST', '/ocfs2/datastores/<storeid>/fsck'), ('POST', '/ocfs2/datastores/<storeid>/slots'),
                ('POST', '/ocfs2/support-bundles'), ('GET', '/ocfs2/support-bundles/<bundle_id>'),
                ('GET', '/ocfs2/support-bundles/<bundle_id>/download')):
        assert key in san, key
    assert json.dumps(sorted(san))
