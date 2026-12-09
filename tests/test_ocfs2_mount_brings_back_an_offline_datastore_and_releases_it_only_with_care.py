"""Mounting a datastore an fsck or slot job holds offline (core/ocfs2_flows.py, the mount plan
and job, start_unattended; api/ocfs2.py, the mount route):

  * with a clean fsck result for this very hold it comes back on every node at once without
    a password: the conf without the hold, its unit, o2cb, the mount, a probe, then exactly
    the storages the hold switched off
  * without one it is refused; released all the same it warns, wants the caller's password
    and storage.config
  * fsck still running, nodes that hold it with different holds, or a node that does not tell
    refuse; nodes left with and without one hold whose fsck ended clean (a bring back that
    stopped half way) come back
  * a bring back that fails on a node leaves the hold lifted and the storages off, and says so
  * PegaProx starts a mount on its own only where no password and nothing typed is needed

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

SID = 'ocfsdata'
OID = '0123456789abcdef'
HOLD = {'reason': 'fsck', 'id': OID, 'since': 1764500000, 'mode': 'check', 'node': 'node2', 'remount': True,
        'reenable': [SID]}
PASSWORD = 'C0rrect-horse-battery'


def _result(rc, oid=OID):
    return {'FORMAT': '1', 'STATE': 'done', 'OFFLINE_ID': oid, 'MODE': 'check', 'NODE': 'node2',
            'START': '1764500100', 'END': '1764500700', 'RC': str(rc), 'REASON': ''}


def _hold(env, rc=0, nodes=('node1', 'node2', 'node3')):
    ds = ocfs2_state.list_domains(CID)[0]['datastores'][0]
    conf, _line = F.datastore_files(N.CLUSTER, ds, offline=HOLD)
    for n in nodes:
        node = env.c.nodes[n]
        node.install(F.manifest(conf)[0])
        node.mounts.pop(SID, None)
        node.units[f'pegaprox-ocfs2@{SID}.service'][0] = 'disabled'
    if rc is not None:
        env.c.nodes['node2'].results[SID] = _result(rc)
    next(e for e in env.pve.data['/storage'] if e['storage'] == SID)['disable'] = 1


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    return e


def _codes(p, kind='refusals'):
    return [i['code'] for i in p[kind]]


def test_a_clean_check_brings_it_back_everywhere_without_a_password(env):
    _hold(env)
    p = plan(env, 'datastore-mount', {'storeid': SID})
    pub = p.public()
    assert pub['ok'] and pub['confirm']['password'] is False, pub['refusals']
    assert [s['id'] for s in p.steps] == ['online', 'enable', 'start', 'verify', 'mount', 'probe', 'storage-on']
    row = run_job(env, 'datastore-mount', {'storeid': SID})
    assert row['state'] == 'done', row
    for n, node in env.c.nodes.items():
        assert 'OFFLINE' not in node.files[F.datastore_conf_path(SID)], n
        assert node.units[f'pegaprox-ocfs2@{SID}.service'][0] == 'enabled' and node.mounts.get(SID) == N.DATA, n
    assert 'disable' not in next(e for e in env.pve.data['/storage'] if e['storage'] == SID)
    calls = [c[1] for c in env.c.calls]
    assert max(i for i, c in enumerate(calls) if c == f'mount:{SID}') < calls.index(f'PUT /storage/{SID}')


def test_without_a_clean_check_it_is_refused_and_a_release_wants_the_password(env):
    _hold(env, rc=4)
    p = plan(env, 'datastore-mount', {'storeid': SID}).public()
    assert _codes(p) == ['datastore_offline'] and 'exit 4' in p['refusals'][0]['message']
    p = plan(env, 'datastore-mount', {'storeid': SID, 'release': True}).public()
    assert p['ok'] and _codes(p, 'warnings') == ['fsck_not_clean'] and p['confirm']['password'] is True
    row = run_job(env, 'datastore-mount', {'storeid': SID, 'release': True})
    assert row['state'] == 'done', row
    _hold(env, rc=None)
    assert _codes(plan(env, 'datastore-mount', {'storeid': SID}).public()) == ['datastore_offline']


def test_a_result_of_another_hold_is_no_clean_check(env):
    _hold(env, rc=None)
    env.c.nodes['node2'].results[SID] = _result(0, oid='fedcba9876543210')
    assert _codes(plan(env, 'datastore-mount', {'storeid': SID}).public()) == ['datastore_offline']


def test_a_repair_cut_short_by_a_shutdown_comes_back_only_as_a_release(env, monkeypatch):
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    _hold(env, rc=None)
    env.c.nodes['node2'].results[SID] = dict(_result(1), STATE='stopped', MODE='repair')
    p = plan(env, 'datastore-mount', {'storeid': SID}).public()
    assert _codes(p) == ['datastore_offline'] and 'stopped before it ended' in p['refusals'][0]['message']
    assert FL.start_unattended('datastore-mount', CID, {'storeid': SID}) is None
    assert ocfs2_state.list_jobs(CID) == []
    p = plan(env, 'datastore-mount', {'storeid': SID, 'release': True}).public()
    assert _codes(p, 'warnings') == ['fsck_not_clean'] and p['confirm']['password'] is True


def test_a_running_fsck_holds_the_datastore_down(env):
    _hold(env, rc=None)
    env.c.nodes['node2'].fsck_units[SID] = 'active'
    p = plan(env, 'datastore-mount', {'storeid': SID, 'release': True}).public()
    assert _codes(p) == ['fsck_running']


def test_nodes_that_hold_it_differently_or_do_not_tell_refuse(env):
    _hold(env, nodes=('node1', 'node2'))
    # one hold, fsck clean for it: what a bring back left half way, which this one finishes
    p = plan(env, 'datastore-mount', {'storeid': SID}).public()
    assert p['ok'] and 'offline_state_differs' in _codes(p, 'infos'), p['refusals']
    _hold(env, rc=4, nodes=('node1', 'node2'))
    p = plan(env, 'datastore-mount', {'storeid': SID}).public()
    assert 'offline_state_differs' in _codes(p)
    _hold(env)
    env.c.fail[('node3', 'login')] = 'refused'
    p = plan(env, 'datastore-mount', {'storeid': SID}).public()
    assert [(r['code'], r['node']) for r in p['refusals']] == [('node_unreadable', 'node3')]


def test_a_bring_back_that_fails_on_a_node_keeps_the_storages_off_and_says_so(env):
    _hold(env)
    env.c.fail[('node3', f'mount:{SID}')] = 'mount: wrong fs type'
    row = run_job(env, 'datastore-mount', {'storeid': SID})
    assert row['state'] == 'failed' and 'hold' in row['error'] and 'lifted' in row['error'], row
    assert next(e for e in env.pve.data['/storage'] if e['storage'] == SID)['disable'] == 1


def test_a_node_that_runs_the_domain_otherwise_gets_no_mount_and_the_storages_stay_off(env):
    _hold(env)
    env.c.verify_edit['node3'] = lambda lines: [f'configfs {"d" * 64}' if ln.startswith('configfs ') else ln
                                                for ln in lines]
    row = run_job(env, 'datastore-mount', {'storeid': SID})
    assert row['state'] == 'failed' and 'node3' in row['error'], row
    assert [s for s in row['steps'] if s['state'] == 'failed'][0]['step'] == 'verify'
    assert not env.c.called(f'mount:{SID}')
    assert next(e for e in env.pve.data['/storage'] if e['storage'] == SID)['disable'] == 1


def test_pegaprox_mounts_on_its_own_only_what_needs_no_password(env, monkeypatch):
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    _hold(env, rc=4)
    assert FL.start_unattended('datastore-mount', CID, {'storeid': SID, 'release': True}) is None
    assert FL.start_unattended('datastore-mount', CID, {'storeid': SID}) is None
    assert FL.start_unattended('datastore-delete', CID, {'storeid': SID}) is None
    assert ocfs2_state.list_jobs(CID) == []
    env.c.nodes['node2'].results[SID] = _result(0)
    view = FL.start_unattended('datastore-mount', CID, {'storeid': SID, 'release': False})
    assert view and view['state'] == 'done' and view['started_by'] == 'system', view
    assert all(n.mounts.get(SID) for n in env.c.nodes.values())
    # a claim another job holds is no error either
    ocfs2_state.start_job(CID, 'scripts-update', f'domain:{N.CLUSTER}', 'test:1', 300, domain=N.CLUSTER)
    assert FL.start_unattended('datastore-mount', CID, {'storeid': SID}) is None


# --- the route --------------------------------------------------------------------------------

@pytest.fixture
def world(api, seed, env, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(SSH, '_auth_action_windows', {})
    seed.tenant('acme', clusters=[CID])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {}, 'timestamp': time.time(), 'refreshing': False}
    users = {'admin': seed.user('root', role='admin'),
             'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']),
             'storage_admin': seed.user('sanop', role='user', tenant_id='acme',
                                        permissions=['cluster.admin', 'storage.config'])}
    salt, digest = hash_password(PASSWORD)
    for name in ('root', 'sanop'):
        seed.db.save_user(name, {**seed.db.get_user(name), 'password_salt': salt, 'password_hash': digest})
    api.set_manager(CID, env.mgr)
    return {k: api.as_user(u) for k, u in users.items()}


URL = f'/api/clusters/{CID}/ocfs2/datastores/{SID}/mount'


def _ended(job_id, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        row = ocfs2_state.get_job(job_id)
        if row and row['state'] != 'running':
            return row
        time.sleep(0.05)
    raise AssertionError(f'job {job_id} still runs')


def test_a_release_needs_storage_config_and_the_password(world, env):
    _hold(env, rc=4)
    r = world['cluster_admin'].post(URL, json={'digest': 'a' * 64, 'release': True, 'password': PASSWORD})
    assert r.status_code == 403 and r.get_json()['code'] == 'storage_config_required'
    r = world['storage_admin'].post(URL, json={'digest': 'a' * 64, 'release': True})
    assert r.status_code == 401
    r = world['storage_admin'].post(URL, json={'digest': 'a' * 64, 'release': 'yes', 'password': PASSWORD})
    assert r.status_code == 400 and 'release' in r.get_json()['error']
    r = world['storage_admin'].get(f'/api/clusters/{CID}/ocfs2/plan?op=datastore-mount&storeid={SID}&release=2')
    assert r.status_code == 400 and r.get_json()['error'] == 'release: 0 or 1'
    assert ocfs2_state.list_jobs(CID) == []
    plan_r = world['storage_admin'].get(f'/api/clusters/{CID}/ocfs2/plan?op=datastore-mount&storeid={SID}&release=1')
    assert plan_r.status_code == 200 and plan_r.get_json()['confirm']['password'] is True
    r = world['storage_admin'].post(URL, json={'digest': plan_r.get_json()['digest'], 'release': True,
                                               'password': PASSWORD})
    assert r.status_code == 202, r.get_json()
    assert _ended(r.get_json()['job_id'])['state'] == 'done'


def test_a_plain_mount_wants_no_password(world, env):
    _hold(env)
    plan_r = world['cluster_admin'].get(f'/api/clusters/{CID}/ocfs2/plan?op=datastore-mount&storeid={SID}')
    assert plan_r.status_code == 200 and plan_r.get_json()['confirm']['password'] is False
    r = world['cluster_admin'].post(URL, json={'digest': plan_r.get_json()['digest']})
    assert r.status_code == 202, r.get_json()
    assert _ended(r.get_json()['job_id'])['state'] == 'done'
