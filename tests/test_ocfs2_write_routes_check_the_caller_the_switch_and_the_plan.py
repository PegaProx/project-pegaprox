"""The OCFS2 plan, change and job routes (api/ocfs2.py) through the real app, the nodes faked
by _ocfs2_flows.

Every change is the Admin role (the domain, the node scripts) or cluster.admin on the whole
cluster, with storage.create or storage.delete for what creates or removes a datastore; a
caller confined to a pool, one without the right permission and a portal_only account are
refused before anything is read. While ocfs2_enabled is off every change answers 403
switched_off and no node is asked. A change starts only with the digest of the plan that
holds when it is read again under the claim (the job fails otherwise), with the caller's password
where it formats or removes something, and with the last WWID characters typed for every
LUN that gets formatted. Five password attempts in five minutes per account and per address,
then 429 whatever the password. A held claim is 409; a job whose lease ran out reads
interrupted. The route answers 202 once the job holds the claim, before any node is read:
the job reads the plan again under it, and one that changed or has refusals ends the job
failed with that reason before its first step.

MK Nov 2026
"""
import json
import threading
import time

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_state
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

BASE = f'/api/clusters/{CID}/ocfs2'
PASSWORD = 'C0rrect-horse-battery'
WHOLE = 'affects the whole cluster'
NEW = {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}

# name: (method, path, body, who may: 'admin' role or the permissions it takes)
WRITES = {
    'domain_create': ('post', '/domain', {'nodes': ['node1', 'node2', 'node3'], 'wwid': N.FREE, 'storeid': 'ocfsnew',
                                          'hb': [{'wwid': w, 'array': 'a'} for w in N.HB], 'name': 'x',
                                          'typed': [w[-8:] for w in [N.FREE] + N.HB]}, 'admin'),
    'domain_delete': ('delete', '/domain', {}, 'admin'),
    'datastore_create': ('post', '/datastores', dict(NEW, typed=[N.FREE[-8:]]), 'storage.create'),
    'datastore_import': ('post', '/datastores/import', {'wwid': N.DATA, 'storeid': 'ocfsdata'}, 'storage.create'),
    'datastore_delete': ('delete', '/datastores/ocfsdata', {}, 'storage.delete'),
    'datastore_mount': ('post', '/datastores/ocfsdata/mount', {}, 'cluster.admin'),
    'scripts': ('post', '/scripts', {}, 'admin'),
    'options': ('put', '/domain/options', {'aio_autofix': False}, 'cluster.admin'),
    'aio_fix': ('post', '/aio-fix', {'guests': []}, 'cluster.admin'),
}
READS = {'plan': f'{BASE}/plan?op=scripts-update', 'jobs': f'{BASE}/jobs', 'job': f'{BASE}/jobs/0123456789abcdef'}
DIGEST = 'a' * 64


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
    store = ['cluster.admin', 'storage.view', 'storage.create', 'storage.delete']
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
    env = make_env(monkeypatch, c, storages=WITH_DATASTORE)
    # the datastore job alone: with online region changes on, a create also moves the regions,
    # which the region tests cover
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    api.set_manager(CID, env.mgr)
    db_domain()
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.env, w.c, w.api = env, c, api
    return w


def _send(client, name, body=None, **extra):
    method, path, base, _who = WRITES[name]
    payload = dict(base, **(body or {}))
    payload.update(extra)
    return getattr(client, method)(BASE + path, json=payload)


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


# --- who may ----------------------------------------------------------------------------------

@pytest.mark.parametrize('name', sorted(WRITES))
def test_an_operator_without_the_permission_reaches_no_write(world, name):
    r = _send(world.as_['operator'], name)
    assert r.status_code == 403
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_a_caller_confined_to_a_pool_reaches_no_write_whatever_it_holds(world, name):
    r = _send(world.as_['confined'], name)
    assert r.status_code == 403
    if WRITES[name][3] != 'admin':
        assert WHOLE in r.get_json()['error']
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_cluster_admin_alone_reaches_only_what_takes_no_more(world, name):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = _send(world.as_['cluster_admin'], name)
    who = WRITES[name][3]
    if who == 'cluster.admin':
        assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
    elif who == 'admin':
        assert r.status_code == 403 and r.get_json().get('code') != 'switched_off'
    else:
        assert r.status_code == 403 and r.get_json()['required'] == who
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('name', sorted(WRITES))
def test_a_portal_only_account_reaches_no_write(world, name):
    r = _send(world.as_['portal'], name)
    assert r.status_code == 403 and r.get_json()['code'] == 'PORTAL_ONLY'


@pytest.mark.parametrize('route', sorted(READS))
def test_the_reads_are_cluster_admin_on_the_whole_cluster(world, route):
    assert world.as_['operator'].get(READS[route]).status_code == 403
    r = world.as_['confined'].get(READS[route])
    assert r.status_code == 403 and WHOLE in r.get_json()['error']
    assert world.as_['portal'].get(READS[route]).get_json()['code'] == 'PORTAL_ONLY'
    assert world.as_['cluster_admin'].get(READS[route]).status_code in (200, 404)


# --- the switch, the role, the plan ---------------------------------------------------------

def _full(name):
    """What a write takes besides its own fields: the digest, and the password where it asks."""
    if name in ('options', 'aio_fix'):
        return {}
    return {'digest': DIGEST, 'password': PASSWORD}


@pytest.mark.parametrize('name', sorted(WRITES))
def test_with_the_switch_off_every_write_is_refused_and_no_node_asked(world, name):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = _send(world.as_['admin'], name, **_full(name))
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off', r.get_json()
    _nothing_reached_a_node(world)
    assert ocfs2_state.list_jobs(CID) == []


@pytest.mark.parametrize('name', sorted(WRITES))
def test_a_standby_starts_no_job(world, monkeypatch, name):
    # the HA layer answers before the route (api/ha.py); the route and the job refuse as well
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    r = _send(world.as_['admin'], name, **_full(name))
    assert r.status_code in (409, 503) and (r.get_json().get('code') == 'HA_STANDBY' or 'standby' in r.get_json()['error'])
    _nothing_reached_a_node(world)
    assert ocfs2_state.list_jobs(CID) == []


@pytest.mark.parametrize('name', ['scripts', 'datastore_mount', 'options', 'aio_fix'])
def test_an_instance_that_may_not_act_starts_no_job_either(world, monkeypatch, name):
    # past the HA layer's gate, the instance stops acting (its lease ran out between the
    # gate and the job): the job refuses itself
    monkeypatch.setattr(ha, 'takes_writes', lambda: True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    body = {'ha_maintenance': False} if name == 'options' else {}
    if name not in ('options', 'aio_fix'):
        body['digest'] = world.as_['admin'].get(f"{BASE}/plan?op={'scripts-update' if name == 'scripts' else 'datastore-mount&storeid=ocfsdata'}").get_json()['digest']
    r = _send(world.as_['admin'], name, body)
    assert r.status_code == 503 and 'standby' in r.get_json()['error'], r.get_json()
    _nothing_reached_a_node(world)
    assert ocfs2_state.list_jobs(CID) == []


@pytest.mark.parametrize('route', sorted(READS))
def test_a_standby_that_does_not_hand_it_on_answers_no_plan_or_job(world, monkeypatch, route):
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'forwards_read', lambda rule, view_args=None: False)
    assert world.as_['admin'].get(READS[route]).status_code == 503


def test_a_datastore_starts_with_the_digest_password_and_typed_wwid_and_runs_to_its_end(world):
    plan = world.as_['storage_admin'].get(f'{BASE}/plan?op=datastore-create&wwid={N.FREE}&storeid=ocfsnew').get_json()
    assert plan['ok'], plan
    r = _send(world.as_['storage_admin'], 'datastore_create', digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    body = r.get_json()
    assert body['success'] is True and body['job_id'] == body['job']['id']
    assert set(body['job']) == {'id', 'kind', 'state', 'error', 'created_at', 'finished_at', 'started_by', 'steps'}
    row = _wait(body['job_id'])
    assert row['state'] == 'done', row
    got = world.as_['storage_admin'].get(f"{BASE}/jobs/{body['job_id']}").get_json()
    assert got['state'] == 'done' and got['kind'] == 'datastore-create' and got['started_by'] == 'sanop'
    assert [s['step'] for s in got['steps']][:2] == ['plan', 'plan']
    jobs = world.as_['storage_admin'].get(f'{BASE}/jobs').get_json()['jobs']
    assert jobs[0]['id'] == body['job_id']
    assert N.FREE in world.c.formatted


def test_a_digest_that_no_longer_holds_fails_the_job_and_formats_nothing(world):
    plan = world.as_['admin'].get(f'{BASE}/plan?op=datastore-create&wwid={N.FREE}&storeid=ocfsnew').get_json()
    world.c.deep_over[('node2', N.FREE)] = {'pr': {'state': 'unsupported', 'keys': None, 'reservation': None}}
    r = _send(world.as_['admin'], 'datastore_create', digest=plan['digest'], password=PASSWORD)
    # the answer comes with the claim; the job finds the plan changed before its first step
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] == R.ocfs2_flows.PLAN_CHANGED
    assert [(s['step'], s['state']) for s in row['steps']] == [('plan', 'running'), ('plan', 'failed')]
    assert world.c.called('mkfs') == [] and world.c.called('install') == []


def test_the_route_answers_before_the_job_reads_the_plan_again(world, monkeypatch):
    plan = world.as_['admin'].get(f'{BASE}/plan?op=datastore-create&wwid={N.FREE}&storeid=ocfsnew').get_json()
    real, read, go = R.ocfs2_flows.make_plan, [], threading.Event()

    def make_plan(*a, **k):
        # the plan read under the claim waits until the route has answered
        read.append(threading.current_thread().name)
        go.wait(10)
        return real(*a, **k)
    monkeypatch.setattr(R.ocfs2_flows, 'make_plan', make_plan)
    t0 = time.monotonic()
    r = _send(world.as_['admin'], 'datastore_create', digest=plan['digest'], password=PASSWORD)
    took = time.monotonic() - t0
    go.set()
    assert r.status_code == 202, r.get_json()
    assert took < 5 and r.get_json()['job']['state'] == 'running'
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'done', row
    # read on the job's thread, never on the request's
    assert read and read[0] != threading.current_thread().name and read[0].startswith('ocfs2-')
    assert N.FREE in world.c.formatted


def test_a_plan_with_refusals_starts_nothing(world):
    plan = world.as_['admin'].get(f'{BASE}/plan?op=datastore-create&wwid={N.DATA}&storeid=ocfsnew').get_json()
    assert plan['ok'] is False
    r = _send(world.as_['admin'], 'datastore_create', {'wwid': N.DATA, 'typed': [N.DATA[-8:]]},
              digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] == '; '.join(i['message'] for i in plan['refusals'][:3]), row
    assert [s['step'] for s in row['steps']] == ['plan', 'plan']
    assert world.c.called('mkfs') == [] and world.c.called('install') == []


@pytest.mark.parametrize('extra,status,said', [({'password': 'wrong'}, 401, 'Invalid password'),
                                               ({}, 401, 'Confirm this with your password'),
                                               ({'password': ''}, 401, 'Confirm this with your password'),
                                               ({'password': PASSWORD, 'typed': ['00000000']}, 400, 'typed'),
                                               ({'password': PASSWORD, 'typed': []}, 400, 'typed'),
                                               ({'password': PASSWORD, 'digest': 'nope'}, 400, 'digest')])
def test_without_the_password_the_typed_wwid_or_a_digest_nothing_is_read(world, extra, status, said):
    body = {'digest': DIGEST}
    body.update(extra)
    r = _send(world.as_['admin'], 'datastore_create', body)
    assert r.status_code == status and said in r.get_json()['error'], r.get_json()
    assert world.c.calls == [] and ocfs2_state.list_jobs(CID) == []


@pytest.mark.parametrize('name', ['domain_create', 'domain_delete', 'datastore_create', 'datastore_import',
                                  'datastore_delete'])
def test_password_guesses_run_out_before_the_right_one_tells(world, name):
    for _ in range(5):
        r = _send(world.as_['admin'], name, digest=DIGEST, password='guess')
        assert r.status_code == 401, r.get_json()
    # the sixth is refused whether it is right or not: the answer tells nothing
    r = _send(world.as_['admin'], name, digest=DIGEST, password=PASSWORD)
    assert r.status_code == 429, r.get_json()
    assert ocfs2_state.list_jobs(CID) == [] and world.c.calls == []
    # another account from the same address is held back as well
    r = _send(world.as_['storage_admin'], 'datastore_import', digest=DIGEST, password=PASSWORD)
    assert r.status_code == 429


@pytest.mark.parametrize('arrays', [['a,b', 'c', 'd'], ['a\x01', 'b', 'c'], ['x' * 65, 'b', 'c']])
def test_an_array_label_the_plan_could_not_read_back_is_refused(world, arrays):
    hb = [{'wwid': w, 'array': a} for w, a in zip(N.HB, arrays)]
    r = _send(world.as_['admin'], 'domain_create', {'hb': hb}, digest=DIGEST, password=PASSWORD)
    assert r.status_code == 400 and 'arrays' in r.get_json()['error']
    q = f"op=domain-create&nodes=node1,node2,node3&wwid={N.FREE}&storeid=ocfsnew&hb={','.join(N.HB)}&arrays=a%2Cb,c,d"
    assert world.as_['admin'].get(f'{BASE}/plan?{q}').status_code == 400
    assert world.c.calls == []


def test_a_held_claim_is_409(world):
    d = ocfs2_state.list_domains(CID)[0]
    ocfs2_state.start_job(CID, 'datastore-create', f"domain:{d['name']}", 'elsewhere:1', 600, domain=d['name'])
    plan = world.as_['admin'].get(f'{BASE}/plan?op=scripts-update').get_json()
    r = _send(world.as_['admin'], 'scripts', digest=plan['digest'])
    assert r.status_code == 409 and r.get_json()['code'] == 'claim_held'
    assert world.c.called('install') == []


def test_a_job_whose_lease_ran_out_reads_interrupted_and_lets_go_of_its_claim(world):
    d = ocfs2_state.list_domains(CID)[0]
    jid = ocfs2_state.start_job(CID, 'datastore-create', f"domain:{d['name']}", 'gone:1', 10, domain=d['name'])
    ocfs2_state.get_db().conn.execute('UPDATE ocfs2_jobs SET lease_until = 1 WHERE id = ?', (jid,))
    ocfs2_state.get_db().conn.commit()
    got = world.as_['admin'].get(f'{BASE}/jobs/{jid}').get_json()
    assert got['state'] == 'interrupted' and got['steps'][-1]['step'] == 'interrupted'
    plan = world.as_['admin'].get(f'{BASE}/plan?op=scripts-update').get_json()
    r = _send(world.as_['admin'], 'scripts', digest=plan['digest'])
    assert r.status_code == 202, r.get_json()
    _wait(r.get_json()['job_id'])


def test_a_job_of_another_cluster_is_not_found(world):
    jid = ocfs2_state.start_job('cluster_2', 'aio-fix', 'aio:cluster_2', 'h:1', 60)
    assert world.as_['admin'].get(f'{BASE}/jobs/{jid}').status_code == 404
    assert world.as_['admin'].get(f'{BASE}/jobs').get_json()['jobs'] == []


@pytest.mark.parametrize('query', ['op=nothing', 'op=domain-create&nodes=node1', 'op=datastore-create&wwid=x',
                                   'op=datastore-delete', 'op=domain-create&nodes=node1,node2,node3&hb=' + N.HB[0]
                                   + '&arrays=a,b'])
def test_a_plan_with_bad_parameters_is_400_before_any_login(world, query):
    r = world.as_['admin'].get(f'{BASE}/plan?{query}')
    assert r.status_code == 400
    assert world.c.calls == []


def test_the_domain_plan_reads_its_parameters_like_the_post(world):
    ocfs2_state.delete_datastore(CID, 'ocfsdata')
    d = ocfs2_state.list_domains(CID)[0]
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domain_nodes WHERE domain = ?', (d['name'],))
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    q = f"op=domain-create&nodes=node1,node2,node3&wwid={N.FREE}&storeid=ocfsnew&hb={','.join(N.HB)}&arrays=a,b,c&name=san"
    plan = world.as_['admin'].get(f'{BASE}/plan?{q}').get_json()
    assert plan['confirm']['type_text'] == [w[-8:] for w in [N.FREE] + N.HB]
    # the nodes of the fake run the old domain: refused, and the POST of the same values
    # reads the same digest (the job ends on the refusals, not on a changed plan)
    r = _send(world.as_['admin'], 'domain_create', {'hb': [{'wwid': w, 'array': a} for w, a in zip(N.HB, 'abc')],
                                                     'name': 'san', 'wwid': N.FREE, 'storeid': 'ocfsnew'},
              digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] != R.ocfs2_flows.PLAN_CHANGED
    assert row['error'] == '; '.join(i['message'] for i in plan['refusals'][:3])


# --- options, aio fix, status ---------------------------------------------------------------

def test_the_aio_option_is_the_databases_and_answers_the_domain(world):
    r = world.as_['cluster_admin'].put(f'{BASE}/domain/options', json={'aio_autofix': False})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['domain']['options'] == {'aio_autofix': False, 'ha_maintenance': True, 'ha_expected': True,
                                                 'pause_on_error': False}
    assert ocfs2_state.list_domains(CID)[0]['aio_autofix'] is False
    _nothing_reached_a_node(world)


def test_the_ha_maintenance_option_is_a_job_on_the_nodes(world):
    r = world.as_['cluster_admin'].put(f'{BASE}/domain/options', json={'ha_maintenance': False})
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'done' and row['kind'] == 'domain-options'
    assert all('HA_MAINTENANCE=0' in n.files['/etc/pegaprox/ocfs2/domain.conf'] for n in world.c.nodes.values())


def test_a_refused_ha_maintenance_job_leaves_the_aio_option_alone_too(world):
    d = ocfs2_state.list_domains(CID)[0]
    ocfs2_state.start_job(CID, 'datastore-create', f"domain:{d['name']}", 'elsewhere:1', 600, domain=d['name'])
    r = world.as_['cluster_admin'].put(f'{BASE}/domain/options', json={'aio_autofix': False, 'ha_maintenance': False})
    assert r.status_code == 409 and r.get_json()['code'] == 'claim_held'
    assert ocfs2_state.list_domains(CID)[0]['aio_autofix'] is True
    _nothing_reached_a_node(world)


@pytest.mark.parametrize('body', [{}, {'aio_autofix': 'yes'}, {'other': True}])
def test_options_take_true_or_false_only(world, body):
    assert world.as_['admin'].put(f'{BASE}/domain/options', json=body).status_code == 400


def test_options_without_a_domain_are_404(world):
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_datastores')
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domain_nodes')
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    assert world.as_['admin'].put(f'{BASE}/domain/options', json={'aio_autofix': True}).status_code == 404


def test_the_aio_fix_goes_through_the_fix_job_and_its_refusals(world):
    r = world.as_['cluster_admin'].post(f'{BASE}/aio-fix', json={'guests': []})
    assert r.status_code == 409 and 'No VM' in r.get_json()['error']
    r = world.as_['cluster_admin'].post(f'{BASE}/aio-fix', json={'guests': 'all'})
    assert r.status_code == 400


def test_the_status_carries_options_datastores_scripts_aio_and_the_job(world):
    H._cache[(CID, N.CLUSTER)] = {
        'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True, 'display_name': 'san one', 'state': 'ok',
        'items': [], 'unknown': [], 'nodes': {n: {'readable': True, 'error': None} for n in ('node1', 'node2', 'node3')},
        'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID, 'mountpoint': '/mnt/pve/ocfsdata',
                        'storages': ['ocfsdata'], 'mounted_on': ['node1', 'node2'], 'size_bytes': 107374182400,
                        'used_bytes': 14600372224}],
        'scripts': {'node1': N.SHIPPED['version'], 'node2': N.SHIPPED['version'], 'node3': None},
        'checked_at': time.time(), 'duration_s': 1.0, 'deadline_s': 185, 'lawinmoves': {}, 'storages_on': {}}
    jid = ocfs2_state.start_job(CID, 'scripts-update', f'domain:{N.CLUSTER}', 'h:1', 600, domain=N.CLUSTER)
    body = world.as_['admin'].get(f'{BASE}/status').get_json()
    d = body['domains'][0]
    assert d['managed'] is True and d['options'] == {'aio_autofix': True, 'ha_maintenance': True,
                                                     'ha_expected': True, 'pause_on_error': False}
    ds = d['datastores'][0]
    assert (ds['storeid'], ds['snapshot_mode'], ds['mounted_on'], ds['size_bytes'], ds['used_bytes']) == \
        ('ocfsdata', 'internal', ['node1', 'node2'], 107374182400, 14600372224)
    assert set(d['aio']) == {'autofix', 'pending', 'fixed_recently'} and d['aio']['autofix'] is True
    assert d['scripts'] == {'shipped': N.SHIPPED['version'],
                            'nodes': {'node1': N.SHIPPED['version'], 'node2': N.SHIPPED['version'], 'node3': None}}
    assert d['job_id'] == jid and body['job_id'] is None
    text = json.dumps(world.as_['storage_admin'].get(f'{BASE}/status').get_json())
    assert N.CLUSTER in text and '"snapshot_mode": "internal"' in text


def test_the_status_of_a_caller_without_cluster_admin_names_no_wwid(world, seed):
    reader = world.api.as_user(seed.user('reader', role='user', tenant_id='acme', permissions=['storage.view']))
    H._cache[(CID, N.CLUSTER)] = {
        'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True, 'display_name': 'san one', 'state': 'ok',
        'items': [], 'unknown': [], 'nodes': {'node1': {'readable': True, 'error': None}},
        'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID, 'mountpoint': '/mnt/pve/ocfsdata',
                        'storages': ['ocfsdata'], 'mounted_on': ['node1'], 'size_bytes': 1, 'used_bytes': 0}],
        'scripts': {'node1': 1}, 'checked_at': time.time(), 'duration_s': 1.0, 'deadline_s': 185,
        'lawinmoves': {}, 'storages_on': {}}
    body = reader.get(f'{BASE}/status').get_json()
    assert body['full'] is False
    text = json.dumps(body)
    for s in (N.DATA, N.DATA_UUID, '/mnt/pve'):
        assert s not in text
    ds = body['domains'][0]['datastores'][0]
    assert ds['mounted_on'] == ['node1'] and ds['snapshot_mode'] == 'internal'


def test_the_aio_state_of_a_caller_without_cluster_admin_keeps_pve_errors_and_fixers_out(world, seed, monkeypatch):
    from pegaprox.background import ocfs2_aio
    reader = world.api.as_user(seed.user('reader', role='user', tenant_id='acme', permissions=['storage.view']))
    H._cache[(CID, N.CLUSTER)] = {
        'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True, 'display_name': 'san one', 'state': 'ok',
        'items': [], 'unknown': [], 'nodes': {'node1': {'readable': True, 'error': None}}, 'datastores': [],
        'scripts': {}, 'checked_at': time.time(), 'duration_s': 1.0, 'deadline_s': 185, 'lawinmoves': {},
        'storages_on': {}}
    why = 'Proxmox VE did not take the change (500: storage ocfsdata locked by ops-team)'

    def status(cid, domain, now=None, vmid_ok=None):
        return {'autofix': True,
                'pending': [{'vmid': 100, 'name': 'g', 'node': 'node1', 'running': True, 'drives': ['scsi0'],
                             'waiting': [], 'needs_restart': False, 'blocked': [{'drive': 'scsi0', 'why': why}]}],
                'fixed_recently': [{'at': 1, 'vmid': 100, 'name': 'g', 'node': 'node1', 'drive': 'scsi1',
                                    'old': 'io_uring', 'new': 'native', 'state': 'applied', 'by': 'root'}]}
    monkeypatch.setattr(ocfs2_aio, 'status', status)
    aio = reader.get(f'{BASE}/status').get_json()['domains'][0]['aio']
    assert aio['pending'][0]['blocked'] == [{'drive': 'scsi0', 'why': R.AIO_BLOCKED}]
    assert 'by' not in aio['fixed_recently'][0] and aio['fixed_recently'][0]['new'] == 'native'
    assert 'ops-team' not in json.dumps(aio)
    full = world.as_['admin'].get(f'{BASE}/status').get_json()['domains'][0]['aio']
    assert full['pending'][0]['blocked'][0]['why'] == why and full['fixed_recently'][0]['by'] == 'root'


# --- the HA layer and the route inventory ----------------------------------------------------

def test_every_ocfs2_route_has_the_ha_rule_and_the_permissions_it_documents(world):
    served = {}
    for r in world.api.app.url_map.iter_rules():
        if '/ocfs2/' in r.rule:
            served.setdefault(r.rule, set()).update(r.methods - {'HEAD', 'OPTIONS'})
    p = '/api/clusters/<cluster_id>/ocfs2'
    assert served == {
        f'{p}/status': {'GET'}, f'{p}/discover': {'GET'}, f'{p}/luns': {'GET'}, f'{p}/luns/<wwid>/check': {'GET'},
        f'{p}/preflight': {'GET'}, f'{p}/plan': {'GET'}, f'{p}/jobs': {'GET'}, f'{p}/jobs/<job_id>': {'GET'},
        f'{p}/domain': {'POST', 'DELETE'}, f'{p}/domain/options': {'PUT'}, f'{p}/datastores': {'POST'},
        f'{p}/datastores/import': {'POST'}, f'{p}/datastores/<storeid>': {'DELETE'},
        f'{p}/datastores/<storeid>/mount': {'POST'}, f'{p}/scripts': {'POST'}, f'{p}/aio-fix': {'POST'},
        f'{p}/heartbeat-luns': {'POST'}, f'{p}/heartbeat-luns/release': {'POST'}, f'{p}/regions': {'POST'},
        f'{p}/luns/<wwid>': {'PUT'},
        f'{p}/domain/nodes': {'POST'}, f'{p}/domain/nodes/<node>': {'DELETE'}, f'{p}/domain/nodes/<node>/dead': {'POST'},
        f'{p}/datastores/<storeid>/rescan': {'POST'}, f'{p}/datastores/<storeid>/grow': {'POST'},
        f'{p}/datastores/<storeid>/evacuate': {'POST'}, f'{p}/domain/nodes/<node>/rejoin': {'POST'},
        '/api/ocfs2/kernels': {'GET', 'POST'}, '/api/ocfs2/kernels/<kernel>': {'DELETE'},
        f'{p}/datastores/<storeid>/options': {'PUT'}, f'{p}/drive-fix': {'POST'}, f'{p}/guests-recover': {'POST'},
        f'{p}/vm-guard': {'POST'},
        f'{p}/fast-clone': {'GET'}, f'{p}/fast-clone/<job_id>': {'GET'},
        f'{p}/datastores/<storeid>/locks': {'GET'}, f'{p}/datastores/<storeid>/volumes': {'GET'},
        f'{p}/datastores/<storeid>/fsck': {'POST'}, f'{p}/datastores/<storeid>/slots': {'POST'},
        f'{p}/support-bundles': {'POST'}, f'{p}/support-bundles/<bundle_id>': {'GET'},
        f'{p}/support-bundles/<bundle_id>/download': {'GET'}, f'{p}/domain/dead-time': {'POST'},
        f'{p}/guest-timeouts': {'GET', 'POST'}, f'{p}/kernel-qualify': {'POST'},
        f'{p}/domain/kernel-pin-guard': {'POST'}}
    for rule in (f'{p}/plan', f'{p}/jobs', f'{p}/jobs/<job_id>', f'{p}/status', f'{p}/datastores/<storeid>/volumes'):
        assert rule in ha.LEADER_ONLY_READS and rule in ha.FORWARDED_READS
    # the tested kernels are kept where the database is written
    assert '/api/ocfs2/kernels' in ha.LEADER_ONLY_READS
    # a bundle lives in the process of the active that collected it: a standby hands the read on
    for rule in (f'{p}/support-bundles/<bundle_id>', f'{p}/support-bundles/<bundle_id>/download'):
        assert rule in ha.LEADER_ONLY_READS and rule in ha.FORWARDED_READS
    # a rule that also reads (the kernel list) is handed on for its GET only (app.py)
    writes = {rule for rule, methods in served.items() if 'GET' not in methods}
    assert not writes & ha.FORWARDED_READS
    from pegaprox.utils.auth import PORTAL_ONLY_ENDPOINTS
    assert not {e for e in PORTAL_ONLY_ENDPOINTS if 'ocfs2' in str(e)}
    auth = {r.rule + ' ' + m: world.api.app.view_functions[r.endpoint]._pp_auth
            for r in world.api.app.url_map.iter_rules() if '/ocfs2/' in r.rule for m in r.methods - {'HEAD', 'OPTIONS'}}
    assert auth[f'{p}/domain POST'] == {'roles': ['admin'], 'perms': []}
    assert auth[f'{p}/domain DELETE'] == {'roles': ['admin'], 'perms': []}
    assert auth[f'{p}/scripts POST'] == {'roles': ['admin'], 'perms': []}
    for rule in ('domain/nodes POST', 'domain/nodes/<node> DELETE', 'domain/nodes/<node>/dead POST'):
        assert auth[f'{p}/{rule}'] == {'roles': ['admin'], 'perms': []}, rule
    assert auth[f'{p}/datastores POST'] == {'roles': [], 'perms': ['cluster.admin', 'storage.create']}
    assert auth[f'{p}/datastores/import POST'] == {'roles': [], 'perms': ['cluster.admin', 'storage.create']}
    assert auth[f'{p}/datastores/<storeid> DELETE'] == {'roles': [], 'perms': ['cluster.admin', 'storage.delete']}
    for rule in ('heartbeat-luns POST', 'heartbeat-luns/release POST', 'regions POST', 'domain/dead-time POST',
                 'kernel-qualify POST', 'domain/kernel-pin-guard POST'):
        assert auth[f'{p}/{rule}'] == {'roles': ['admin'], 'perms': []}, rule
    assert auth[f'{p}/luns/<wwid> PUT'] == {'roles': [], 'perms': ['cluster.admin', 'storage.config']}
    # the live read of who holds a lock: a read like the LUN list, the active's through a forwarding standby
    assert auth[f'{p}/datastores/<storeid>/locks GET'] == {'roles': [], 'perms': ['cluster.admin']}
    # the volumes of a datastore come from the status cache, and want what the status wants
    assert auth[f'{p}/datastores/<storeid>/volumes GET'] == auth[f'{p}/status GET'] == {'roles': [],
                                                                                         'perms': ['storage.view']}
    assert f'{p}/datastores/<storeid>/locks' in ha.FORWARDED_READS
    for rule in ('plan GET', 'jobs GET', 'jobs/<job_id> GET', 'datastores/<storeid>/mount POST',
                 'domain/options PUT', 'aio-fix POST', 'support-bundles POST', 'support-bundles/<bundle_id> GET',
                 'support-bundles/<bundle_id>/download GET'):
        assert auth[f'{p}/{rule}'] == {'roles': [], 'perms': ['cluster.admin']}, rule
    assert auth[f'{p}/datastores/<storeid>/options PUT'] == {'roles': [], 'perms': ['cluster.admin', 'storage.config']}
    assert auth[f'{p}/drive-fix POST'] == {'roles': [], 'perms': ['cluster.admin']}
    assert auth[f'{p}/guests-recover POST'] == {'roles': [], 'perms': ['cluster.admin', 'vm.migrate']}
    for rule in ('fast-clone GET', 'fast-clone/<job_id> GET'):
        assert auth[f'{p}/{rule}'] == {'roles': [], 'perms': ['vm.clone']}, rule
        assert f"{p}/{rule.split(' ')[0]}" in ha.LEADER_ONLY_READS
    for rule in ('datastores/<storeid>/fsck POST', 'datastores/<storeid>/slots POST'):
        assert auth[f'{p}/{rule}'] == {'roles': [], 'perms': ['cluster.admin', 'storage.config']}, rule
    # the guest agent reads like the file read (vm.config) and writes as root like the console
    assert auth[f'{p}/guest-timeouts GET'] == {'roles': [], 'perms': ['cluster.admin', 'vm.config']}
    assert auth[f'{p}/guest-timeouts POST'] == {'roles': [], 'perms': ['cluster.admin', 'vm.config', 'vm.console']}
    assert f'{p}/guest-timeouts' in ha.FORWARDED_READS and f'{p}/guest-timeouts' not in ha.LEADER_ONLY_READS


@pytest.mark.parametrize('typed', [[], [w[-8:] for w in N.HB], [w[-8:] for w in reversed([N.FREE] + N.HB)],
                                   [w[-7:] for w in [N.FREE] + N.HB]])
def test_a_domain_starts_only_with_every_heartbeat_lun_typed_in_its_order(world, typed):
    r = _send(world.as_['admin'], 'domain_create', {'typed': typed}, digest=DIGEST, password=PASSWORD)
    assert r.status_code == 400 and 'typed' in r.get_json()['error']
    assert world.c.calls == [] and ocfs2_state.list_jobs(CID) == []
