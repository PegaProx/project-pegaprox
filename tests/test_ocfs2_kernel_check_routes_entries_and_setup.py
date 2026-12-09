"""The routes of the kernel check and the kernel pin guard, the entries a check leaves, and
the kernel part of a domain plan (core/ocfs2_kq.py, api/ocfs2.py):

  * POST .../kernel-qualify takes the Admin role, the plan's digest and the password, and the
    job view tells where the check stands (kq)
  * POST .../domain/kernel-pin-guard takes the Admin role and the password, and is audited
  * an entry of a check rates for its cluster only, travels with a config backup, and an
    administrator clears it with DELETE /api/ocfs2/kernels/<kernel>?cluster=<id>; an older
    backup without entries restores as it did
  * a domain plan says what each node runs and boots next and which node a check after setup
    takes; a check after setup and the guard off go into the params only when chosen, and the
    domain keeps the node and the kernel the plan named
  * a backup from before the guard restores with the guard off

MK Dec 2026
"""
import time

import pytest

import _ocfs2_fake_regions as FR
import _ocfs2_kq as KQ
import _ocfs2_node as N
from _ocfs2_flows import CID, PLAIN, WITH_DATASTORE, Cluster, db_domain, make_env, plan
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_kernels, ocfs2_kq as K, ocfs2_state
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

BASE = f'/api/clusters/{CID}/ocfs2'
PASSWORD = 'C0rrect-horse-battery'
NEW, OLD = '7.0.14-26-pve', '7.0.6-2-pve'


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(SSH, '_auth_action_windows', {})
    seed.tenant('acme', clusters=[CID])
    users = {'admin': seed.user('root', role='admin'),
             'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin'])}
    salt, digest = hash_password(PASSWORD)
    seed.db.save_user('root', {**seed.db.get_user('root'), 'password_salt': salt, 'password_hash': digest})
    env = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    KQ.make(monkeypatch, env)
    api.set_manager(CID, env.mgr)
    db_domain()
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.env = env
    return w


def _wait(job_id, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        row = ocfs2_state.get_job(job_id)
        if row and row['state'] != 'running':
            return row
        time.sleep(0.05)
    raise AssertionError(f'job {job_id} still runs')


def test_the_check_takes_the_admin_role_the_digest_and_the_password(world):
    admin = world.as_['admin']
    body = {'node': 'node2', 'kernel': NEW, 'soak_minutes': 15, 'return_guests': True}
    assert world.as_['cluster_admin'].post(f'{BASE}/kernel-qualify', json=body).status_code == 403
    assert admin.post(f'{BASE}/kernel-qualify', json=dict(body, soak_minutes=5)).status_code == 400
    r = admin.post(f'{BASE}/kernel-qualify', json=body)
    assert r.status_code == 400 and r.get_json()['code'] == 'consent_required'
    p = admin.get(f'{BASE}/plan?op=kernel-qualify&node=node2&kernel={NEW}&soak_minutes=15&return_guests=1').get_json()
    assert p['ok'], p['refusals']
    assert p['confirm']['password'] is True and p['facts']['variant'] == 'candidate'
    assert admin.post(f'{BASE}/kernel-qualify', json=dict(body, digest=p['digest'])).status_code == 401
    r = admin.post(f'{BASE}/kernel-qualify', json=dict(body, digest=p['digest'], password=PASSWORD))
    assert r.status_code == 202, r.get_json()
    job = r.get_json()['job_id']
    assert _wait(job)['state'] == 'done'
    view = admin.get(f'{BASE}/jobs/{job}').get_json()
    kq = view['kq']
    assert (kq['node'], kq['kernel'], kq['variant'], kq['step'], kq['result'], kq['pinned']) == (
        'node2', NEW, 'candidate', 'done', 'tested', None)
    assert [c['name'] for c in kq['checks']] == list(ocfs2_state.KQ_CHECKS) and all(c['ok'] for c in kq['checks'])
    assert isinstance(kq['soak_until'], int)
    listed = admin.get(f'{BASE}/jobs').get_json()['jobs']
    assert next(j for j in listed if j['id'] == job)['kq']['result'] == 'tested'
    # a body that says it otherwise than the plan is another plan: its job ends before its first step
    r = admin.post(f'{BASE}/kernel-qualify', json=dict(body, soak_minutes=16, digest=p['digest'], password=PASSWORD))
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] == R.ocfs2_flows.PLAN_CHANGED


def test_the_guard_switch_takes_the_admin_role_and_the_password_and_is_audited(world, seed):
    admin = world.as_['admin']
    assert admin.post(f'{BASE}/domain/kernel-pin-guard', json={'enabled': 'no'}).status_code == 400
    assert world.as_['cluster_admin'].post(f'{BASE}/domain/kernel-pin-guard',
                                           json={'enabled': False, 'password': PASSWORD}).status_code == 403
    assert admin.post(f'{BASE}/domain/kernel-pin-guard', json={'enabled': False}).status_code == 401
    r = admin.post(f'{BASE}/domain/kernel-pin-guard', json={'enabled': False, 'password': PASSWORD})
    assert r.status_code == 200 and r.get_json() == {'success': True, 'kernel_pin_guard': False}
    assert ocfs2_state.list_domains(CID)[0]['kernel_pin_guard'] is False
    rows = seed.db.conn.execute("SELECT details FROM audit_log WHERE action = 'ocfs2.domain.kernel_pin_guard'").fetchall()
    assert rows and 'kernel pin guard off' in rows[-1][0]


def test_the_status_says_the_guard_and_the_kernels_of_each_node(world, monkeypatch):
    monkeypatch.setattr(H, '_opener', world.env.c.opener)
    assert H.run_cycle()
    v = world.as_['admin'].get(f'{BASE}/status').get_json()['domains'][0]
    assert v['kernel_pin_guard'] is True
    k = v['kernels']['node2']
    assert set(k) == {'running', 'running_state', 'running_source', 'next_boot', 'next_state', 'next_source', 'pin'}
    assert (k['running'], k['next_boot'], k['next_state']) == (OLD, NEW, 'untested')


def test_a_bad_entry_is_cleared_by_an_admin_for_its_cluster(world):
    admin = world.as_['admin']
    ocfs2_state.put_kernel_check(CID, NEW, node='node2', result='bad', checks=['modules', 'o2cb'], soak_minutes=0,
                                 why=f'{NEW} reflink failed', job_id='0123456789abcdef', checked_by='root')
    rows = admin.get('/api/ocfs2/kernels').get_json()['kernels']
    row = next(r for r in rows if r['source'] == 'cluster')
    assert (row['kernel'], row['cluster_id'], row['node'], row['result'], row['checks']) == (
        NEW, CID, 'node2', 'bad', ['modules', 'o2cb'])
    assert row['note'] == f'{NEW} reflink failed' and row['added_by'] == 'root'
    r = admin.delete(f'/api/ocfs2/kernels/{NEW}?cluster=other', json={'password': PASSWORD})
    assert r.status_code == 404
    r = admin.delete(f'/api/ocfs2/kernels/{NEW}?cluster={CID}', json={'password': PASSWORD})
    assert r.status_code == 200 and not ocfs2_state.list_kernel_checks(CID)


# --- entries --------------------------------------------------------------------------------

def test_an_entry_rates_its_release_on_its_cluster_and_never_claims_a_lab_check(db):
    ocfs2_state.put_kernel_check(CID, NEW, node='node2', result='ok', checks=list(ocfs2_state.KQ_CHECKS),
                                 soak_minutes=60)
    mine = ocfs2_state.kernel_entries(CID)
    assert ocfs2_kernels.status(NEW, mine, CID)['state'] == 'tested'
    # no series from a check: the next release of 7.0 is untested, not a patch
    assert ocfs2_kernels.status('7.0.20-1-pve', mine, CID)['state'] == 'untested'
    assert ocfs2_kernels.status(NEW, mine, 'another')['state'] == 'untested'
    # a bad one beats an admin's entry of the same release
    ocfs2_state.add_kernel(OLD, '', 'root')
    ocfs2_state.put_kernel_check(CID, OLD, node='node1', result='bad', checks=[], soak_minutes=0, why='kmsg failed')
    st = ocfs2_kernels.status(OLD, ocfs2_state.kernel_entries(CID), CID)
    assert (st['state'], st['source'], st['note']) == ('bad', 'cluster', 'kmsg failed')
    rows = [r for r in ocfs2_kernels.listing(ocfs2_state.kernel_entries(CID)) if r['source'] == 'cluster']
    assert all(not set(r['checks']) & set(ocfs2_kernels.LAB_ONLY) for r in rows)
    with pytest.raises(ocfs2_state.Ocfs2StateError):
        ocfs2_state.put_kernel_check(CID, NEW, node='node2', result='ok', checks=['crash'], soak_minutes=0)


def test_a_later_check_of_the_same_release_replaces_the_entry(db):
    ocfs2_state.put_kernel_check(CID, NEW, node='node2', result='bad', checks=[], soak_minutes=0, why='x')
    ocfs2_state.put_kernel_check(CID, NEW, node='node3', result='ok', checks=['modules'], soak_minutes=30)
    got = ocfs2_state.list_kernel_checks(CID)
    assert [(e['node'], e['result']) for e in got] == [('node3', 'ok')]


def test_entries_and_pins_travel_with_a_backup_and_an_older_backup_restores_as_before(db):
    db_domain()
    ocfs2_state.put_kernel_check(CID, NEW, node='node2', result='ok', checks=['modules'], soak_minutes=30)
    ocfs2_state.put_kernel_pin(CID, 'node2', kernel=OLD, reason='failed', held=NEW, why='because')
    data = ocfs2_state.backup_rows()
    assert [e['kernel'] for e in data['kernel_checks']] == [NEW] and data['kernel_pins'][0]['node'] == 'node2'
    ocfs2_state.delete_kernel_check(CID, NEW)
    ocfs2_state.delete_kernel_pin(CID, 'node2')
    counts, _kept, errors, _w = ocfs2_state.restore_rows(data, lambda cid: cid == CID)
    assert errors == [] and (counts['kernel_checks'], counts['kernel_pins']) == (1, 1)
    assert ocfs2_state.list_kernel_checks(CID)[0]['soak_minutes'] == 30
    assert ocfs2_state.list_kernel_pins(CID)['node2']['held'] == NEW
    old = {k: v for k, v in data.items() if k not in ('kernel_checks', 'kernel_pins')}
    for d in old['domains']:
        for k in ('kernel_pin_guard', 'kernel_check', 'kernel_check_node', 'kernel_check_kernel', 'kernel_check_why'):
            d.pop(k, None)
    counts, _kept, errors, _w = ocfs2_state.restore_rows(old, lambda cid: cid == CID, mode='overwrite')
    assert errors == [] and (counts['kernel_checks'], counts['kernel_pins']) == (0, 0)
    d = ocfs2_state.list_domains(CID)[0]
    # the guard rewrites boot configuration: a domain nobody switched it on for has it off
    assert (d['kernel_pin_guard'], d['kernel_check'], d['kernel_check_why']) == (False, 'later', '')
    assert (d['kernel_check_node'], d['kernel_check_kernel']) == ('', '')
    # what is here stays: the older backup knew nothing of it
    assert ocfs2_state.list_kernel_checks(CID) and ocfs2_state.list_kernel_pins(CID)


# --- the domain plan ------------------------------------------------------------------------

@pytest.fixture
def fresh(db, monkeypatch):
    return make_env(monkeypatch, Cluster(), storages=PLAIN)


def test_a_domain_plan_says_the_kernels_and_which_node_a_check_after_setup_takes(fresh):
    p = plan(fresh, 'domain-create', FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'],
                                                      kernel_check='after'))
    f = p.facts
    assert f['kernel_check'] == 'after' and f['kernel_pin_guard'] is True
    assert set(f['kernels']) == {'node1', 'node2', 'node3'}
    assert f['kernels']['node1']['running'] == N.KERNELS[1] and f['kernels']['node1']['next_boot'] == NEW
    assert f['kernel_check_node'] in ('node1', 'node2', 'node3') and f['kernel_check_reason'] is None
    assert f['kernel_check_kernel'] == f['kernels'][f['kernel_check_node']]['running']
    infos = {i['code'] for i in p.public()['infos']}
    assert {'kq_after_setup', 'kq_support_note', 'kernel_pin_guard_on'} <= infos
    # the domain keeps the node and the kernel the plan named
    assert K.create_choice(f) == {'kernel_check': 'after', 'kernel_check_node': f['kernel_check_node'],
                                  'kernel_check_kernel': f['kernel_check_kernel']}


def test_a_check_after_setup_is_asked_for_and_needs_a_node(fresh):
    # unsaid, as an API caller leaves it: no node reboots after the setup
    p = plan(fresh, 'domain-create', FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c']))
    assert p.facts['kernel_check'] == 'later' and K.create_choice(p.facts) == {'kernel_check': 'later'}
    assert 'kq_later' in {i['code'] for i in p.public()['warnings']}
    # asked for, with no node to take it: set up without one, and the plan says so
    facts = {'kernel_check': 'after', 'kernel_check_node': None, 'kernel_check_kernel': None,
             'kernel_check_reason': 'domain_small'}
    assert K.create_choice(facts) == {'kernel_check': 'later'}
    assert K.create_choice(dict(facts, kernel_check_node='node2')) == {'kernel_check': 'later'}


def test_later_and_the_guard_off_are_kept_with_the_domain(fresh):
    params = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'], kernel_check='later',
                              kernel_pin_guard=False)
    p = plan(fresh, 'domain-create', params)
    assert p.facts['kernel_check'] == 'later' and p.facts['kernel_pin_guard'] is False
    assert 'kq_later' in {i['code'] for i in p.public()['warnings']}


def test_the_query_and_the_body_put_the_kernel_choices_alike_and_only_when_chosen():
    store, _why = R._store_params(N.DATA, 'ocfsdata', 0, 'internal')
    plain, _ = R._create_params(['node1', 'node2', 'node3'], [], [], 'x', False, True, True, store=store)
    assert 'kernel_check' not in plain and 'kernel_pin_guard' not in plain
    later, _ = R._create_params(['node1', 'node2', 'node3'], [], [], 'x', False, True, True, store=store,
                                kernel_check='later')
    assert later == plain
    chosen, _ = R._create_params(['node1', 'node2', 'node3'], [], [], 'x', False, True, True, store=store,
                                 kernel_check='after', kernel_pin_guard=False)
    assert (chosen['kernel_check'], chosen['kernel_pin_guard']) == ('after', False)
    _p, why = R._create_params(['node1'], [], [], 'x', False, True, True, store=store, kernel_check='soon')
    assert why.startswith('kernel_check')
    _p, why = R._create_params(['node1'], [], [], 'x', False, True, True, store=store, kernel_pin_guard='yes')
    assert why.startswith('kernel_pin_guard')


def test_a_small_domain_has_no_node_for_a_check_after_setup():
    probes = {n: N.probe(i, full=False) for i, n in ((1, 'node1'), (2, 'node2'))}
    assert K.check_node(['node1', 'node2'], probes, {}, {}, [], CID) == (None, 'domain_small')
    probes['node3'] = N.probe(3, full=False)
    tested = [{'source': 'cluster', 'cluster_id': CID, 'kernel': k, 'result': 'ok'} for k in N.KERNELS.values()]
    assert K.check_node(['node1', 'node2', 'node3'], probes, {}, {}, tested, CID) == (None, 'kernel_tested')
    # the fewest guests win
    assert K.check_node(['node1', 'node2', 'node3'], probes, {}, {'node1': 4, 'node2': 0, 'node3': 2}, [], CID)[0] == \
        'node2'
