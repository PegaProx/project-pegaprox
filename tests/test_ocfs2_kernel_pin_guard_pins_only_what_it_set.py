"""The kernel pin guard and the kernel part of the status (core/ocfs2_kq.py):

  * a member whose next boot is untested, unknown, bad or not ready gets its running tested
    kernel pinned, through a job of its own; the pin is noted, and lifted once the kernel the
    node would boot without it is tested on this cluster
  * a pin PegaProx did not set is never touched and is said as info, also one set between
    the guard's look and its job, and a one-time pin set then stays when the guard lifts its
    own; with the guard off the status says what an unplanned reboot would boot
  * a node whose own boot default is not the newest kernel keeps the pin for good
  * the status names a check that runs, one that stopped half way, a node that did not come
    back, and the check chosen at setup that has not run; that check waits out another job or
    a read that failed, and keeps only a refusal that does not pass on its own

MK Dec 2026
"""
from datetime import datetime, timezone

import pytest

import _ocfs2_kq as KQ
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_kq as K, ocfs2_state

NEW = '7.0.14-26-pve'       # the newest installed: what every node boots next without a pin
OLD = '7.0.6-2-pve'         # what node2 runs


def _probe(i=2, **kw):
    kw.setdefault('kernel', OLD)
    return N.probe(i, full=False, **kw)


def _entries(*ok, bad=()):
    return [{'source': 'cluster', 'cluster_id': CID, 'kernel': k, 'result': 'ok'} for k in ok] + \
        [{'source': 'cluster', 'cluster_id': CID, 'kernel': k, 'result': 'bad', 'why': 'failed'} for k in bad]


# --- what the guard decides ----------------------------------------------------------------

def test_an_untested_next_boot_pins_the_tested_running_kernel():
    g = K.guard_plan(_probe(), 'node2', _entries(OLD), CID, None, True)
    assert (g['action'], g['kernel'], g['held'], g['hold']) == ('pin', OLD, NEW, False)
    assert g['item'][:2] == ('kernel_pin_guard_due', 'warning')


@pytest.mark.parametrize('entries,code', [(_entries(OLD, bad=(NEW,)), 'kernel_pin_guard_due'),
                                          (_entries(), 'kernel_pin_guard_nothing')])
def test_a_bad_next_boot_is_guarded_and_an_untested_running_kernel_is_no_pin(entries, code):
    g = K.guard_plan(_probe(), 'node2', entries, CID, None, True)
    assert g['item'][0] == code and g['item'][1] == ('warning' if code == 'kernel_pin_guard_due' else 'info')
    assert (g['action'] == 'pin') == (code == 'kernel_pin_guard_due')


def test_a_tested_next_boot_needs_nothing():
    g = K.guard_plan(_probe(), 'node2', _entries(OLD, NEW), CID, None, True)
    assert g == {'action': None, 'kernel': None, 'held': '', 'hold': False, 'item': None}


def test_a_pin_of_the_admin_is_reported_and_never_touched():
    p = _probe(boot={'pin': OLD})
    g = K.guard_plan(p, 'node2', _entries(OLD, NEW), CID, None, True)
    assert g['action'] is None and g['item'][:2] == ('kernel_pin_admin', 'info')
    # nor lifted when PegaProx noted a pin of another kernel there
    g = K.guard_plan(p, 'node2', _entries(OLD, NEW), CID, {'kernel': '6.17.2-1-pve', 'reason': 'guard'}, True)
    assert g['action'] is None and g['item'][0] == 'kernel_pin_admin'


def test_the_guards_own_pin_goes_once_the_kernel_behind_it_is_tested():
    p = _probe(boot={'pin': OLD})
    row = {'kernel': OLD, 'reason': 'guard', 'held': NEW, 'hold': False}
    g = K.guard_plan(p, 'node2', _entries(OLD), CID, row, True)
    assert g['action'] is None and g['item'][:2] == ('kernel_pin_guard_pinned', 'info')
    g = K.guard_plan(p, 'node2', _entries(OLD, NEW), CID, row, True)
    assert (g['action'], g['kernel']) == ('lift', OLD)
    # with the guard off its pin stays where it is
    assert K.guard_plan(p, 'node2', _entries(OLD, NEW), CID, row, False)['action'] is None
    # a node whose own default is not the newest keeps it
    assert K.guard_plan(p, 'node2', _entries(OLD, NEW), CID, dict(row, hold=True), True)['action'] is None


def test_a_pin_a_failed_check_left_says_so_and_goes_the_same_way():
    p = _probe(boot={'pin': OLD})
    row = {'kernel': OLD, 'reason': 'failed', 'held': NEW, 'why': f'pinned to {OLD} because {NEW} failed reflink'}
    g = K.guard_plan(p, 'node2', _entries(OLD, bad=(NEW,)), CID, row, True)
    assert g['action'] is None and g['item'][:2] == ('kernel_pin_failed', 'warning')
    assert f'pinned to {OLD} because {NEW} failed reflink' in g['item'][2]


def test_a_node_booting_another_than_the_newest_gets_a_pin_that_stays():
    # GRUB's default names the untested 7.0.2-6, the newest is tested: lifted, it would come back
    p = _probe(boot={'grubdefault': 'gnulinux-7.0.2-6-pve-advanced-5b2c1d0e'})
    g = K.guard_plan(p, 'node2', _entries(OLD, NEW), CID, None, True)
    assert (g['action'], g['held'], g['hold']) == ('pin', '7.0.2-6-pve', True)


def test_with_the_guard_off_the_status_says_what_a_reboot_would_boot():
    g = K.guard_plan(_probe(), 'node2', _entries(OLD), CID, None, False)
    assert g['action'] is None and g['item'][:2] == ('kernel_pin_guard_off', 'info') and NEW in g['item'][2]


def test_a_one_time_pin_is_left_to_whoever_set_it():
    assert K.guard_plan(_probe(boot={'nextpin': NEW}), 'node2', _entries(OLD), CID, None, True)['item'] is None


# --- the guard's job ----------------------------------------------------------------------------

@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return KQ.make(monkeypatch, e)


def test_the_guard_pins_notes_and_lifts_its_own_pin(env):
    ocfs2_state.put_kernel_check(CID, OLD, node='node2', result='ok', checks=['modules'], soak_minutes=15)
    row = run_job(env, 'kernel-guard', {'node': 'node2', 'action': 'pin', 'kernel': OLD})
    assert row['state'] == 'done', row
    assert (env.c.kstate['node2']['pin'], env.c.kstate['node2']['nextpin']) == (OLD, '-')
    pin = ocfs2_state.list_kernel_pins(CID)['node2']
    assert (pin['kernel'], pin['reason'], pin['held'], pin['hold']) == (OLD, 'guard', NEW, False)
    # the same pin again is refused: the plan reads the node anew
    p = plan(env, 'kernel-guard', {'node': 'node2', 'action': 'pin', 'kernel': OLD})
    assert [r['code'] for r in p.public()['refusals']] == ['guard_changed']
    ocfs2_state.put_kernel_check(CID, NEW, node='node1', result='ok', checks=['modules'], soak_minutes=15)
    row = run_job(env, 'kernel-guard', {'node': 'node2', 'action': 'lift', 'kernel': OLD})
    assert row['state'] == 'done' and env.c.kstate['node2']['pin'] == '-'
    assert 'node2' not in ocfs2_state.list_kernel_pins(CID)
    lift = [c[2] for c in env.c.calls if c[1] == 'kernel:unpin'][-1]
    assert (lift['BEFORE'], lift['EXPECT']) == ('-', OLD)


def test_a_pin_the_admin_set_after_the_guards_look_stays(env):
    ocfs2_state.put_kernel_check(CID, OLD, node='node2', result='ok', checks=['modules'], soak_minutes=15)
    admin = '6.17.2-1-pve'
    row = run_job(env, 'kernel-guard', {'node': 'node2', 'action': 'pin', 'kernel': OLD},
                  before=lambda p: env.c.kstate['node2'].__setitem__('pin', admin))
    assert row['state'] == 'failed' and f'the pin is {admin} now' in row['error'], row
    assert env.c.kstate['node2']['pin'] == admin
    # and its note went with the refusal: the pin stays the admin's
    assert 'node2' not in ocfs2_state.list_kernel_pins(CID)
    assert [c[2] for c in env.c.calls if c[1] == 'kernel:pin'][-1]['BEFORE'] == '-'


def test_lifting_the_guards_pin_leaves_a_one_time_pin_set_since(env):
    for k in (OLD, NEW):
        ocfs2_state.put_kernel_check(CID, k, node='node2', result='ok', checks=['modules'], soak_minutes=15)
    env.c.kstate['node2']['pin'] = OLD
    ocfs2_state.put_kernel_pin(CID, 'node2', kernel=OLD, reason='guard', held=NEW)
    once = '6.17.2-1-pve'
    row = run_job(env, 'kernel-guard', {'node': 'node2', 'action': 'lift', 'kernel': OLD},
                  before=lambda p: env.c.kstate['node2'].__setitem__('nextpin', once))
    assert row['state'] == 'done', row
    assert (env.c.kstate['node2']['pin'], env.c.kstate['node2']['nextpin']) == ('-', once)
    assert 'ONCE' not in [c[2] for c in env.c.calls if c[1] == 'kernel:unpin'][-1]


def test_the_guard_does_nothing_when_switched_off_on_the_domain(env):
    ocfs2_state.put_kernel_check(CID, OLD, node='node2', result='ok', checks=['modules'], soak_minutes=15)
    d = ocfs2_state.list_domains(CID)[0]
    ocfs2_state.update_domain(d['name'], CID, kernel_pin_guard=False)
    p = plan(env, 'kernel-guard', {'node': 'node2', 'action': 'pin', 'kernel': OLD})
    assert [r['code'] for r in p.public()['refusals']] == ['kernel_pin_guard_off']


def _look(env, maintenance=()):
    d = ocfs2_state.list_domains(CID)[0]
    target = H._managed_target(d)['domain']
    probes = FL._probe(env.mgr, sorted(n['node'] for n in d['nodes']), {n: True for n in ('node1', 'node2', 'node3')},
                       full=False)
    return E.Look(target, probes, maintenance=maintenance, kernels=ocfs2_state.kernel_entries(CID)), d


def test_the_status_carries_the_kernels_of_each_member_and_the_guards_next_move(env):
    ocfs2_state.put_kernel_check(CID, OLD, node='node2', result='ok', checks=['modules'], soak_minutes=15)
    look, _d = _look(env)
    items, unknown, view, _carry = K.items(look)
    assert unknown == [] and view['kernel_pin_guard'] is True
    k = view['kernels']['node2']
    assert (k['running'], k['running_state'], k['running_source']) == (OLD, 'tested', 'cluster')
    assert (k['next_boot'], k['next_state'], k['next_source'], k['pin']) == (NEW, 'untested', 'newest', None)
    assert view['guard'] == {'node2': {'action': 'pin', 'kernel': OLD, 'held': NEW, 'hold': False}}
    assert ('kernel_pin_guard_due', 'node2') in {(i['code'], i['node']) for i in items}
    assert K.due({'views': {K.KEY: view}}) == ('kernel-guard', {'node': 'node2', 'action': 'pin', 'kernel': OLD})
    # what the status hands a caller without cluster.admin
    assert set(K.public(view)) == {'kernel_pin_guard', 'kernels'}


def test_a_node_in_maintenance_is_left_to_its_maintenance(env):
    ocfs2_state.put_kernel_check(CID, OLD, node='node2', result='ok', checks=['modules'], soak_minutes=15)
    look, _d = _look(env, maintenance=('node2',))
    _items, _u, view, _c = K.items(look)
    assert view['guard'] == {}


def test_a_check_that_stopped_half_way_says_where_the_node_stands(env):
    ocfs2_state.start_job(CID, 'kernel-qualify', 'domain:x', 'gone:1', 300, domain=N.CLUSTER)
    job = ocfs2_state.running_jobs(CID)[0]['id']
    ocfs2_state.finish_job(job, 'interrupted', 'lost its lease')
    ocfs2_state.put_kernel_run(job, cluster_id=CID, domain=N.CLUSTER, node='node2', kernel=NEW, variant='candidate',
                               step='soak', out='yes')
    env.c.kstate['node2']['pin'] = OLD
    look, _d = _look(env, maintenance=('node2',))
    items, _u, _v, _c = K.items(look)
    it = next(i for i in items if i['code'] == 'kq_interrupted')
    assert it['severity'] == 'warning' and it['node'] == 'node2'
    assert 'stopped at soak' in it['message'] and 'is in maintenance' in it['message'] and f'pinned to {OLD}' in \
        it['message']
    # back in, out of maintenance and unpinned: nothing more to say
    env.c.kstate['node2']['pin'] = '-'
    look, _d = _look(env)
    assert 'kq_interrupted' not in {i['code'] for i in K.items(look)[0]}


def test_a_node_that_did_not_come_back_is_critical_while_it_is_not_there(env):
    ocfs2_state.start_job(CID, 'kernel-qualify', 'domain:x', 'gone:1', 300, domain=N.CLUSTER)
    job = ocfs2_state.running_jobs(CID)[0]['id']
    ocfs2_state.finish_job(job, 'failed', 'did not come back')
    ocfs2_state.put_kernel_run(job, cluster_id=CID, domain=N.CLUSTER, node='node2', kernel=NEW, variant='candidate',
                               step='not_back', out='yes')
    env.pve.data['/nodes'] = [{'node': n, 'status': 'offline' if n == 'node2' else 'online'}
                              for n in ('node1', 'node2', 'node3')]
    look, _d = _look(env)
    look.readable.pop('node2', None)
    items = K.items(look)[0]
    it = next(i for i in items if i['code'] == 'kq_not_back')
    assert it['severity'] == 'critical' and 'Advanced options' in it['message']


def _after(node='node2', kernel=OLD, created='', by='root'):
    """The domain row as a create that asked for a check after setup on `node` leaves it."""
    d = ocfs2_state.list_domains(CID)[0]
    from pegaprox.core.db import get_db
    conn = get_db().conn
    conn.execute("UPDATE ocfs2_domains SET kernel_check = 'after', kernel_check_node = ?, kernel_check_kernel = ?, "
                 "created_by = ? WHERE name = ?", (node, kernel, by, d['name']))
    if created:
        conn.execute('UPDATE ocfs2_domains SET created_at = ? WHERE name = ?', (created, d['name']))
    conn.commit()
    return d


def test_the_check_chosen_at_setup_starts_once_and_says_why_it_did_not(env, monkeypatch):
    d = _after()
    monkeypatch.setattr(K, 'still_admin', lambda user, cid: user == 'root')
    look, _d = _look(env)
    items, _u, view, _c = K.items(look)
    assert view['check_after'] == {'node': 'node2', 'kernel': OLD}
    assert 'kernel_check_pending' in {i['code'] for i in items}
    started = []
    monkeypatch.setattr(FL, 'start', lambda op, cid, mgr, params, digest, user='', **kw: started.append(
        (op, params, user)) or {'id': '0' * 16, 'kind': op})
    entry = {'domain': d['name'], 'views': {K.KEY: view}}
    view['guard'] = {}
    assert K.start_due(CID, env.mgr, entry) is not None
    assert started == [('kernel-qualify', {'node': 'node2', 'kernel': OLD, 'soak_minutes': K.SOAK_DEFAULT,
                                           'return_guests': True}, 'root')]
    # refused: the reason stays on the domain and the status says it, no second try
    env.mgr.nodes_in_maintenance['node2'] = object()
    started.clear()
    assert K.start_due(CID, env.mgr, entry) is None and not started
    why = ocfs2_state.list_domains(CID)[0]['kernel_check_why']
    assert 'in maintenance' in why
    # once refused it is the admin's to start, even when it could start now
    env.mgr.nodes_in_maintenance.clear()
    assert K.start_due(CID, env.mgr, entry) is None and not started
    look, _d = _look(env)
    items, _u, view, _c = K.items(look)
    assert view['check_after'] is None
    it = next(i for i in items if i['code'] == 'kernel_check_pending')
    assert 'did not start' in it['message'] and 'Check this kernel' in it['message']


@pytest.mark.parametrize('case', ['job', 'login'])
def test_the_check_after_setup_waits_out_what_passes_on_its_own(env, monkeypatch, case):
    d = _after()
    monkeypatch.setattr(K, 'still_admin', lambda user, cid: True)
    started = []
    monkeypatch.setattr(FL, 'start', lambda op, cid, mgr, params, digest, user='', **kw: started.append(op) or {
        'id': '0' * 16, 'kind': op})
    entry = {'domain': d['name'], 'views': {K.KEY: {'guard': {}, 'check_after': {'node': 'node2', 'kernel': OLD}}}}
    if case == 'job':
        job = ocfs2_state.start_job(CID, 'fast-clone', 'clone:ocfsdata', 'elsewhere:1', 300, domain=N.CLUSTER)
    else:
        env.c.fail[('node2', 'login')] = 'Connection refused'
    for _look_again in range(2):
        assert K.start_due(CID, env.mgr, entry) is None and started == []
        assert ocfs2_state.list_domains(CID)[0]['kernel_check_why'] == ''
    if case == 'job':
        ocfs2_state.finish_job(job, 'done', '')
    else:
        env.c.fail.pop(('node2', 'login'))
    assert K.start_due(CID, env.mgr, entry) is not None and started == ['kernel-qualify']


def test_the_check_after_setup_takes_only_the_node_and_kernel_the_plan_named(env, monkeypatch):
    d = _after()
    monkeypatch.setattr(K, 'still_admin', lambda user, cid: True)
    started = []
    monkeypatch.setattr(FL, 'start', lambda op, cid, mgr, params, digest, user='', **kw: started.append(
        (op, params, user)) or {'id': '0' * 16, 'kind': op})
    # another node or another kernel than the plan of the creation said: nothing starts
    for other in ({'node': 'node3', 'kernel': N.KERNELS[3]}, {'node': 'node2', 'kernel': NEW}):
        entry = {'domain': d['name'], 'views': {K.KEY: {'guard': {}, 'check_after': other}}}
        assert K.start_due(CID, env.mgr, entry) is None
    assert started == [] and ocfs2_state.list_domains(CID)[0]['kernel_check_why'] == ''
    # the node booted another kernel since: the status says so and starts nothing
    env.c.kstate['node2']['running'] = NEW
    look, _d = _look(env)
    items, _u, view, _c = K.items(look)
    assert view['check_after'] is None
    it = next(i for i in items if i['code'] == 'kernel_check_pending')
    assert f'node2 runs {NEW} now, not {OLD}' in it['message']
    # and a plan that reads the node on another kernel than the named one starts nothing either
    entry = {'domain': d['name'], 'views': {K.KEY: {'guard': {}, 'check_after': {'node': 'node2', 'kernel': OLD}}}}
    assert K.start_due(CID, env.mgr, entry) is None and started == []
    assert f'does not run {OLD} any more' in ocfs2_state.list_domains(CID)[0]['kernel_check_why']


def test_the_check_after_setup_starts_only_shortly_after_it(env, monkeypatch):
    # created three hours before the clock of the test
    d = _after(created=datetime.fromtimestamp(KQ.EPOCH - 3 * 3600, timezone.utc).isoformat())
    monkeypatch.setattr(K, 'still_admin', lambda user, cid: True)
    look, _d = _look(env)
    items, _u, view, _c = K.items(look)
    assert view['check_after'] is None
    it = next(i for i in items if i['code'] == 'kernel_check_pending')
    assert 'did not start within 2 hours of the setup' in it['message']
    started = []
    monkeypatch.setattr(FL, 'start', lambda *a, **kw: started.append(a) or {'id': '0' * 16})
    entry = {'domain': d['name'], 'views': {K.KEY: {'guard': {}, 'check_after': {'node': 'node2', 'kernel': OLD}}}}
    assert K.start_due(CID, env.mgr, entry) is None and started == []
    # an hour after the creation it would still start
    _after(created=datetime.fromtimestamp(KQ.EPOCH - 3600, timezone.utc).isoformat())
    assert K.start_due(CID, env.mgr, entry) is not None and len(started) == 1
    # a kernel rated tested meanwhile leaves nothing to say
    ocfs2_state.put_kernel_check(CID, OLD, node='node1', result='ok', checks=['modules'], soak_minutes=15)
    look, _d = _look(env)
    assert 'kernel_check_pending' not in {i['code'] for i in K.items(look)[0]}


def test_the_check_after_setup_starts_in_the_name_of_an_admin_only(env, monkeypatch):
    d = _after(by='gone')
    started = []
    monkeypatch.setattr(FL, 'start', lambda *a, **kw: started.append(a) or {'id': '0' * 16})
    entry = {'domain': d['name'], 'views': {K.KEY: {'guard': {}, 'check_after': {'node': 'node2', 'kernel': OLD}}}}
    assert K.start_due(CID, env.mgr, entry) is None and started == []
    assert 'gone, who chose it at setup, is no administrator' in ocfs2_state.list_domains(CID)[0]['kernel_check_why']


def test_an_account_counts_as_admin_while_it_is_one(seed):
    seed.user('root', role='admin')
    seed.user('demoted', role='user')
    seed.user('off', role='admin', enabled=False)
    assert K.still_admin('root', CID) is True
    assert [K.still_admin(u, CID) for u in ('demoted', 'off', 'nobody', '')] == [False] * 4


def test_the_status_loop_starts_at_most_one_kernel_job_per_cluster(env, monkeypatch):
    calls = []
    monkeypatch.setattr(K, 'start_due', lambda cid, mgr, e: calls.append((cid, e['domain'])) or None)
    view = {'guard': {'node2': {'action': 'pin', 'kernel': OLD, 'held': NEW, 'hold': False}}}
    with H._lock:
        H._cache[(CID, 'ppa')] = {'managed': True, 'domain': 'ppa', 'views': {K.KEY: view}}
        H._cache[(CID, 'ppb')] = {'managed': True, 'domain': 'ppb', 'views': {K.KEY: view}}
    try:
        env.mgr.is_connected = True
        H._kernels()
        assert calls == [(CID, 'ppa')]
        calls.clear()
        ocfs2_state.save_switch('ocfs2_enabled', False)
        H._kernels()
        assert calls == []
    finally:
        with H._lock:
            H._cache.pop((CID, 'ppa'), None)
            H._cache.pop((CID, 'ppb'), None)
