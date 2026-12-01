"""Ops another module brings (ocfs2_flows._OP_MODULES): its OPS join the core ones, its PLANS
and RUNNERS make and run them, its PARAMS read the plan's query, its BLOCKERS refuse every
plan on a domain whose nodes show them, its NO_PASSWORD drop the password.

  * a module that lacks a name, plans an op it does not list, or brings one that is there
    already (a core op, or another module's) breaks the registry instead of answering twice
  * GET /plan takes a module op and answers 400 with the module's own words for a bad value
  * the job starts only with the typed text the plan asks for, read again under the claim

MK Dec 2026
"""
import sys
import time
import types

import pytest

import _ocfs2_flows as FF
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state

OP = 'datastore-poke'


def _plan_poke(p, reaches):
    got = FL._plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    probes = FL._probe(p.ctx['mgr'], nodes, online, full=False)
    FL._domain_sound(p, d, probes, storages, cnodes)
    p.facts['poked'] = p.params['storeid']
    if p.params.get('typed'):
        p.type_text = [p.params['storeid']]
    p.step('poke', f"Poke {p.params['storeid']}")


def _run_poke(run, plan):
    run.log('poke', 'ok', f"poked {plan.facts['poked']}")
    run.finish('done')


def _params(args):
    sid = args.get('storeid')
    if not isinstance(sid, str) or not ocfs2_state.STOREID_RE.fullmatch(sid):
        raise FL.ParamError('storeid: the datastore to poke')
    out = {'storeid': sid}
    if args.get('typed') == '1':
        out['typed'] = True
    return out


def _module(name='pp_fake_ops', ops=(OP,), **over):
    mod = types.ModuleType(name)
    mod.OPS = ops
    mod.PLANS = {op: _plan_poke for op in ops}
    mod.RUNNERS = {op: _run_poke for op in ops}
    mod.PARAMS = {op: _params for op in ops}
    mod.BLOCKERS = frozenset(('poke_blocker',))
    mod.NO_PASSWORD = tuple(ops)
    for k, v in over.items():
        if v is None:
            delattr(mod, k)
        else:
            setattr(mod, k, v)
    return mod


def _items_module(code='poke_blocker', severity='critical'):
    mod = types.ModuleType('pp_fake_items')
    mod.TITLES = {code: 'something pokes the domain'}
    mod.INFO_TITLES = {}
    mod.items = lambda look: ([E.item(code, severity, 'Poked.', node='node1')], [], {}, {})
    mod.public = lambda view: {}
    return mod


@pytest.fixture
def poke(monkeypatch):
    mod = _module()
    monkeypatch.setitem(sys.modules, mod.__name__, mod)
    monkeypatch.setattr(FL, '_OP_MODULES', (mod.__name__,))
    return mod


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return e


def test_a_module_op_joins_the_core_ops_and_plans_and_runs(env, poke):
    assert FL.ops() == FL.OPS_CORE + (OP,)
    assert FL.no_password_ops() == FL.NO_PASSWORD_OPS + (OP,)
    assert FL.params_of(OP) is _params and FL.params_of('datastore-mount') is None
    p = plan(env, OP, {'storeid': 'ocfsdata'})
    pub = p.public()
    assert pub['ok'] and pub['facts']['poked'] == 'ocfsdata' and pub['confirm']['password'] is False
    row = run_job(env, OP, {'storeid': 'ocfsdata'})
    assert row['state'] == 'done' and [s['step'] for s in row['steps']] == ['poke']


def test_without_the_module_the_op_is_none(env):
    assert OP not in FL.ops()
    with pytest.raises(FL.PlanError):
        plan(env, OP, {'storeid': 'ocfsdata'})


def test_a_module_blocker_refuses_a_plan_on_a_domain_that_shows_it(env, poke, monkeypatch):
    items = _items_module()
    monkeypatch.setitem(sys.modules, items.__name__, items)
    monkeypatch.setattr(E, '_ITEM_MODULES', (items.__name__,))
    p = plan(env, 'datastore-create', {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'})
    assert [(r['code'], r['node']) for r in p.public()['refusals']] == [('poke_blocker', 'node1')]
    assert 'poke_blocker' in FL.domain_blockers()
    # a plan that expects what it finishes lets it through
    q = FL.Plan(OP, CID, {'storeid': 'ocfsdata'})
    d = ocfs2_state.list_domains(CID)[0]
    FL._domain_sound(q, d, N.domain(full=False), WITH_DATASTORE, N.CLUSTER_NODES, allow=('poke_blocker',))
    assert 'poke_blocker' not in {r['code'] for r in q.refusals}


def test_the_same_code_without_the_module_that_names_it_is_no_blocker(env, monkeypatch):
    items = _items_module()
    monkeypatch.setitem(sys.modules, items.__name__, items)
    monkeypatch.setattr(E, '_ITEM_MODULES', (items.__name__,))
    p = plan(env, 'datastore-create', {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'})
    assert p.ok, p.public()['refusals']


@pytest.mark.parametrize('broken,said', [
    ({'PARAMS': None}, 'lacks PARAMS'),
    ({'RUNNERS': {}}, 'without its plan or its job'),
    ({'PLANS': {OP: _plan_poke, 'other-op': _plan_poke}}, 'does not bring'),
    ({'OPS': ('datastore-mount',), 'PLANS': {'datastore-mount': _plan_poke},
      'RUNNERS': {'datastore-mount': _run_poke}, 'PARAMS': {}, 'NO_PASSWORD': ()}, 'there already'),
])
def test_a_module_that_would_answer_wrongly_breaks_the_registry(monkeypatch, broken, said):
    mod = _module(**broken)
    monkeypatch.setitem(sys.modules, mod.__name__, mod)
    monkeypatch.setattr(FL, '_OP_MODULES', (mod.__name__,))
    with pytest.raises(RuntimeError, match=said):
        FL.ops()


def test_two_modules_never_answer_for_one_op(monkeypatch):
    a, b = _module('pp_fake_a'), _module('pp_fake_b')
    for m in (a, b):
        monkeypatch.setitem(sys.modules, m.__name__, m)
    monkeypatch.setattr(FL, '_OP_MODULES', ('pp_fake_a', 'pp_fake_b'))
    with pytest.raises(RuntimeError, match='there already'):
        FL.runners()


def test_the_job_starts_only_with_what_the_plan_asks_to_type(env, poke, monkeypatch):
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    params = {'storeid': 'ocfsdata', 'typed': True}
    digest = plan(env, OP, params).digest()
    for typed in (None, [], ['ocfsdat'], ['other']):
        with pytest.raises(J.Refused) as e:
            FL.start(OP, CID, env.mgr, params, digest, user='root', typed=typed)
        assert e.value.status == 400 and e.value.code == 'typed', typed
    view = FL.start(OP, CID, env.mgr, params, digest, user='root', typed=['ocfsdata'])
    assert view['state'] == 'done'
    # an op that asks nothing to be typed takes no typed text
    view = FL.start(OP, CID, env.mgr, {'storeid': 'ocfsdata'}, plan(env, OP, {'storeid': 'ocfsdata'}).digest(),
                    user='root')
    assert view['state'] == 'done'


# --- the plan route ---------------------------------------------------------------------------

@pytest.fixture
def client(api, seed, env, poke, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    seed.tenant('acme', clusters=[CID])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {}, 'timestamp': time.time(), 'refreshing': False}
    api.set_manager(CID, env.mgr)
    return api.as_user(seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']))


def test_the_plan_route_reads_a_module_op_through_its_params(client):
    base = f'/api/clusters/{CID}/ocfs2/plan'
    r = client.get(f'{base}?op={OP}&storeid=ocfsdata')
    assert r.status_code == 200 and r.get_json()['facts']['poked'] == 'ocfsdata', r.get_json()
    r = client.get(f'{base}?op={OP}&storeid=..%2Fetc')
    assert r.status_code == 400 and r.get_json()['error'] == 'storeid: the datastore to poke'
    r = client.get(f'{base}?op=datastore-nope')
    assert r.status_code == 400 and OP in r.get_json()['error']


def test_a_fake_answers_a_step_of_its_own_and_never_one_the_shared_fake_answers(monkeypatch):
    monkeypatch.setattr(FF, 'ANSWERS', {})
    with pytest.raises(ValueError, match='has its answer already'):
        FF.register_answer('verify', lambda shell, doc: None)
    with pytest.raises(ValueError, match='no step'):
        FF.register_answer('nosuchstep', lambda shell, doc: None)
    monkeypatch.setattr(FF.FakeShell, '_verify', None)
    FF.register_answer('verify', lambda shell, doc: shell._frame('verify', ['failed answered here'], 'failed'))
    with pytest.raises(ValueError, match='has its answer already'):
        FF.register_answer('verify', lambda shell, doc: None)
    c = Cluster(domain=True)
    from pegaprox.core import ocfs2_steps as T
    res = T.run(c.opener(None, 'node1'), T.verify(N.CLUSTER))
    assert res['ok'] is False and res['error'] == 'answered here'
