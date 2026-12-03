"""The routes that prepare a domain or add a datastore read dead_time and plan_nodes the same
from the plan's query and from the body (api/ocfs2.py).

dead_time is standard or fast and goes into the plan only when it is fast, plan_nodes a
whole number from 1 to 32 that goes in only when given: a plan without them is the plan it
was before. A domain cannot be planned for fewer nodes than it starts with. With dead_time
fast the domain route lets one more typed text follow the LUN characters, the
acknowledgement the plan may ask; the job compares the whole list with the plan.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from pegaprox.api import ocfs2 as R
from pegaprox.core import ocfs2_state
from test_ocfs2_dead_time_changes_only_while_the_domain_runs_on_no_node import BASE, PASSWORD, world  # noqa: F401

NODES = ['node1', 'node2', 'node3']
DOMAIN = {'nodes': NODES, 'wwid': N.FREE, 'storeid': 'ocfsnew', 'hb': [{'wwid': w} for w in N.HB[:2]],
          'digest': 'a' * 64, 'password': PASSWORD}
TYPED = [w[-8:] for w in [N.FREE] + N.HB[:2]]


def test_the_store_params_take_the_plan_only_when_given():
    base, why = R._store_params(N.FREE, 'ocfsnew', 0, 'internal')
    assert why is None and 'plan_nodes' not in base
    got, why = R._store_params(N.FREE, 'ocfsnew', 0, 'internal', plan_nodes=16)
    assert why is None and got == dict(base, plan_nodes=16)
    for bad in (0, 33, '8', True, 2.0):
        assert R._store_params(N.FREE, 'ocfsnew', 0, 'internal', plan_nodes=bad)[1].startswith('plan_nodes')


def test_the_domain_params_take_fast_alone_and_no_plan_below_the_nodes():
    store, _ = R._store_params(N.FREE, 'ocfsnew', 0, 'internal')
    args = (NODES, [], [], '', False, True, True)
    plain, why = R._create_params(*args, store=store)
    assert why is None and 'dead_time' not in plain
    assert R._create_params(*args, store=store, dead_time='standard')[0] == plain
    assert R._create_params(*args, store=store, dead_time='fast')[0] == dict(plain, dead_time='fast')
    assert R._create_params(*args, store=store, dead_time='quick')[1].startswith('dead_time')
    low, _ = R._store_params(N.FREE, 'ocfsnew', 0, 'internal', plan_nodes=2)
    assert R._create_params(*args, store=low)[1].startswith('plan_nodes')


@pytest.mark.parametrize('typed,ack,ok', [
    (TYPED, False, True), (TYPED, True, True), (TYPED + ['dead time 40 s'], True, True),
    (TYPED + ['dead time 40 s'], False, False), (TYPED + ['a', 'b'], True, False),
    (TYPED[:-1] + ['dead time 40 s'], True, False), (TYPED + [7], True, False),
])
def test_one_acknowledgement_may_follow_the_lun_characters_of_a_fast_domain(typed, ack, ok):
    assert R._typed({'typed': typed}, [N.FREE] + N.HB[:2], ack=ack) is ok


def test_the_plan_query_and_the_body_give_the_same_plan(world, monkeypatch):
    seen = []

    def make_plan(op, cid, mgr, params, reaches=None, job_id=None):
        # what the route made of the request is all this test wants
        seen.append(params)
        raise R.ocfs2_flows.PlanError('stop here', 409)
    monkeypatch.setattr(R.ocfs2_flows, 'make_plan', make_plan)
    admin = world.as_['admin']
    q = (f'{BASE}/plan?op=domain-create&nodes=node1,node2,node3&wwid={N.FREE}&storeid=ocfsnew'
         f'&hb={N.HB[0]},{N.HB[1]}&plan_nodes=12&dead_time=fast')
    assert admin.get(q).status_code == 409
    assert seen[-1]['plan_nodes'] == 12 and seen[-1]['dead_time'] == 'fast'
    query_params = seen[-1]
    r = admin.post(f'{BASE}/domain', json=dict(DOMAIN, plan_nodes=12, dead_time='fast',
                                               typed=TYPED + ['dead time 40 s']))
    # the job reads the plan under the claim and ends with what stopped it
    assert r.status_code == 202, r.get_json()
    end = time.time() + 30
    while ocfs2_state.get_job(r.get_json()['job_id'])['state'] == 'running' and time.time() < end:
        time.sleep(0.05)
    assert ocfs2_state.get_job(r.get_json()['job_id'])['error'] == 'stop here'
    assert seen[-1] == query_params
    q = f'{BASE}/plan?op=datastore-create&wwid={N.FREE}&storeid=ocfsnew&plan_nodes=20'
    admin.get(q)
    assert seen[-1]['plan_nodes'] == 20


@pytest.mark.parametrize('extra,word', [
    ({'plan_nodes': 2}, 'plan_nodes'), ({'plan_nodes': 33}, 'plan_nodes'), ({'plan_nodes': '12'}, 'plan_nodes'),
    ({'dead_time': 'quick'}, 'dead_time'), ({'typed': TYPED + ['dead time 40 s']}, 'typed'),
])
def test_the_domain_route_refuses_what_it_cannot_take(world, extra, word):
    body = dict(DOMAIN, typed=TYPED)
    body.update(extra)
    r = world.as_['admin'].post(f'{BASE}/domain', json=body)
    assert r.status_code == 400 and r.get_json()['error'].startswith(word), r.get_json()
    assert world.c.calls == []


@pytest.mark.parametrize('path,body', [
    ('/datastores', {'wwid': N.FREE, 'storeid': 'ocfsnew', 'typed': [N.FREE[-8:]]}),
    ('/datastores/import', {'wwid': N.DATA, 'storeid': 'ocfsdata'}),
])
def test_the_datastore_routes_take_a_plan_of_one_to_thirty_two_nodes(world, path, body):
    for bad in (0, 33, 'x'):
        r = world.as_['admin'].post(BASE + path, json=dict(body, plan_nodes=bad, digest='a' * 64, password=PASSWORD))
        assert r.status_code == 400 and r.get_json()['error'].startswith('plan_nodes'), r.get_json()
    r = world.as_['admin'].get(f'{BASE}/plan?op=datastore-create&wwid={N.FREE}&storeid=ocfsnew&plan_nodes=x')
    assert r.status_code == 400 and r.get_json()['error'].startswith('plan_nodes')
