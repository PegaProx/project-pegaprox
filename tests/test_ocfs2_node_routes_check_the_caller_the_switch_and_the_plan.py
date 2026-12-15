"""The node routes of an OCFS2 domain (api/ocfs2.py, core/ocfs2_members.py) through the real app:

  POST   .../ocfs2/domain/nodes               {node, packages, digest, password}
  DELETE .../ocfs2/domain/nodes/<node>        {digest, password}
  POST   .../ocfs2/domain/nodes/<node>/dead   {digest, password, typed: [node]}

  * the Admin role, as the domain itself: a cluster administrator without it, or a
    portal_only account, reaches nothing; the routes are excluded from federation for that
  * a node name in the path is checked before anything else; with ocfs2_enabled off every one
    answers 403 switched_off; no digest is 400, a wrong password 401, a dead node without
    its name typed 400, all before a node is asked
  * GET /plan reads node and packages through the module; the plan and the POST meet the same
    digest, and the job starts (202)
  * docs/openapi.json describes the three routes, the node of the plan and the delnode 409

MK Dec 2026
"""
import json
import os
import time

import pytest

import _ocfs2_fake_members as M
from _ocfs2_flows import CID
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import federation_relay as FR, ocfs2_flows, ocfs2_state
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

BASE = f'/api/clusters/{CID}/ocfs2'
PASSWORD = 'C0rrect-horse-battery'
ROUTES = {
    'add': ('post', '/domain/nodes', {'node': 'node4', 'packages': False}),
    'remove': ('delete', '/domain/nodes/node4', {}),
    'dead': ('post', '/domain/nodes/node3/dead', {'typed': ['node3']}),
}
SPEC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs', 'openapi.json')


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(SSH, '_auth_action_windows', {})
    seed.tenant('acme', clusters=[CID])
    perms = ['cluster.admin', 'storage.view', 'storage.create', 'storage.delete', 'storage.config']
    users = {'admin': seed.user('root', role='admin'),
             'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=perms),
             'portal': seed.user('portaluser', role='user', tenant_id='acme', portal_only=True)}
    salt, digest = hash_password(PASSWORD)
    seed.db.save_user('root', {**seed.db.get_user('root'), 'password_salt': salt, 'password_hash': digest})
    e = M.env(monkeypatch)
    api.set_manager(CID, e.mgr)
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.e, w.api = e, api
    return w


def _send(client, name, **extra):
    method, path, body = ROUTES[name]
    return getattr(client, method)(BASE + path, json=dict(body, **extra))


def _quiet(w):
    assert not [c for c in w.e.c.calls if c[1] not in ('probe-health', 'probe-full')], w.e.c.calls
    assert w.e.pve.writes == []


def _wait(job_id, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        row = ocfs2_state.get_job(job_id)
        if row and row['state'] != 'running':
            return row
        time.sleep(0.05)
    raise AssertionError(f'job {job_id} still runs')


@pytest.mark.parametrize('name', sorted(ROUTES))
@pytest.mark.parametrize('who', ['cluster_admin', 'portal'])
def test_without_the_admin_role_nothing_is_reached(world, name, who):
    r = _send(world.as_[who], name, digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403, r.get_json()
    _quiet(world)


@pytest.mark.parametrize('name', sorted(ROUTES))
def test_the_switch_off_answers_403_switched_off(world, name):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = _send(world.as_['admin'], name, digest='a' * 64, password=PASSWORD)
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
    _quiet(world)


@pytest.mark.parametrize('path', ['/domain/nodes/a%20b', '/domain/nodes/-x/dead', '/domain/nodes/x;reboot'])
def test_a_node_in_the_path_is_checked_first(world, path):
    client = world.as_['admin']
    r = (client.post if path.endswith('/dead') else client.delete)(BASE + path, json={'digest': 'a' * 64})
    assert r.status_code == 400 and 'node' in r.get_json()['error'], r.get_json()
    # before the body is even read
    r = (client.post if path.endswith('/dead') else client.delete)(BASE + path)
    assert r.status_code == 400 and r.get_json()['error'] == 'node: a node name', r.get_json()
    r = client.post(BASE + '/domain/nodes', json={'node': 'node 4', 'digest': 'a' * 64, 'password': PASSWORD})
    assert r.status_code == 400
    r = client.post(BASE + '/domain/nodes', json={'node': 'node4', 'packages': 'yes', 'digest': 'a' * 64})
    assert r.status_code == 400 and 'packages' in r.get_json()['error']
    _quiet(world)


@pytest.mark.parametrize('name', sorted(ROUTES))
def test_no_digest_or_a_wrong_password_is_refused_before_a_node_is_asked(world, name):
    r = _send(world.as_['admin'], name, password=PASSWORD)
    assert r.status_code == 400 and r.get_json()['code'] == 'consent_required'
    r = _send(world.as_['admin'], name, digest='a' * 64, password='wrong')
    assert r.status_code == 401
    _quiet(world)


def test_a_dead_node_wants_its_name_typed(world):
    for typed in (None, [], ['node'], ['node3', 'node3'], 'node3'):
        body = {'digest': 'a' * 64, 'password': PASSWORD}
        if typed is not None:
            body['typed'] = typed
        r = world.as_['admin'].post(BASE + '/domain/nodes/node3/dead', json=body)
        assert r.status_code == 400 and 'typed' in r.get_json()['error'], (typed, r.get_json())
    _quiet(world)


def test_the_plan_reads_node_and_packages(world):
    client = world.as_['admin']
    r = client.get(BASE + '/plan?op=node-add&node=node4;x')
    assert r.status_code == 400 and r.get_json()['error'] == 'node: a node name'
    r = client.get(BASE + '/plan?op=node-add&node=node4&packages=2')
    assert r.status_code == 400 and r.get_json()['error'] == 'packages: 0 or 1'
    r = client.get(BASE + '/plan?op=node-dead')
    assert r.status_code == 400


def test_plan_and_post_meet_the_same_digest_and_the_job_runs(world):
    client = world.as_['admin']
    r = client.get(BASE + '/plan?op=node-add&node=node4&packages=0')
    plan = r.get_json()
    assert r.status_code == 200 and plan['ok'], plan
    r = _send(client, 'add', digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'done' and row['kind'] == 'node-add', row
    assert [n['node'] for n in M.domain()['nodes']][-1] == 'node4'
    # a plan made with packages=1 is another one
    r = client.get(BASE + '/plan?op=node-remove&node=node4')
    assert r.status_code == 200


def test_a_dead_node_starts_with_its_name_typed(world):
    M.down(world.e, 'node3')
    client = world.as_['admin']
    plan = client.get(BASE + '/plan?op=node-dead&node=node3').get_json()
    assert plan['ok'] and plan['confirm']['type_text'] == ['node3'], plan
    r = _send(client, 'dead', digest=plan['digest'], password=PASSWORD)
    assert r.status_code == 202, r.get_json()
    assert _wait(r.get_json()['job_id'])['state'] == 'done'


def test_the_routes_are_admin_and_never_cross_to_another_site(world):
    app = world.api.app
    for name, (method, path, _b) in ROUTES.items():
        rule = next(r for r in app.url_map.iter_rules() if r.rule == f'/api/clusters/<cluster_id>/ocfs2{path}'
                    .replace('node4', '<node>').replace('node3', '<node>'))
        auth = getattr(app.view_functions[rule.endpoint], '_pp_auth', {})
        assert auth.get('roles') == ['admin'], name
        assert FR.rule_verdict(app, method.upper(), rule) == 'admin', name


def test_the_description_names_the_routes_the_node_of_the_plan_and_the_delnode_answer():
    with open(SPEC, encoding='utf-8') as fh:
        paths = json.load(fh)['paths']
    base = '/api/clusters/{cluster_id}/ocfs2'
    add = paths[f'{base}/domain/nodes']['post']
    schema = add['requestBody']['content']['application/json']['schema']
    assert schema['required'] == ['node', 'digest', 'password'] and 'packages' in schema['properties']
    assert schema['properties']['node']['pattern'] == f'^{ocfs2_state.NODE_RE.pattern}$'
    dead = paths[f'{base}/domain/nodes/{{node}}/dead']['post']
    assert dead['requestBody']['content']['application/json']['schema']['required'] == ['digest', 'password', 'typed']
    for p, m in ((f'{base}/domain/nodes', 'post'), (f'{base}/domain/nodes/{{node}}', 'delete'),
                 (f'{base}/domain/nodes/{{node}}/dead', 'post')):
        assert {'202', '400', '401', '403', '409', '429', '503'} <= set(paths[p][m]['responses']), p
        assert paths[p][m]['x-pegaprox-roles'] == ['admin'], p
    q = {x['name']: x for x in paths[f'{base}/plan']['get']['parameters'] if x.get('in') == 'query'}
    assert {'node-add', 'node-remove', 'node-dead'} <= set(q['op']['schema']['enum']) and 'node' in q
    ops = list(ocfs2_flows.ops())
    assert ops[ops.index('node-add'):ops.index('node-add') + 3] == ['node-add', 'node-remove', 'node-dead']
    delnode = paths['/api/clusters/{cluster_id}/nodes/{node_name}/cluster-membership']['delete']['responses']
    assert 'OCFS2_DOMAIN_MEMBER' in delnode['409']['description'] and '503' in delnode
