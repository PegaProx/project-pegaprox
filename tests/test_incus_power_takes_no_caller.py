"""A power action of an Incus guest takes no caller of core/incus_policy.

IncusGuestsMixin.vm_action changes no config, device or profile, so the policy has nothing
to ask of a start or a stop; the right is checked before it is called. These tests pin who
calls it from pegaprox/api: the power route, which asks the right of the action on the
guest before anything goes out, a scheduled action, which asks it of its creator at run
time, and the blueprint deploy, which runs on Proxmox VE clusters only. A new caller there
has to be looked at and added here.

MK Dec 2026
"""
import ast
import pathlib

import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core.config import save_config

CID = 'inc0pwr'
API = pathlib.Path(__file__).resolve().parent.parent / 'pegaprox' / 'api'
# (module, function): why the right is checked before vm_action there
KNOWN = {
    ('vms.py', 'vm_action_api'): 'user_can_access_vm with the right of the action',
    ('schedules.py', '_run_incus_action'): 'the creator is checked at run time by the caller',
    ('blueprints.py', 'run_deploy'): 'Proxmox VE clusters only (_pve_cluster)',
}


def _callers():
    found = set()
    for path in sorted(API.glob('*.py')):
        tree = ast.parse(path.read_text(encoding='utf-8'))

        def walk(node, fn):
            for ch in ast.iter_child_nodes(node):
                inner = ch.name if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
                if isinstance(ch, ast.Call) and isinstance(ch.func, ast.Attribute) and ch.func.attr == 'vm_action':
                    found.add((path.name, fn))
                walk(ch, inner)
        walk(tree, None)
    return found


def test_the_routes_that_reach_vm_action_are_the_known_ones():
    assert _callers() == set(KNOWN)


def test_the_power_route_asks_the_right_before_it_calls_vm_action():
    src = (API / 'vms.py').read_text(encoding='utf-8')
    body = src[src.index('def vm_action_api('):]
    body = body[:body.index('\n@bp.route')]
    assert body.index('user_can_access_vm(user, cluster_id, vmid, required_perm, vm_type)') \
        < body.index('manager.vm_action(')


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1', location='incus1')
    yield f
    f.stop()


@pytest.fixture
def cluster(api, seed, db, fake):
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    yield api, mgr
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_power_route_refuses_without_the_right_and_sends_nothing(cluster, seed, fake):
    api, mgr = cluster
    web = next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == 'web1')
    base = f'/api/clusters/{CID}/vms/incus1/lxc/{web}'
    op = api.as_user(seed.user('op', role='user', denied=['vm.stop']))
    viewer = api.as_user(seed.user('looker', role='viewer'))
    fake.clear_calls()
    for action in ('stop', 'shutdown', 'suspend'):
        r = op.post(f'{base}/{action}', json={})
        assert r.status_code == 403 and 'vm.stop' in r.get_json()['error'], (action, r.data)
    for action in ('start', 'stop', 'reboot', 'reset', 'resume'):
        assert viewer.post(f'{base}/{action}', json={}).status_code == 403, action
    assert [c for c in fake.calls if c.method != 'GET'] == []
    # the right it holds goes through, with no caller asked for
    r = op.post(f'{base}/reboot', json={})
    assert r.status_code == 200 and r.get_json()['data'], r.data
    assert fake.instance('web1')['_actions'][-1]['action'] == 'restart'
