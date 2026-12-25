"""The maintenance of an Incus member takes no caller of core/incus_policy.

enter_maintenance_mode and exit_maintenance_mode (core/incus_maintenance.py) change no
config, device or profile of a guest: Incus moves the guests of the member as its own
cluster.evacuate rule says, and the policy has nothing to ask. As on Proxmox VE the right is
checked before they are called: node.maintenance and require_unconfined in the routes, the
node.update (and node.reboot) of the rolling update when it starts. These tests pin who
calls them from pegaprox/api, that no call hands a caller on, and that the routes ask before
anything goes out. A new caller there has to be looked at and added here.

MK Dec 2026 (#542)
"""
import ast
import pathlib

import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from pegaprox.models.tasks import MaintenanceTask
from test_ha_api import _admin

CID = 'inc0maint'
API = pathlib.Path(__file__).resolve().parent.parent / 'pegaprox' / 'api'
NAMES = ('enter_maintenance_mode', 'exit_maintenance_mode')
# (module, innermost function): why the right is checked before
KNOWN = {
    ('vms.py', 'set_maintenance_mode', 'enter_maintenance_mode'): 'node.maintenance, require_unconfined (PVE)',
    ('vms.py', '_incus_maintenance', 'enter_maintenance_mode'): 'set_maintenance_mode asked, then the member',
    ('vms.py', '_maintenance_exit', 'exit_maintenance_mode'): 'the PUT and DELETE routes asked node.maintenance',
    ('settings.py', 'run_node', 'enter_maintenance_mode'): 'the rolling update, node.update when it started',
    ('settings.py', 'run_node', 'exit_maintenance_mode'): 'the rolling update',
    ('settings.py', 'run_rolling_update', 'exit_maintenance_mode'): 'the rolling update, after a failed node',
    ('helpers.py', 'rolling_wind_down', 'exit_maintenance_mode'): 'the end of a rolling update or its cancel',
}
ENDPOINTS = {'vms.set_maintenance_mode', 'vms.exit_maintenance_mode_api', 'vms.get_maintenance_status'}


def _calls():
    """{(module, innermost function, method): [the source that calls it]}: a call
    mgr.<method>(...), or the method taken by name (incus_method(mgr, '<method>')), whose
    function is then the source that calls it."""
    found = {}
    for path in sorted(API.glob('*.py')):
        src = path.read_text(encoding='utf-8')
        tree = ast.parse(src)

        def walk(node, fn, fn_node):
            for ch in ast.iter_child_nodes(node):
                is_fn = isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef))
                inner, inner_node = (ch.name, ch) if is_fn else (fn, fn_node)
                if isinstance(ch, ast.Call) and isinstance(ch.func, ast.Attribute) and ch.func.attr in NAMES:
                    found.setdefault((path.name, fn, ch.func.attr), []).append(ast.get_source_segment(src, ch))
                if isinstance(ch, ast.Call) and getattr(ch.func, 'id', None) in ('incus_method', 'getattr'):
                    for arg in ch.args[1:2]:
                        if isinstance(arg, ast.Constant) and arg.value in NAMES:
                            found.setdefault((path.name, fn, arg.value), []).append(
                                ast.get_source_segment(src, fn_node))
                walk(ch, inner, inner_node)
        walk(tree, None, None)
    return found


def test_the_callers_of_the_maintenance_are_the_known_ones():
    assert set(_calls()) == set(KNOWN)


def test_no_call_hands_a_caller_on():
    for where, segments in _calls().items():
        for seg in segments:
            assert 'caller' not in seg, (where, seg)
    # nor what the calls spread in
    from pegaprox.api import helpers, vms
    import inspect
    for fn in (helpers.rolling_exit_kwargs, vms._maintenance_extras):
        assert 'caller' not in inspect.getsource(fn), fn.__name__


def test_the_routes_ask_before_they_reach_the_maintenance():
    src = (API / 'vms.py').read_text(encoding='utf-8')
    tree = ast.parse(src)
    fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}

    def perms(fn):
        for d in fns[fn].decorator_list:
            if isinstance(d, ast.Call) and getattr(d.func, 'id', '') == 'require_auth':
                return [ast.literal_eval(k.value) for k in d.keywords if k.arg == 'perms']
        return None
    assert perms('set_maintenance_mode') == [['node.maintenance']]
    assert perms('exit_maintenance_mode_api') == [['node.maintenance']]
    for route, reach in (('set_maintenance_mode', '_incus_maintenance('),
                         ('exit_maintenance_mode_api', '_maintenance_exit(')):
        body = ast.get_source_segment(src, fns[route])
        assert body.index('require_unconfined(cluster_id)') < body.index(reach), route
    body = ast.get_source_segment(src, fns['_incus_maintenance'])
    assert body.index('incus_member_refusal(') < body.index('enter(node_name')
    assert body.index('INCUS_EVACUATION_MODES') < body.index('enter(node_name')


# -- and at run time, with the signatures core/incus_maintenance.py gives the two ---------------

@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_member('incus2')
    f.add_instance('web1', location='incus2')
    yield f
    f.stop()


@pytest.fixture
def cluster(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    calls = []

    def enter_maintenance_mode(node_name, skip_evacuation=False, allow_local_disks=False, *, who='system',
                               mode=None):
        calls.append(('enter', node_name, who, mode))
        t = MaintenanceTask(node_name)
        t.status = 'evacuating'
        mgr.nodes_in_maintenance[node_name] = t
        return t

    def exit_maintenance_mode(node_name, who='system', *, restore_mode=None, wait=False):
        calls.append(('exit', node_name, who, restore_mode, wait))
        return mgr.nodes_in_maintenance.pop(node_name, None) is not None
    monkeypatch.setattr(mgr, 'enter_maintenance_mode', enter_maintenance_mode, raising=False)
    monkeypatch.setattr(mgr, 'exit_maintenance_mode', exit_maintenance_mode, raising=False)
    yield api, mgr, calls
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_maintenance_routes_refuse_before_they_call_and_call_without_a_caller(cluster, seed, fake):
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    api, mgr, calls = cluster
    url = f'/api/clusters/{CID}/nodes/incus2/maintenance'
    web = next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == 'web1')
    viewer = api.as_user(seed.user('looker', role='viewer'))
    # an operator of one guest holds node.maintenance by a custom role, and is confined
    op = api.as_user(seed.user('op', role='viewer', permissions=['node.maintenance']))
    seed.vm_acl(CID, web, ['op'])
    invalidate_vm_acls_cache()
    fake.clear_calls()
    for client in (api.anon(), viewer, op):
        assert client.put(url, json={'enable': True}).status_code in (401, 403)
        assert client.delete(url).status_code in (401, 403)
    assert calls == [] and [c for c in fake.calls if c.method != 'GET'] == []

    admin = _admin(api, seed)
    r = admin.put(url, json={'enable': True, 'mode': 'stop'})
    assert r.status_code == 200, r.data
    assert admin.delete(url).status_code == 200
    # the signatures above take no caller: a call with one would have been a TypeError, a 500
    assert calls == [('enter', 'incus2', 'root', 'stop'), ('exit', 'incus2', 'root', None, False)]
