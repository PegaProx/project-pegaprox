"""The central gate of an Incus cluster (core/incus_routes.py, app.refuse_odd_route_arguments):
every route of /api/clusters/<cluster_id> that is not in INCUS_ENDPOINTS answers 400
NOT_ON_INCUS before it runs, the listed ones run and never end in a 500.

Walked over the url_map of the real app with a real IncusManager on the protocol fake. The
walk is checked first against a regression planted on purpose: a PVE route let through the
gate has to show up as a failure, or the walk proves nothing.

MK Dec 2026 (#542)
"""
import re

import pytest

import pegaprox.globals as ppglobals
from _incus_env import stop_incus_managers, store, trusted_identity, manager_from_db
from _incus_fake import IncusFake
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from test_ha_api import _admin

CID = 'inc0gate'
_ARG = re.compile(r'<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>')
# the arguments a route takes, as a request of the UI would fill them
_VALUES = {'cluster_id': CID, 'node': 'incus1', 'node_name': 'incus1', 'vm_type': 'qemu', 'target': 'incus1'}


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    yield f
    f.stop()


@pytest.fixture
def gate(api, seed, db, fake):
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    # one pass of the loop: the reads answer from what it read
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    admin = _admin(api, seed)
    yield api, admin, mgr
    stop_incus_managers(ppglobals.cluster_managers)


def _url(rule):
    def fill(m):
        conv, name = m.group(1), m.group(2)
        if name in _VALUES:
            return _VALUES[name]
        return '100' if conv == 'int' else ('1.5' if conv == 'float' else 'x1')
    return _ARG.sub(fill, rule)


def _routes(app):
    """(rule, method, endpoint, websocket) of every route the gate covers."""
    out = []
    for rule in app.url_map.iter_rules():
        if not incus_routes.gated(rule.rule):
            continue
        for method in sorted((rule.methods or set()) - {'HEAD', 'OPTIONS'}):
            out.append((rule.rule, method, rule.endpoint, bool(getattr(rule, 'websocket', False))))
    return out


# a WebSocket route (flask-sock) is matched only by an upgrade; a plain GET finds no route
_UPGRADE = {'Upgrade': 'websocket', 'Connection': 'Upgrade', 'Sec-WebSocket-Version': '13',
            'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='}


def _hit(client, rule, method, websocket=False):
    """The status a route answers with, or what it raised (TESTING lets an exception out)."""
    kw = {} if method == 'GET' else {'json': {}}
    if websocket:
        kw['headers'] = dict(_UPGRADE)
    try:
        r = getattr(client, method.lower())(_url(rule), **kw)
    except Exception as e:
        return f'raised {type(e).__name__}', None
    return r.status_code, r.get_json(silent=True)


def _walk(client, routes):
    """(refused as NOT_ON_INCUS, let through, failures) over `routes`."""
    refused, through, failures = [], [], []
    for rule, method, endpoint, websocket in routes:
        status, body = _hit(client, rule, method, websocket)
        if not isinstance(status, int) or status >= 500:
            failures.append((method, rule, endpoint, status))
        elif status == 400 and isinstance(body, dict) and body.get('code') == 'NOT_ON_INCUS':
            refused.append((method, rule, endpoint))
        else:
            through.append((method, rule, endpoint, status))
    return refused, through, failures


# a PVE route that reads what only a PVE manager has: on an Incus manager it raises
PLANTED = 'clusters.get_predictive_analysis'


def test_the_walk_sees_a_route_let_through_by_mistake(gate, monkeypatch):
    api, admin, _mgr = gate
    routes = [r for r in _routes(api.app) if r[2] == PLANTED]
    assert routes, f'{PLANTED} is no route any more - plant another one'
    refused, through, failures = _walk(admin, routes)
    assert refused and not through and not failures

    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {PLANTED})
    refused, through, failures = _walk(admin, routes)
    assert not refused and failures, (through, failures)


def test_every_route_is_refused_unless_it_is_listed_and_none_ends_in_a_500(gate, fake):
    api, admin, mgr = gate
    routes = _routes(api.app)
    endpoints = {r[2] for r in routes}
    # the walk has to see what it is meant to see
    assert len(routes) > 500 and {'clusters.delete_cluster', 'vms.vm_action_api'} <= endpoints
    assert not incus_routes.INCUS_ENDPOINTS - endpoints, 'listed but no route of a cluster'

    fake.clear_calls()
    others = [r for r in routes if r[2] not in incus_routes.INCUS_ENDPOINTS]
    refused, through, failures = _walk(admin, others)
    assert not failures and not through, (failures[:5], through[:5])
    assert len(refused) == len(others)
    # refused before the route ran: nothing reached the cluster
    assert fake.calls == []

    # the listed ones run; the reads first, while the cluster is connected (a pause
    # disconnects it, and a read answers 503 offline then), delete last
    listed = sorted((r for r in routes if r[2] in incus_routes.INCUS_ENDPOINTS),
                    key=lambda r: (r[2] == 'clusters.delete_cluster', r[1] != 'GET'))
    refused, through, failures = _walk(admin, listed)
    assert not failures and not refused, (failures, refused)
    assert ppglobals.cluster_managers.get(CID) is None


def test_the_gate_tells_nobody_who_is_not_signed_in_which_cluster_is_incus(gate):
    """A caller who is not signed in gets the 401 of any other cluster id, known or not; the
    400 NOT_ON_INCUS only once signed in."""
    api, admin, _mgr = gate
    api.set_manager('pve0gate', api.make_fake_manager('pve0gate'))
    anon = api.anon()
    seen = set()
    for cid in (CID, 'pve0gate', 'nosuch'):
        r = anon.get(f'/api/clusters/{cid}/ceph/mirror/overview')
        assert r.status_code == 401, (cid, r.status_code, r.data)
        seen.add(r.get_data(as_text=True))
    assert len(seen) == 1, seen
    # a write the same way
    assert anon.post(f'/api/clusters/{CID}/nodes/incus1/guests/stopall', json={}).status_code == 401
    r = admin.get(f'/api/clusters/{CID}/ceph/mirror/overview')
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'


def test_the_gate_tells_a_caller_the_cluster_is_not_for_nothing_about_it(gate, seed):
    """MK Dec 2026 - signed in, but the cluster is not one of theirs: the 403 of the cluster
    check, the answer any other id gives them, not that this one is an Incus cluster. One it
    is for still gets NOT_ON_INCUS."""
    api, _admin_client, _mgr = gate
    api.set_manager('pve0gate', api.make_fake_manager('pve0gate'))
    seed.tenant('t-other', clusters=['pve1other'])
    seed.tenant('t-incus', clusters=[CID])
    outside = api.as_user(seed.user('outsider', role='user', tenant_id='t-other'))
    seen = set()
    for cid in (CID, 'pve0gate', 'nosuch'):
        for method, path in (('get', 'ceph/mirror/overview'), ('post', 'nodes/incus1/guests/stopall')):
            r = getattr(outside, method)(f'/api/clusters/{cid}/{path}', **({} if method == 'get' else {'json': {}}))
            assert r.status_code == 403, (cid, path, r.status_code, r.data)
            seen.add((path, r.get_data(as_text=True)))
    assert len(seen) == 2, seen
    inside = api.as_user(seed.user('insider', role='user', tenant_id='t-incus'))
    r = inside.get(f'/api/clusters/{CID}/ceph/mirror/overview')
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', r.data


def test_a_node_name_stays_checked_as_strictly_as_on_proxmox(gate):
    """Unlike an XCP-ng pool, whose hosts are named freely, an Incus member is a host name:
    an odd one is refused on a listed route too."""
    _api, admin, mgr = gate
    r = admin.put(f'/api/clusters/{CID}/sort-order', json={'sort_order': 1, 'node': 'a/../b'})
    assert r.status_code == 400 and r.get_json()['error'] == 'Invalid node name', r.data
    r = admin.put(f'/api/clusters/{CID}/sort-order', json={'sort_order': 1})
    assert r.status_code == 200, r.data


def test_other_clusters_are_not_gated_and_their_registry_is_not_asked(gate, monkeypatch):
    """Only an id an Incus manager was built for is looked up: a standby answers its
    console routes before anything asks the registry (tests/test_ha_v2_surface.py)."""
    api, admin, _mgr = gate
    api.set_manager('pve0gate', api.make_fake_manager('pve0gate'))

    class _Lookups(dict):
        def __init__(self, *a):
            super().__init__(*a)
            self.asked = []

        def get(self, key, default=None):
            self.asked.append(key)
            return super().get(key, default)
    reg = _Lookups(ppglobals.cluster_managers)
    monkeypatch.setattr(ppglobals, 'cluster_managers', reg)
    r = admin.put('/api/clusters/pve0gate/sort-order', json={'sort_order': 2})
    assert r.status_code == 200, r.data
    assert admin.put('/api/clusters/nosuch/sort-order', json={'sort_order': 2}).status_code == 404
    assert reg.asked == []
    # counterproof: the Incus cluster is looked up, and refused
    r = admin.get(f'/api/clusters/{CID}/ceph/mirror/overview')
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
    assert reg.asked == [CID]
    assert not incus_routes.may_be_incus('pve0gate') and not incus_routes.may_be_incus(None)


def test_the_power_and_task_routes_are_let_through_and_act(gate, fake):
    """Phase 1 lists the power route and the task routes: a stop goes to Incus through the
    gate and its task is listed, while the PVE routes next to them that act on guests stay
    refused before they run (the node's bulk actions, a guest's migration)."""
    _api, admin, mgr = gate
    vmid = mgr.get_vm_resources()[0]['vmid']
    fake.clear_calls()
    for path, body in (('/nodes/incus1/guests/stopall', {'vmids': [vmid]}),
                       (f'/vms/incus1/lxc/{vmid}/migrate', {'target': 'incus2'}),
                       (f'/vms/incus1/lxc/{vmid}/snapshots', {'snapname': 's1'})):
        r = admin.post(f'/api/clusters/{CID}{path}', json=body)
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', path
    assert fake.calls == []

    r = admin.post(f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}/stop', json={})
    assert r.status_code == 200, r.data
    upid = r.get_json()['data']
    assert [c.path for c in fake.calls if c.method == 'PUT'] == ['/1.0/instances/web1/state']
    assert upid in {t['upid'] for t in admin.get(f'/api/clusters/{CID}/tasks').get_json()}
    for path in ('/nodes/incus1/tasks', f'/nodes/incus1/tasks/{upid}/log', f'/nodes/incus1/tasks/{upid}/status'):
        assert admin.get(f'/api/clusters/{CID}{path}').status_code == 200, path
    assert {'vms.vm_action_api', 'clusters.get_cluster_tasks', 'clusters.cancel_task', 'nodes.get_node_tasks_api',
            'nodes.get_node_task_log_api', 'nodes.get_node_task_status_api'} <= incus_routes.INCUS_ENDPOINTS
