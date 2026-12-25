"""The projects of an Incus cluster as the pools of PegaProx (core/incus_projects.py, phase 3b):
a grant on a project reaches the guests Incus has in it, by their vmids, so the web1 of
default and the web1 of tenant-a are two guests that a grant on one of the projects tells
apart; the guest list and every guest route of a tenant show its project only. A project
Incus refuses the certificate is a partial result, a project whose list keeps failing and
projects that were not read are no empty pool. The pool routes of api/users.py answer for the
projects, with vm.create as a grant of an Incus project only; a Proxmox VE cluster is as it
was.

Against the protocol fake (tests/_incus_fake.py), nothing else. MK Dec 2026 (#542)
"""
import time

import pytest

from _incus_env import lab_fake, manager_from_db, store, trusted_identity
from _incus_projects_env import CID, app_lab, connect, lab, listed, tenant, vmid  # noqa: F401
from pegaprox.core import incus_projects as pj
from pegaprox.utils import rbac


@pytest.fixture
def mgr(db, lab):
    m = connect(db, lab)
    yield m
    m.stop()


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


# -- the pools and their members --------------------------------------------------------------

def test_the_projects_are_the_pools_and_each_web1_is_a_member_of_its_own(mgr, lab):
    assert mgr.get_pools() == [{'poolid': p, 'comment': ''} for p in ('default', 'tenant-a', 'tenant-b')]
    a_web1, d_web1 = vmid(mgr, 'web1', 'tenant-a'), vmid(mgr, 'web1')
    assert a_web1 != d_web1
    got = mgr.get_pool_members('tenant-a')
    assert got['poolid'] == 'tenant-a' and 'refused' not in got
    assert [(m['vmid'], m['name'], m['type'], m['project']) for m in got['members']] == \
        [(a_web1, 'web1', 'lxc', 'tenant-a')]
    assert got['members'][0]['id'] == f'lxc/{a_web1}' and got['members'][0]['node'] == 'incus-2'
    default = {m['name']: m['vmid'] for m in mgr.get_pool_members('default')['members']}
    assert default == {'web1': d_web1, 'vm1': vmid(mgr, 'vm1'), 'alp1': vmid(mgr, 'alp1')}
    assert mgr.get_pool_members('tenant-b')['members'] == []
    # a project the certificate does not see is no pool, as PVE answers an unknown one
    assert mgr.get_pool_members('tenant-z') == {} and mgr.get_pool_members('../x') == {}


def test_the_pool_cache_maps_each_guest_to_its_project_without_asking_incus(mgr, lab, api):
    api.set_manager(CID, mgr)
    lab.clear_calls()
    got = rbac.get_pool_membership_cache(CID)
    assert got == {f"{vmid(mgr, 'web1', 'tenant-a')}:lxc": 'tenant-a', f"{vmid(mgr, 'web1')}:lxc": 'default',
                   f"{vmid(mgr, 'vm1')}:qemu": 'default', f"{vmid(mgr, 'alp1')}:lxc": 'default'}
    # read whole: kept for the full time, no retry of a suspect build
    assert time.time() - rbac._pool_membership_cache[CID]['timestamp'] < 5
    assert lab.calls == []


def test_an_empty_project_is_empty_as_read_and_not_retried(db):
    """A cluster with projects and no guests: what Incus listed, not the token of PVE that
    cannot list pool members, so it is kept for the full time and nobody is warned."""
    with lab_fake(incus3='Online') as fake:
        for project, name in (('default', 'web1'), ('tenant-a', 'web1'), ('default', 'vm1'), ('default', 'alp1')):
            fake.delete_instance(name, project)
        m = connect(db, fake)
        try:
            import pegaprox.globals as ppglobals
            ppglobals.cluster_managers[CID] = m
            assert rbac.get_pool_membership_cache(CID) == {}
            assert time.time() - rbac._pool_membership_cache[CID]['timestamp'] < 5
        finally:
            ppglobals.cluster_managers.pop(CID, None)
            m.stop()


def test_projects_not_read_are_no_pools_and_the_cache_retries_soon(mgr, api):
    from pegaprox.core.manager import UnreadList
    api.set_manager(CID, mgr)
    mgr._cache.pop('projects')
    got = mgr.get_pools()
    assert isinstance(got, UnreadList) and 'not read' in got.text
    with pytest.raises(pj.ProjectUnread):
        mgr.get_pool_members('default')
    rbac.invalidate_pool_cache(CID)
    assert rbac.get_pool_membership_cache(CID) == {}
    # dated to run out within the short time of a suspect build, not pinned for the full one
    age = time.time() - rbac._pool_membership_cache[CID]['timestamp']
    assert age >= rbac.POOL_CACHE_TTL - rbac.POOL_CACHE_EMPTY_TTL - 1, age
    mgr.is_connected = False
    assert getattr(mgr.get_pools(), 'offline', False) is True


def test_a_guest_list_not_read_raises_for_every_project(mgr, monkeypatch):
    from pegaprox.core.manager import UnreadList
    monkeypatch.setattr(mgr, '_guest_rows', lambda: UnreadList('the instance list was not read for 40 s'))
    with pytest.raises(pj.ProjectUnread, match='was not read for 40 s'):
        mgr.get_pool_members('tenant-a')


def test_a_project_refused_the_certificate_is_a_partial_result(db):
    """A restricted certificate lists its projects one by one: one Incus answers with 403
    has no guest PegaProx reaches. Its pool is empty and says so, the others are listed, and
    the cache of the pools is whole (no error, no retry)."""
    with lab_fake(incus3='Online') as fake:
        fake.add_instance('db2', project='tenant-b', location='incus-1')
        ident = trusted_identity(fake, restricted=True, projects=('tenant-a', 'tenant-b'))
        store(db, CID, fake, ident)
        m = manager_from_db(db, CID)
        fake.deny_project('tenant-b')
        assert m.connect(), m.connection_error
        try:
            assert m.refresh_cache(force=True)
            assert [p['poolid'] for p in m.get_pools()] == ['tenant-a', 'tenant-b']
            assert [x['name'] for x in m.get_pool_members('tenant-a')['members']] == ['web1']
            got = m.get_pool_members('tenant-b')
            assert got['members'] == [] and got['refused'] is True
            import pegaprox.globals as ppglobals
            ppglobals.cluster_managers[CID] = m
            try:
                assert rbac.get_pool_membership_cache(CID) == {f"{vmid(m, 'web1', 'tenant-a')}:lxc": 'tenant-a'}
                assert time.time() - rbac._pool_membership_cache[CID]['timestamp'] < 5
            finally:
                ppglobals.cluster_managers.pop(CID, None)
        finally:
            m.stop()


def test_a_project_whose_list_keeps_failing_is_no_empty_pool(db):
    """Its guests are no live state once stale: the pool raises and the cache built over it
    is kept briefly. The other project is read on."""
    clock = Clock()
    with lab_fake(incus3='Online') as fake:
        fake.clock = clock
        fake.add_instance('db2', project='tenant-b', location='incus-1')
        store(db, CID, fake, trusted_identity(fake, restricted=True, projects=('tenant-a', 'tenant-b')))
        m = manager_from_db(db, CID)
        m._mono = clock
        assert m.connect(), m.connection_error
        import pegaprox.globals as ppglobals
        try:
            assert m.refresh_cache(force=True)
            db2 = vmid(m, 'db2', 'tenant-b')
            fake.fail('/1.0/instances', status=500, project='tenant-b', times=None)
            clock.t += 16
            assert m.refresh_cache(force=True)
            # a failure or two keep what was known, as the guest list does
            assert [x['vmid'] for x in m.get_pool_members('tenant-b')['members']] == [db2]
            for _ in range(3):
                clock.t += 16
                assert m.refresh_cache(force=True)
            assert m.stale_projects() == ['tenant-b']
            with pytest.raises(pj.ProjectUnread, match='tenant-b'):
                m.get_pool_members('tenant-b')
            assert [x['name'] for x in m.get_pool_members('tenant-a')['members']] == ['web1']
            ppglobals.cluster_managers[CID] = m
            rbac.invalidate_pool_cache(CID)
            assert rbac.get_pool_membership_cache(CID) == {f"{vmid(m, 'web1', 'tenant-a')}:lxc": 'tenant-a'}
            age = time.time() - rbac._pool_membership_cache[CID]['timestamp']
            assert age >= rbac.POOL_CACHE_TTL - rbac.POOL_CACHE_EMPTY_TTL - 1, age
        finally:
            ppglobals.cluster_managers.pop(CID, None)
            m.stop()


def test_a_guest_that_changes_its_project_takes_the_grant_of_its_new_one(mgr, lab, api):
    api.set_manager(CID, mgr)
    web1 = vmid(mgr, 'web1')
    assert rbac.get_vm_pool_cached(CID, web1, 'lxc') == 'default'
    lab.move_instance('web1', 'tenant-b')
    assert mgr.refresh_cache(force=True)
    # the uuid stayed, so did the vmid; the pool is the new project at once, not in minutes
    assert vmid(mgr, 'web1', 'tenant-b') == web1
    assert rbac.get_vm_pool_cached(CID, web1, 'lxc') == 'tenant-b'


def test_a_rebuild_between_the_guest_list_and_its_rows_is_not_kept(mgr, lab, api, monkeypatch):
    """The pass reads the instance list, then the other steps, then makes the guest rows the
    pool cache is built from. A request that rebuilds the cache in between reads the rows of
    before: dropped with the list, that build was kept for POOL_CACHE_TTL, and the guest a
    tenant just made in its project was not theirs for five minutes."""
    api.set_manager(CID, mgr)
    rbac.get_pool_membership_cache(CID)
    lab.add_instance('web2', project='tenant-a', location='incus-2')
    real = mgr._refresh_instances
    built = []

    def instances(client):
        real(client)
        # a dashboard poll or an access check lands before _compose
        built.append(dict(rbac.get_pool_membership_cache(CID)))
    monkeypatch.setattr(mgr, '_refresh_instances', instances)
    assert mgr.refresh_cache(force=True)
    web2 = vmid(mgr, 'web2', 'tenant-a')
    assert f'{web2}:lxc' not in built[0]
    assert rbac.get_vm_pool_cached(CID, web2, 'lxc') == 'tenant-a'


def test_a_pass_that_changes_nothing_keeps_the_pool_cache(mgr, lab, api):
    api.set_manager(CID, mgr)
    rbac.get_pool_membership_cache(CID)
    entry = rbac._pool_membership_cache[CID]
    assert mgr.refresh_cache(force=True)
    assert rbac._pool_membership_cache.get(CID) is entry


def test_a_changed_guest_list_leaves_the_pool_cache_of_another_cluster_be(mgr, api):
    """The pool cache of an Incus cluster is dropped whenever its guests change, which may be
    every few seconds: a rebuild of a Proxmox VE cluster that reads its pools meanwhile still
    publishes, it is not thrown away and read again."""
    pve = api.make_fake_manager('pve0b2pc', get_pools=[{'poolid': 'gold'}])
    api.set_manager('pve0b2pc', pve)
    api.set_manager(CID, mgr)

    def members(pool_id):
        mgr._pools_follow({}, mgr._cache['guests'])
        mgr._pools_composed()
        return {'members': [{'vmid': 100, 'type': 'qemu'}]}
    pve.get_pool_members.side_effect = members
    assert rbac.get_pool_membership_cache('pve0b2pc') == {'100:qemu': 'gold'}
    assert rbac._pool_membership_cache['pve0b2pc']['data'] == {'100:qemu': 'gold'}


def test_a_rebuild_over_a_changed_guest_list_publishes_nothing(mgr, api, monkeypatch):
    api.set_manager(CID, mgr)
    real = mgr.get_pool_members

    def members(pool_id):
        if pool_id == 'tenant-b':
            # the guest list changed while this rebuild read the projects before it
            rbac.drop_pool_cache(CID)
        return real(pool_id)
    monkeypatch.setattr(mgr, 'get_pool_members', members)
    got = rbac.get_pool_membership_cache(CID)
    assert got[f"{vmid(mgr, 'web1', 'tenant-a')}:lxc"] == 'tenant-a'
    assert CID not in rbac._pool_membership_cache


# -- what a tenant sees -------------------------------------------------------------------------

def test_a_tenant_with_a_grant_on_tenant_a_sees_its_web1_and_no_other(app_lab, seed):
    api, m, lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view', 'vm.start', 'vm.stop']})
    a_web1, d_web1 = vmid(m, 'web1', 'tenant-a'), vmid(m, 'web1')
    for path in ('vms', 'resources'):
        r = tina.get(f'/api/clusters/{CID}/{path}')
        assert r.status_code == 200, (path, r.get_json())
        body = r.get_json()
        rows = [x for x in (body['vms'] if isinstance(body, dict) else body)
                if isinstance(x, dict) and x.get('vmid') is not None]
        assert {x['vmid'] for x in rows} == {a_web1}, (path, rows)
    assert tina.get(f'/api/clusters/{CID}/vms/incus-2/lxc/{a_web1}/config').status_code == 200
    r = tina.get(f'/api/clusters/{CID}/vms/incus-1/lxc/{d_web1}/config')
    assert r.status_code == 403, r.get_json()
    lab.clear_calls()
    r = tina.post(f'/api/clusters/{CID}/vms/incus-1/lxc/{d_web1}/stop', json={})
    assert r.status_code == 403 and [c for c in lab.calls if c.method != 'GET'] == []
    r = tina.post(f'/api/clusters/{CID}/vms/incus-2/lxc/{a_web1}/stop', json={})
    assert r.status_code == 200, r.get_json()
    (put,) = [c for c in lab.calls if c.method == 'PUT']
    assert put.path == '/1.0/instances/web1/state' and put.query.get('project') == 'tenant-a'


def test_a_guest_that_changes_its_project_is_not_acted_on_under_its_old_grant(app_lab, seed, monkeypatch):
    """The instance pass moves web1's vmid to tenant-b at once; the rows and the pool cache
    follow at the end of the pass. A stop of a tenant of tenant-a in between was checked
    against tenant-a and went to tenant-b: until both say the same project, a 409 and nothing
    sent. After the pass the grant on tenant-a no longer reaches it."""
    api, m, lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view', 'vm.start', 'vm.stop']})
    a_web1 = vmid(m, 'web1', 'tenant-a')
    assert rbac.get_vm_pool_cached(CID, a_web1, 'lxc') == 'tenant-a'
    lab.move_instance('web1', 'tenant-b', project='tenant-a')
    real = m._refresh_metrics
    seen = []

    def metrics(client):
        # after the instance list, before the rows are made of it
        lab.clear_calls()
        r = tina.post(f'/api/clusters/{CID}/vms/incus-2/lxc/{a_web1}/stop', json={})
        seen.append((r.status_code, [(c.method, c.query.get('project')) for c in lab.calls if c.method != 'GET']))
        return real(client)
    monkeypatch.setattr(m, '_refresh_metrics', metrics)
    assert m.refresh_cache(force=True)
    assert m.resolve_guest(a_web1)[0]['project'] == 'tenant-b'
    assert seen == [(409, [])], seen
    lab.clear_calls()
    r = tina.post(f'/api/clusters/{CID}/vms/incus-2/lxc/{a_web1}/stop', json={})
    assert r.status_code == 403 and [c for c in lab.calls if c.method != 'GET'] == [], r.get_json()


def test_the_pool_routes_answer_for_the_projects(app_lab, seed):
    from test_ha_api import _admin
    api, m, _lab = app_lab
    admin = _admin(api, seed)
    r = admin.get(f'/api/clusters/{CID}/pools')
    assert r.status_code == 200, r.get_json()
    pools = {p['poolid']: p for p in r.get_json()}
    assert set(pools) == {'default', 'tenant-a', 'tenant-b'}
    assert pools['tenant-a']['vms'] == 1 and [x['name'] for x in pools['tenant-a']['members']] == ['web1']
    assert pools['default']['vms'] == 3 and pools['tenant-b']['member_count'] == 0
    assert admin.get(f'/api/clusters/{CID}/pools?members=0').get_json() == [
        {'poolid': p, 'comment': ''} for p in ('default', 'tenant-a', 'tenant-b')]
    r = admin.get(f'/api/clusters/{CID}/pools/tenant-a')
    assert r.status_code == 200 and r.get_json()['members'][0]['vmid'] == vmid(m, 'web1', 'tenant-a')
    assert admin.get(f'/api/clusters/{CID}/pools/tenant-z').status_code == 404
    # a tenant sees its own project, and no other one's guests
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view']})
    assert [p['poolid'] for p in tina.get(f'/api/clusters/{CID}/pools').get_json()] == ['tenant-a']
    assert tina.get(f'/api/clusters/{CID}/pools/default').status_code == 403
    # creating, changing and removing a project stays refused (phase 4)
    for method, path in (('post', 'pools'), ('put', 'pools/tenant-a'), ('delete', 'pools/tenant-a')):
        r = getattr(admin, method)(f'/api/clusters/{CID}/{path}', json={'poolid': 'new'})
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', (method, path, r.get_json())


def test_the_pool_routes_say_an_unread_project_list(app_lab, seed):
    from test_ha_api import _admin
    api, m, _lab = app_lab
    admin = _admin(api, seed)
    m._cache.pop('projects')
    for path in ('pools', 'pools?members=0'):
        r = admin.get(f'/api/clusters/{CID}/{path}')
        assert r.status_code in (502, 503) and 'projects' in str(r.get_json()), (path, r.get_json())
    assert admin.get(f'/api/clusters/{CID}/pools/default').status_code == 503
    assert admin.post(f'/api/clusters/{CID}/pools/refresh-cache', json={}).status_code in (502, 503)
    r = admin.post(f'/api/clusters/{CID}/pools/default/permissions',
                   json={'subject_type': 'user', 'subject_id': 'root', 'permissions': ['pool.view']})
    assert r.status_code in (502, 503), r.get_json()


def test_a_project_whose_guests_cannot_be_told_is_said_in_the_list(app_lab, seed, monkeypatch):
    from test_ha_api import _admin
    api, m, _lab = app_lab
    real = m.get_pool_members

    def members(pool_id):
        if pool_id == 'tenant-b':
            raise pj.ProjectUnread('the guests of project tenant-b were not read for a while')
        return real(pool_id)
    monkeypatch.setattr(m, 'get_pool_members', members)
    pools = {p['poolid']: p for p in _admin(api, seed).get(f'/api/clusters/{CID}/pools').get_json()}
    assert pools['tenant-b']['members_unread'] is True and 'members_unread' not in pools['tenant-a']
    r = _admin(api, seed, name='root2').get(f'/api/clusters/{CID}/pools/tenant-b')
    assert r.status_code == 503 and r.get_json()['code'] == 'INCUS_UNREAD'


def test_a_grant_on_a_project_may_carry_vm_create_and_names_a_project_there_is(app_lab, seed):
    from test_ha_api import _admin
    api, _m, _lab = app_lab
    admin = _admin(api, seed)
    seed.user('tina', role='user')
    r = admin.get(f'/api/clusters/{CID}/pools/tenant-a/permissions')
    assert r.status_code == 200 and 'vm.create' in r.get_json()['available_permissions']
    assert 'vm.create' in admin.get(f'/api/clusters/{CID}/pool-permissions').get_json()['available_permissions']
    r = admin.post(f'/api/clusters/{CID}/pools/tenant-a/permissions',
                   json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['pool.view', 'vm.create']})
    assert r.status_code == 200, r.get_json()
    assert seed.db.get_user_pool_permissions(CID, 'tina', [])['tenant-a'] == ['pool.view', 'vm.create']
    r = admin.post(f'/api/clusters/{CID}/pools/tenant-z/permissions',
                   json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['pool.view']})
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NO_PROJECT'
    r = admin.delete(f'/api/clusters/{CID}/pools/tenant-a/permissions/user/tina')
    assert r.status_code == 200 and r.get_json()['deleted']


def test_the_routes_of_the_projects_walk_as_the_gate_walks_them(app_lab, seed, monkeypatch):
    """Listed, each of them answers the empty body of the gate's walk without a 500 and sends
    no write to Incus."""
    import test_incus_route_gate as gate
    from _incus_projects_env import B2_ENDPOINTS
    from test_ha_api import _admin
    api, _m, lab = app_lab
    monkeypatch.setitem(gate._VALUES, 'cluster_id', CID)
    routes = [r for r in gate._routes(api.app) if r[2] in B2_ENDPOINTS]
    assert {r[2] for r in routes} == B2_ENDPOINTS
    lab.clear_calls()
    refused, through, failures = gate._walk(_admin(api, seed), sorted(routes, key=lambda r: r[1] != 'GET'))
    assert not failures and not refused and len(through) == len(routes), (failures, refused)
    assert [(c.method, c.path) for c in lab.calls if c.method != 'GET'] == []


# -- a Proxmox VE cluster is as it was ------------------------------------------------------

PVE = 'pve0b2pj'


def _pve(api, **returns):
    m = api.make_fake_manager(PVE, **returns)
    api.set_manager(PVE, m)
    return m


def test_the_pool_routes_of_proxmox_ve_are_as_they_were(api, seed):
    from test_ha_api import _admin
    from pegaprox.api.users import POOL_PERMISSIONS
    m = _pve(api, get_pools=[{'poolid': 'gold'}, {'poolid': 'silver'}],
             get_pool_members={'poolid': 'gold', 'members': [{'vmid': 100, 'type': 'qemu'}]})
    admin = _admin(api, seed)
    seed.user('tina', role='user')
    r = admin.get(f'/api/clusters/{PVE}/pools')
    assert r.status_code == 200 and [p['poolid'] for p in r.get_json()] == ['gold', 'silver']
    assert 'members_unread' not in r.get_json()[0] and 'refused' not in r.get_json()[0]
    # a member read that fails is 0 members, as before
    m.get_pool_members.side_effect = RuntimeError('pool gone')
    r = admin.get(f'/api/clusters/{PVE}/pools')
    assert r.status_code == 200 and r.get_json()[0]['members'] == [] and 'members_unread' not in r.get_json()[0]
    m.get_pool_members.side_effect = None
    m.get_pool_members.return_value = {}
    assert admin.get(f'/api/clusters/{PVE}/pools/gold').status_code == 404
    assert admin.get(f'/api/clusters/{PVE}/pools/gold/permissions').get_json()['available_permissions'] == \
        POOL_PERMISSIONS
    assert admin.get(f'/api/clusters/{PVE}/pool-permissions').get_json()['available_permissions'] == POOL_PERMISSIONS
    r = admin.post(f'/api/clusters/{PVE}/pools/gold/permissions',
                   json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['vm.create']})
    assert r.status_code == 400 and 'vm.create' in r.get_json()['error']
    # a pool PVE does not list may be granted, as before (no project check)
    r = admin.post(f'/api/clusters/{PVE}/pools/bronze/permissions',
                   json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['pool.view']})
    assert r.status_code == 200, r.get_json()
    r = admin.post(f'/api/clusters/{PVE}/pools/refresh-cache', json={})
    assert r.status_code == 200 and r.get_json()['success'] is True


def test_the_pool_cache_of_proxmox_ve_still_retries_an_empty_build():
    """The stamp of a build over pools without members: suspect for PVE (the token lacks
    Pool.Audit), as before; only an Incus build is empty as read."""
    now = time.time()
    pve = type('M', (), {'cluster_type': 'proxmox'})()
    t = rbac._stamp_pool_cache(PVE, [{'poolid': 'gold'}], {}, False, pve)
    assert now - t >= rbac.POOL_CACHE_TTL - rbac.POOL_CACHE_EMPTY_TTL - 1
    assert rbac._stamp_pool_cache(PVE, [{'poolid': 'gold'}], {}, False) <= t + 1
    assert time.time() - rbac._stamp_pool_cache(PVE, [{'poolid': 'gold'}], {'100:qemu': 'gold'}, False, pve) < 5
    assert time.time() - rbac._stamp_pool_cache(PVE, [], {}, False, pve) < 5
