"""The projects of an Incus cluster made, changed, renamed and deleted by an admin (phase 4b, D15,
api/incus_projects_api.py and core/incus_projects.py):

  * an admin's who is not limited to a tenant or to clusters; anyone else is refused before
    anything of Incus is read, a Proxmox VE cluster gets ONLY_ON_INCUS
  * a create sends the preset of D15 and nothing else, and a confined create can use it
  * a change goes as the whole project with If-Match of the ETag the editor showed (the PATCH
    of Incus 7.0.2 would drop every feature the body leaves out)
  * a rename or a delete only of an empty project, never while a grant names it, a delete
    never with ?force (the fake shows what force would take); while one of these holds a
    project, no grant is stored on it
  * an answer that was lost is read back, never sent again; one that cannot be read back
    either is a 504, writes the *_unknown audit row and keeps the claim until a read shows
    the outcome
  * every confirmed write writes its audit row with the request user, a refusal none

Against the protocol fake (tests/_incus_fake.py). MK Dec 2026 (#542)
"""
import pytest

from _incus_project_admin_env import (BASE, CID, _no_claims_left, admin, app_lab, audit, audit_like,  # noqa: F401
                                      etag_of as _etag, fail_after, grants_unread, held, lab, listed, tenant,
                                      writes)
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_projects as pj
from pegaprox.core import incus_routes, incus_storage
from pegaprox.core.incus_client import api_path


# -- the editor's read --------------------------------------------------------------------------

def test_the_editor_reads_a_project_with_its_etag_and_what_names_it(app_lab, seed, db):
    api, mgr, fake = app_lab
    fake.projects['tenant-a']['config'].update({'limits.instances': '3', 'restricted': 'false',
                                                'restricted.containers.nesting': 'block', 'user.note': 'do not show'})
    seed.pool(CID, 'tenant-a', 'tina', ['pool.view'])
    seed.pool(CID, 'tenant-a', 'ops', ['pool.view'], subject_type='group')
    r = admin(api, seed).get(f'{BASE}/tenant-a')
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['etag'] == fake.project_etag('tenant-a') and r.headers['ETag'] == f'"{body["etag"]}"'
    assert body['name'] == 'tenant-a' and body['grants'] == 2
    assert body['features'] == {'features.images': False, 'features.profiles': False,
                                'features.storage.volumes': False, 'features.storage.buckets': True,
                                'features.networks': False, 'features.networks.zones': False}
    assert body['limits'] == {'limits.instances': '3'}
    assert body['restricted'] == {'restricted': 'false', 'restricted.containers.nesting': 'block'}
    # web1 is in it: not empty
    assert body['used_by'] == 1 and body['empty'] is False
    assert body['config']['user.note'] == '***' and 'do not show' not in r.get_data(as_text=True)
    c = admin(api, seed, 'root2').get(f'{BASE}/tenant-c').get_json()
    assert c['empty'] is True and c['grants'] == 0 and c['description'] == 'made by PegaProx'


def test_grants_that_cannot_be_read_are_none_not_zero(app_lab, seed, monkeypatch):
    api, mgr, fake = app_lab
    grants_unread(monkeypatch)
    body = admin(api, seed).get(f'{BASE}/tenant-c').get_json()
    assert body['grants'] is None


def test_a_project_there_is_not_or_not_read_says_so(app_lab, seed):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    r = client.get(f'{BASE}/tenant-z')
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NO_PROJECT'
    fake.fail('/1.0/projects/tenant-a', status=500, message='database is locked', times=None, method='GET')
    r = client.get(f'{BASE}/tenant-a')
    assert r.status_code == 502 and 'database is locked' in r.get_json()['error']
    mgr.is_connected = False
    assert client.get(f'{BASE}/tenant-c').status_code == 503


# -- who may ------------------------------------------------------------------------------------

_WRITES = (('post', BASE, {'name': 'tenant-x'}), ('put', f'{BASE}/tenant-c', {'etag': 'x', 'description': 'd'}),
           ('post', f'{BASE}/tenant-c/rename', {'new_name': 'tenant-x'}), ('delete', f'{BASE}/tenant-c', None),
           ('put', f'{BASE}/tenant-c/limits', {'etag': 'x', 'limits': {'limits.instances': '1'}}),
           ('get', f'{BASE}/tenant-c', None))


def _call(client, method, url, body):
    return getattr(client, method)(url, json=body) if body is not None else getattr(client, method)(url)


def test_who_may_manage_projects_is_asked_before_anything_of_incus(app_lab, seed):
    api, mgr, fake = app_lab
    seed.tenant('t_ta', [CID])
    clients = {
        'anon': (api.anon(), 401),
        'user': (api.as_user(seed.user('ursula', role='user', permissions=['cluster.view', 'vm.create'])), 403),
        # a tenant admin (role user, admin by its tenant) is no admin here
        'tenant admin': (api.as_user(seed.user('tadmin', role='user', tenant_id='t_ta',
                                               tenant_permissions={'t_ta': {'role': 'admin'}})), 403),
        'confined': (tenant(api, seed, 'tina', {'tenant-c': ['pool.admin', 'vm.create']}), 403),
    }
    fake.clear_calls()
    for who, (client, status) in clients.items():
        for method, url, body in _WRITES:
            r = _call(client, method, url, body)
            assert r.status_code == status, (who, method, url, r.status_code, r.get_json())
    assert fake.calls == []


def test_an_account_limited_to_a_tenant_or_to_clusters_is_refused(app_lab, seed, monkeypatch):
    """refuse_confined (helpers.caller_unconfined): the role check lets no such admin through
    today, the routes ask it all the same."""
    from pegaprox.api import helpers
    api, mgr, fake = app_lab
    client = admin(api, seed)
    monkeypatch.setattr(helpers, 'caller_unconfined', lambda: False)
    fake.clear_calls()
    for method, url, body in _WRITES:
        r = _call(client, method, url, body)
        assert r.status_code == 403 and 'not limited to a tenant' in r.get_json()['error'], (method, url)
    assert fake.calls == []


def test_the_manager_wants_an_admins_caller_of_this_cluster(app_lab):
    _api, mgr, fake = app_lab
    fake.clear_calls()
    user = pol.Caller(pol.USER, 'ursula', CID)
    other = pol.Caller(pol.ADMIN, 'root', 'elsewhere')
    for caller, code in ((None, pol.NO_CALLER), (user, pol.ADMIN_ONLY), (other, pol.NO_CALLER)):
        for got in (mgr.create_project('tenant-x', caller=caller), mgr.get_project('tenant-c', caller=caller),
                    mgr.update_project('tenant-c', etag='x', description='d', caller=caller),
                    mgr.rename_project('tenant-c', 'tenant-x', caller=caller),
                    mgr.delete_project('tenant-c', caller=caller),
                    mgr.set_project_limits('tenant-c', {'limits.cpu': '1'}, etag='x', caller=caller)):
            assert got['http_status'] == 403 and got['code'] == code, (caller, got)
    assert fake.calls == []


def test_a_restricted_certificate_writes_no_project(db, lab):
    from _incus_project_admin_env import connect
    m = connect(db, lab, restricted=True, projects=('tenant-a',))
    try:
        lab.clear_calls()
        root = pol.Caller(pol.ADMIN, 'root', CID)
        for got in (m.create_project('tenant-x', caller=root), m.delete_project('tenant-a', caller=root),
                    m.rename_project('tenant-a', 'tenant-x', caller=root),
                    m.update_project('tenant-a', etag='x', description='d', caller=root),
                    m.set_project_limits('tenant-a', {'limits.cpu': '1'}, etag='x', caller=root),
                    m.get_project('default', caller=root)):
            assert got['http_status'] == 403 and got['code'] == pj.RESTRICTED, got
        assert lab.calls == []
        assert m.get_project('tenant-a', caller=root)['success'] is True
    finally:
        m.stop()


def test_the_routes_are_refused_until_the_gate_lists_them(api, seed, db, lab, monkeypatch):
    from _incus_project_admin_env import PROJECT_ENDPOINTS, connect
    m = connect(db, lab)
    api.set_manager(CID, m)
    try:
        client = admin(api, seed)
        monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - PROJECT_ENDPOINTS)
        lab.clear_calls()
        for method, url, body in _WRITES:
            r = _call(client, method, url, body)
            assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', (method, url)
        assert lab.calls == []
        monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | PROJECT_ENDPOINTS)
        assert client.get(f'{BASE}/tenant-c').status_code == 200
    finally:
        m.stop()


def test_a_proxmox_cluster_is_no_incus_cluster(api, seed):
    pve = api.make_fake_manager(cluster_id='cluster_1')
    api.set_manager('cluster_1', pve)
    client = admin(api, seed)
    for method, url, body in _WRITES:
        r = _call(client, method, url.replace(CID, 'cluster_1'), body)
        assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS', (method, url)
    for name in ('create_project', 'update_project', 'rename_project', 'delete_project', 'set_project_limits',
                 'get_project'):
        assert not getattr(pve, name).called


def test_the_routes_walk_as_the_gate_walks_them(app_lab, seed, monkeypatch):
    """Listed, each answers the empty body of the gate's walk without a 500 and sends no
    write to Incus."""
    import test_incus_route_gate as gate
    from _incus_project_admin_env import PROJECT_ENDPOINTS
    from test_ha_api import _admin
    api, _m, fake = app_lab
    monkeypatch.setitem(gate._VALUES, 'cluster_id', CID)
    routes = [r for r in gate._routes(api.app) if r[2] in PROJECT_ENDPOINTS]
    assert {r[2] for r in routes} == PROJECT_ENDPOINTS
    fake.clear_calls()
    refused, through, failures = gate._walk(_admin(api, seed), sorted(routes, key=lambda r: r[1] != 'GET'))
    assert not failures and not refused and len(through) == len(routes), (failures, refused)
    assert writes(fake) == []
    assert {e: s for _m, _r, e, s in through} == {
        'incus_projects.get_project': 404, 'incus_projects.create_project': 400,
        'incus_projects.update_project': 428, 'incus_projects.rename_project': 400,
        'incus_projects.delete_project': 404, 'incus_projects.set_project_limits': 428}


# -- create --------------------------------------------------------------------------------------

@pytest.mark.parametrize('description', [False, 0, [], {}])
def test_a_description_that_is_no_text_makes_no_project(app_lab, seed, description):
    api, mgr, fake = app_lab
    fake.clear_calls()
    r = admin(api, seed).post(BASE, json={'name': 'tenant-d', 'description': description})
    assert r.status_code == 400 and r.get_json().get('field') == 'description', r.get_json()
    assert writes(fake) == [] and 'tenant-d' not in fake.projects


def test_a_create_sends_the_preset_of_d15_and_nothing_else(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    r = client.post(BASE, json={'name': 'tenant-d', 'description': 'for Dora'})
    assert r.status_code == 201, r.get_json()
    body = r.get_json()
    [post] = writes(fake)
    assert post.method == 'POST' and post.path == '/1.0/projects'
    assert post.json == {'name': 'tenant-d', 'description': 'for Dora', 'config': pj.CREATE_PRESET}
    assert fake.projects['tenant-d']['config'] == pj.CREATE_PRESET
    assert body['action'] == 'created' and body['project'] == 'tenant-d' and body['empty'] is True
    assert body['etag'] == fake.project_etag('tenant-d') and body['grants'] == 0
    assert body['features']['features.profiles'] is False and body['features']['features.storage.volumes'] is True
    # read again before the answer: the pools route lists it at once
    assert 'tenant-d' in mgr._cache['projects']
    assert audit(db, 'incus.project.created') == [
        ('root', f'Project tenant-d created (images, profiles and networks of default, volumes and buckets of its '
                 f'own) [{mgr.config.name}]')]
    # a tenant granted on it makes guests there with the images and the default profile of default
    seed.user('tina', role='user', permissions=['vm.create'])
    grant = client.post(f'/api/clusters/{CID}/pools/tenant-d/permissions',
                        json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['pool.view', 'vm.create']})
    assert grant.status_code == 200, grant.get_json()
    from pegaprox.utils.auth import build_authz_user
    caller = pol.caller_of(build_authz_user('tina', {}), CID)
    assert caller.confined and caller.projects == frozenset({'tenant-d'})
    offer = mgr.create_projects(caller)
    assert offer == {'projects': [{'name': 'tenant-d', 'images': 'default', 'pull': False}], 'default': 'tenant-d'}


@pytest.mark.parametrize('name, why', [
    ('tenant_d', 'Project names may not contain underscores'),
    ('tenant-', 'Names must start and end with an alphanumeric character'),
    ('-x', 'A project name is'), ('a/b', 'A project name is'), ('', 'A project name is'), (None, 'A project name is'),
])
def test_a_name_incus_would_refuse_is_refused_before_anything_is_sent(app_lab, seed, name, why):
    api, mgr, fake = app_lab
    fake.clear_calls()
    r = admin(api, seed).post(BASE, json={'name': name})
    assert r.status_code == 400 and r.get_json()['field'] == 'name' and why in r.get_json()['error'], r.get_json()
    assert fake.calls == []


def test_a_create_onto_a_name_there_or_granted_is_refused(app_lab, seed, db, monkeypatch):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    r = client.post(BASE, json={'name': 'tenant-a'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_EXISTS'
    # a grant left on a name (a project deleted outside PegaProx): a new project would take it
    seed.pool(CID, 'tenant-old', 'tina', ['pool.admin'])
    r = client.post(BASE, json={'name': 'tenant-old'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_GRANTED' and r.get_json()['grants'] == 1
    # Incus made one meanwhile: its own 409
    fake.fail('/1.0/projects', method='POST', exact=True, status=409,
              message='Failed creating project "tenant-e": Failed adding database record: This "Project" entry '
                      'already exists')
    r = client.post(BASE, json={'name': 'tenant-e'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_EXISTS'
    assert [c.json['name'] for c in writes(fake)] == ['tenant-e']
    assert audit_like(db, 'incus.project.') == []


def test_grants_that_cannot_be_read_refuse_the_create(app_lab, seed, monkeypatch):
    api, mgr, fake = app_lab
    grants_unread(monkeypatch)
    fake.clear_calls()
    r = admin(api, seed).post(BASE, json={'name': 'tenant-d'})
    assert r.status_code == 503 and r.get_json()['code'] == 'INCUS_UNREAD'
    assert writes(fake) == []


def test_a_lost_create_is_read_back_never_sent_again(app_lab, seed, db):
    api, mgr, fake = app_lab
    fake.fail('/1.0/projects', kind='lost', method='POST', exact=True)
    r = admin(api, seed).post(BASE, json={'name': 'tenant-d', 'description': 'x'})
    assert r.status_code == 201 and r.get_json()['read_back'] is True, r.get_json()
    assert len(writes(fake, '/1.0/projects')) == 1
    assert [u for u, _d in audit(db, 'incus.project.created')] == ['root']
    assert not held('tenant-d')


def test_a_lost_create_that_was_not_made_says_so(app_lab, seed, db):
    api, mgr, fake = app_lab
    fake.fail('/1.0/projects', kind='reset', method='POST', exact=True)
    r = admin(api, seed).post(BASE, json={'name': 'tenant-d'})
    assert r.status_code in (502, 503) and 'nothing was changed' in r.get_json()['error'], r.get_json()
    assert 'tenant-d' not in fake.projects and len(writes(fake, '/1.0/projects')) == 1
    assert audit_like(db, 'incus.project.') == [] and not held('tenant-d')


def test_a_lost_create_that_cannot_be_read_back_keeps_its_claim(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.fail('/1.0/projects', kind='lost', method='POST', exact=True)
    f = fail_after(fake, '/1.0/projects/tenant-d', ('POST', '/1.0/projects'))
    r = client.post(BASE, json={'name': 'tenant-d'})
    assert r.status_code == 504 and r.get_json()['code'] == 'INCUS_PROJECT_UNKNOWN', r.get_json()
    assert len(writes(fake, '/1.0/projects')) == 1
    assert audit(db, 'incus.project.created') == []
    assert [u for u, _d in audit(db, 'incus.project.create_unknown')] == ['root']
    # held: no second create, no grant on that name
    assert client.post(BASE, json={'name': 'tenant-d'}).get_json()['code'] == 'INCUS_PROJECT_BUSY'
    seed.user('tina', role='user')
    g = client.post(f'/api/clusters/{CID}/pools/tenant-d/permissions',
                    json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['pool.view']})
    assert g.status_code in (404, 409), g.get_json()
    assert len(writes(fake, '/1.0/projects')) == 1
    # a read shows it: the claim goes
    fake.faults.remove(f)
    assert not held('tenant-d')


# -- description and features ----------------------------------------------------------------------

def test_a_change_goes_as_the_whole_project_with_if_match(app_lab, seed, db):
    """The PATCH of Incus 7.0.2 keeps only the config of its body: the other features would
    flip. A PUT of what was read, with the one key changed, keeps them."""
    api, mgr, fake = app_lab
    client = admin(api, seed)
    etag = _etag(client, 'tenant-c')
    before = dict(fake.projects['tenant-c']['config'])
    fake.clear_calls()
    r = client.put(f'{BASE}/tenant-c', json={'etag': etag, 'features': {'features.profiles': True},
                                              'description': 'now with profiles'})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    [put] = writes(fake)
    assert put.method == 'PUT' and put.path == '/1.0/projects/tenant-c'
    assert put.headers.get('If-Match') == f'"{etag}"'
    assert put.json == {'description': 'now with profiles', 'config': dict(before, **{'features.profiles': 'true'})}
    assert fake.projects['tenant-c']['config'] == dict(before, **{'features.profiles': 'true'})
    assert ('tenant-c', 'default') in fake.profiles
    assert body['changed'] == {'features.profiles': ['false', 'true']} and body['description_changed'] is True
    assert body['etag'] == fake.project_etag('tenant-c') != etag
    assert audit(db, 'incus.project.updated') == [
        ('root', f'Project tenant-c: features features.profiles: false -> true, description changed '
                 f'[{mgr.config.name}]')]


def test_a_change_without_the_etag_it_showed_sends_nothing(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    etag = _etag(client, 'tenant-c')
    fake.clear_calls()
    r = client.put(f'{BASE}/tenant-c', json={'description': 'x'})
    assert r.status_code == 428 and r.get_json()['code'] == 'INCUS_ETAG_REQUIRED'
    assert client.put(f'{BASE}/tenant-c', json={'etag': 'nonsense', 'description': 'x'}).status_code == 400
    assert fake.calls == []
    # changed with the CLI since it was shown
    fake.projects['tenant-c']['description'] = 'changed elsewhere'
    r = client.put(f'{BASE}/tenant-c', json={'etag': etag, 'description': 'x'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_CHANGED'
    assert writes(fake) == []
    # and between our read and our write: Incus' 412
    etag = _etag(client, 'tenant-c')
    fake.fail('/1.0/projects/tenant-c', method='PUT', exact=True, status=412,
              message=f"ETag doesn't match: {'0' * 64} vs {etag}")
    r = client.put(f'{BASE}/tenant-c', json={'etag': etag, 'description': 'x'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_CHANGED'
    assert audit_like(db, 'incus.project.') == []


def test_a_project_incus_sends_without_an_etag_is_not_changed(app_lab, seed, db):
    """Incus checks no write that comes without If-Match (util/http.go:83-85): a GET that
    brought no ETag binds nothing, so nothing is sent."""
    import json
    api, mgr, fake = app_lab
    client = admin(api, seed)
    etag = fake.project_etag('tenant-c')
    with fake.lock:
        doc = fake._project_json('tenant-c')
    body = json.dumps({'type': 'sync', 'status': 'Success', 'status_code': 200, 'operation': '', 'error_code': 0,
                       'error': '', 'metadata': doc}).encode()
    fake.fail('/1.0/projects/tenant-c', kind='raw', raw=(200, {'Content-Type': 'application/json'}, body),
              method='GET', exact=True, times=None)
    fake.clear_calls()
    shown = client.get(f'{BASE}/tenant-c')
    assert shown.status_code == 200 and shown.get_json()['etag'] is None and 'ETag' not in shown.headers
    for url, payload in ((f'{BASE}/tenant-c', {'etag': etag, 'description': 'x'}),
                         (f'{BASE}/tenant-c/limits', {'etag': etag, 'limits': {'limits.instances': '2'}})):
        r = client.put(url, json=payload)
        assert r.status_code == 502 and r.get_json()['code'] == 'INCUS_BAD_RESPONSE', r.get_json()
        assert 'no ETag' in r.get_json()['error']
    assert writes(fake) == [] and audit_like(db, 'incus.project.') == []


def test_features_incus_refuses_and_those_of_default(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    r = client.put(f'{BASE}/default', json={'etag': 'a' * 64, 'features': {'features.images': False}})
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_PROJECT_DEFAULT'
    assert fake.calls == []
    for bad in ({'features.nope': True}, {'features.images': 'yes'}, ['features.images']):
        r = client.put(f'{BASE}/tenant-a', json={'etag': 'a' * 64, 'features': bad})
        assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_BAD_REQUEST', bad
    # tenant-a holds web1: Incus refuses the feature, its text goes to the caller
    r = client.put(f'{BASE}/tenant-a', json={'etag': _etag(client, 'tenant-a'),
                                              'features': {'features.images': True}})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_FEATURE_REFUSED', r.get_json()
    assert r.get_json()['error'] == 'Project feature "features.images" cannot be enabled on non-empty projects'
    assert fake.projects['tenant-a']['config']['features.images'] == 'false'
    assert audit_like(db, 'incus.project.') == []
    # the description of default may change
    r = client.put(f'{BASE}/default', json={'etag': _etag(client, 'default'), 'description': 'the default'})
    assert r.status_code == 200 and fake.projects['default']['description'] == 'the default'


def test_a_lost_change_is_read_back_never_sent_again(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.fail('/1.0/projects/tenant-c', kind='lost', method='PUT', exact=True)
    r = client.put(f'{BASE}/tenant-c', json={'etag': _etag(client, 'tenant-c'), 'description': 'one'})
    assert r.status_code == 200 and r.get_json()['read_back'] is True, r.get_json()
    assert len(writes(fake, '/1.0/projects/tenant-c')) == 1
    assert fake.projects['tenant-c']['description'] == 'one'
    # its request never reached Incus: read back, as it was
    fake.clear_calls()
    fake.fail('/1.0/projects/tenant-c', kind='reset', method='PUT', exact=True)
    r = client.put(f'{BASE}/tenant-c', json={'etag': _etag(client, 'tenant-c'), 'description': 'two'})
    assert r.status_code in (502, 503) and 'nothing was changed' in r.get_json()['error'], r.get_json()
    assert fake.projects['tenant-c']['description'] == 'one' and len(writes(fake)) == 1
    assert [u for u, _d in audit(db, 'incus.project.updated')] == ['root'] and not held('tenant-c')


def test_a_lost_change_that_cannot_be_read_back_keeps_its_claim(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    etag = _etag(client, 'tenant-c')
    fake.fail('/1.0/projects/tenant-c', kind='reset', method='PUT', exact=True)
    f = fail_after(fake, '/1.0/projects/tenant-c', ('PUT', '/1.0/projects/tenant-c'))
    r = client.put(f'{BASE}/tenant-c', json={'etag': etag, 'features': {'features.images': True}})
    assert r.status_code == 504 and r.get_json()['code'] == 'INCUS_PROJECT_UNKNOWN', r.get_json()
    assert audit(db, 'incus.project.updated') == []
    [(user, said)] = audit(db, 'incus.project.update_unknown')
    assert user == 'root' and 'features.images: false -> true' in said and 'could not be read back' in said
    r = client.put(f'{BASE}/tenant-c', json={'etag': etag, 'description': 'x'})
    assert r.get_json()['code'] == 'INCUS_PROJECT_BUSY'
    assert len(writes(fake, '/1.0/projects/tenant-c')) == 1
    fake.faults.remove(f)
    # read: as it was (the PUT never arrived), so the outcome is known and the claim goes
    assert not held('tenant-c')
    assert client.put(f'{BASE}/tenant-c', json={'etag': etag, 'description': 'x'}).status_code == 200


# -- rename -----------------------------------------------------------------------------------------

def test_an_empty_project_is_renamed_and_the_operation_waited_for(app_lab, seed, db):
    api, mgr, fake = app_lab
    fake.clear_calls()
    r = admin(api, seed).post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant-d'})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['project'] == 'tenant-d' and body['old_name'] == 'tenant-c' and body['action'] == 'renamed'
    assert 'tenant-d' in fake.projects and 'tenant-c' not in fake.projects
    assert body['etag'] == fake.project_etag('tenant-d')
    [post] = writes(fake)
    assert post.path == '/1.0/projects/tenant-c' and post.json == {'name': 'tenant-d'}
    assert any(c.path.startswith('/1.0/operations/') and c.path.endswith('/wait') for c in fake.calls)
    assert 'tenant-d' in mgr._cache['projects'] and 'tenant-c' not in mgr._cache['projects']
    assert audit(db, 'incus.project.renamed') == [('root', f'Project tenant-c renamed to tenant-d [{mgr.config.name}]')]


def test_a_rename_is_refused_where_incus_or_a_grant_says_no(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    r = client.post(f'{BASE}/default/rename', json={'new_name': 'x1'})
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_PROJECT_DEFAULT'
    assert fake.calls == []
    r = client.post(f'{BASE}/tenant-a/rename', json={'new_name': 'tenant-x'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_NOT_EMPTY' and r.get_json()['used_by'] == 1
    r = client.post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant-b'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_EXISTS'
    r = client.post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant_d'})
    assert r.status_code == 400 and r.get_json()['field'] == 'new_name'
    # a grant on the project, or one left on the new name
    seed.pool(CID, 'tenant-c', 'tina', ['pool.view'])
    r = client.post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant-d'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_GRANTED' and r.get_json()['grants'] == 1
    seed.db.delete_pool_permission(CID, 'tenant-c', 'user', 'tina')
    seed.pool(CID, 'tenant-d', 'ops', ['pool.view'], subject_type='group')
    r = client.post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant-d'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_GRANTED'
    assert r.get_json()['project'] == 'tenant-d'
    assert writes(fake) == [] and audit_like(db, 'incus.project.') == []
    # Incus ends the operation without renaming (a guest came meanwhile)
    seed.db.delete_pool_permission(CID, 'tenant-d', 'group', 'ops')
    fake.plan_operation(outcome='failure', err='Only empty projects can be renamed')
    r = client.post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant-d'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_NOT_EMPTY', r.get_json()
    assert 'tenant-c' in fake.projects and audit_like(db, 'incus.project.') == []


def test_a_lost_rename_reads_both_names_back(app_lab, seed, db):
    api, mgr, fake = app_lab
    fake.plan_operation(duration=0)
    fake.fail('/1.0/projects/tenant-c', kind='lost', method='POST', exact=True)
    r = admin(api, seed).post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant-d'})
    assert r.status_code == 200 and r.get_json()['read_back'] is True, r.get_json()
    assert len(writes(fake, '/1.0/projects/tenant-c')) == 1 and 'tenant-d' in fake.projects
    assert len(audit(db, 'incus.project.renamed')) == 1
    assert not held('tenant-c') and not held('tenant-d')


def test_a_rename_whose_operation_does_not_end_keeps_both_names_claimed(app_lab, seed, db, monkeypatch):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    monkeypatch.setattr(pj, 'RENAME_WAIT', 0.5)
    fake.plan_operation(hold=True)
    r = client.post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant-d'})
    assert r.status_code == 504 and r.get_json()['code'] == 'INCUS_PROJECT_UNKNOWN', r.get_json()
    assert [u for u, _d in audit(db, 'incus.project.rename_unknown')] == ['root']
    assert audit(db, 'incus.project.renamed') == []
    # both names held: no grant on either, no other write
    seed.user('tina', role='user')
    for name in ('tenant-c', 'tenant-d'):
        assert held(name), name
    g = client.post(f'/api/clusters/{CID}/pools/tenant-c/permissions',
                    json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['pool.view']})
    assert g.status_code == 409 and g.get_json()['code'] == 'INCUS_PROJECT_BUSY'
    assert seed.db.get_pool_permissions(CID, 'tenant-c') == []
    assert client.delete(f'{BASE}/tenant-c').get_json()['code'] == 'INCUS_PROJECT_BUSY'
    # the operation ends: a read shows the outcome, the claims go
    [op] = [o for o in fake.operations.values() if o.description == pj.RENAME_OP]
    fake.finish_operation(op.id)
    assert not held('tenant-d') and not held('tenant-c')
    assert 'tenant-d' in fake.projects


def test_a_lost_rename_while_another_rename_runs_is_not_called_kept(app_lab, seed, db):
    """The answer of the POST was lost: its operation is not known, and one rename still
    runs, so the old name still being there says nothing yet."""
    api, mgr, fake = app_lab
    fake.plan_operation(hold=True)
    fake.fail('/1.0/projects/tenant-c', kind='lost', method='POST', exact=True)
    r = admin(api, seed).post(f'{BASE}/tenant-c/rename', json={'new_name': 'tenant-d'})
    assert r.status_code == 504 and r.get_json()['code'] == 'INCUS_PROJECT_UNKNOWN', r.get_json()
    assert held('tenant-c')
    [op] = [o for o in fake.operations.values() if o.description == pj.RENAME_OP]
    fake.finish_operation(op.id, outcome='failure', err='Only empty projects can be renamed')
    assert not held('tenant-c') and 'tenant-c' in fake.projects


# -- delete -------------------------------------------------------------------------------------------

def test_an_empty_project_is_deleted_and_never_with_force(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    r = client.delete(f'{BASE}/tenant-c')
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['deleted'] is True and r.get_json()['project'] == 'tenant-c'
    assert 'tenant-c' not in fake.projects and 'tenant-c' not in mgr._cache['projects']
    assert fake.project_deletes == [{'project': 'tenant-c', 'force': False, 'removed': []}]
    [delete] = writes(fake)
    assert delete.query == {} and delete.path == '/1.0/projects/tenant-c'
    assert audit(db, 'incus.project.deleted') == [('root', f'Project tenant-c deleted [{mgr.config.name}]')]


def test_a_project_used_by_its_own_default_profile_only_is_empty(app_lab, seed, db):
    """projectIsEmpty of Incus: the project's own default profile does not count."""
    api, mgr, fake = app_lab
    fake.add_project('tenant-p')
    assert ('tenant-p', 'default') in fake.profiles
    client = admin(api, seed)
    assert client.get(f'{BASE}/tenant-p').get_json()['empty'] is True
    r = client.post(f'{BASE}/tenant-p/rename', json={'new_name': 'tenant-q'})
    assert r.status_code == 200, r.get_json()
    r = client.delete(f'{BASE}/tenant-q')
    assert r.status_code == 200 and 'tenant-q' not in fake.projects, r.get_json()
    # a profile of its own besides default is something in it
    fake.add_project('tenant-r')
    fake.add_profile('big', project='tenant-r')
    r = client.delete(f'{BASE}/tenant-r')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_NOT_EMPTY' and r.get_json()['used_by'] == 1
    assert [d['project'] for d in fake.project_deletes] == ['tenant-q']


def test_a_project_with_guests_is_never_deleted_and_force_would_take_them(app_lab, seed, db):
    """PegaProx refuses a project that is not empty before it sends anything, and when Incus
    refuses one itself nothing is taken. With ?force the same DELETE would have taken web1:
    what the fake records for a force PegaProx never sends."""
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    r = client.delete(f'{BASE}/tenant-a')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_NOT_EMPTY'
    assert writes(fake) == [] and fake.project_deletes == []
    # a guest came between the check and the write: Incus' own refusal, nothing taken
    fake.fail('/1.0/projects/tenant-c', method='DELETE', exact=True, status=500,
              message='Only empty projects can be removed.')
    r = client.delete(f'{BASE}/tenant-c')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_NOT_EMPTY'
    assert r.get_json()['error'] == 'Only empty projects can be removed.'
    assert [c.query for c in writes(fake)] == [{}] and 'tenant-c' in fake.projects
    assert audit_like(db, 'incus.project.') == []
    # the same DELETE with force: every guest of it goes
    mgr._client.delete(api_path('projects', 'tenant-a'), params={'force': 'true'})
    assert fake.project_deletes[-1]['force'] is True
    assert fake.project_deletes[-1]['removed'] == ['/1.0/instances/web1?project=tenant-a']
    assert all(d['force'] is False for d in fake.project_deletes[:-1])


def test_a_delete_is_refused_for_default_and_while_a_grant_names_the_project(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    r = client.delete(f'{BASE}/default')
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_PROJECT_DEFAULT'
    assert fake.calls == []
    seed.pool(CID, 'tenant-c', 'tina', ['pool.view', 'vm.create'])
    r = client.delete(f'{BASE}/tenant-c')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_GRANTED' and r.get_json()['grants'] == 1
    assert writes(fake) == [] and 'tenant-c' in fake.projects
    r = client.delete(f'{BASE}/tenant-z')
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NO_PROJECT'
    assert writes(fake) == [] and audit_like(db, 'incus.project.') == []


def test_a_lost_delete_is_read_back(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.add_project('tenant-e', config=dict(pj.CREATE_PRESET))
    fake.fail('/1.0/projects/tenant-c', kind='lost', method='DELETE', exact=True)
    r = client.delete(f'{BASE}/tenant-c')
    assert r.status_code == 200 and r.get_json()['read_back'] is True, r.get_json()
    assert len(fake.project_deletes) == 1 and 'tenant-c' not in fake.projects
    # never reached Incus: still there, nothing changed
    fake.fail('/1.0/projects/tenant-e', kind='reset', method='DELETE', exact=True)
    r = client.delete(f'{BASE}/tenant-e')
    assert r.status_code in (502, 503) and 'nothing was changed' in r.get_json()['error'], r.get_json()
    assert 'tenant-e' in fake.projects
    assert [u for u, _d in audit(db, 'incus.project.deleted')] == ['root']
    assert not held('tenant-c') and not held('tenant-e')


def test_a_lost_delete_that_cannot_be_read_back_keeps_its_claim(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.fail('/1.0/projects/tenant-c', kind='lost', method='DELETE', exact=True)
    f = fail_after(fake, '/1.0/projects/tenant-c', ('DELETE', '/1.0/projects/tenant-c'))
    r = client.delete(f'{BASE}/tenant-c')
    assert r.status_code == 504 and r.get_json()['code'] == 'INCUS_PROJECT_UNKNOWN', r.get_json()
    assert audit(db, 'incus.project.deleted') == []
    assert [u for u, _d in audit(db, 'incus.project.delete_unknown')] == ['root']
    # the cached list still has it: a grant now would name a project that may be gone
    assert 'tenant-c' in mgr._cache['projects']
    seed.user('tina', role='user')
    g = client.post(f'/api/clusters/{CID}/pools/tenant-c/permissions',
                    json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['pool.view']})
    assert g.status_code == 409 and g.get_json()['code'] == 'INCUS_PROJECT_BUSY'
    assert seed.db.get_pool_permissions(CID, 'tenant-c') == []
    assert len(fake.project_deletes) == 1
    fake.faults.remove(f)
    assert not held('tenant-c')


# -- the grant route ----------------------------------------------------------------------------------

def _grant(client, project, who='tina'):
    return client.post(f'/api/clusters/{CID}/pools/{project}/permissions',
                       json={'subject_type': 'user', 'subject_id': who, 'permissions': ['pool.view']})


def test_no_grant_is_stored_while_a_project_write_holds_the_project(app_lab, seed):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    seed.user('tina', role='user')
    assert incus_storage.claim(CID, pj.PROJECT_CLAIM, 'tenant-c')
    r = _grant(client, 'tenant-c')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_BUSY'
    assert seed.db.get_pool_permissions(CID, 'tenant-c') == []
    incus_storage.release(CID, pj.PROJECT_CLAIM, 'tenant-c')
    assert _grant(client, 'tenant-c').status_code == 200
    assert len(seed.db.get_pool_permissions(CID, 'tenant-c')) == 1
    # the grant let go of the claim
    assert not held('tenant-c')


def test_a_grant_whose_database_does_not_open_lets_go_of_the_claim(app_lab, seed, monkeypatch):
    from pegaprox.api import users
    api, mgr, fake = app_lab
    client = admin(api, seed)
    seed.user('tina', role='user')
    real = users.get_db

    def locked():
        if held('tenant-c'):
            raise RuntimeError('database is locked')
        return real()
    monkeypatch.setattr(users, 'get_db', locked)
    # the test app hands the exception on; a served one answers 500
    with pytest.raises(RuntimeError, match='database is locked'):
        _grant(client, 'tenant-c')
    monkeypatch.undo()
    assert not held('tenant-c')
    assert seed.db.get_pool_permissions(CID, 'tenant-c') == []


def test_a_grant_goes_only_on_a_project_incus_has_now(app_lab, seed):
    """The list of the last pass may still have a project that is gone: the grant route asks
    Incus under the claim."""
    api, mgr, fake = app_lab
    client = admin(api, seed)
    seed.user('tina', role='user')
    with fake.lock:
        fake.projects.pop('tenant-c')
    assert 'tenant-c' in mgr._cache['projects']
    r = _grant(client, 'tenant-c')
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NO_PROJECT'
    fake.fail('/1.0/projects/tenant-b', status=500, message='database is locked', method='GET', times=None)
    r = _grant(client, 'tenant-b')
    assert r.status_code == 503 and r.get_json()['code'] == 'INCUS_UNREAD'
    assert seed.db.get_pool_permissions(CID) == []
    assert not held('tenant-c') and not held('tenant-b')


def test_the_grant_route_of_proxmox_ve_takes_no_claim_and_asks_nothing(api, seed, monkeypatch):
    pve = api.make_fake_manager(cluster_id='pve0b3pa', get_pools=[{'poolid': 'gold'}])
    api.set_manager('pve0b3pa', pve)
    seed.user('tina', role='user')

    def no_claim(*_a, **_kw):
        raise AssertionError('a claim on a Proxmox VE grant')
    monkeypatch.setattr(incus_storage, 'claim', no_claim)
    r = admin(api, seed).post('/api/clusters/pve0b3pa/pools/gold/permissions',
                              json={'subject_type': 'user', 'subject_id': 'tina', 'permissions': ['pool.view']})
    assert r.status_code == 200, r.get_json()
    assert not pve.project_exists.called
    assert seed.db.get_user_pool_permissions('pve0b3pa', 'tina', [])['gold'] == ['pool.view']


def test_no_grant_is_stored_while_incus_still_renames_a_project(app_lab, seed):
    """A rename PegaProx sent before it stopped holds no claim after the start, and Incus may
    still run it: its operation names no project, so no grant goes on while one runs."""
    api, mgr, fake = app_lab
    client = admin(api, seed)
    seed.user('tina', role='user')
    fake.plan_operation(hold=True)
    mgr._client.post(api_path('projects', 'tenant-c'), {'name': 'tenant-d'})
    assert not held('tenant-c') and 'tenant-c' in fake.projects
    r = _grant(client, 'tenant-c')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_BUSY', r.get_json()
    assert seed.db.get_pool_permissions(CID) == [] and not held('tenant-c')
    [op] = [o for o in fake.operations.values() if o.description == pj.RENAME_OP]
    fake.finish_operation(op.id)
    assert _grant(client, 'tenant-c').status_code == 404
    assert mgr.refresh_now('storage')
    assert _grant(client, 'tenant-d').status_code == 200
    assert [p['pool_id'] for p in seed.db.get_pool_permissions(CID)] == ['tenant-d']


def test_a_rename_that_ends_between_the_two_reads_of_a_grant_grants_nothing(app_lab, seed, monkeypatch):
    """Whichever of the two reads comes first, the rename ends right after it: the old name
    must not be granted."""
    api, mgr, fake = app_lab
    client = admin(api, seed)
    seed.user('tina', role='user')
    fake.plan_operation(hold=True)
    mgr._client.post(api_path('projects', 'tenant-c'), {'name': 'tenant-d'})
    [op] = [o for o in fake.operations.values() if o.description == pj.RENAME_OP]
    reads = []

    def then_end(name):
        real = getattr(mgr, name)

        def read(*a, **kw):
            out = real(*a, **kw)
            reads.append(name)
            if len(reads) == 1:
                fake.finish_operation(op.id)
            return out
        monkeypatch.setattr(mgr, name, read)
    then_end('project_exists')
    then_end('project_renaming')
    r = _grant(client, 'tenant-c')
    assert r.status_code in (404, 409), r.get_json()
    assert seed.db.get_pool_permissions(CID) == [] and not held('tenant-c')
    assert reads[0] == 'project_renaming'


@pytest.mark.parametrize('which', ['project_exists', 'project_renaming'])
def test_a_read_of_a_grant_that_raises_lets_go_of_the_claim(app_lab, seed, monkeypatch, which):
    from pegaprox.api import users
    api, mgr, fake = app_lab
    seed.user('tina', role='user')

    def broken(*_a, **_kw):
        raise RuntimeError('the read broke')
    monkeypatch.setattr(mgr, which, broken)
    with api.app.app_context(), pytest.raises(RuntimeError, match='the read broke'):
        users._incus_grant_claim(mgr, CID, 'tenant-c')
    assert not held('tenant-c')
    assert seed.db.get_pool_permissions(CID) == []
