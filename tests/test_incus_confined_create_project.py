"""The project a create and the catalogue pull before it go to (phase 3b, B2): checked against
the caller's grants and the certificate before anything is asked of Incus, never a project of
a request as it came. A caller confined to part of the cluster makes guests only in a
project it holds a grant on with vm.create or pool.admin; an admin and a user in any project
the certificate allows. The pull goes where the create of the guest goes: a certificate
restricted to tenant-a pulls and creates in tenant-a (the review of PR 1464), and a pull into
a project the create could not use is refused before the download. Same-name guests in two
projects stay two guests. The tenant VMID range stays a 403.

Against the protocol fake (tests/_incus_fake.py). MK Dec 2026 (#542)
"""
import pytest

from _incus_env import LAB_IMAGES, lab_fake, wait_for
from _incus_projects_env import CID, app_lab, connect, lab, listed, posts, tenant, vmid  # noqa: F401
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_projects as pj

ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'ursula', CID)
TINA = pol.Caller(pol.CONFINED, 'tina', CID, 'default', frozenset({'tenant-a'}))
TWO = pol.Caller(pol.CONFINED, 'tom', CID, 'default', frozenset({'tenant-a', 'tenant-b'}))
NONE = pol.Caller(pol.CONFINED, 'nora', CID)
DEB = LAB_IMAGES['debian/13'][1]
URL = 'https://images.linuxcontainers.org'


@pytest.fixture
def mgr(db, lab):
    m = connect(db, lab)
    yield m
    m.stop()


def _ended(mgr, upid):
    return wait_for(lambda: (mgr.get_task_status('incus-1', upid) or {}).get('status') == 'stopped')


def _ct(name, **more):
    return dict({'name': name, 'image': 'debian/13'}, **more)


# -- the create -------------------------------------------------------------------------------

def test_a_confined_caller_naming_a_project_without_a_grant_is_refused_before_any_call(mgr, lab):
    lab.clear_calls()
    for project in ('default', 'tenant-b', 'nowhere'):
        got = mgr.create_container('incus-2', _ct('ct9', project=project), caller=TINA)
        assert got['http_status'] == 403 and got['code'] == pol.NOT_GRANTED and got['field'] == 'project', got
    # without any grant that makes guests: nothing, as before
    got = mgr.create_container('incus-2', _ct('ct9', project='tenant-a'), caller=NONE)
    assert got['http_status'] == 403 and got['code'] == 'INCUS_CONFINED'
    # two of them and none named: which one is the caller's to say
    got = mgr.create_container('incus-2', _ct('ct9'), caller=TWO)
    assert got['http_status'] == 400 and got['code'] == pj.PROJECT_REQUIRED and got['projects'] == ['tenant-a',
                                                                                                    'tenant-b']
    assert lab.calls == []


def test_a_confined_caller_makes_its_guest_in_its_project_with_the_default_profile(mgr, lab, db):
    lab.clear_calls()
    # its only project, named or not
    for name, body in (('ct8', _ct('ct8')), ('ct9', _ct('ct9', project='tenant-a'))):
        got = mgr.create_container('incus-2', body, caller=TINA)
        assert got['success'] is True and got['project'] == 'tenant-a', got
        assert _ended(mgr, got['task'])
        inst = lab.instance(name, 'tenant-a')
        assert inst['profiles'] == ['default'] and inst['location'] == 'incus-2'
    assert {c.query.get('project') for c in posts(lab)} == {'tenant-a'}
    # the profiles stay an admin's there too
    got = mgr.create_container('incus-2', _ct('ct7', profiles=['default', 'extra-nic']), caller=TINA)
    assert got['http_status'] == 403 and got['code'] == pol.ADMIN_ONLY


def test_same_name_guests_in_two_projects_stay_two_guests(mgr, lab, db, api):
    from pegaprox.utils import rbac
    api.set_manager(CID, mgr)
    # the first is still being made when the second, of the same name in another project, comes
    lab.plan_operation(hold=True)
    a = mgr.create_container('incus-2', _ct('app1', project='tenant-a'), caller=TINA)
    d = mgr.create_container('incus-1', _ct('app1'), caller=ADMIN)
    assert a['success'] and d['success'], (a, d)
    lab.finish_operation(a['task'])
    assert _ended(mgr, a['task']) and _ended(mgr, d['task'])
    assert mgr.refresh_cache(force=True)
    va, vd = vmid(mgr, 'app1', 'tenant-a'), vmid(mgr, 'app1')
    assert va != vd
    assert va == db.incus_get_vmid(CID, lab.instance('app1', 'tenant-a')['config']['volatile.uuid'], 'tenant-a',
                                   'app1', 'container', create=False)
    # each is a member of its own project, and the tenant's grant reaches its own only
    members = {m['vmid'] for m in mgr.get_pool_members('tenant-a')['members']}
    assert va in members and vd not in members
    assert rbac.get_vm_pool_cached(CID, va, 'lxc') == 'tenant-a' and rbac.get_vm_pool_cached(CID, vd, 'lxc') == 'default'
    # the name is taken in tenant-a only
    again = mgr.create_container('incus-2', _ct('app1', project='tenant-a'), caller=TINA)
    assert again['http_status'] == 409 and 'tenant-a' in again['error']


def test_an_unconfined_caller_names_any_project_the_certificate_allows(mgr, lab):
    got = mgr.create_container('incus-2', _ct('ct6', project='tenant-a'), caller=USER)
    assert got['success'] and got['project'] == 'tenant-a', got
    assert posts(lab)[-1].query.get('project') == 'tenant-a'
    lab.clear_calls()
    got = mgr.create_container('incus-2', _ct('ct6', project='tenant-z'), caller=ADMIN)
    assert got['http_status'] == 404 and got['code'] == pj.NO_PROJECT and lab.calls == []
    got = mgr.create_container('incus-2', _ct('ct6', project='a/b'), caller=ADMIN)
    assert got['http_status'] == 400 and lab.calls == []


def test_a_certificate_restricted_to_tenant_a_creates_where_it_pulls(db):
    """The review of PR 1464: a certificate whose projects leave default out pulled into
    tenant-a and created in default, which it may not. Both go to tenant-a now, named or
    not, and default is refused before anything goes out."""
    from test_incus_catalog_pull import _ImagesFake
    from _incus_env import seed_lab
    fake = _ImagesFake(server_name='incus-1', version='7.0.2')
    seed_lab(fake, incus3='Online')
    with fake:
        m = connect(db, fake, restricted=True, projects=('tenant-a',))
        try:
            assert m.default_project() == 'tenant-a'
            got = m.pull_image('images', 'debian/13', 'container', caller=ADMIN)
            assert got['success'] and got['data']['project'] == 'tenant-a', got
            assert fake.pulls[-1]['project'] == 'tenant-a'
            fake.clear_calls()
            for project in ('default', 'tenant-b'):
                got = m.pull_image('images', 'alpine/3.22', 'container', caller=ADMIN, project=project)
                assert got['http_status'] == 403 and got['code'] == pj.RESTRICTED, got
            assert fake.calls == []
        finally:
            m.stop()
    with lab_fake(incus3='Online') as lab:
        m = connect(db, lab, restricted=True, projects=('tenant-a',))
        try:
            got = m.create_container('incus-2', _ct('ct5'), caller=ADMIN)
            assert got['success'] and got['project'] == 'tenant-a', got
            assert posts(lab)[-1].query.get('project') == 'tenant-a'
            lab.clear_calls()
            for project in ('default', 'tenant-b'):
                got = m.create_container('incus-2', _ct('ct4', project=project), caller=ADMIN)
                assert got['http_status'] == 403 and got['code'] == pj.RESTRICTED, got
            assert lab.calls == []
        finally:
            m.stop()


# -- the pull -----------------------------------------------------------------------------------

@pytest.fixture
def pulls(db):
    from test_incus_catalog_pull import _ImagesFake
    from _incus_env import seed_lab
    fake = _ImagesFake(server_name='incus-1', version='7.0.2')
    seed_lab(fake, incus3='Online')
    with fake:
        m = connect(db, fake)
        yield m, fake
        m.stop()


def test_a_pull_into_a_project_the_create_could_not_use_is_refused_before_the_download(pulls):
    m, fake = pulls
    fake.clear_calls()
    got = m.pull_image('images', 'debian/13', 'container', caller=TINA, project='tenant-b')
    assert got['http_status'] == 403 and got['code'] == pol.NOT_GRANTED
    got = m.pull_image('images', 'debian/13', 'container', caller=NONE, project='tenant-a')
    assert got['http_status'] == 403 and got['code'] == 'INCUS_CONFINED'
    got = m.pull_image('images', 'debian/13', 'container', caller=ADMIN, project='tenant-z')
    assert got['http_status'] == 404 and got['code'] == pj.NO_PROJECT
    assert fake.calls == [] and fake.pulls == []
    # tenant-a takes the images of default: a tenant's pull would land in what the whole
    # cluster shares. Asked once, and nothing pulled
    got = m.pull_image('images', 'debian/13', 'container', caller=TINA, project='tenant-a')
    assert got['http_status'] == 403 and got['code'] == pj.SHARED_IMAGES, got
    assert [c.path for c in fake.calls] == ['/1.0/projects/tenant-a'] and fake.pulls == []
    # an admin may, it lands in default's images then
    got = m.pull_image('images', 'debian/13', 'container', caller=ADMIN, project='tenant-a')
    assert got['success'] and fake.pulls[-1]['project'] == 'tenant-a', got


def test_a_tenant_pulls_into_its_project_with_images_of_its_own(pulls):
    m, fake = pulls
    fake.projects['tenant-a']['config']['features.images'] = 'true'
    fake.plan_operation(hold=True)
    fake.plan_operation(hold=True)
    got = m.pull_image('images', 'debian/13', 'container', caller=TINA)
    assert got['success'] and got['data']['project'] == 'tenant-a', got
    assert fake.pulls[-1]['project'] == 'tenant-a'
    # one pull per alias and project: the same alias into default is another pull
    got = m.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert got['success'] and got['data']['project'] == 'default', got
    again = m.pull_image('images', 'debian/13', 'container', caller=TINA, project='tenant-a')
    assert again['http_status'] == 409 and again['code'] == 'INCUS_PULL_RUNNING'
    # what the tenant is shown of the pulls: its project's
    assert {p['project'] for p in m.catalog_pulls(projects=TINA.projects)} == {'tenant-a'}
    assert {p['project'] for p in m.catalog_pulls()} == {'tenant-a', 'default'}
    for op in list(fake.operations):
        if fake.operations[op].status == 'Running':
            fake.finish_operation(op)


def test_the_create_dialog_is_offered_the_projects_of_the_caller(mgr, lab):
    lab.projects['tenant-b']['config']['features.images'] = 'true'
    got = mgr.create_projects(ADMIN)
    assert got == {'default': 'default', 'projects': [
        {'name': 'default', 'images': 'default', 'pull': True},
        {'name': 'tenant-a', 'images': 'default', 'pull': True},
        {'name': 'tenant-b', 'images': 'tenant-b', 'pull': True}]}
    assert mgr.create_projects(TINA) == {'default': 'tenant-a', 'projects': [
        {'name': 'tenant-a', 'images': 'default', 'pull': False}]}
    assert mgr.create_projects(TWO)['default'] is None
    assert [p['pull'] for p in mgr.create_projects(TWO)['projects']] == [False, True]
    got = mgr.create_projects(NONE)
    assert got['http_status'] == 403 and got['code'] == 'INCUS_CONFINED'
    mgr._cache.pop('projects')
    assert getattr(mgr.create_projects(ADMIN), 'unavailable', False) is True


# -- the routes ---------------------------------------------------------------------------------

def test_the_create_route_lets_a_tenant_make_a_guest_in_its_project_only(app_lab, seed):
    api, m, lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view', 'vm.create']})
    lab.clear_calls()
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct3', project='default'))
    assert r.status_code == 403 and r.get_json()['code'] == pol.NOT_GRANTED, r.get_json()
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct3', project='tenant-b'))
    assert r.status_code == 403 and r.get_json()['code'] == pol.NOT_GRANTED, r.get_json()
    assert lab.calls == []
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct3'))
    assert r.status_code == 200, r.get_json()
    (post,) = posts(lab)
    assert post.query.get('project') == 'tenant-a' and post.json['profiles'] == ['default']
    assert _ended(m, r.get_json()['task'])
    assert m.refresh_cache(force=True)
    new = vmid(m, 'ct3', 'tenant-a')
    # the tenant reaches its new guest at once (the pool cache followed the guest list)
    r = tina.get(f'/api/clusters/{CID}/vms/incus-2/lxc/{new}/config')
    assert r.status_code == 200, r.get_json()


def test_the_create_route_refuses_a_tenant_without_a_create_grant(app_lab, seed):
    api, _m, lab = app_lab
    vic = tenant(api, seed, 'vic', {'tenant-a': ['pool.view', 'vm.start']})
    lab.clear_calls()
    r = vic.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct2', project='tenant-a'))
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error'], r.get_json()
    assert lab.calls == []


def test_a_tenant_vmid_range_stays_a_403(app_lab, seed):
    api, _m, lab = app_lab
    seed.db.save_tenant('t-range', {'name': 't-range', 'clusters': [CID], 'vmid_range_start': 5000,
                                    'vmid_range_end': 5099})
    from pegaprox.utils import rbac
    rbac.invalidate_tenants_cache()
    rita = tenant(api, seed, 'rita', {'tenant-a': ['vm.create']}, tenant_id='t-range')
    lab.clear_calls()
    r = rita.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct1', project='tenant-a'))
    assert r.status_code == 403 and r.get_json()['code'] == 'TENANT_VMID_RANGE', r.get_json()
    assert lab.calls == []


def test_the_pull_route_takes_the_project_and_holds_a_tenant_to_its_own(app_lab, seed, monkeypatch):
    api, m, lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.create']})
    calls = []
    monkeypatch.setattr(m, 'pull_image', lambda *a, **kw: calls.append((a, kw)) or {
        'success': False, 'error': 'stop here', 'code': 'X', 'http_status': 418})
    r = tina.post(f'/api/clusters/{CID}/incus/catalog/pull',
                  json={'remote': 'images', 'alias': 'debian/13', 'type': 'container', 'project': 'tenant-b'})
    assert r.status_code == 418 and calls[-1][1]['project'] == 'tenant-b'
    assert calls[-1][1]['caller'].kind == pol.CONFINED and calls[-1][1]['caller'].projects == frozenset({'tenant-a'})
    r = tina.post(f'/api/clusters/{CID}/incus/catalog/pull',
                  json={'remote': 'images', 'alias': 'debian/13', 'type': 'container', 'project': 7})
    assert r.status_code == 400 and len(calls) == 1
    assert tina.get(f'/api/clusters/{CID}/incus/catalog/pulls').status_code == 200
    # one without a create grant stays refused at the route, as before
    vic = tenant(api, seed, 'vic', {'tenant-a': ['pool.view']})
    r = vic.post(f'/api/clusters/{CID}/incus/catalog/pull',
                 json={'remote': 'images', 'alias': 'debian/13', 'type': 'container'})
    assert r.status_code == 403 and len(calls) == 1
    assert vic.get(f'/api/clusters/{CID}/incus/catalog/pulls').status_code == 403


def test_the_projects_route_offers_the_create_dialog_its_projects(app_lab, seed):
    from test_ha_api import _admin
    api, _m, _lab = app_lab
    r = _admin(api, seed).get(f'/api/clusters/{CID}/incus/projects')
    assert r.status_code == 200 and [p['name'] for p in r.get_json()['projects']] == ['default', 'tenant-a',
                                                                                     'tenant-b']
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.create'], 'tenant-b': ['pool.view']})
    r = tina.get(f'/api/clusters/{CID}/incus/projects')
    assert r.status_code == 200 and r.get_json() == {'default': 'tenant-a', 'projects': [
        {'name': 'tenant-a', 'images': 'default', 'pull': False}]}, r.get_json()
    vic = tenant(api, seed, 'vic', {'tenant-a': ['pool.view']})
    r = vic.get(f'/api/clusters/{CID}/incus/projects')
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_CONFINED'


def test_a_tenant_sees_the_isos_of_its_projects_without_a_guest_there(app_lab, seed):
    """The ISOs of a confined caller are those of the projects of its guests and of default,
    and of every project it holds a grant on: where it makes guests, it boots their ISOs."""
    api, m, lab = app_lab
    lab.projects['tenant-b']['config']['features.storage.volumes'] = 'true'
    lab.add_project('tenant-c')
    for name, project in (('shared.iso', 'default'), ('theirs-b.iso', 'tenant-b'), ('c.iso', 'tenant-c')):
        lab.add_volume('local', name, project=project, location='incus-2', content_type='iso', config={'size': '1000'})
    assert m.refresh_cache(force=True)
    # web1 of tenant-a runs on incus-2; tenant-b has no guest
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view'], 'tenant-b': ['pool.view', 'vm.create']})
    r = tina.get(f'/api/clusters/{CID}/nodes/incus-2/isos')
    assert r.status_code == 200, r.get_json()
    assert {x['name'] for x in r.get_json()} == {'shared.iso', 'theirs-b.iso'}, r.get_json()


def test_a_tenant_lists_the_local_images_of_its_projects_only(app_lab, seed):
    """The local images the create dialog lists (GET .../templates) are their projects'. A
    confined caller gets those of default, of its grants and of its guests' projects, as its
    ISOs: not the names and descriptions of another tenant's images."""
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.projects['tenant-b']['config']['features.images'] = 'true'
    lab.add_project('tenant-c')
    lab.add_image('own-b/1', project='tenant-b')
    lab.add_image('theirs-c/1', project='tenant-c')
    assert m.refresh_cache(force=True)
    url = f'/api/clusters/{CID}/nodes/incus-2/templates'
    every = {(x['project'], x['image']) for x in _admin(api, seed).get(url).get_json()}
    assert {('tenant-b', 'own-b/1'), ('tenant-c', 'theirs-c/1')} <= every and any(p == 'default' for p, _ in every)
    tina = tenant(api, seed, 'tina', {'tenant-b': ['pool.view', 'vm.create']})
    r = tina.get(url)
    assert r.status_code == 200, r.get_json()
    got = {(x['project'], x['image']) for x in r.get_json()}
    assert got == {(p, i) for p, i in every if p in ('default', 'tenant-b')}, got


def test_the_quota_counts_the_profiles_of_the_project_the_create_goes_to(app_lab, seed, db):
    """A confined caller names no project, and its guest goes to its only one, tenant-a: the
    tenant quota counts the default profile of tenant-a, which the guest gets, not the one of
    default. A project the create refuses is not read for the count at all."""
    from pegaprox.utils import rbac
    api, m, lab = app_lab
    lab.projects['tenant-a']['config']['features.profiles'] = 'true'
    lab.add_profile('default', project='tenant-a', config={'limits.cpu': '6', 'limits.memory': '1GiB'})
    lab.profiles[('default', 'default')]['config'].update({'limits.cpu': '1', 'limits.memory': '256MiB'})
    assert m.create_footprint('incus-2', _ct('ct9'), 'container', caller=TINA)[0] == 6
    lab.clear_calls()
    assert m.create_footprint('incus-2', _ct('ct9', project='tenant-b'), 'container', caller=TINA) is None
    assert lab.calls == []
    seed.db.save_tenant('acme', {'name': 'acme', 'clusters': [CID], 'quota_enforcement': 'block'})
    rbac.invalidate_tenants_cache()
    cores = rbac.check_tenant_quota('acme', add_vms=0, force=True)['usage']['cores']
    seed.db.save_tenant('acme', {'name': 'acme', 'clusters': [CID], 'quota_enforcement': 'block',
                                 'quota_max_cores': cores + 4})
    rbac.invalidate_tenants_cache()
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view', 'vm.create']}, tenant_id='acme')
    lab.clear_calls()
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct9'))
    assert r.status_code == 403 and r.get_json()['quota']['violations'] == ['cores'], r.get_json()
    assert posts(lab) == []


# -- a Proxmox VE cluster is as it was ------------------------------------------------------

def test_a_confined_caller_on_proxmox_ve_still_creates_nothing(api, seed):
    pve = api.make_fake_manager('pve0b2cc')
    api.set_manager('pve0b2cc', pve)
    tina = tenant(api, seed, 'tina', {'gold': ['pool.admin']}, cid='pve0b2cc')
    for kind in ('qemu', 'lxc'):
        r = tina.post(f'/api/clusters/pve0b2cc/nodes/pve1/{kind}', json={'name': 'x', 'project': 'gold'})
        assert r.status_code == 403 and 'whole cluster' in r.get_json()['error'], (kind, r.get_json())
    pve.create_vm.assert_not_called()
    pve.create_container.assert_not_called()


def test_the_caller_of_a_confined_account_carries_its_create_grants(seed):
    from pegaprox.utils import rbac
    user = seed.user('tina', role='user')
    seed.pool(CID, 'tenant-a', 'tina', ['pool.view', 'vm.create'])
    seed.pool(CID, 'tenant-b', 'tina', ['pool.admin'])
    seed.pool(CID, 'tenant-c', 'tina', ['pool.view', 'vm.start'])
    seed.pool(CID, 'grp', 'ops', ['vm.create'], subject_type='group')
    rbac.invalidate_pool_cache(CID)
    got = pol.caller_of(user, CID)
    assert got.kind == pol.CONFINED and got.projects == frozenset({'tenant-a', 'tenant-b'})
    # a directory group's grant counts as the account's own
    grouped = seed.user('gus', role='user', directory_groups=['ops'])
    assert pol.caller_of(dict(grouped, groups=['ops']), CID).projects == frozenset({'grp'})
    # the other kinds carry none
    assert pol.caller_of(seed.user('root', role='admin'), CID).projects is None
    assert pol.caller_of(seed.user('ursula', role='user'), CID).projects is None
