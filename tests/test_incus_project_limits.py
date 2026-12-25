"""The limits Incus keeps per project, read only (phase 3b, B2, D11): the limit and the usage of
each resource as GET /1.0/projects/<p>/state answers them, no limit as null, and a write Incus
refuses for one of them (each a 500 of Incus: a count reached, an aggregate value reached, a
guest or volume without the key the limit sums) is the caller's 403 INCUS_PROJECT_LIMIT with
what Incus said, on the create and on every other write route. A tenant reads the limits of
its projects only. Editing a limit is phase 4.

Against the protocol fake (tests/_incus_fake.py). MK Dec 2026 (#542)
"""
import pytest

from _incus_env import wait_for
from _incus_projects_env import CID, app_lab, connect, lab, listed, posts, tenant, vmid  # noqa: F401
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_projects as pj

ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
GIB = 1 << 30


@pytest.fixture
def mgr(db, lab):
    m = connect(db, lab)
    yield m
    m.stop()


def _ct(name, **more):
    return dict({'name': name, 'image': 'debian/13'}, **more)


@pytest.mark.parametrize('tagged', [False, True], ids=['untagged-7.0.2', 'tagged-later'])
def test_the_limits_and_the_usage_as_incus_counts_them(mgr, lab, tagged):
    """Incus 7.0.2 sends the state of a resource as Limit and Usage (no json tags on
    ProjectStateResource), a later release as limit and usage: both are read, neither is an
    empty answer."""
    lab.project_state_tagged = tagged
    lab.projects['tenant-a']['config'].update({'limits.instances': '2', 'limits.memory': '1GiB'})
    lab.instance('web1', 'tenant-a')['config']['limits.memory'] = '256MiB'
    got = mgr.project_limits('tenant-a')
    assert got['success'] is True and got['project'] == 'tenant-a'
    state = lab.project_state('tenant-a')
    assert got['limits'] == {k: (v['limit'] if v['limit'] >= 0 else None) for k, v in state.items()}
    assert got['usage'] == {k: v['usage'] for k, v in state.items()}
    assert got['limits']['instances'] == 2 and got['usage']['instances'] == 1
    assert got['limits']['memory'] == GIB and got['usage']['memory'] == 256 << 20
    assert got['limits']['cpu'] is None and got['limits']['containers'] is None


def test_what_is_not_a_project_or_not_read_says_so(mgr, lab):
    lab.clear_calls()
    assert mgr.project_limits('a/b')['http_status'] == 400 and lab.calls == []
    got = mgr.project_limits('tenant-z')
    assert got['http_status'] == 404 and got['code'] == pj.NO_PROJECT
    lab.fail('/1.0/projects/tenant-a/state', status=500, message='database is locked')
    got = mgr.project_limits('tenant-a')
    assert got['http_status'] == 502 and 'database is locked' in got['error']
    lab.fail('/1.0/projects/tenant-a/state', kind='garbage')
    assert mgr.project_limits('tenant-a')['http_status'] == 502
    mgr.is_connected = False
    assert mgr.project_limits('tenant-a')['http_status'] == 503


def test_a_restricted_certificate_reads_its_own_projects(db, lab):
    m = connect(db, lab, restricted=True, projects=('tenant-a',))
    try:
        lab.clear_calls()
        got = m.project_limits('default')
        assert got['http_status'] == 403 and got['code'] == pj.RESTRICTED and lab.calls == []
        assert m.project_limits('tenant-a')['success'] is True
    finally:
        m.stop()


# -- the refusals of a limit ------------------------------------------------------------------

@pytest.mark.parametrize('text', [
    'Reached maximum number of instances in project "tenant-a"',
    'Reached maximum number of instances of type "container" in project "tenant-a"',
    'Failed checking if instance creation allowed: Reached maximum aggregate value "1GiB" for "limits.memory" in '
    'project "tenant-a"',
    'Failed checking if instance update allowed: Failed getting usage of project entities: Instance "web1" in '
    'project "tenant-a" has no "limits.memory" config, either directly or via a profile',
    'The volume local/v1 was not made: Failed checking if volume creation allowed: Failed getting usage of project '
    'entities: Custom volume "v0" in project "default" has no "size" config set',
])
def test_each_refusal_of_a_limit_is_the_caller_s(text):
    got = pj.mark_limit({'success': False, 'error': text, 'http_status': 502})
    assert got == {'success': False, 'error': text, 'http_status': 403, 'code': pj.LIMIT_REFUSED}


@pytest.mark.parametrize('result', [
    {'success': False, 'error': 'Instance not found', 'http_status': 404},
    {'success': False, 'error': 'Reached maximum number of instances in project "a"', 'http_status': 409,
     'code': 'INCUS_NAME_TAKEN'},
    {'success': True, 'error': 'Reached maximum number of instances in project "a"'},
    {'success': False, 'error': 'Unexpected "limits.containers" value: "x"', 'http_status': 502},
])
def test_other_failures_are_left_as_they_are(result):
    assert pj.mark_limit(dict(result)) == result


def test_a_third_guest_past_limits_instances_is_refused_with_the_mapped_code(mgr, lab):
    lab.projects['tenant-a']['config']['limits.instances'] = '2'
    got = mgr.create_container('incus-2', _ct('ct1', project='tenant-a'), caller=ADMIN)
    assert got['success'], got
    assert wait_for(lambda: (mgr.get_task_status('incus-1', got['task']) or {}).get('status') == 'stopped')
    assert mgr.refresh_cache(force=True)
    assert mgr.project_limits('tenant-a')['usage']['instances'] == 2
    got = mgr.create_container('incus-2', _ct('ct2', project='tenant-a'), caller=ADMIN)
    assert got['success'] is False and got['http_status'] == 403 and got['code'] == pj.LIMIT_REFUSED, got
    assert got['error'] == 'Reached maximum number of instances in project "tenant-a"'
    # sent once, as any create, and the name is free again
    assert len([p for p in posts(lab) if p.json['name'] == 'ct2']) == 1
    assert mgr._lc_claims() == {}


def test_the_create_route_answers_the_limit_with_its_code(app_lab, seed):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    lab.projects['tenant-a']['config']['limits.instances'] = '1'
    r = _admin(api, seed).post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json=_ct('ct1', project='tenant-a'))
    assert r.status_code == 403 and r.get_json()['code'] == pj.LIMIT_REFUSED, r.get_json()
    assert 'Reached maximum number of instances' in r.get_json()['error']


def test_a_config_write_past_an_aggregate_limit_is_answered_with_its_code(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.projects['tenant-a']['config']['limits.memory'] = '1GiB'
    lab.instance('web1', 'tenant-a')['config']['limits.memory'] = '256MiB'
    web1 = vmid(m, 'web1', 'tenant-a')
    r = _admin(api, seed).put(f'/api/clusters/{CID}/vms/incus-2/lxc/{web1}/config', json={'limits.memory': '2GiB'})
    assert r.status_code == 403 and r.get_json()['code'] == pj.LIMIT_REFUSED, r.get_json()
    assert 'Reached maximum aggregate value "1GiB" for "limits.memory"' in r.get_json()['error']
    assert lab.instance('web1', 'tenant-a')['config']['limits.memory'] == '256MiB'


# -- the route --------------------------------------------------------------------------------

def test_the_limits_route_answers_admins_and_tenants_for_their_projects(app_lab, seed):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    lab.projects['tenant-a']['config']['limits.instances'] = '5'
    admin = _admin(api, seed)
    r = admin.get(f'/api/clusters/{CID}/incus/projects/tenant-a/limits')
    assert r.status_code == 200, r.get_json()
    assert set(r.get_json()) == {'project', 'limits', 'usage'} and r.get_json()['limits']['instances'] == 5
    assert admin.get(f'/api/clusters/{CID}/incus/projects/tenant-z/limits').status_code == 404
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.view']})
    assert tina.get(f'/api/clusters/{CID}/incus/projects/tenant-a/limits').status_code == 200
    lab.clear_calls()
    r = tina.get(f'/api/clusters/{CID}/incus/projects/default/limits')
    assert r.status_code == 403 and lab.calls == []


def test_the_limits_route_is_for_an_incus_cluster_only(api, seed):
    from test_ha_api import _admin
    pve = api.make_fake_manager('pve0b2pl')
    api.set_manager('pve0b2pl', pve)
    r = _admin(api, seed).get('/api/clusters/pve0b2pl/incus/projects/default/limits')
    assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
    r = _admin(api, seed, name='root2').get('/api/clusters/pve0b2pl/incus/projects')
    assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
    assert not pve.project_limits.called and not pve.create_projects.called


def test_a_failure_of_proxmox_ve_is_answered_as_before(api):
    """incus_failed (api/helpers.py) maps a limit only where its text is one."""
    from pegaprox.api.helpers import incus_failed
    with api.app.test_request_context('/'):
        resp, status = incus_failed({'success': False, 'error': 'boom', 'http_status': 502})
        assert status == 502 and resp.get_json() == {'error': 'boom'}
        resp, status = incus_failed({'success': False, 'error': 'Reached maximum number of instances in project '
                                                                 '"p"', 'http_status': 502})
        assert status == 403 and resp.get_json()['code'] == pj.LIMIT_REFUSED
