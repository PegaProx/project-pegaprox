"""The limits and restrictions of an Incus project written by an admin (phase 4b, D16,
PUT /api/clusters/<id>/incus/projects/<p>/limits, core/incus_projects.set_project_limits):

  * one PUT of the whole project with If-Match of the ETag the editor showed: the PATCH of
    Incus 7.0.2 keeps only the config of its body and would flip every feature it leaves out
  * null takes a limit away; the answer and the audit row say {key: [old, new]} of what
    Incus confirmed, with the request user
  * a limit Incus sums over the guests (limits.cpu, limits.memory, limits.processes,
    limits.disk) names the guests that lack its key before anything is sent; a guest list
    that was not read is no "none lacks it"
  * a limit under what the project holds is Incus' refusal: 409 INCUS_PROJECT_LIMIT with its
    text, nothing changed
  * every restricted* key needs a second confirm, restricted=true profiles of the project's own
  * a lost answer is read back, never sent again; one that cannot be read back keeps the claim
  * a tenant reads the limits of its project and writes none

Against the protocol fake (tests/_incus_fake.py). MK Dec 2026 (#542)
"""
import pytest

from _incus_project_admin_env import (BASE, admin, app_lab, audit, audit_like, fail_after, held,  # noqa: F401
                                      lab, listed, tenant, writes)
from pegaprox.core import incus_projects as pj


def _etag(client, project):
    r = client.get(f'{BASE}/{project}')
    assert r.status_code == 200, r.get_json()
    return r.get_json()['etag']


def _set(client, project, limits, etag=None, **more):
    return client.put(f'{BASE}/{project}/limits',
                      json=dict({'etag': etag or _etag(client, project), 'limits': limits}, **more))


def test_limits_go_as_the_whole_project_with_if_match(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    etag = _etag(client, 'tenant-a')
    before = dict(fake.projects['tenant-a']['config'])
    fake.clear_calls()
    r = _set(client, 'tenant-a', {'limits.instances': '5', 'limits.networks': '0'}, etag=etag)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    [put] = writes(fake)
    assert put.method == 'PUT' and put.path == '/1.0/projects/tenant-a'
    assert put.headers.get('If-Match') == f'"{etag}"'
    assert put.json == {'description': '', 'config': dict(before, **{'limits.instances': '5', 'limits.networks': '0'})}
    # the features are as they were (a PATCH of 7.0.2 with these keys would have dropped them)
    assert fake.projects['tenant-a']['config'] == dict(before, **{'limits.instances': '5', 'limits.networks': '0'})
    assert body['changed'] == {'limits.instances': [None, '5'], 'limits.networks': [None, '0']}
    assert body['etag'] == fake.project_etag('tenant-a') != etag and body['project'] == 'tenant-a'
    assert audit(db, 'incus.project.limits_changed') == [
        ('root', f'Project tenant-a: limits.instances: (none) -> 5; limits.networks: (none) -> 0 [{mgr.config.name}]')]
    # the limits route reads them
    got = client.get(f'{BASE}/tenant-a/limits').get_json()
    assert got['limits']['instances'] == 5


def test_null_takes_a_limit_away_and_an_unchanged_one_writes_nothing(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.projects['tenant-c']['config']['limits.instances'] = '4'
    fake.clear_calls()
    r = _set(client, 'tenant-c', {'limits.instances': None})
    assert r.status_code == 200 and r.get_json()['changed'] == {'limits.instances': ['4', None]}, r.get_json()
    assert 'limits.instances' not in fake.projects['tenant-c']['config']
    assert 'limits.instances' not in writes(fake)[0].json['config']
    r = _set(client, 'tenant-c', {'limits.instances': ''})
    assert r.status_code == 200 and r.get_json()['changed'] == {}
    assert len(writes(fake)) == 1
    [(_u, said)] = audit(db, 'incus.project.limits_changed')
    assert said.startswith('Project tenant-c: limits.instances: 4 -> (none)')


def test_a_limit_under_what_the_project_holds_is_incus_refusal(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    r = _set(client, 'tenant-a', {'limits.instances': '0'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_LIMIT', r.get_json()
    assert r.get_json()['error'] == ("Can't change limits.instances in project \"tenant-a\": \"limits.instances\" is "
                                     "too low: there currently are 1 total instances in project \"tenant-a\"")
    r = _set(client, 'tenant-a', {'limits.containers': '0'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_LIMIT'
    assert r.get_json()['error'].startswith('Can\'t change "limits.containers" in project "tenant-a"')
    fake.instance('web1', 'tenant-a')['config']['limits.memory'] = '256MiB'
    r = _set(client, 'tenant-a', {'limits.memory': '100MiB'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_LIMIT'
    assert r.get_json()['error'] == '"limits.memory" is too low: current total is "256.0MiB"'
    assert 'missing' not in r.get_json()
    assert not any(k.startswith('limits.') for k in fake.projects['tenant-a']['config'])
    assert audit_like(db, 'incus.project.') == [] and not held('tenant-a')


def test_guests_that_lack_a_key_incus_sums_are_named_before_anything_is_sent(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.add_instance('vm2', project='tenant-a', itype='virtual-machine', location='incus-1',
                      config={'limits.memory': '512MiB', 'limits.cpu': '1'})
    fake.instance('web1', 'tenant-a')['config']['limits.memory'] = '256MiB'
    fake.clear_calls()
    r = _set(client, 'tenant-a', {'limits.cpu': '4', 'limits.processes': '500', 'limits.memory': '2GiB'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_LIMIT', r.get_json()
    # web1 has no cpu and no processes; a VM carries no limits.processes
    assert r.get_json()['missing'] == [{'name': 'web1', 'key': 'limits.cpu'}, {'name': 'web1', 'key': 'limits.processes'}]
    assert r.get_json()['missing_cut'] == 0
    assert writes(fake) == []
    lists = [c for c in fake.calls if c.path == '/1.0/instances']
    assert len(lists) == 1 and lists[0].query.get('project') == 'tenant-a' and lists[0].query.get('recursion') == '1'
    # the root disk of the default profile has no size: limits.disk wants one on every guest
    r = _set(client, 'tenant-a', {'limits.disk': '50GiB'})
    assert r.status_code == 409 and {m['name'] for m in r.get_json()['missing']} == {'web1', 'vm2'}
    # taking a summed limit away is checked by Incus the same way
    fake.projects['tenant-a']['config']['limits.cpu'] = '8'
    r = _set(client, 'tenant-a', {'limits.cpu': None})
    assert r.status_code == 409 and r.get_json()['missing'] == [{'name': 'web1', 'key': 'limits.cpu'}]
    assert writes(fake) == [] and audit_like(db, 'incus.project.') == []
    # once each guest has it, it goes through
    fake.instance('web1', 'tenant-a')['config']['limits.cpu'] = '1'
    r = _set(client, 'tenant-a', {'limits.cpu': '4'})
    assert r.status_code == 200 and r.get_json()['changed'] == {'limits.cpu': ['8', '4']}, r.get_json()


def test_a_guest_list_that_was_not_read_is_no_none_lacks_the_key(app_lab, seed):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    etag = _etag(client, 'tenant-c')
    fake.fail('/1.0/instances', status=500, message='database is locked', method='GET', exact=True, times=None)
    fake.clear_calls()
    r = _set(client, 'tenant-c', {'limits.memory': '4GiB'}, etag=etag)
    assert r.status_code == 502 and r.get_json()['code'] == 'INCUS_UNREAD', r.get_json()
    assert 'not known whether each carries limits.memory' in r.get_json()['error']
    assert writes(fake) == [] and not held('tenant-c')
    # a limit no guest needs a key for is not held up by it
    r = _set(client, 'tenant-c', {'limits.instances': '3'}, etag=etag)
    assert r.status_code == 200, r.get_json()


def test_restrictions_need_a_second_confirm_and_profiles_of_the_project(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.clear_calls()
    for limits in ({'restricted': 'true'}, {'restricted.containers.nesting': 'allow'}, {'restricted.snapshots': None}):
        r = client.put(f'{BASE}/tenant-c/limits', json={'etag': 'a' * 64, 'limits': limits})
        assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_LIMIT_CONFIRM', limits
        assert r.get_json()['keys'] == sorted(limits)
        r = client.put(f'{BASE}/tenant-c/limits', json={'etag': 'a' * 64, 'limits': limits,
                                                         'confirm_restricted': 'yes'})
        assert r.get_json()['code'] == 'INCUS_LIMIT_CONFIRM', limits
    assert fake.calls == []
    # tenant-c takes the profiles of default: a restriction would bind those too
    r = _set(client, 'tenant-c', {'restricted': 'true'}, confirm_restricted=True)
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_LIMIT', r.get_json()
    assert 'needs profiles of its own' in r.get_json()['error']
    assert writes(fake) == []
    # with profiles of its own it goes, confirmed
    fake.add_project('tenant-p')
    r = _set(client, 'tenant-p', {'restricted': 'true', 'restricted.containers.nesting': 'block'},
             confirm_restricted=True)
    assert r.status_code == 200 and r.get_json()['changed'] == {
        'restricted': [None, 'true'], 'restricted.containers.nesting': [None, 'block']}, r.get_json()
    assert fake.projects['tenant-p']['config']['restricted'] == 'true'
    [(_u, said)] = audit(db, 'incus.project.limits_changed')
    assert 'restricted: (none) -> true' in said and 'restricted.containers.nesting: (none) -> block' in said


def test_a_restriction_a_guest_breaks_is_incus_refusal(app_lab, seed):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.add_project('tenant-p')
    fake.add_instance('nest1', project='tenant-p', location='incus-1', config={'security.nesting': 'true'})
    r = _set(client, 'tenant-p', {'restricted.containers.nesting': 'block'}, confirm_restricted=True)
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_PROJECT_LIMIT', r.get_json()
    assert r.get_json()['error'].startswith('Conflict detected when changing "restricted.containers.nesting" in '
                                            'project "tenant-p"')


def test_limits_need_the_etag_they_were_shown_with_and_keys_there_are(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    etag = _etag(client, 'tenant-c')
    fake.clear_calls()
    r = client.put(f'{BASE}/tenant-c/limits', json={'limits': {'limits.cpu': '2'}})
    assert r.status_code == 428 and r.get_json()['code'] == 'INCUS_ETAG_REQUIRED'
    for limits in ({}, {'limits.bogus': '1'}, {'features.images': 'true'}, {'user.x': 'y'}, {'limits.cpu': 2},
                   {'limits.cpu': ' 2'}, {'limits.cpu': 'x' * 2000}, {'limits.disk.pool.a/b': '1GiB'}, ['limits.cpu']):
        r = client.put(f'{BASE}/tenant-c/limits', json={'etag': etag, 'limits': limits})
        assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_BAD_REQUEST', (limits, r.get_json())
    assert fake.calls == []
    # Incus' own refusal of a value
    r = client.put(f'{BASE}/tenant-c/limits', json={'etag': etag, 'limits': {'limits.instances': 'many'}})
    assert r.status_code == 400 and 'limits.instances' in r.get_json()['error'], r.get_json()
    # changed since it was shown
    fake.projects['tenant-c']['config']['limits.networks'] = '2'
    r = client.put(f'{BASE}/tenant-c/limits', json={'etag': etag, 'limits': {'limits.instances': '2'}})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_CHANGED'
    assert len(writes(fake)) == 1 and fake.projects['tenant-c']['config'].get('limits.instances') is None
    assert audit_like(db, 'incus.project.') == []


def test_a_pool_limit_takes_the_name_of_a_pool(app_lab, seed):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    r = _set(client, 'tenant-c', {'limits.disk.pool.local': '10GiB'})
    assert r.status_code == 200 and r.get_json()['changed'] == {'limits.disk.pool.local': [None, '10GiB']}, r.get_json()


def test_a_lost_limit_write_is_read_back_never_sent_again(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    fake.fail('/1.0/projects/tenant-c', kind='lost', method='PUT', exact=True)
    r = _set(client, 'tenant-c', {'limits.instances': '7'})
    assert r.status_code == 200 and r.get_json()['read_back'] is True, r.get_json()
    assert len(writes(fake, '/1.0/projects/tenant-c')) == 1
    assert r.get_json()['etag'] == fake.project_etag('tenant-c')
    [(_u, said)] = audit(db, 'incus.project.limits_changed')
    assert 'limits.instances: (none) -> 7' in said and 'read back' in said
    fake.clear_calls()
    fake.fail('/1.0/projects/tenant-c', kind='reset', method='PUT', exact=True)
    r = _set(client, 'tenant-c', {'limits.instances': '8'})
    assert r.status_code in (502, 503) and 'nothing was changed' in r.get_json()['error'], r.get_json()
    assert fake.projects['tenant-c']['config']['limits.instances'] == '7' and len(writes(fake)) == 1
    assert len(audit(db, 'incus.project.limits_changed')) == 1 and not held('tenant-c')


def test_a_lost_limit_write_that_cannot_be_read_back_keeps_its_claim(app_lab, seed, db):
    api, mgr, fake = app_lab
    client = admin(api, seed)
    etag = _etag(client, 'tenant-c')
    fake.fail('/1.0/projects/tenant-c', kind='lost', method='PUT', exact=True)
    f = fail_after(fake, '/1.0/projects/tenant-c', ('PUT', '/1.0/projects/tenant-c'))
    r = _set(client, 'tenant-c', {'limits.instances': '7'}, etag=etag)
    assert r.status_code == 504 and r.get_json()['code'] == 'INCUS_PROJECT_UNKNOWN', r.get_json()
    assert r.get_json()['changed'] == {'limits.instances': [None, '7']}
    assert audit(db, 'incus.project.limits_changed') == []
    [(user, said)] = audit(db, 'incus.project.limits_change_unknown')
    assert user == 'root' and 'limits.instances: (none) -> 7' in said and 'could not be read back' in said
    r = _set(client, 'tenant-c', {'limits.instances': '9'}, etag=etag)
    assert r.get_json()['code'] == 'INCUS_PROJECT_BUSY'
    assert len(writes(fake, '/1.0/projects/tenant-c')) == 1
    fake.faults.remove(f)
    # read: the PUT is there, the outcome known, the claim goes
    assert not held('tenant-c')


def test_a_tenant_reads_the_limits_of_its_project_and_writes_none(app_lab, seed):
    api, mgr, fake = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-a': ['pool.admin', 'vm.create']}, permissions=['cluster.view'])
    r = tina.get(f'{BASE}/tenant-a/limits')
    assert r.status_code == 200 and r.get_json()['project'] == 'tenant-a', r.get_json()
    assert tina.get(f'{BASE}/tenant-b/limits').status_code == 403
    fake.clear_calls()
    r = tina.put(f'{BASE}/tenant-a/limits', json={'etag': 'a' * 64, 'limits': {'limits.instances': '9'}})
    assert r.status_code == 403
    assert tina.get(f'{BASE}/tenant-a').status_code == 403
    assert fake.calls == []


def test_the_limits_of_proxmox_ve_are_no_route(api, seed):
    pve = api.make_fake_manager(cluster_id='cluster_1')
    api.set_manager('cluster_1', pve)
    r = admin(api, seed).put('/api/clusters/cluster_1/incus/projects/gold/limits',
                             json={'etag': 'a' * 64, 'limits': {'limits.cpu': '1'}})
    assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
    r = admin(api, seed, 'root2').get('/api/clusters/cluster_1/incus/projects/gold/limits')
    assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
    assert not pve.set_project_limits.called and not pve.project_limits.called


@pytest.mark.parametrize('text', [
    "Can't change limits.instances in project \"p\": \"limits.instances\" is too low: there currently are 2 total "
    "instances in project \"p\"",
    "Can't change \"limits.virtual-machines\" in project \"p\": \"limits.virtual-machines\" is too low: there "
    "currently are 1 instances of type virtual-machine in project \"p\"",
    '"limits.disk.pool.local" is too low: current total is "10.0GiB"',
    'Instance "c1" in project "p" has no "limits.cpu" config, either directly or via a profile',
    'Instance "c1" in project "p" has no "size" config set on the root device either directly or via a profile',
    'Custom volume "v1" in project "p" has no "size" config set',
    'Conflict detected when changing "restricted.containers.privilege" in project "p": Privileged containers are '
    'forbidden',
    'Failed parsing "limits.memory" for instance "c1" in project "p"',
])
def test_the_texts_incus_refuses_a_limit_write_with_are_a_limit(text):
    assert pj.limit_refused(text)
    assert not pj.limit_refused('Failed creating project "p": database is locked')
