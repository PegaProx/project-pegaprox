"""The protocol fake for phase 4b (tests/_incus_fake_admin.py, the resources of
_incus_fake_store.py, the scripts of _incus_ssh_fake.py and their seams in _incus_fake.py),
one case per rule the slices of 4b build on: profiles, projects and their limits, the
warnings, the whole /1.0/resources, the answers of a member to the hardening checks and to the
CVE scan, and regenerated host keys.

Through the real IncusClient over the pinned TLS port, and paramiko against the SSH fake. Where
a rule comes from is in the module docstrings (lxc/incus v7.0.2, the lab's version); the ETags
are computed here from the documents, not taken from the fake.

MK Dec 2026
"""
import hashlib
import json

import paramiko
import pytest

from _incus_env import lab_fake
from _incus_fake import IncusFake
from _incus_ssh_fake import DEFAULT_CIS, IncusSshFake, make_ssh_key
from pegaprox.core.incus_client import IncusClient, IncusError, api_path
from pegaprox.core.incus_identity import generate_identity

PROFILE_ROOT = {'path': '/', 'pool': 'local', 'type': 'disk'}
PROFILE_NIC = {'name': 'eth0', 'network': 'incusbr0', 'type': 'nic'}
RESOURCE_PARTS = {'cpu', 'memory', 'gpu', 'network', 'storage', 'usb', 'pci', 'system', 'load', 'serial'}
WARNING_FIELDS = {'uuid', 'location', 'project', 'type', 'count', 'first_seen_at', 'last_seen_at', 'last_message',
                  'severity', 'entity_url', 'status'}


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


@pytest.fixture(scope='module')
def tenant_ident():
    return generate_identity('tenant-a')


def _client(fake, ident):
    return IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem)


@pytest.fixture
def lab(ident, tenant_ident):
    """The lab, all three members online; .c an unrestricted client, .t one restricted to tenant-a."""
    with lab_fake(incus3='Online') as fake:
        fake.trust(ident.cert_pem)
        fake.trust(tenant_ident.cert_pem, name='tenant-a', restricted=True, projects=['tenant-a'])
        fake.c, fake.t = _client(fake, ident), _client(fake, tenant_ident)
        try:
            yield fake
        finally:
            fake.c.close()
            fake.t.close()


def _err(fn):
    with pytest.raises(IncusError) as e:
        fn()
    return e.value.status, e.value.message


def _etag(doc):
    """util.EtagHash as Go writes it: json.Encoder (sorted map keys, no spaces, a newline)."""
    return hashlib.sha256((json.dumps(doc, sort_keys=True, separators=(',', ':')) + '\n').encode()).hexdigest()


def _profile(c, name, project=None):
    md, etag = c.get_etag(api_path('profiles', name), project=project)
    return md, etag.strip('"')


def _project(c, name):
    md, etag = c.get_etag(api_path('projects', name))
    return md, etag.strip('"')


def _done(c, r, timeout=10):
    return c.wait(r, timeout=timeout, check=False)


# ---------------------------------------------------------------------------
# profiles
# ---------------------------------------------------------------------------

def test_a_profile_carries_the_etag_of_its_config_description_and_devices(lab):
    """profileGet: ETag of [config, description, devices]; used_by names the guests of every
    project that uses the profile project; a list of URLs names the project of a profile."""
    lab.profiles[('default', 'default')]['config']['user.note'] = 'a<b&c'
    md, etag = _profile(lab.c, 'default')
    want = hashlib.sha256((json.dumps([md['config'], md['description'], md['devices']], sort_keys=True,
                                      separators=(',', ':')).replace('<', '\\u003c').replace('&', '\\u0026')
                           + '\n').encode()).hexdigest()
    assert etag == want == lab.profile_etag('default')
    assert md['project'] == 'default' and md['devices'] == {'root': PROFILE_ROOT, 'eth0': PROFILE_NIC}
    assert md['used_by'] == ['/1.0/instances/web1', '/1.0/instances/web1?project=tenant-a', '/1.0/instances/vm1',
                             '/1.0/instances/alp1']
    lab.add_project('tenant-x')
    lab.add_profile('own', project='tenant-x')
    assert set(lab.c.get(api_path('profiles'), project='tenant-x')) == {'/1.0/profiles/default?project=tenant-x',
                                                                        '/1.0/profiles/own?project=tenant-x'}
    assert _err(lambda: lab.c.get(api_path('profiles', 'nosuch'))) == (404, 'Fetch profile: Profile not found')
    assert _err(lambda: lab.c.get(api_path('profiles'), project='nosuch')) == (
        404, 'Failed loading project "nosuch": Project not found')


def test_a_stale_if_match_is_412_and_a_write_without_one_is_not_checked(lab):
    """EtagCheck: 412 "ETag doesn't match: <current> vs <sent>" for PUT and PATCH; no
    If-Match, no check (http.go:83-85): the write goes through over a change in between."""
    md, old = _profile(lab.c, 'extra-nic')
    lab.c.patch(api_path('profiles', 'extra-nic'), {'config': {'user.a': '1'}}, etag=old)
    now = _profile(lab.c, 'extra-nic')[1]
    for method in (lab.c.put, lab.c.patch):
        assert _err(lambda: method(api_path('profiles', 'extra-nic'), {'config': {}}, etag=old)) == (
            412, f"ETag doesn't match: {now} vs {old}")
    assert lab.profiles[('default', 'extra-nic')]['config'] == {'user.a': '1'}
    lab.c.put(api_path('profiles', 'extra-nic'), {'config': {'user.b': '2'}, 'devices': md['devices']})
    assert lab.profiles[('default', 'extra-nic')]['config'] == {'user.b': '2'}


def test_put_replaces_and_patch_keeps_what_it_is_not_given(lab):
    """profilePut replaces config, description and devices; profilePatch merges both maps, a
    config key set to "" goes (empty values are not stored), a device cannot go."""
    lab.c.patch(api_path('profiles', 'extra-nic'), {'config': {'limits.cpu': '2', 'user.x': 'y'}})
    lab.c.patch(api_path('profiles', 'extra-nic'), {'config': {'user.x': ''}, 'devices': {}})
    prof = lab.profiles[('default', 'extra-nic')]
    assert prof['config'] == {'limits.cpu': '2'} and set(prof['devices']) == {'eth1'}
    assert prof['description'] == 'A second NIC on incusbr1'
    assert _err(lambda: lab.c.patch(api_path('profiles', 'extra-nic'), {'devices': {'eth1': None}}))[0] == 400
    lab.c.put(api_path('profiles', 'extra-nic'), {'config': {'user.only': '1'}})
    assert prof['config'] == {'user.only': '1'} and prof['devices'] == {} and prof['description'] == ''


def test_a_project_without_features_profiles_reads_and_writes_the_profiles_of_default(lab):
    """ProfileProject: tenant-a (features.profiles false, the lab) has no profile of its own;
    ?project=tenant-a reads, changes and creates the profiles of default, and the create's
    Location says so (no ?project)."""
    assert not [k for k in lab.profiles if k[0] == 'tenant-a']
    md, etag = _profile(lab.c, 'default', project='tenant-a')
    assert md['project'] == 'default' and etag == lab.profile_etag('default')
    lab.c.put(api_path('profiles', 'default'), dict(md, config={'limits.memory': '1GiB'}), project='tenant-a',
              etag=etag)
    assert lab.profiles[('default', 'default')]['config'] == {'limits.memory': '1GiB'}
    assert lab._expanded(lab.instance('vm1'))[0]['limits.memory'] == '384MiB'     # its own key wins
    assert lab._expanded(lab.instance('web1', 'tenant-a'))[0]['limits.memory'] == '1GiB'
    r = lab.c.post(api_path('profiles'), {'name': 'tp'}, project='tenant-a')
    assert r.http_status == 201 and r.location == '/1.0/profiles/tp' and ('default', 'tp') in lab.profiles
    lab.add_profile('seeded', project='tenant-b')     # as the CLI makes it
    assert ('default', 'seeded') in lab.profiles and ('tenant-b', 'seeded') not in lab.profiles


def test_default_is_never_renamed_or_deleted(lab):
    """profilePost and profileDelete refuse default before anything else (403)."""
    assert _err(lambda: lab.c.post(api_path('profiles', 'default'), {'name': 'x'})) == (
        403, 'The "default" profile cannot be renamed')
    assert _err(lambda: lab.c.delete(api_path('profiles', 'default'))) == (
        403, 'The "default" profile cannot be deleted')
    assert ('default', 'default') in lab.profiles


def test_a_profile_in_use_is_not_deleted_and_one_without_users_is(lab):
    """profileDelete: 500 "Profile is currently in use" while a guest has it; 404 for none."""
    assert _err(lambda: lab.c.delete(api_path('profiles', 'extra-nic'))) == (500, 'Profile is currently in use')
    lab.instance('alp1')['profiles'] = ['default']
    assert lab.c.delete(api_path('profiles', 'extra-nic')).http_status == 200
    assert ('default', 'extra-nic') not in lab.profiles
    assert _err(lambda: lab.c.delete(api_path('profiles', 'extra-nic'))) == (404, 'Profile not found')


def test_a_rename_takes_the_guests_along_and_refuses_a_taken_name(lab):
    """profilePost: sync 201 with the new Location; the guests' lists show the new name; a
    taken name 500 'Profile "n" already exists', a missing one 500 '... doesn't exist'."""
    r = lab.c.post(api_path('profiles', 'extra-nic'), {'name': 'two-nics'})
    assert r.http_status == 201 and r.location == '/1.0/profiles/two-nics'
    assert lab.instance('alp1')['profiles'] == ['default', 'two-nics']
    assert _profile(lab.c, 'two-nics')[0]['used_by'] == ['/1.0/instances/alp1']
    lab.add_profile('other')
    assert _err(lambda: lab.c.post(api_path('profiles', 'other'), {'name': 'two-nics'})) == (
        500, 'Profile "two-nics" already exists')
    assert _err(lambda: lab.c.post(api_path('profiles', 'gone'), {'name': 'x'})) == (
        500, 'Profile "gone" doesn\'t exist')
    assert _err(lambda: lab.c.post(api_path('profiles', 'other'), {'name': 'a/b'})) == (
        400, 'Invalid profile name: Name contains invalid character "/"')


def test_a_create_is_refused_with_the_texts_of_incus(lab):
    """profilesPost: the quick checks (400) and the duplicate (500, not 409)."""
    def post(body):
        return _err(lambda: lab.c.post(api_path('profiles'), body))
    assert post({'name': ''}) == (400, 'No name provided')
    assert post({'name': '-x'}) == (
        400, 'Invalid profile name: Names must start and end with an alphanumeric character')
    assert post({'name': 'p', 'config': {'volatile.x': '1'}}) == (400, 'Volatile keys can only be set on instances')
    assert post({'name': 'p', 'config': {'image.os': 'x'}}) == (400, 'Image keys can only be set on instances')
    assert post({'name': 'p', 'devices': {'d': {'path': '/x'}}}) == (
        400, 'Device validation failed for "d": Missing device type in config')
    assert post({'name': 'extra-nic'}) == (500, 'Error inserting "extra-nic" into database: The profile already exists')
    r = lab.c.post(api_path('profiles'), {'name': 'p', 'config': {'limits.cpu': 2}})
    assert r.http_status == 201 and lab.profiles[('default', 'p')]['config'] == {'limits.cpu': '2'}


def test_a_change_a_guest_fails_on_is_saved_all_the_same(lab):
    """doProfileUpdate: the profile is written, then each guest updated; one that fails gives
    500 with the text of profiles_utils.go, and the change stays."""
    lab.fail_profile_apply('alp1', 'Failed to update device "eth1": the fake was told to fail')
    status, text = _err(lambda: lab.c.patch(api_path('profiles', 'extra-nic'), {'config': {'user.k': 'v'}}))
    # the client folds the lines of an error into one
    assert (status, text) == (500, 'The following instances failed to update (profile change still saved): '
                                   '- Project: default, Instance: alp1: Failed to update device "eth1": the fake '
                                   'was told to fail')
    assert lab.calls[-1].method == 'PATCH' and not lab._apply_failures
    assert _profile(lab.c, 'extra-nic')[0]['config'] == {'user.k': 'v'}


def test_the_root_pool_a_guest_takes_from_the_profile_does_not_change(lab):
    """doProfileUpdate: a new root pool while a guest has its root from this profile 500 "At
    least one instance relies on this profile's root disk device"; nothing written."""
    lab.add_pool('fast', driver='dir')
    md, etag = _profile(lab.c, 'default')
    devices = dict(md['devices'], root=dict(PROFILE_ROOT, pool='fast'))
    assert _err(lambda: lab.c.put(api_path('profiles', 'default'), dict(md, devices=devices), etag=etag)) == (
        500, "At least one instance relies on this profile's root disk device")
    assert lab.profiles[('default', 'default')]['devices']['root']['pool'] == 'local'
    lab.add_profile('spare', devices={'root': PROFILE_ROOT})
    lab.c.put(api_path('profiles', 'spare'), {'devices': {'root': dict(PROFILE_ROOT, pool='fast')}})
    assert lab.profiles[('default', 'spare')]['devices']['root']['pool'] == 'fast'


def test_a_restricted_certificate_reads_the_profiles_of_default_and_changes_none(lab):
    """driver_tls.go: the profiles of default are an inherited view (GET 200 through tenant-a),
    a change of one is CanEdit on default (403); a create is checked against the project asked
    (tenant-a) and lands in default; used_by names only guests of its own projects."""
    md, etag = _profile(lab.t, 'default', project='tenant-a')
    assert md['used_by'] == ['/1.0/instances/web1?project=tenant-a']
    for call in (lambda: lab.t.put(api_path('profiles', 'default'), {'config': {}}, project='tenant-a'),
                 lambda: lab.t.patch(api_path('profiles', 'default'), {'config': {}}, project='tenant-a'),
                 lambda: lab.t.delete(api_path('profiles', 'extra-nic'), project='tenant-a')):
        assert _err(call) == (403, 'User does not have permission for project "default"')
    r = lab.t.post(api_path('profiles'), {'name': 'mine'}, project='tenant-a')
    assert r.http_status == 201 and ('default', 'mine') in lab.profiles
    assert _err(lambda: lab.t.post(api_path('profiles'), {'name': 'x'}, project='tenant-b')) == (
        403, 'User does not have permission for project "tenant-b"')
    assert lab.t.get(api_path('profiles'), project='tenant-b') == []


def test_a_profile_change_is_checked_against_the_limits_of_its_project(lab):
    """AllowProfileUpdate: the guests of the profile project with the profile as it would be."""
    lab.projects['default']['config']['limits.cpu'] = '4'
    for inst in lab.instances.values():
        inst['config']['limits.cpu'] = '1'
    lab.c.patch(api_path('profiles', 'extra-nic'), {'config': {'limits.cpu': '1'}})
    lab.instance('alp1')['config'].pop('limits.cpu')
    assert _err(lambda: lab.c.patch(api_path('profiles', 'extra-nic'), {'config': {'limits.cpu': '9'}})) == (
        500, 'Failed checking if profile update allowed: Reached maximum aggregate value "4" for "limits.cpu" in '
             'project "default"')
    assert lab.profiles[('default', 'extra-nic')]['config'] == {'limits.cpu': '1'}


def test_a_lost_answer_of_a_profile_write_is_a_write_that_happened(lab):
    """The fault kind 'lost': the write is done, the answer never comes (a reset)."""
    lab.fail('/1.0/profiles/extra-nic', kind='lost', method='PATCH')
    with pytest.raises(IncusError) as e:
        lab.c.patch(api_path('profiles', 'extra-nic'), {'config': {'user.lost': '1'}})
    assert e.value.status is None
    assert _profile(lab.c, 'extra-nic')[0]['config'] == {'user.lost': '1'}


# ---------------------------------------------------------------------------
# projects
# ---------------------------------------------------------------------------

def test_a_project_carries_an_etag_and_a_create_gets_the_default_features(lab):
    """projectsPost: features.images, profiles, storage.volumes and storage.buckets true unless
    said; features.profiles true makes its default profile, without devices; projectGet: the
    ETag of [description, config]."""
    r = lab.c.post(api_path('projects'), {'name': 'tenant-c', 'description': 'C'})
    assert r.http_status == 201 and r.location == '/1.0/projects/tenant-c'
    md, etag = _project(lab.c, 'tenant-c')
    assert md['config'] == {k: 'true' for k in ('features.images', 'features.profiles', 'features.storage.volumes',
                                                'features.storage.buckets')}
    assert etag == _etag(['C', md['config']]) == lab.project_etag('tenant-c')
    assert md['used_by'] == ['/1.0/profiles/default?project=tenant-c']
    assert lab.profiles[('tenant-c', 'default')] == {'name': 'default', 'project': 'tenant-c', 'config': {},
                                                     'devices': {},
                                                     'description': 'Default Incus profile for project tenant-c'}
    preset = {'features.images': 'false', 'features.profiles': 'false', 'features.storage.volumes': 'true',
              'features.storage.buckets': 'true', 'features.networks': 'false'}
    lab.c.post(api_path('projects'), {'name': 'tenant-d', 'config': preset})
    assert lab.projects['tenant-d']['config'] == preset and not [k for k in lab.profiles if k[0] == 'tenant-d']


def test_a_project_create_is_refused_with_the_texts_of_incus(lab):
    """projectsPost: name, key and value checks 400, restricted without own profiles 400, OVN
    400, a taken name 409."""
    def post(body):
        return _err(lambda: lab.c.post(api_path('projects'), body))
    assert post({'name': 'a b'}) == (400, 'Invalid project name: Name cannot contain white space')
    assert post({'name': 'a_b'}) == (400, 'Project names may not contain underscores')
    assert post({'name': 'p', 'config': {'limits.nonsense': '1'}}) == (
        400, 'Invalid project configuration key "limits.nonsense"')
    assert post({'name': 'p', 'config': {'limits.instances': 'many'}}) == (
        400, 'Invalid project configuration key "limits.instances" value: Invalid value for uint32 "many": '
             'strconv.ParseUint: parsing "many": invalid syntax')
    assert post({'name': 'p', 'config': {'limits.memory': '1.5GiB'}}) == (
        400, 'Invalid project configuration key "limits.memory" value: Invalid value: 1.5GiB')
    assert post({'name': 'p', 'config': {'restricted.containers.nesting': 'maybe'}}) == (
        400, 'Invalid project configuration key "restricted.containers.nesting" value: Invalid value "maybe" '
             '(not one of [block allow])')
    assert post({'name': 'p', 'config': {'restricted': 'true', 'features.profiles': 'false'}}) == (
        400, 'Projects without their own profiles cannot be restricted')
    assert post({'name': 'p', 'config': {'features.networks': 'true'}}) == (
        400, 'OVN is required for projects with "features.networks" enabled')
    assert post({'name': 'tenant-a'}) == (
        409, 'Failed creating project "tenant-a": Failed adding database record: This "Project" entry already exists')
    assert 'p' not in lab.projects


def test_a_patch_of_7_0_2_keeps_only_the_config_it_sends(lab):
    """projectPatch of 7.0.2 (api_project.go:760): with a config in the body the stored config
    is that config alone. On an empty project the features go (and its default profile with
    features.profiles); on tenant-a (web1 in it) the feature change is refused. Without a
    config the old one stays; a later release (project_patch_merges) merges."""
    lab.c.post(api_path('projects'), {'name': 'tenant-c'})
    etag = _project(lab.c, 'tenant-c')[1]
    lab.c.patch(api_path('projects', 'tenant-c'), {'config': {'limits.instances': '3'}}, etag=etag)
    assert lab.projects['tenant-c']['config'] == {'limits.instances': '3'}
    assert ('tenant-c', 'default') not in lab.profiles
    assert _err(lambda: lab.c.patch(api_path('projects', 'tenant-a'), {'config': {'limits.instances': '3'}})) == (
        400, 'Project feature "features.images" cannot be enabled on non-empty projects')
    before = dict(lab.projects['tenant-a']['config'])
    lab.c.patch(api_path('projects', 'tenant-a'), {'description': 'A'})
    assert lab.projects['tenant-a']['config'] == before and lab.projects['tenant-a']['description'] == 'A'
    lab.project_patch_merges = True
    lab.c.patch(api_path('projects', 'tenant-a'), {'config': {'limits.instances': '3'}})
    assert lab.projects['tenant-a']['config'] == dict(before, **{'limits.instances': '3'})


def test_a_put_replaces_the_config_and_a_stale_etag_is_412(lab):
    """projectPut: the body is the whole config (a key it leaves out goes); EtagCheck 412."""
    lab.instance('web1', 'tenant-a')['config']['limits.memory'] = '256MiB'
    md, etag = _project(lab.c, 'tenant-a')
    lab.c.put(api_path('projects', 'tenant-a'), {'description': 'x', 'config': dict(md['config'],
                                                                                    **{'limits.memory': '2GiB'})},
              etag=etag)
    now = _project(lab.c, 'tenant-a')[1]
    assert _err(lambda: lab.c.put(api_path('projects', 'tenant-a'), {'config': md['config']}, etag=etag)) == (
        412, f"ETag doesn't match: {now} vs {etag}")
    assert lab.projects['tenant-a']['config']['limits.memory'] == '2GiB'
    lab.c.put(api_path('projects', 'tenant-a'), {'config': dict(md['config'])})
    assert 'limits.memory' not in lab.projects['tenant-a']['config']


def test_the_features_of_default_and_of_a_project_with_guests_stay(lab):
    """projectChange: no feature change on default; on a project in use none switched off, and
    none on but networks.zones (CanEnableNonEmpty)."""
    cfg = dict(lab.projects['default']['config'], **{'features.images': 'false'})
    assert _err(lambda: lab.c.put(api_path('projects', 'default'), {'config': cfg})) == (
        400, "You can't change the features of the default project")
    cfg = dict(lab.projects['tenant-a']['config'], **{'features.profiles': 'true'})
    assert _err(lambda: lab.c.put(api_path('projects', 'tenant-a'), {'config': cfg})) == (
        400, 'Project feature "features.profiles" cannot be enabled on non-empty projects')
    lab.add_project('tenant-x')
    lab.add_instance('x1', project='tenant-x')
    cfg = dict(lab.projects['tenant-x']['config'], **{'features.images': 'false'})
    assert _err(lambda: lab.c.put(api_path('projects', 'tenant-x'), {'config': cfg})) == (
        400, 'Project feature "features.images" cannot be disabled on non-empty projects')
    lab.c.put(api_path('projects', 'tenant-x'), {'config': dict(lab.projects['tenant-x']['config'],
                                                                **{'features.networks.zones': 'true'})})
    assert lab.projects['tenant-x']['config']['features.networks.zones'] == 'true'


def test_a_limit_under_what_the_project_holds_is_refused(lab):
    """AllowProjectUpdate (each a 500): the counts and the aggregates against what is there,
    a guest without the key, limits.disk.pool.<pool> unchecked, a restricted.* conflict."""
    lab.add_project('tenant-x')
    lab.add_instance('c1', project='tenant-x', config={'limits.memory': '1GiB'})
    lab.add_instance('c2', project='tenant-x', config={'limits.memory': '512MiB'})
    lab.add_instance('v1', project='tenant-x', itype='virtual-machine', config={'limits.memory': '1GiB'})

    def put(**keys):
        return _err(lambda: lab.c.put(api_path('projects', 'tenant-x'),
                                      {'config': dict(lab.projects['tenant-x']['config'], **keys)}))
    assert put(**{'limits.instances': '2'}) == (
        500, 'Can\'t change limits.instances in project "tenant-x": "limits.instances" is too low: there currently '
             'are 3 total instances in project "tenant-x"')
    assert put(**{'limits.containers': '1'}) == (
        500, 'Can\'t change "limits.containers" in project "tenant-x": "limits.containers" is too low: there currently '
             'are 2 instances of type container in project "tenant-x"')
    assert put(**{'limits.memory': '2GiB'}) == (500, '"limits.memory" is too low: current total is "2.5GiB"')
    assert put(**{'limits.cpu': '8'}) == (
        500, 'Instance "c1" in project "tenant-x" has no "limits.cpu" config, either directly or via a profile')
    lab.instance('c1', 'tenant-x')['config']['security.nesting'] = 'true'
    assert put(**{'restricted.snapshots': 'allow'}) == (
        500, 'Conflict detected when changing "restricted.snapshots" in project "tenant-x": Invalid value "true" for '
             'config "security.nesting" on container "c1" of project "tenant-x": Container nesting is forbidden')
    lab.c.put(api_path('projects', 'tenant-x'), {'config': dict(lab.projects['tenant-x']['config'],
                                                                **{'limits.memory': '3GiB',
                                                                   'limits.disk.pool.local': '1MiB'})})
    assert lab.projects['tenant-x']['config']['limits.memory'] == '3GiB'


def test_restricted_needs_the_project_to_have_its_own_profiles(lab):
    """projectValidateConfig: restricted=true where features.profiles is false 400."""
    cfg = dict(lab.projects['tenant-a']['config'], restricted='true')
    assert _err(lambda: lab.c.put(api_path('projects', 'tenant-a'), {'config': cfg})) == (
        400, 'Projects without their own profiles cannot be restricted')
    assert 'restricted' not in lab.projects['tenant-a']['config']


def test_a_rename_is_an_operation_and_only_an_empty_project_is_renamed(lab):
    """projectPost: default 403 at once; else 202 and an operation "Renaming project" of no
    project that fails with the text of Incus, or moves the project and its profiles."""
    assert _err(lambda: lab.c.post(api_path('projects', 'default'), {'name': 'x'})) == (
        403, "The 'default' project cannot be renamed")
    r = lab.c.post(api_path('projects', 'tenant-a'), {'name': 'tenant-z'})
    op = _done(lab.c, r)
    assert r.http_status == 202 and op['description'] == 'Renaming project'
    assert (op['status'], op['err']) == ('Failure', 'Only empty projects can be renamed')
    assert lab.operations[op['id']].project == ''
    op = _done(lab.c, lab.c.post(api_path('projects', 'tenant-b'), {'name': 'tenant-a'}))
    assert op['err'] == 'A project named "tenant-a" already exists'
    lab.c.post(api_path('projects'), {'name': 'tenant-c'})
    assert _done(lab.c, lab.c.post(api_path('projects', 'tenant-c'), {'name': 'tenant-e'}))['status'] == 'Success'
    assert 'tenant-c' not in lab.projects and ('tenant-e', 'default') in lab.profiles


def test_a_delete_takes_an_empty_project_and_force_takes_everything_in_it(lab):
    """projectDelete: default 403, a missing one 404, one with guests 500 "Only empty projects
    can be removed."; ?force=true deletes every instance of it - the fake records each DELETE
    and what a force took."""
    assert _err(lambda: lab.c.delete(api_path('projects', 'default'))) == (
        403, "The 'default' project cannot be deleted")
    assert _err(lambda: lab.c.delete(api_path('projects', 'nosuch'))) == (
        404, 'Fetch project "nosuch": Project not found')
    assert _err(lambda: lab.c.delete(api_path('projects', 'tenant-a'))) == (500, 'Only empty projects can be removed.')
    assert ('tenant-a', 'web1') in lab.instances
    assert lab.c.delete(api_path('projects', 'tenant-b')).http_status == 200 and 'tenant-b' not in lab.projects
    lab.c.delete(api_path('projects', 'tenant-a'), params={'force': 'true'})
    assert 'tenant-a' not in lab.projects and ('tenant-a', 'web1') not in lab.instances
    assert [(d['project'], d['force']) for d in lab.project_deletes] == [
        ('default', False), ('nosuch', False), ('tenant-a', False), ('tenant-b', False), ('tenant-a', True)]
    assert lab.project_deletes[-1]['removed'] == ['/1.0/instances/web1?project=tenant-a']


def test_a_restricted_certificate_writes_no_project(lab):
    """driver_tls.go: a project change is CanEdit on a project, a create CanCreateProjects on
    the server: 403 "Certificate is restricted" for each, nothing changed."""
    for call in (lambda: lab.t.post(api_path('projects'), {'name': 'tenant-c'}),
                 lambda: lab.t.put(api_path('projects', 'tenant-a'), {'config': {}}),
                 lambda: lab.t.patch(api_path('projects', 'tenant-a'), {'config': {}}),
                 lambda: lab.t.post(api_path('projects', 'tenant-a'), {'name': 'z'}),
                 lambda: lab.t.delete(api_path('projects', 'tenant-a'))):
        assert _err(call) == (403, 'Certificate is restricted')
    assert 'tenant-c' not in lab.projects and lab.projects['tenant-a']['config']['features.images'] == 'false'
    assert lab.project_deletes == []


# ---------------------------------------------------------------------------
# warnings
# ---------------------------------------------------------------------------

def test_the_warnings_have_the_fields_and_statuses_of_7_0_2(lab):
    """warningsGet: every project without ?project, an exact one with it; recursion 0 URLs (null
    for none), 1 the rows; severity of the type; the filter of Incus (field eq|ne value)."""
    assert lab.c.get(api_path('warnings')) is None and lab.c.get(api_path('warnings'), recursion=1) == []
    pool = lab.add_warning('Storage pool unavailable', 'Failed mounting pool "fast"', location='incus-2')
    auto = lab.add_warning('Failed to autostart instance', 'Failed to start', location='incus-1', project='tenant-a',
                           entity_url='/1.0/instances/web1?project=tenant-a', status='acknowledged')
    lab.add_warning('Offline cluster member', 'old', location='incus-1', status='resolved')
    rows = {w['uuid']: w for w in lab.c.get(api_path('warnings'), recursion=1)}
    assert len(rows) == 3 and all(set(w) == WARNING_FIELDS for w in rows.values())
    assert rows[pool['uuid']]['severity'] == 'high' and rows[auto['uuid']]['severity'] == 'low'
    assert {w['status'] for w in rows.values()} == {'new', 'acknowledged', 'resolved'}
    assert lab.c.get(api_path('warnings'), project='tenant-a') == [f'/1.0/warnings/{auto["uuid"]}']
    got = lab.c.get(api_path('warnings'), recursion=1, params={'filter': 'status ne resolved'})
    assert {w['uuid'] for w in got} == {pool['uuid'], auto['uuid']}
    assert lab.c.get(api_path('warnings', pool['uuid']))['type'] == 'Storage pool unavailable'
    assert _err(lambda: lab.c.get(api_path('warnings', 'nosuch'))) == (404, 'Warning not found')


def test_a_restricted_certificate_reads_no_warning(lab):
    """warningsCmd needs server can_edit: a restricted certificate 403, also with none there."""
    lab.add_warning('Network unavailable', 'x')
    assert _err(lambda: lab.t.get(api_path('warnings'), recursion=1)) == (403, 'Certificate is restricted')
    assert _err(lambda: lab.t.get(api_path('warnings'), project='tenant-a')) == (403, 'Certificate is restricted')


def test_an_offline_member_is_written_by_the_member_that_heartbeats(lab):
    """heartbeat.go: the reporter (the leader, incus-2 in the lab) writes "Offline cluster
    member" with entity_url "" and the address of the member that is down in last_message;
    its next good heartbeat resolves its own row only; again down: the same row, count + 1."""
    lab.set_member('incus-3', url='https://192.168.1.63:8443')
    lab.member_down('incus-3')
    rows = lab.c.get(api_path('warnings'), recursion=1)
    assert [(w['type'], w['location'], w['entity_url'], w['severity'], w['status'], w['count']) for w in rows] == [
        ('Offline cluster member', 'incus-2', '', 'low', 'new', 1)]
    assert rows[0]['last_message'] == ('Failed to send heartbeat request: Put "https://192.168.1.63:8443/internal/'
                                       'database": context deadline exceeded (Client.Timeout exceeded while '
                                       'awaiting headers)')
    other = lab.offline_member_warning('incus-3', reporter='incus-1')
    lab.member_up('incus-3')
    by = {w['location']: w for w in lab.c.get(api_path('warnings'), recursion=1)}
    assert by['incus-2']['status'] == 'resolved' and by['incus-1']['status'] == 'new' and other['count'] == 1
    lab.member_down('incus-3')
    by = {w['location']: w for w in lab.c.get(api_path('warnings'), recursion=1)}
    assert (by['incus-2']['status'], by['incus-2']['count']) == ('new', 2) and len(by) == 2


def test_a_warning_write_is_recorded_and_checked_as_incus_checks_it(lab):
    """warningPut: new or acknowledged only (403 for resolved), 400 for another word, 404 for
    none; the fake records every write (PegaProx acknowledges nothing, D19)."""
    w = lab.add_warning('Network unavailable', 'x')
    assert _err(lambda: lab.c.put(api_path('warnings', w['uuid']), {'status': 'resolved'})) == (
        403, 'Status may only be set to "acknowledge" or "new"')
    assert _err(lambda: lab.c.put(api_path('warnings', w['uuid']), {'status': 'gone'})) == (
        400, 'Invalid warning type "gone"')
    lab.c.patch(api_path('warnings', w['uuid']), {'status': 'acknowledged'})
    assert w['status'] == 'acknowledged'
    assert [(x['method'], x['uuid']) for x in lab.warning_writes] == [('PUT', w['uuid'])] * 2 + [('PATCH', w['uuid'])]
    assert _err(lambda: lab.c.put(api_path('warnings', 'nosuch'), {'status': 'new'})) == (404, 'Warning not found')


# ---------------------------------------------------------------------------
# resources
# ---------------------------------------------------------------------------

def test_the_resources_of_a_member_are_the_whole_document(lab):
    """api10ResourcesGet: api.Resources of the member asked, every part; load without JSON tags;
    totals match the lists; a restricted certificate may read it; an offline member 503."""
    lab.add_disk('incus-2', 'sdc', size=5 << 30)
    res = lab.c.get(api_path('resources'), target='incus-2')
    assert set(res) == RESOURCE_PARTS
    assert set(res['load']) == {'Average1Min', 'Average5Min', 'Average10Min', 'Processes'}
    assert res['cpu']['total'] == 8 and len(res['cpu']['sockets'][0]['cores']) == 8
    assert {'name', 'vendor', 'socket', 'cache', 'cores', 'frequency', 'address_sizes'} <= set(res['cpu']['sockets'][0])
    assert res['memory']['total'] == 32 << 30 and res['memory']['used'] == 8 << 30 and 'free' not in res['memory']
    assert set(res['system']) == {'uuid', 'vendor', 'product', 'family', 'version', 'sku', 'serial', 'type',
                                  'firmware', 'chassis', 'motherboard'}
    assert res['system']['type'] == 'virtual-machine' and res['system']['firmware']['vendor'] == 'SeaBIOS'
    for part, key in (('gpu', 'cards'), ('network', 'cards'), ('storage', 'disks'), ('usb', 'devices'),
                      ('pci', 'devices'), ('serial', 'devices')):
        assert res[part]['total'] == len(res[part][key]), part
    assert [d['id'] for d in res['storage']['disks']] == ['sda', 'sdb', 'sdc']
    assert res['network']['cards'][0]['ports'][0]['id'] == 'ens18'
    assert lab.t.get(api_path('resources'), target='incus-2')['cpu']['total'] == 8
    lab.member_down('incus-3')
    assert _err(lambda: lab.c.get(api_path('resources'), target='incus-3')) == (
        503, 'Cluster member "incus-3" is offline')
    assert _err(lambda: lab.c.get(api_path('resources'), target='nosuch')) == (404, 'Cluster member not found')


def test_a_member_with_many_devices_answers_a_large_document(lab):
    """grow_hardware: rows past any bound of a reader, long texts; the totals follow."""
    lab.grow_hardware('incus-1', gpus=40, nics=70, ports=20, usb=150, pci=300, disks=3, text='x' * 500)
    res = lab.c.get(api_path('resources'), target='incus-1', max_bytes=8 << 20)
    totals = tuple(res[part]['total'] for part in ('gpu', 'network', 'usb', 'pci'))
    assert totals == (41, 71, 151, 309)
    assert len(res['network']['cards'][-1]['ports']) == 21 and res['storage']['total'] == 5
    assert res['pci']['devices'][-1]['product'] == 'x' * 500
    assert len(json.dumps(res)) > 512 << 10


def test_a_standalone_server_grows_disks_as_a_member_does():
    fake = IncusFake(clustered=False).start()
    try:
        fake.grow_hardware(disks=2, gpus=1)
        ident = generate_identity('pegaprox')
        fake.trust(ident.cert_pem)
        with _client(fake, ident) as c:
            res = c.get(api_path('resources'))
        assert [d['id'] for d in res['storage']['disks']] == ['sda', 'nvme0n1', 'nvme1n1']
        assert res['storage']['total'] == 3 and res['gpu']['total'] == 2
    finally:
        fake.stop()


def test_a_member_name_the_fake_does_not_have_holds_no_hardware():
    """A named member that is not in the table is a mistake of the test, not the standalone
    server: the hardware and the disks of one raise alike."""
    fake = IncusFake()
    with pytest.raises(KeyError):
        fake.hardware('incus-9')
    with pytest.raises(KeyError):
        fake.add_disk('incus-9')
    assert '_standalone_hw' not in fake.__dict__


# ---------------------------------------------------------------------------
# the SSH side: hardening checks, the CVE scan, host keys
# ---------------------------------------------------------------------------

@pytest.fixture(scope='module')
def key():
    return make_ssh_key()


@pytest.fixture
def ssh(key):
    with IncusSshFake(['incus-1', 'incus-2'], authorized=[key.public]) as s:
        yield s


def _run(ssh, key, member, cmd, timeout=10):
    with ssh.client(member, key) as c:
        _, o, e = c.exec_command(cmd, timeout=timeout)
        out, err = o.read().decode(), e.read().decode()
        return o.channel.recv_exit_status(), out, err


CHECKS = "echo '---ssh_root_login---' && { sshd -T | grep -q '^permitrootlogin no' && echo OK || echo FAIL; } ; " \
         "echo '---apparmor---' && { aa-enabled -q && echo OK; } ; " \
         "echo '---time_sync---' && { timedatectl show -p NTPSynchronized --value; } ; " \
         "echo '---apparmor:EVIDENCE---' && { aa-status 2>&1; } ; echo '---END---'"


def _sections(out):
    got, cur = {}, None
    for line in out.splitlines():
        if line.startswith('---') and line.endswith('---'):
            cur = line.strip('-')
            got[cur] = []
        elif cur is not None:
            got[cur].append(line)
    return got


def test_a_hardening_script_is_answered_control_by_control(ssh, key):
    """Each control prints its marker, then OK, FAIL or nothing (D21: a check that could not read
    prints no verdict); the defaults are DEFAULT_CIS; the evidence comes in its own section."""
    ssh.set_cis('incus-1', apparmor='FAIL', time_sync=None)
    ssh.set_cis_evidence('incus-1', apparmor='apparmor module is loaded.\n0 profiles are in enforce mode.')
    rc, out, err = _run(ssh, key, 'incus-1', 'sudo -n bash -c ' + json.dumps(CHECKS))
    got = _sections(out)
    assert rc == 0 and err == ''
    assert got == {'ssh_root_login': [DEFAULT_CIS['ssh_root_login']], 'apparmor': ['FAIL'], 'time_sync': [],
                   'apparmor:EVIDENCE': ['apparmor module is loaded.', '0 profiles are in enforce mode.'], 'END': []}
    run = ssh.runs_on('incus-1')[-1]
    assert run.sections == ['ssh_root_login', 'apparmor', 'time_sync', 'apparmor:EVIDENCE', 'END']
    assert run.sudo and run.sudo_n
    assert _sections(_run(ssh, key, 'incus-2', 'sudo -n bash -c ' + json.dumps(CHECKS))[1])['apparmor'] == ['OK']


def test_a_hardening_script_without_root_reads_nothing_root_alone_may_read(ssh, key):
    """sudo refused: a wrapping sudo -n fails the whole script as sudo does (rc 1, its text, no
    output); without sudo a control that needs root (sshd -T) prints no verdict."""
    ssh.members['incus-1'].sudo = 'password'
    rc, out, err = _run(ssh, key, 'incus-1', 'sudo -n bash -c ' + json.dumps(CHECKS))
    assert (rc, out, err) == (1, '', 'sudo: a password is required\n')
    ssh.members['incus-1'].sudo = 'none'
    assert _run(ssh, key, 'incus-1', 'sudo -n sh -c ' + json.dumps(CHECKS))[2] == 'debian is not in the sudoers file.\n'
    rc, out, err = _run(ssh, key, 'incus-1', CHECKS)
    got = _sections(out)
    assert rc == 0 and got['ssh_root_login'] == [] and got['apparmor'] == ['OK']
    rc, out, err = _run(ssh, key, 'incus-1', "echo '---apparmor---' && { aa-enabled; } ; "
                                             "echo '---ssh_root_login---' && sudo -n sshd -T | grep -c root")
    assert _sections(out) == {'apparmor': ['OK'], 'ssh_root_login': []} and 'not in the sudoers' in err


def test_the_word_sudo_in_a_string_or_an_argument_elevates_nothing(ssh, key):
    """Only a sudo in command position runs as root: one in a pattern, a string or an
    argument of a section is a word, so a control that needs root prints no verdict."""
    script = ("echo '---ssh_root_login---' && { sshd -T | grep -c 'sudo -n'; echo \"see sudo\"; } ; "
              "echo '---apparmor---' && { aa-enabled; } ; echo '---END---'")
    rc, out, err = _run(ssh, key, 'incus-1', script)
    assert rc == 0 and _sections(out)['ssh_root_login'] == [], out
    run = ssh.runs_on('incus-1')[-1]
    assert run.sudo is False
    # in command position it does, after && and at the start alike
    rc, out, _ = _run(ssh, key, 'incus-1', "echo '---apparmor---' && { aa-enabled; } ; "
                                           "echo '---ssh_root_login---' && sudo -n sshd -T")
    assert _sections(out)['ssh_root_login'] == [DEFAULT_CIS['ssh_root_login']]
    assert _sections(_run(ssh, key, 'incus-1', 'sudo -n sh -c ' + json.dumps(script))[1])['ssh_root_login'] == \
        [DEFAULT_CIS['ssh_root_login']]


def test_a_hardening_script_past_its_timeout_ends_124_with_the_sections_done(ssh, key):
    """timeout N before the first marker against script_takes: rc 124 (coreutils), the sections
    done by then and none after."""
    ssh.members['incus-1'].script_takes = 0.8
    rc, out, _ = _run(ssh, key, 'incus-1', 'sudo -n timeout 0.4 bash -c ' + json.dumps(CHECKS))
    assert rc == 124 and list(_sections(out)) == ['ssh_root_login', 'apparmor']


def _pve_scan(ssh, key, member, monkeypatch):
    """PegaProxManager.scan_node_packages of Proxmox VE, its command run on the SSH fake (no
    CVE history: the database is not this test's)."""
    import logging

    import pegaprox.core.db as dbmod
    from pegaprox.core.manager import PegaProxManager
    mgr = PegaProxManager.__new__(PegaProxManager)
    mgr.id, mgr.logger = 'pve-p4b', logging.getLogger('p4b')

    def exec_(node, cmd, timeout=120):
        rc, out, err = _run(ssh, key, member, cmd)
        return out, (None if out else err)

    def no_db():
        raise RuntimeError('no database in this test')
    mgr._ssh_node_output_ex = exec_
    monkeypatch.setattr(dbmod, 'get_db', no_db)
    return mgr.scan_node_packages(member)


def test_the_cve_scan_of_proxmox_ve_reads_debsecan_present_and_absent(ssh, key, monkeypatch):
    """The scan block of Proxmox VE (core/manager.py) on a member: debsecan not there
    (NOT_INSTALLED, debsecan_available false), there with fixed CVEs (MODE=fixed, the summary
    lines), past the cap of 4000 (TRUNCATED), and the updates of apt-get -s."""
    ssh.set_updates('incus-1', [('openssl', '3.5.1-1', '3.5.4-1~deb13u1')], refreshed=True)
    res = _pve_scan(ssh, key, 'incus-1', monkeypatch)
    assert res['debsecan_available'] is False and res['cves'] == [] and res['os'] == 'Debian GNU/Linux 13 (trixie)'
    assert [p['name'] for p in res['packages']] == ['openssl'] and res['packages'][0]['security'] is True
    assert ssh.runs_on('incus-1')[-1].sections == ['OS', 'KERNEL', 'PVE', 'REBOOT', 'DEBSECAN', 'DEBSECAN_RC', 'UPDATES',
                                                   'UPDATES_RC', 'END']
    ssh.set_debsecan('incus-1', [('CVE-2025-0001', 'openssl', True, 'high', True),
                                 ('CVE-2025-0002', 'libc6', False, 'low'), ('TEMP-0000000-ABCDEF', 'sudo')])
    res = _pve_scan(ssh, key, 'incus-1', monkeypatch)
    assert res['debsecan_available'] is True and (res['suite'], res['cve_mode'], res['cve_total']) == (
        'trixie', 'fixed', 1)
    assert res['cves'][0] == {'cve': 'CVE-2025-0001', 'package': 'openssl', 'urgency': 'high',
                              'status': 'fixed, remotely exploitable', 'fixed': True, 'remote': True,
                              'obsolete': False}
    ssh.set_debsecan('incus-1', [(f'CVE-2025-{i:05d}', 'pkg', True) for i in range(4100)])
    res = _pve_scan(ssh, key, 'incus-1', monkeypatch)
    assert (res['cve_total'], res['cve_truncated'], len(res['cves'])) == (4100, True, 4000)


def test_debsecan_without_the_security_tracker_prints_nothing_and_fails(ssh, key, monkeypatch):
    """A member without internet (incus-3 of the lab): debsecan fails, so it prints nothing and
    exits 1. The Proxmox VE block sends that exit code along, and the node is not checked (never
    "no CVEs"); DEBSECAN_RC and the command say 1."""
    ssh.set_debsecan('incus-2', [('CVE-2025-0001', 'openssl', True)])
    ssh.members['incus-2'].internet = False
    res = _pve_scan(ssh, key, 'incus-2', monkeypatch)
    assert (res['debsecan_available'], res['debsecan_installed'], res['cves']) == (False, True, [])
    assert 'exit code 1' in res['cve_error']
    rc, out, _ = _run(ssh, key, 'incus-2', "echo '---DEBSECAN---' && x ; echo '---DEBSECAN_RC---' && echo $RC")
    assert _sections(out) == {'DEBSECAN': ['SUITE=trixie', 'MODE=all', 'NO_RESULTS'], 'DEBSECAN_RC': ['1']}
    rc, out, err = _run(ssh, key, 'incus-2', 'debsecan --suite trixie --only-fixed')
    assert rc == 1 and out == '' and 'could not download' in err
    ssh.members['incus-2'].internet = True
    assert _run(ssh, key, 'incus-2', 'debsecan --suite trixie --only-fixed') == (
        0, 'CVE-2025-0001 openssl (fixed)\n', '')
    assert _run(ssh, key, 'incus-1', 'command -v debsecan')[0] == 1
    assert _run(ssh, key, 'incus-1', 'debsecan')[0] == 127
    assert _run(ssh, key, 'incus-2', 'test -x /usr/bin/debsecan && echo yes')[1] == 'yes\n'


def test_the_xcpng_hardening_parser_reads_the_answers_of_a_member(ssh, key):
    """XcpngManager.check_node_hardening (markers ---<id>---, as 4b's checks) on the fake: a
    control with no verdict line is None, not False."""
    from pegaprox.core.xcpng import XcpngManager
    mgr = XcpngManager.__new__(XcpngManager)
    mgr._ssh_exec = lambda node, cmd, timeout=60: _run(ssh, key, 'incus-1', cmd)
    ssh.set_cis('incus-1', core_dumps=None, firewall='FAIL')
    got = mgr.check_node_hardening('incus-1')
    assert got['core_dumps'] is None and got['firewall'] is False and got['fs_modules'] is False
    assert got['journald'] is True       # not in DEFAULT_CIS: cis_default


def test_regenerated_host_keys_are_refused_against_the_old_pin_until_it_goes(ssh, key, tmp_path, monkeypatch):
    """regenerate_host_keys: every type new; PegaProx's policy refuses the member (the pin is
    the old key) and connects again once the pins of its address and port are dropped, as the
    re-pin route drops them; then it pins the new key."""
    from pegaprox.utils import ssh_security
    monkeypatch.setattr(ssh_security, '_KNOWN_HOSTS', str(tmp_path / 'known_hosts'))
    monkeypatch.delenv('PEGAPROX_SSH_STRICT_HOST_KEYS', raising=False)
    port = ssh.port_of('incus-1')

    def dial():
        c = paramiko.SSHClient()
        ssh_security.apply_host_key_policy(c, paramiko)
        c.connect('127.0.0.1', port=port, username='debian', pkey=key.pkey, allow_agent=False, look_for_keys=False,
                  timeout=5)
        return c
    c = dial()
    ssh_security.persist_host_keys(c)
    c.close()
    old = ssh.host_fingerprint('incus-1')
    new = ssh.regenerate_host_keys('incus-1', types=('ssh-ed25519', 'ecdsa-sha2-nistp256'))
    assert ssh.host_fingerprint('incus-1') != old and len(ssh.known_hosts_lines('incus-1')) == 2
    with pytest.raises(paramiko.SSHException):
        dial()
    assert ssh.dials('incus-1')[-1]['auth'] == []
    assert ssh_security.remove_host_keys(['127.0.0.1'], ports=[port]) >= 1
    c = dial()
    assert c.get_transport().get_remote_server_key().get_base64() == new[0].get_base64()
    ssh_security.persist_host_keys(c)
    c.close()
    assert new[0].get_base64() in (tmp_path / 'known_hosts').read_text()


# ---------------------------------------------------------------------------
# seams in _incus_fake.py
# ---------------------------------------------------------------------------

def test_a_lean_project_has_no_profile_and_its_guests_expand_the_profiles_of_default():
    """The lab's tenant-a: no (tenant-a, default) profile; its guests take default's; a project
    whose features.profiles is not set uses default's too (util.IsTrue)."""
    fake = lab_fake()
    assert not [k for k in fake.profiles if k[0] in ('tenant-a', 'tenant-b')]
    fake.profiles[('default', 'default')]['config']['user.mark'] = 'default'
    assert fake._expanded(fake.instance('web1', 'tenant-a'))[0]['user.mark'] == 'default'
    fake.add_project('bare', config={'features.images': 'true'})
    assert fake._profile_project('bare') == 'default' and ('bare', 'default') not in fake.profiles
    fake.add_project('own')
    assert fake._profile_project('own') == 'own' and ('own', 'default') in fake.profiles
    standalone = IncusFake(clustered=False)
    assert standalone.add_warning('Missing virtiofsd')['location'] == 'none'
