"""The profiles of an Incus cluster (phase 4b, D14 and D17): read by whoever reaches the
project, masked as a guest's config is; made, changed, renamed and deleted by an admin who
is limited to no tenant and to no clusters.

Against the lab fake (tests/_incus_fake_admin.py, Incus 7.0.2 texts) through the real
IncusClient, the manager and the real app. What each write keeps:

  * a change goes with If-Match of the ETag the editor showed, and one that is stale is
    refused before anything is sent: Incus checks no write that comes without one
  * a project without profiles of its own (the lab's tenant-a) reads and writes those of
    default: the write asks first, names default and goes to ?project=default
  * a profile guests use asks first (a change reaches the running ones at once), and is
    never deleted; default is never renamed or deleted
  * a lost answer is read back, never sent again; when the read back fails too the outcome
    is unknown, the claim stays and the audit row says unknown
  * a read that did not answer is no empty list and no "default"
  * a tenant reads the profiles of its project and counts only its own guests

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, stop_incus_managers
from _incus_projects_env import connect, tenant
from pegaprox.core import incus_policy as pol
from pegaprox.core import incus_profiles as prf
from pegaprox.core import incus_routes
from pegaprox.core import incus_storage
from pegaprox.core.config import save_config
from test_ha_api import _admin

CID = 'inc4b2pf'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
ENDPOINTS = frozenset(f'incus_profiles.{e}' for e in (
    'list_profiles', 'get_profile', 'create_profile', 'update_profile', 'rename_profile', 'delete_profile'))
BASE = f'/api/clusters/{CID}/incus/profiles'
WRITES = ('POST', 'PUT', 'PATCH', 'DELETE')
NIC1 = {'name': 'eth1', 'network': 'incusbr1', 'type': 'nic'}


@pytest.fixture(autouse=True)
def _claims_go():
    yield
    with incus_storage._claims_lock:
        for key in [k for k in incus_storage._claims if k[0] == CID]:
            del incus_storage._claims[key]


@pytest.fixture
def lab():
    with lab_fake(incus3='Online') as fake:
        yield fake


@pytest.fixture
def mgr(db, lab):
    m = connect(db, lab, cid=CID)
    yield m
    m.stop()


@pytest.fixture
def listed(monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)


@pytest.fixture
def app(api, seed, db, lab, listed):
    """(api, manager, fake, an admin client) with the manager stored and in the registry."""
    m = connect(db, lab, cid=CID)
    api.set_manager(CID, m)
    save_config()
    yield api, m, lab, _admin(api, seed)
    stop_incus_managers(ppglobals.cluster_managers)


def _writes(fake):
    return [(c.method, c.path, c.query.get('project')) for c in fake.calls if c.method in WRITES]


def _audit(seed, action):
    return [r for r in seed.db.get_audit_log(limit=100) if r.get('action') == action]


def _etag(mgr, name, project='default'):
    got = mgr.get_profile(name, project, caller=ADMIN)
    assert got.get('etag'), got
    return got['etag']


def _after(fake, method, path, then):
    """Run then() once a call `method path` has come in, before the fake answers it (the
    fake logs a call before it looks at its faults and answers)."""
    log = fake._log

    def hooked(call):
        log(call)
        if call.method == method and call.path == path:
            then()
    fake._log = hooked


def _reads_fail_after(fake, method, path, read_path):
    """Every GET of read_path fails (the connection reset) once `method path` came in."""
    _after(fake, method, path, lambda: fake.fail(read_path, kind='reset', method='GET', times=None, exact=True))


def _vmid(mgr, name, project='default'):
    return mgr._cache['guest_keys'][(project, name)]


# -- reads ------------------------------------------------------------------------------------

def test_the_list_is_masked_and_names_the_guests_that_use_each(mgr, lab):
    lab.add_profile('secrets', config={'user.token': 'abc', 'cloud-init.user-data': '#cloud-config\nruncmd: [x]',
                                       'environment.DB_PASS': 'pw', 'limits.cpu': '2'},
                    devices={'data': {'type': 'disk', 'source': '/srv/data', 'path': '/data'}})
    got = mgr.get_profiles('default', caller=ADMIN)
    assert got['project'] == got['profiles_project'] == 'default' and got['shared'] is False
    assert got['may_edit'] is True and got['cut'] is False
    rows = {r['name']: r for r in got['profiles']}
    assert [r['name'] for r in got['profiles']][0] == 'default'
    assert rows['secrets']['config'] == {'user.token': '***', 'cloud-init.user-data': '***',
                                         'environment.DB_PASS': '***', 'limits.cpu': '2'}
    assert rows['secrets']['devices']['data']['source'] == '***'
    # the guests of every project that takes the profiles of default: tenant-a's web1 too
    assert rows['default']['used_by'] == 4
    assert sorted(rows['default']['used_by_names']) == ['default/alp1', 'default/vm1', 'default/web1',
                                                        'tenant-a/web1']
    assert rows['extra-nic']['used_by'] == 1 and rows['extra-nic']['used_by_names'] == ['default/alp1']
    assert rows['extra-nic']['vmids'] == [_vmid(mgr, 'alp1')]
    assert rows['secrets']['used_by'] == 0 and rows['secrets']['vmids'] == []


def test_a_systemd_credential_of_a_profile_is_read_masked(mgr, lab):
    """systemd.credential.*, systemd.credential-binary.* and smbios11.* reach the guest as
    credentials: shown by their keys, never their values, as user.* is."""
    lab.add_profile('creds', config={'systemd.credential.db': 'cred-in-clear', 'limits.cpu': '1',
                                     'systemd.credential-binary.tls': 'Y3JlZC1iaW4=',
                                     'smbios11.io.systemd.credential:pw': 'smbios-secret'})
    rows = {r['name']: r for r in mgr.get_profiles('default', caller=ADMIN)['profiles']}
    assert rows['creds']['config'] == {'systemd.credential.db': '***', 'systemd.credential-binary.tls': '***',
                                       'smbios11.io.systemd.credential:pw': '***', 'limits.cpu': '1'}
    assert mgr.get_profile('creds', caller=ADMIN)['config']['systemd.credential.db'] == '***'


def test_the_user_metadata_of_a_device_is_read_masked_in_a_profile_and_a_guest(mgr, lab):
    """A device takes free-form user.* fields as a config does: shown by their keys, never
    their values, in the profile read and in the config read of a guest that uses it."""
    lab.add_profile('noted', devices={'eth9': {'type': 'nic', 'network': 'incusbr0', 'user.note': 'dev-note-secret',
                                               'user.Vault': 'dev-vault-secret'}})
    lab.instance('alp1')['devices']['side'] = {'type': 'nic', 'network': 'incusbr0', 'user.owner': 'own-secret'}
    lab.instance('alp1')['profiles'].append('noted')
    mgr.refresh_cache(force=True)
    rows = {r['name']: r for r in mgr.get_profiles('default', caller=ADMIN)['profiles']}
    assert rows['noted']['devices']['eth9'] == {'type': 'nic', 'network': 'incusbr0', 'user.note': '***',
                                                'user.Vault': '***'}
    assert mgr.get_profile('noted', caller=ADMIN)['devices']['eth9']['user.note'] == '***'
    got = mgr.get_vm_config(None, _vmid(mgr, 'alp1'), 'lxc')
    assert got.get('success') is True, got
    cfg = got['config']
    text = repr(cfg) + repr(rows)
    for word in ('dev-note-secret', 'dev-vault-secret', 'own-secret'):
        assert word not in text, word
    assert cfg['incus']['devices']['side']['user.owner'] == '***'
    assert cfg['incus']['expanded_devices']['eth9']['user.note'] == '***'


def test_a_project_without_profiles_of_its_own_reads_those_of_default(mgr, lab):
    got = mgr.get_profiles('tenant-a', caller=ADMIN)
    assert got['project'] == 'tenant-a' and got['profiles_project'] == 'default' and got['shared'] is True
    assert {r['name'] for r in got['profiles']} == {'default', 'extra-nic'}
    lab.add_project('tenant-c', config={'features.profiles': 'true'})
    got = mgr.get_profiles('tenant-c', caller=ADMIN)
    assert got['profiles_project'] == 'tenant-c' and got['shared'] is False


def test_one_profile_carries_the_etag_of_its_read(mgr, lab):
    got = mgr.get_profile('extra-nic', 'tenant-a', caller=ADMIN)
    assert got['etag'] == lab.profile_etag('extra-nic') and got['profiles_project'] == 'default'
    assert got['used_by'] == 1 and got['project'] == 'tenant-a' and got['shared'] is True
    missing = mgr.get_profile('nope', caller=ADMIN)
    assert missing['http_status'] == 404 and missing['code'] == prf.NO_PROFILE


@pytest.mark.parametrize('path,kind', [
    ('/1.0/profiles', 'status'), ('/1.0/profiles', 'garbage'), ('/1.0/profiles', 'reset'),
    ('/1.0/projects/tenant-a', 'status'), ('/1.0/projects/tenant-a', 'reset'),
])
def test_a_read_that_did_not_answer_is_no_empty_list_and_no_default(mgr, lab, path, kind):
    # times=None: a GET whose connection broke goes once more on a new one (incus_client)
    lab.fail(path, kind=kind, exact=True, method='GET', times=None)
    got = mgr.get_profiles('tenant-a', caller=ADMIN)
    assert getattr(got, 'unavailable', False) is True, got
    assert 'profiles' not in got



def test_the_list_is_one_call_and_bounded_at_10k_guests(mgr, lab):
    """The default profile of 10k guests and more profiles than are shown: one list call,
    every user counted, at most 200 named, at most PROFILES_MAX rows and the cut said."""
    import json
    used = [f'/1.0/instances/g{i}' for i in range(10000)]
    rows = [{'name': 'default', 'description': '', 'config': {}, 'devices': {}, 'used_by': used,
             'project': 'default'}]
    rows += [{'name': f'p{i}', 'description': '', 'config': {}, 'devices': {}, 'used_by': [], 'project': 'default'}
             for i in range(prf.PROFILES_MAX + 5)]
    doc = {'type': 'sync', 'status': 'Success', 'status_code': 200, 'metadata': rows}
    lab.fail('/1.0/profiles', kind='raw', method='GET', exact=True,
             raw=(200, {'Content-Type': 'application/json'}, json.dumps(doc).encode()))
    mgr._cache['guest_keys'] = {('default', f'g{i}'): 100000 + i for i in range(10000)}
    lab.clear_calls()
    got = mgr.get_profiles('default', caller=ADMIN)
    assert len(lab.calls_to('/1.0/profiles', 'GET')) == 1 and len(lab.calls) == 1
    assert got['cut'] is True and len(got['profiles']) == prf.PROFILES_MAX
    top = got['profiles'][0]
    assert top['name'] == 'default' and top['used_by'] == 10000
    assert len(top['used_by_names']) == len(top['vmids']) == prf.USED_BY_NAMES_MAX


def test_one_profile_of_10k_guests_gives_the_hub_its_turns(mgr, lab, monkeypatch):
    """get_profile and the answer of a write walk used_by as the list does: with HubTurns."""
    from pegaprox.utils.concurrent import HubTurns
    used = [f'/1.0/instances/g{i}' for i in range(10000)]
    lab.add_profile('wide', config={'limits.cpu': '1'})
    real = lab._profile_used_by
    monkeypatch.setattr(lab, '_profile_used_by', lambda prof, caller=None: used if prof['name'] == 'wide'
                        else real(prof, caller))
    mgr._cache['guest_keys'] = {('default', f'g{i}'): 100000 + i for i in range(10000)}
    took = []
    monkeypatch.setattr(HubTurns, 'take', lambda self: took.append(1))
    got = mgr.get_profile('wide', caller=ADMIN)
    assert got['used_by'] == 10000 and len(took) == 10000 // 500, (got.get('used_by'), len(took))
    took.clear()
    done = mgr._prf_done(mgr._client, 'default', 'wide', 'updated', 'default')
    assert done['used_by'] == 10000 and len(took) >= 10000 // 500


def test_a_confined_reader_counts_from_a_guest_list_that_was_read(mgr):
    tina = pol.Caller(pol.CONFINED, 'tina', CID, 'default', frozenset({'tenant-a'}))
    mgr._step_ok.pop('instances', None)
    got = mgr.get_profiles('tenant-a', caller=tina, may_view=lambda vmid, vm_type=None: True)
    assert getattr(got, 'unavailable', False) is True


def test_the_routes_read_masked_and_the_editor_gets_the_etag_as_a_header(app):
    _api, _m, lab, admin = app
    r = admin.get(f'{BASE}?project=tenant-a')
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['shared'] is True and body['profiles_project'] == 'default' and body['may_edit'] is True
    r = admin.get(f'{BASE}/extra-nic?project=tenant-a')
    assert r.status_code == 200 and r.headers['ETag'] == f'"{lab.profile_etag("extra-nic")}"'
    assert r.get_json()['etag'] == lab.profile_etag('extra-nic')
    assert admin.get(f'{BASE}?project=a%2Fb').status_code == 400
    assert admin.get(f'{BASE}?project=nope').get_json()['code'] == prf.NO_PROJECT
    lab.fail('/1.0/profiles', status=500, message='database is locked', exact=True)
    r = admin.get(BASE)
    assert r.status_code == 502 and 'database is locked' in r.get_json()['error']


def test_a_tenant_reads_its_projects_profiles_and_counts_only_its_own_guests(app, seed, monkeypatch):
    """D17: the profiles of tenant-a are those of default, which three guests of default use
    besides tenant-a's own web1: the tenant counts and sees named its web1 only. Default
    itself it holds no grant on, and when its grants cannot be read it gets nothing."""
    api, m, lab, _admin_client = app
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']}, cid=CID)
    r = tina.get(f'{BASE}?project=tenant-a')
    assert r.status_code == 200, r.get_json()
    rows = {p['name']: p for p in r.get_json()['profiles']}
    assert rows['default']['used_by'] == 1 and rows['default']['used_by_names'] == ['tenant-a/web1']
    assert rows['default']['vmids'] == [_vmid(m, 'web1', 'tenant-a')]
    assert rows['extra-nic']['used_by'] == 0 and rows['extra-nic']['used_by_names'] == []
    assert r.get_json()['may_edit'] is False
    one = tina.get(f'{BASE}/default?project=tenant-a').get_json()
    assert one['used_by'] == 1 and one['used_by_names'] == ['tenant-a/web1']
    assert tina.get(f'{BASE}?project=default').status_code == 403
    assert tina.get(f'{BASE}?project=tenant-b').status_code == 403
    from pegaprox.utils import rbac

    def unread(*_a, **_kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(rbac, '_pool_perms_for', unread)
    assert tina.get(f'{BASE}?project=tenant-a').status_code == 503
    # and a tenant writes nothing
    lab.clear_calls()
    assert tina.post(BASE, json={'name': 'mine', 'project': 'tenant-a', 'confirm_used': True}).status_code == 403
    assert _writes(lab) == []


# -- the admin bar ----------------------------------------------------------------------------

def test_writes_need_an_admin_limited_to_no_tenant_and_no_clusters(app, seed, monkeypatch):
    api, m, lab, admin = app
    lab.clear_calls()
    body = {'name': 'web'}
    assert api.anon().post(BASE, json=body).status_code == 401
    ops = api.as_user(seed.user('ops', role='user', permissions=['cluster.config', 'vm.config']))
    assert ops.post(BASE, json=body).status_code == 403
    assert ops.delete(f'{BASE}/extra-nic').status_code == 403
    from pegaprox.api import helpers
    monkeypatch.setattr(helpers, 'caller_unconfined', lambda: False)
    r = admin.post(BASE, json=body)
    assert r.status_code == 403 and 'not limited to a tenant' in r.get_json()['error'], r.get_json()
    assert admin.put(f'{BASE}/extra-nic', json={'etag': lab.profile_etag('extra-nic')}).status_code == 403
    # nothing of Incus was read for any of them, nothing written
    assert lab.calls == []
    # and the read says such an admin may not edit
    assert admin.get(BASE).get_json()['may_edit'] is False
    assert _writes(lab) == []


def test_the_manager_refuses_a_write_without_an_admins_caller(mgr, lab):
    lab.clear_calls()
    for caller, code in ((None, pol.NO_CALLER), (pol.Caller(pol.ADMIN, 'root', 'other'), pol.NO_CALLER),
                         (pol.Caller(pol.USER, 'ops', CID), pol.ADMIN_ONLY)):
        assert mgr.create_profile('web', caller=caller)['code'] == code
        assert mgr.update_profile('extra-nic', etag='a' * 64, caller=caller)['code'] == code
        assert mgr.rename_profile('extra-nic', 'x', caller=caller)['code'] == code
        assert mgr.delete_profile('extra-nic', caller=caller)['code'] == code
    assert lab.calls == []


# -- create -----------------------------------------------------------------------------------

def test_a_create_makes_it_and_the_audit_row_names_the_request_user(app, seed):
    _api, _m, lab, admin = app
    r = admin.post(BASE, json={'name': 'web', 'description': 'web guests', 'config': {'limits.cpu': '2'},
                               'devices': {'eth1': NIC1}})
    assert r.status_code == 201, r.get_json()
    body = r.get_json()
    assert body['action'] == 'created' and body['project'] == 'default' and body['etag'] == lab.profile_etag('web')
    assert body['used_by'] == 0 and body['applied_to_all'] is True and 'read_back' not in body
    assert lab.profiles[('default', 'web')]['config'] == {'limits.cpu': '2'}
    [row] = _audit(seed, 'incus.profile.created')
    assert row['user'] == 'root' and 'Profile web of Incus project default' in row['details']


@pytest.mark.parametrize('config,code', [
    ({'raw.lxc': 'lxc.apparmor.profile=unconfined'}, pol.KEY_REFUSED),
    ({'volatile.eth0.hwaddr': '00:16:3e:00:00:01'}, pol.KEY_REFUSED),
    ({'user.token': '***'}, pol.BAD_REQUEST),
])
def test_a_create_refuses_raw_volatile_and_masked_values_for_an_admin_too(app, seed, config, code):
    _api, _m, lab, admin = app
    lab.clear_calls()
    r = admin.post(BASE, json={'name': 'web', 'config': config})
    assert r.status_code in (400, 403) and r.get_json()['code'] == code, r.get_json()
    assert _writes(lab) == [] and ('default', 'web') not in lab.profiles
    assert _audit(seed, 'incus.profile.created') == []


def test_a_create_in_a_project_without_profiles_asks_and_names_default(app, seed):
    """tenant-a has features.profiles=false: Incus would make the profile among those of
    default. The create says so and waits for the confirm, then goes to ?project=default."""
    _api, _m, lab, admin = app
    lab.clear_calls()
    r = admin.post(BASE, json={'name': 'web', 'project': 'tenant-a'})
    assert r.status_code == 409, r.get_json()
    body = r.get_json()
    assert body['code'] == prf.CONFIRM and body['confirm'] == {'used_by': 0, 'lands_in': 'default'}
    assert 'project default' in body['error']
    assert _writes(lab) == [] and ('default', 'web') not in lab.profiles
    r = admin.post(BASE, json={'name': 'web', 'project': 'tenant-a', 'confirm_used': True})
    assert r.status_code == 201 and r.get_json()['project'] == 'default' and r.get_json()['asked'] == 'tenant-a'
    assert _writes(lab) == [('POST', '/1.0/profiles', 'default')]
    assert ('default', 'web') in lab.profiles
    [row] = _audit(seed, 'incus.profile.created')
    assert 'asked for project tenant-a, which uses the profiles of default' in row['details']


def test_a_create_of_a_name_that_is_there_is_refused_before_it_is_sent(mgr, lab):
    lab.clear_calls()
    got = mgr.create_profile('extra-nic', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == prf.EXISTS
    assert _writes(lab) == []


def test_a_lost_create_is_read_back_and_never_sent_twice(app, seed):
    _api, _m, lab, admin = app
    lab.fail('/1.0/profiles', kind='lost', method='POST', exact=True)
    r = admin.post(BASE, json={'name': 'web', 'config': {'limits.cpu': '2'}})
    assert r.status_code == 201, r.get_json()
    assert r.get_json()['read_back'] is True and r.get_json()['etag'] == lab.profile_etag('web')
    assert len(lab.calls_to('/1.0/profiles', 'POST')) == 1
    [row] = _audit(seed, 'incus.profile.created')
    assert 'read back' in row['details']


def test_a_lost_create_whose_read_back_fails_is_unknown_and_keeps_its_claim(app, seed):
    _api, m, lab, admin = app
    lab.fail('/1.0/profiles', kind='lost', method='POST', exact=True)
    _reads_fail_after(lab, 'POST', '/1.0/profiles', '/1.0/profiles/web')
    r = admin.post(BASE, json={'name': 'web'})
    assert r.status_code == 504 and r.get_json()['code'] == prf.UNKNOWN, r.get_json()
    assert r.get_json()['outcome'] == 'unknown'
    assert _audit(seed, 'incus.profile.created') == []
    [row] = _audit(seed, 'incus.profile.create_unknown')
    assert row['user'] == 'root' and 'outcome is not known' in row['details'] and 'asked for' not in row['details']
    # held while the profile cannot be read: no second create goes out
    r = admin.post(BASE, json={'name': 'web'})
    assert r.status_code == 409 and r.get_json()['code'] == prf.BUSY
    assert len(lab.calls_to('/1.0/profiles', 'POST')) == 1
    # once a read answers, the claim goes: the profile is there, made by the first create
    lab.clear_faults()
    r = admin.post(BASE, json={'name': 'web'})
    assert r.status_code == 409 and r.get_json()['code'] == prf.EXISTS
    assert len(lab.calls_to('/1.0/profiles', 'POST')) == 1


def test_a_create_that_never_reached_incus_reads_as_not_made(mgr, lab):
    lab.fail('/1.0/profiles', kind='timeout', method='POST', exact=True, delay=0.2)
    got = mgr.create_profile('web', caller=ADMIN)
    assert got['http_status'] == 504 and got['code'] == prf.LOST, got
    assert ('default', 'web') not in lab.profiles
    # the claim went with the read that told
    assert mgr.create_profile('web', caller=ADMIN)['success'] is True
    assert len(lab.calls_to('/1.0/profiles', 'POST')) == 2



def test_a_lost_create_that_reads_back_another_profile_is_someone_elses(mgr, lab, seed):
    """The read back proves the create by what it made: a profile of that name that is not
    what the create asked for was made by someone else, and nothing claims it."""
    _after(lab, 'POST', '/1.0/profiles', lambda: lab.add_profile('web', config={'limits.cpu': '8'}))
    lab.fail('/1.0/profiles', kind='timeout', method='POST', exact=True, delay=0.2)
    got = mgr.create_profile('web', config={'limits.cpu': '2'}, caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == prf.EXISTS and 'someone else' in got['error'], got
    assert lab.profiles[('default', 'web')]['config'] == {'limits.cpu': '8'}

# -- update -----------------------------------------------------------------------------------

def test_a_change_without_an_etag_is_428_before_anything_is_read(app):
    _api, _m, lab, admin = app
    lab.clear_calls()
    r = admin.put(f'{BASE}/extra-nic', json={'config': {'limits.cpu': '2'}, 'confirm_used': True})
    assert r.status_code == 428 and r.get_json()['code'] == prf.ETAG_REQUIRED, r.get_json()
    assert lab.calls == []


def test_every_change_goes_with_the_etag_the_editor_showed(app, seed):
    """Incus checks no PUT that comes without If-Match: the one the editor showed goes with
    every change, and a stale one is refused before anything is sent."""
    _api, m, lab, admin = app
    lab.add_profile('web', config={'limits.cpu': '1'})
    shown = admin.get(f'{BASE}/web').get_json()['etag']
    lab.clear_calls()
    r = admin.put(f'{BASE}/web', json={'etag': shown, 'config': {'limits.cpu': '2'}})
    assert r.status_code == 200, r.get_json()
    [put] = lab.calls_to('/1.0/profiles/web', 'PUT')
    assert put.headers.get('If-Match') == f'"{shown}"'
    assert lab.profiles[('default', 'web')]['config'] == {'limits.cpu': '2'}
    assert r.get_json()['etag'] == lab.profile_etag('web') != shown
    assert r.get_json()['changed_keys'] == ['limits.cpu']
    [row] = _audit(seed, 'incus.profile.updated')
    assert row['user'] == 'root' and 'keys limits.cpu' in row['details'] and '2' not in row['details'].split('keys')[1]
    # the page still holds the ETag of before: it changed since it was loaded
    lab.clear_calls()
    r = admin.put(f'{BASE}/web', json={'etag': shown, 'config': {'limits.cpu': '4'}})
    assert r.status_code == 409 and r.get_json()['code'] == prf.CHANGED
    assert 'changed since it was loaded' in r.get_json()['error']
    assert _writes(lab) == [] and lab.profiles[('default', 'web')]['config'] == {'limits.cpu': '2'}


def test_a_profile_answered_without_an_etag_gets_no_change(mgr, lab):
    import json
    lab.add_profile('web', config={'limits.cpu': '1'})
    etag = _etag(mgr, 'web')
    doc = {'type': 'sync', 'status': 'Success', 'status_code': 200,
           'metadata': {'name': 'web', 'description': '', 'config': {'limits.cpu': '1'}, 'devices': {},
                        'used_by': [], 'project': 'default'}}
    lab.fail('/1.0/profiles/web', kind='raw', method='GET', exact=True,
             raw=(200, {'Content-Type': 'application/json'}, json.dumps(doc).encode()))
    lab.clear_calls()
    got = mgr.update_profile('web', etag=etag, config={'limits.cpu': '2'}, caller=ADMIN)
    assert got['http_status'] == 502 and 'without an ETag' in got['error'], got
    assert _writes(lab) == []


def test_a_change_that_slips_in_before_the_put_is_incus_412_and_changed(mgr, lab):
    lab.add_profile('web', config={'limits.cpu': '1'})
    etag = _etag(mgr, 'web')
    # someone with the CLI, between PegaProx's read and its PUT
    _after(lab, 'PUT', '/1.0/profiles/web', lambda: lab.profiles[('default', 'web')]['config'].update(
        {'limits.memory': '1GiB'}))
    got = mgr.update_profile('web', etag=etag, config={'limits.cpu': '2'}, caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == prf.CHANGED, got
    assert lab.profiles[('default', 'web')]['config'] == {'limits.cpu': '1', 'limits.memory': '1GiB'}


def test_a_change_is_a_diff_and_keeps_what_was_shown_masked(app):
    _api, _m, lab, admin = app
    lab.add_profile('web', config={'user.token': 'abc', 'cloud-init.user-data': '#cloud-config', 'limits.cpu': '1',
                                   'limits.memory': '1GiB'},
                    devices={'eth1': NIC1, 'data': {'type': 'disk', 'source': '/srv/data', 'path': '/data'}})
    shown = admin.get(f'{BASE}/web').get_json()
    assert shown['config']['user.token'] == '***' and shown['devices']['data']['source'] == '***'
    # a masked value sent back as it was shown is refused, nothing goes out
    lab.clear_calls()
    r = admin.put(f'{BASE}/web', json={'etag': shown['etag'], 'config': {'user.token': '***'}})
    assert r.status_code == 400 and 'masked' in r.get_json()['error']
    r = admin.put(f'{BASE}/web', json={'etag': shown['etag'], 'devices': {'data': shown['devices']['data']}})
    assert r.status_code == 400 and 'masked' in r.get_json()['error']
    assert _writes(lab) == []
    r = admin.put(f'{BASE}/web', json={'etag': shown['etag'], 'config': {'limits.cpu': '2', 'limits.memory': ''},
                                       'delete_devices': ['eth1'], 'description': 'now'})
    assert r.status_code == 200, r.get_json()
    prof = lab.profiles[('default', 'web')]
    assert prof['config'] == {'user.token': 'abc', 'cloud-init.user-data': '#cloud-config', 'limits.cpu': '2'}
    assert set(prof['devices']) == {'data'} and prof['devices']['data']['source'] == '/srv/data'
    assert prof['description'] == 'now'
    assert r.get_json()['changed_keys'] == ['limits.cpu', 'limits.memory']
    assert r.get_json()['changed_devices'] == ['eth1']
    # nothing to change sends nothing; no guest uses it, so there is nothing to apply
    lab.clear_calls()
    r = admin.put(f'{BASE}/web', json={'etag': r.get_json()['etag'], 'config': {'limits.cpu': '2'}})
    assert r.status_code == 200 and r.get_json()['changed'] is False and _writes(lab) == []
    assert r.get_json()['applied_to_all'] is True and r.get_json()['used_by'] == 0


def test_a_change_of_the_description_alone_is_named_in_its_audit_row(app, seed):
    _api, m, lab, admin = app
    lab.add_profile('noted', config={'limits.cpu': '1'})
    shown = admin.get(f'{BASE}/noted').get_json()['etag']
    r = admin.put(f'{BASE}/noted', json={'etag': shown, 'description': 'for the web guests'})
    assert r.status_code == 200 and r.get_json()['description_changed'] is True, r.get_json()
    assert r.get_json()['changed_keys'] == [] and r.get_json()['changed_devices'] == []
    (row,) = _audit(seed, 'incus.profile.updated')
    assert '; description changed' in row['details'] and 'for the web guests' not in row['details']
    shown = r.get_json()['etag']
    r = admin.put(f'{BASE}/noted', json={'etag': shown, 'config': {'limits.cpu': '2'}})
    assert r.get_json()['description_changed'] is False
    assert 'description changed' not in _audit(seed, 'incus.profile.updated')[0]['details']


def test_raw_keys_stay_out_of_a_change_and_one_made_elsewhere_stays_as_it_is(mgr, lab):
    lab.add_profile('web', config={'raw.lxc': 'lxc.apparmor.profile=unconfined', 'limits.cpu': '1'})
    etag = _etag(mgr, 'web')
    lab.clear_calls()
    for kw in ({'config': {'raw.qemu': '-S'}}, {'delete': ['raw.lxc']}, {'config': {'volatile.x': '1'}}):
        got = mgr.update_profile('web', etag=etag, caller=ADMIN, **kw)
        assert got['code'] == pol.KEY_REFUSED, (kw, got)
    assert _writes(lab) == []
    got = mgr.update_profile('web', etag=etag, config={'limits.cpu': '2'}, caller=ADMIN)
    assert got['success'] is True, got
    assert lab.profiles[('default', 'web')]['config'] == {'raw.lxc': 'lxc.apparmor.profile=unconfined',
                                                          'limits.cpu': '2'}


def test_a_used_profile_asks_before_a_change_reaches_its_guests(app, seed):
    _api, m, lab, admin = app
    shown = admin.get(f'{BASE}/extra-nic').get_json()['etag']
    lab.clear_calls()
    r = admin.put(f'{BASE}/extra-nic', json={'etag': shown, 'config': {'limits.cpu': '2'}})
    assert r.status_code == 409 and r.get_json()['code'] == prf.CONFIRM, r.get_json()
    assert r.get_json()['confirm'] == {'used_by': 1, 'lands_in': 'default'}
    assert 'running ones at once' in r.get_json()['error']
    assert r.get_json()['error'].startswith('1 guest uses profile extra-nic,'), r.get_json()['error']
    assert _writes(lab) == []
    r = admin.put(f'{BASE}/extra-nic', json={'etag': shown, 'config': {'limits.cpu': '2'}, 'confirm_used': True})
    assert r.status_code == 200 and r.get_json()['used_by'] == 1 and r.get_json()['applied_to_all'] is True
    assert lab.profiles[('default', 'extra-nic')]['config'] == {'limits.cpu': '2'}
    # the same values again send nothing, and say nothing of whether the guest has them
    lab.clear_calls()
    r = admin.put(f'{BASE}/extra-nic', json={'etag': r.get_json()['etag'], 'config': {'limits.cpu': '2'},
                                             'confirm_used': True})
    body = r.get_json()
    assert r.status_code == 200 and body['changed'] is False and _writes(lab) == []
    assert body['applied_to_all'] is None and 'not known' in body['message'], body


def test_a_change_in_a_project_without_profiles_lands_in_default_and_asks(app, seed):
    """The red case of D14: an edit of tenant-a's profile is an edit of default's, which
    every project without profiles of its own uses."""
    _api, m, lab, admin = app
    lab.add_profile('web', config={'limits.cpu': '1'})
    shown = admin.get(f'{BASE}/web?project=tenant-a').get_json()
    assert shown['profiles_project'] == 'default'
    lab.clear_calls()
    r = admin.put(f'{BASE}/web', json={'project': 'tenant-a', 'etag': shown['etag'], 'config': {'limits.cpu': '2'}})
    assert r.status_code == 409 and r.get_json()['code'] == prf.CONFIRM
    assert r.get_json()['confirm'] == {'used_by': 0, 'lands_in': 'default'}
    assert 'Project tenant-a has no profiles of its own' in r.get_json()['error']
    assert _writes(lab) == []
    r = admin.put(f'{BASE}/web', json={'project': 'tenant-a', 'etag': shown['etag'], 'config': {'limits.cpu': '2'},
                                       'confirm_used': True})
    assert r.status_code == 200, r.get_json()
    assert _writes(lab) == [('PUT', '/1.0/profiles/web', 'default')]
    assert r.get_json()['project'] == 'default' and r.get_json()['asked'] == 'tenant-a'


def test_a_change_saved_but_not_taken_by_every_guest_is_a_saved_change(app, seed):
    _api, m, lab, admin = app
    shown = admin.get(f'{BASE}/extra-nic').get_json()['etag']
    lab.fail_profile_apply('alp1', 'Failed to start device "eth1": Failed to find network')
    r = admin.put(f'{BASE}/extra-nic', json={'etag': shown, 'config': {'limits.cpu': '2'}, 'confirm_used': True})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['applied_to_all'] is False and body['read_back'] is True
    assert any('profile change still saved' in w and 'alp1' in w for w in body['warnings']), body['warnings']
    assert lab.profiles[('default', 'extra-nic')]['config'] == {'limits.cpu': '2'}
    assert len(lab.calls_to('/1.0/profiles/extra-nic', 'PUT')) == 1
    [row] = _audit(seed, 'incus.profile.updated')
    assert 'not every guest took it' in row['details']


def test_a_change_incus_refused_with_a_500_changed_nothing(mgr, lab):
    """Incus refuses moving the root pool of a profile a guest takes its root disk from with
    a 500: read back, the profile is as it was, and the refusal says why."""
    etag = _etag(mgr, 'default')
    root = dict(lab.profiles[('default', 'default')]['devices']['root'], pool='other')
    got = mgr.update_profile('default', etag=etag, devices={'root': root}, confirm_used=True, caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == prf.IN_USE, got
    assert "relies on this profile's root disk device" in got['error']
    assert lab.profiles[('default', 'default')]['devices']['root']['pool'] == 'local'


def test_a_lost_change_is_read_back_and_never_sent_twice(mgr, lab):
    lab.add_profile('web', config={'limits.cpu': '1'})
    etag = _etag(mgr, 'web')
    lab.fail('/1.0/profiles/web', kind='lost', method='PUT', exact=True)
    got = mgr.update_profile('web', etag=etag, config={'limits.cpu': '2'}, caller=ADMIN)
    assert got['success'] is True and got['read_back'] is True, got
    assert got['applied_to_all'] is True and got['warnings'] == []
    assert len(lab.calls_to('/1.0/profiles/web', 'PUT')) == 1


def test_a_lost_change_of_a_used_profile_read_back_as_saved_says_not_known_not_failed(app, seed):
    """Only Incus' own word says a guest did not take a change: a lost answer of a profile
    guests use is saved, and whether they all took it is not known, in the answer, the
    message and the audit row."""
    _api, m, lab, admin = app
    shown = admin.get(f'{BASE}/extra-nic').get_json()['etag']
    lab.fail('/1.0/profiles/extra-nic', kind='lost', method='PUT', exact=True)
    r = admin.put(f'{BASE}/extra-nic', json={'etag': shown, 'config': {'limits.cpu': '2'}, 'confirm_used': True})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['read_back'] is True and body['applied_to_all'] is None, body
    assert 'not known' in body['message'] and 'not every guest took it' not in body['message']
    assert any('is not known' in w for w in body['warnings']), body['warnings']
    assert lab.profiles[('default', 'extra-nic')]['config'] == {'limits.cpu': '2'}
    assert len(lab.calls_to('/1.0/profiles/extra-nic', 'PUT')) == 1
    [row] = _audit(seed, 'incus.profile.updated')
    assert 'whether every guest took it is not known' in row['details'] and 'not every guest took it' not in row['details']


def test_a_lost_change_whose_read_back_fails_is_unknown_held_and_audited(app, seed):
    _api, m, lab, admin = app
    lab.add_profile('web', config={'limits.cpu': '1'})
    shown = admin.get(f'{BASE}/web').get_json()['etag']
    lab.fail('/1.0/profiles/web', kind='lost', method='PUT', exact=True)
    _reads_fail_after(lab, 'PUT', '/1.0/profiles/web', '/1.0/profiles/web')
    r = admin.put(f'{BASE}/web', json={'etag': shown, 'config': {'limits.cpu': '2'}})
    assert r.status_code == 504 and r.get_json()['code'] == prf.UNKNOWN, r.get_json()
    assert _audit(seed, 'incus.profile.updated') == []
    [row] = _audit(seed, 'incus.profile.update_unknown')
    assert row['user'] == 'root' and 'keys limits.cpu' in row['details'] and 'None' not in row['details']
    r = admin.put(f'{BASE}/web', json={'etag': shown, 'config': {'limits.cpu': '3'}})
    assert r.status_code == 409 and r.get_json()['code'] == prf.BUSY
    assert len(lab.calls_to('/1.0/profiles/web', 'PUT')) == 1
    # a read answers again: the claim goes, and the ETag of before is stale (the change landed)
    lab.clear_faults()
    r = admin.put(f'{BASE}/web', json={'etag': shown, 'config': {'limits.cpu': '3'}})
    assert r.status_code == 409 and r.get_json()['code'] == prf.CHANGED
    assert lab.profiles[('default', 'web')]['config'] == {'limits.cpu': '2'}


def test_the_read_a_held_claim_asks_inside_the_next_claim_is_bounded(mgr, lab, monkeypatch):
    """A claim held for an outcome not known reads the profile when the next write claims it,
    on the hub of that request: with the bound of SETTLE_READ, never the client's long one."""
    lab.add_profile('web', config={'limits.cpu': '1'})
    etag = _etag(mgr, 'web')
    lab.fail('/1.0/profiles/web', kind='lost', method='PUT', exact=True)
    _reads_fail_after(lab, 'PUT', '/1.0/profiles/web', '/1.0/profiles/web')
    got = mgr.update_profile('web', etag=etag, config={'limits.cpu': '2'}, caller=ADMIN)
    assert got['code'] == prf.UNKNOWN, got
    client, asked = mgr._client, []
    real = client.get_etag

    def spy(path, **kw):
        asked.append((path, kw.get('total'), kw.get('timeout')))
        return real(path, **kw)
    monkeypatch.setattr(client, 'get_etag', spy)
    assert incus_storage.claim(CID, prf.CLAIM_KIND, 'default/web') is False
    assert asked == [('/1.0/profiles/web', prf.SETTLE_READ, (5.0, prf.SETTLE_READ))], asked
    lab.clear_faults()
    assert incus_storage.claim(CID, prf.CLAIM_KIND, 'default/web') is True


def test_a_change_that_never_reached_incus_reads_as_before(app, seed):
    _api, m, lab, admin = app
    lab.add_profile('web', config={'limits.cpu': '1'})
    shown = admin.get(f'{BASE}/web').get_json()['etag']
    lab.fail('/1.0/profiles/web', kind='timeout', method='PUT', exact=True, delay=0.2)
    r = admin.put(f'{BASE}/web', json={'etag': shown, 'config': {'limits.cpu': '2'}})
    assert r.status_code == 504 and r.get_json()['code'] == prf.LOST, r.get_json()
    assert 'did not happen' in r.get_json()['error']
    assert _audit(seed, 'incus.profile.updated') == [] and _audit(seed, 'incus.profile.update_unknown') == []
    r = admin.put(f'{BASE}/web', json={'etag': shown, 'config': {'limits.cpu': '2'}})
    assert r.status_code == 200 and lab.profiles[('default', 'web')]['config'] == {'limits.cpu': '2'}


def test_a_restricted_certificate_changes_no_profile_of_default(db, lab):
    m = connect(db, lab, cid=CID, restricted=True, projects=('tenant-a',))
    try:
        etag = lab.profile_etag('extra-nic')
        lab.clear_calls()
        got = m.update_profile('extra-nic', 'tenant-a', etag=etag, config={'limits.cpu': '2'}, confirm_used=True,
                               caller=ADMIN)
        assert got['http_status'] == 403 and got['code'] == prf.RESTRICTED, got
        assert m.update_profile('extra-nic', 'default', etag=etag, caller=ADMIN)['code'] == prf.RESTRICTED
        assert m.delete_profile('extra-nic', 'tenant-a', confirm_used=True, caller=ADMIN)['code'] == prf.RESTRICTED
        # nor makes one there: tenant-a has no profiles of its own, so a create lands in default
        got = m.create_profile('ta-new', 'tenant-a', config={'limits.cpu': '1'}, confirm_used=True, caller=ADMIN)
        assert got['http_status'] == 403 and got['code'] == prf.RESTRICTED, got
        assert 'default' in got['error'], got
        assert ('default', 'ta-new') not in lab.profiles
        assert _writes(lab) == []
        # it reads them, as Incus lets it read the profiles of default it inherits
        assert {p['name'] for p in m.get_profiles('tenant-a', caller=ADMIN)['profiles']} == {'default', 'extra-nic'}
    finally:
        m.stop()


# -- rename -----------------------------------------------------------------------------------

def test_default_is_never_renamed_or_deleted(app):
    _api, _m, lab, admin = app
    lab.clear_calls()
    r = admin.post(f'{BASE}/default/rename', json={'new_name': 'base', 'confirm_used': True})
    assert r.status_code == 403 and r.get_json()['code'] == prf.DEFAULT
    r = admin.delete(f'{BASE}/default?confirm_used=1')
    assert r.status_code == 403 and r.get_json()['code'] == prf.DEFAULT
    assert lab.calls == []


def test_a_rename_asks_when_guests_use_it_and_their_lists_follow(app, seed):
    _api, m, lab, admin = app
    lab.clear_calls()
    r = admin.post(f'{BASE}/extra-nic/rename', json={'new_name': 'second-nic'})
    assert r.status_code == 409 and r.get_json()['code'] == prf.CONFIRM
    assert 'name it second-nic' in r.get_json()['error'] and _writes(lab) == []
    r = admin.post(f'{BASE}/extra-nic/rename', json={'new_name': 'second-nic', 'confirm_used': True})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['action'] == 'renamed' and body['name'] == 'second-nic' and body['old_name'] == 'extra-nic'
    assert body['etag'] == lab.profile_etag('second-nic')
    assert lab.instance('alp1')['profiles'] == ['default', 'second-nic']
    [row] = _audit(seed, 'incus.profile.renamed')
    assert 'Profile extra-nic of Incus project default renamed to second-nic' in row['details']


def test_a_rename_onto_a_taken_name_is_refused_before_it_is_sent(mgr, lab):
    lab.add_profile('web', config={})
    lab.clear_calls()
    got = mgr.rename_profile('web', 'extra-nic', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == prf.EXISTS and _writes(lab) == []



def test_a_new_name_taken_between_the_read_and_the_rename_is_incus_500_and_exists(mgr, lab):
    lab.add_profile('web', config={})
    _after(lab, 'POST', '/1.0/profiles/web', lambda: lab.add_profile('www', config={'limits.cpu': '1'}))
    got = mgr.rename_profile('web', 'www', caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == prf.EXISTS, got
    assert got['error'] == 'Profile "www" already exists'
    assert ('default', 'web') in lab.profiles and lab.profiles[('default', 'www')]['config'] == {'limits.cpu': '1'}

def test_a_lost_rename_is_read_back_by_both_names(mgr, lab):
    lab.add_profile('web', config={'limits.cpu': '1'})
    lab.fail('/1.0/profiles/web', kind='lost', method='POST', exact=True)
    got = mgr.rename_profile('web', 'www', caller=ADMIN)
    assert got['success'] is True and got['read_back'] is True and got['name'] == 'www', got
    assert len(lab.calls_to('/1.0/profiles/web', 'POST')) == 1


def test_a_lost_rename_whose_read_back_fails_holds_both_names(mgr, lab):
    lab.add_profile('web', config={'limits.cpu': '1'})
    lab.fail('/1.0/profiles/web', kind='lost', method='POST', exact=True)
    _reads_fail_after(lab, 'POST', '/1.0/profiles/web', '/1.0/profiles/www')
    got = mgr.rename_profile('web', 'www', caller=ADMIN)
    assert got['http_status'] == 504 and got['code'] == prf.UNKNOWN, got
    # a create of the new name waits for the outcome as a write of the old one does
    assert mgr.create_profile('www', caller=ADMIN)['code'] == prf.BUSY
    assert mgr.delete_profile('web', caller=ADMIN)['code'] == prf.BUSY
    assert len(lab.calls_to('/1.0/profiles', 'POST')) == 0


def test_a_rename_that_never_reached_incus_reads_as_before(mgr, lab):
    lab.add_profile('web', config={})
    lab.fail('/1.0/profiles/web', kind='timeout', method='POST', exact=True, delay=0.2)
    got = mgr.rename_profile('web', 'www', caller=ADMIN)
    assert got['http_status'] == 504 and got['code'] == prf.LOST, got
    assert ('default', 'web') in lab.profiles and ('default', 'www') not in lab.profiles


# -- delete -----------------------------------------------------------------------------------

def test_a_used_profile_is_not_deleted_and_no_confirm_helps(app):
    _api, _m, lab, admin = app
    lab.clear_calls()
    r = admin.delete(f'{BASE}/extra-nic?confirm_used=1')
    assert _writes(lab) == [] and ('default', 'extra-nic') in lab.profiles
    assert r.status_code == 409 and r.get_json()['code'] == prf.IN_USE and r.get_json()['used_by'] == 1
    assert r.get_json()['error'].startswith('1 guest uses profile extra-nic:'), r.get_json()['error']
    assert prf.confirm_refusal('p', 'default', 'default', 2, 'rename', 'q')['error'].startswith('2 guests use ')


def test_a_delete_of_an_unused_profile_and_of_one_reached_through_tenant_a(app, seed):
    _api, _m, lab, admin = app
    lab.add_profile('web', config={})
    lab.add_profile('www', config={})
    r = admin.delete(f'{BASE}/web')
    assert r.status_code == 200 and r.get_json()['action'] == 'deleted', r.get_json()
    assert ('default', 'web') not in lab.profiles
    [row] = _audit(seed, 'incus.profile.deleted')
    assert row['user'] == 'root'
    lab.clear_calls()
    r = admin.delete(f'{BASE}/www?project=tenant-a')
    assert r.status_code == 409 and r.get_json()['confirm'] == {'used_by': 0, 'lands_in': 'default'}
    assert _writes(lab) == []
    r = admin.delete(f'{BASE}/www?project=tenant-a&confirm_used=1')
    assert r.status_code == 200 and _writes(lab) == [('DELETE', '/1.0/profiles/www', 'default')]


def test_a_lost_delete_is_read_back(mgr, lab):
    lab.add_profile('web', config={})
    lab.fail('/1.0/profiles/web', kind='lost', method='DELETE', exact=True)
    got = mgr.delete_profile('web', caller=ADMIN)
    assert got['success'] is True and got['read_back'] is True, got
    assert len(lab.calls_to('/1.0/profiles/web', 'DELETE')) == 1


def test_a_lost_delete_whose_read_back_fails_is_unknown(app, seed):
    _api, _m, lab, admin = app
    lab.add_profile('web', config={})
    lab.fail('/1.0/profiles/web', kind='lost', method='DELETE', exact=True)
    _reads_fail_after(lab, 'DELETE', '/1.0/profiles/web', '/1.0/profiles/web')
    r = admin.delete(f'{BASE}/web')
    assert r.status_code == 504 and r.get_json()['code'] == prf.UNKNOWN
    assert _audit(seed, 'incus.profile.deleted') == [] and len(_audit(seed, 'incus.profile.delete_unknown')) == 1
    assert admin.delete(f'{BASE}/web').get_json()['code'] == prf.BUSY
    assert len(lab.calls_to('/1.0/profiles/web', 'DELETE')) == 1


def test_a_delete_that_never_reached_incus_reads_as_before(mgr, lab):
    lab.add_profile('web', config={})
    lab.fail('/1.0/profiles/web', kind='timeout', method='DELETE', exact=True, delay=0.2)
    got = mgr.delete_profile('web', caller=ADMIN)
    assert got['http_status'] == 504 and got['code'] == prf.LOST, got
    assert ('default', 'web') in lab.profiles


# -- the reads before a write -----------------------------------------------------------------

@pytest.mark.parametrize('write', ['create', 'update', 'rename', 'delete'])
def test_a_read_before_a_write_that_fails_sends_nothing(mgr, lab, write):
    lab.add_profile('web', config={})
    etag = _etag(mgr, 'web')
    lab.fail('/1.0/profiles/web', kind='reset', method='GET', exact=True, times=None)
    lab.clear_calls()
    got = {'create': lambda: mgr.create_profile('web', caller=ADMIN),
           'update': lambda: mgr.update_profile('web', etag=etag, config={'limits.cpu': '2'}, caller=ADMIN),
           'rename': lambda: mgr.rename_profile('web', 'www', caller=ADMIN),
           'delete': lambda: mgr.delete_profile('web', caller=ADMIN)}[write]()
    assert got['success'] is False and got['http_status'] == 503, got
    assert _writes(lab) == []
    # and the claim went with the answer
    lab.clear_faults()
    assert incus_storage._claims == {} or all(k[0] != CID for k in incus_storage._claims)


@pytest.mark.parametrize('write', ['create', 'update', 'rename', 'delete'])
def test_a_project_that_could_not_be_read_is_never_taken_for_default(mgr, lab, write):
    lab.add_profile('web', config={})
    etag = _etag(mgr, 'web')
    lab.fail('/1.0/projects/tenant-a', status=500, message='database is locked', method='GET', exact=True,
             times=None)
    lab.clear_calls()
    got = {'create': lambda: mgr.create_profile('new', 'tenant-a', confirm_used=True, caller=ADMIN),
           'update': lambda: mgr.update_profile('web', 'tenant-a', etag=etag, config={'limits.cpu': '2'},
                                                confirm_used=True, caller=ADMIN),
           'rename': lambda: mgr.rename_profile('web', 'www', 'tenant-a', confirm_used=True, caller=ADMIN),
           'delete': lambda: mgr.delete_profile('web', 'tenant-a', confirm_used=True, caller=ADMIN)}[write]()
    assert got['success'] is False and got['http_status'] == 502 and 'database is locked' in got['error'], got
    assert _writes(lab) == []
    assert mgr.profiles_project('tenant-a')['http_status'] == 502


# -- Proxmox VE and the gate ------------------------------------------------------------------

def test_a_proxmox_cluster_gets_only_on_incus_and_its_manager_is_not_asked(api, seed, listed):
    pve = api.make_fake_manager('cluster_1', cluster_type='proxmox')
    api.set_manager('cluster_1', pve)
    admin = _admin(api, seed)
    base = '/api/clusters/cluster_1/incus/profiles'
    for r in (admin.get(base), admin.get(f'{base}/default'), admin.post(base, json={'name': 'web'}),
              admin.put(f'{base}/web', json={'etag': 'a' * 64}), admin.post(f'{base}/web/rename', json={}),
              admin.delete(f'{base}/web')):
        assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS', r.get_json()
    assert not any(c[0].endswith('profile') or 'profiles' in c[0] for c in pve.method_calls)


def test_the_routes_are_listed_in_the_gate_and_refused_once_it_drops_them(api, seed, db, lab, monkeypatch):
    # phase 4b: the gate lists them (core/incus_routes.py); taken out, they answer NOT_ON_INCUS before they run
    m = connect(db, lab, cid=CID)
    try:
        api.set_manager(CID, m)
        save_config()
        admin = _admin(api, seed)
        assert ENDPOINTS <= incus_routes.INCUS_ENDPOINTS
        assert admin.get(BASE).status_code == 200
        monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - ENDPOINTS)
        r = admin.get(BASE)
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
    finally:
        stop_incus_managers(ppglobals.cluster_managers)


def test_the_gate_walk_with_its_empty_bodies_writes_nothing_and_ends_in_no_500(app):
    """What tests/test_incus_route_gate.py does once these are listed: each route with the
    walk's empty body and its x1 names. None may write or fail with a 500."""
    from test_incus_route_gate import _routes, _walk
    api, _m, lab, admin = app
    lab.clear_calls()
    mine = [r for r in _routes(api.app) if r[2] in ENDPOINTS]
    assert {r[2] for r in mine} == ENDPOINTS
    mine = [(rule.replace('<cluster_id>', CID), *rest) for rule, *rest in mine]
    refused, through, failures = _walk(admin, mine)
    assert not failures and not refused, (failures, refused)
    assert {e: s for _m, _r, e, s in through} == {
        'incus_profiles.list_profiles': 200, 'incus_profiles.get_profile': 404,
        'incus_profiles.create_profile': 400, 'incus_profiles.update_profile': 428,
        'incus_profiles.rename_profile': 400, 'incus_profiles.delete_profile': 404}
    assert _writes(lab) == []


def test_a_lost_create_changed_before_its_read_back_does_not_say_nothing_was_made(app, monkeypatch):
    """Incus made the profile, the answer was lost and someone changed it before the read
    back: 409 INCUS_PROFILE_EXISTS, which neither the answer nor the API reference may call a
    create that made nothing."""
    from pegaprox.api import incus_admin_openapi
    _api, m, lab, admin = app
    lab.fail('/1.0/profiles', kind='lost', method='POST', exact=True)
    real, reads = m._prf_read, []

    def changed_meanwhile(client, eff, name):
        reads.append(name)
        if len(reads) == 2:
            with lab.lock:
                lab.profiles[(eff, name)]['config']['limits.cpu'] = '8'
        return real(client, eff, name)
    monkeypatch.setattr(m, '_prf_read', changed_meanwhile)
    r = admin.post(BASE, json={'name': 'web', 'config': {'limits.cpu': '2'}})
    assert r.status_code == 409 and r.get_json()['code'] == prf.EXISTS, r.get_json()
    assert len(lab.calls_to('/1.0/profiles', 'POST')) == 1
    assert 'or changed the one this create made' in r.get_json()['error']
    said = incus_admin_openapi.parts()[(incus_admin_openapi.PROFILES, 'post')]['responses']['409']
    made = said.split('nothing was made')[0]
    assert 'INCUS_PROFILE_EXISTS' not in made and 'may be the one this create made' in said
