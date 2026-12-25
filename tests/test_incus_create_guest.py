"""The create of an Incus guest (core/incus_lifecycle.py) on the protocol fake seeded as the
lab: POST /1.0/instances once, from a local image by its fingerprint or as an empty VM that
boots an ISO, the profiles' root disk and NIC overridden by local devices of the same name,
cloud-init as Incus keys, all of it past incus_policy.check_create. The name is claimed
before the request goes out: a second create of it is refused while the first runs, and a
create whose answer was lost is never sent again (the guest it made is found by its name
and followed). An image that only offline members hold, and a placement on an offline
member, are refused naming the member. The vmid comes once the guest exists.

MK Dec 2026 (#542)
"""
import pytest

from _incus_env import LAB_IMAGES, lab_fake, manager_from_db, store, trusted_identity, wait_for
from pegaprox.core import incus_lifecycle as lc
from pegaprox.core import incus_policy as pol

CID = 'inc0mk01'
ADMIN = pol.Caller(pol.ADMIN, 'root', CID)
USER = pol.Caller(pol.USER, 'alice', CID)
CONFINED = pol.Caller(pol.CONFINED, 'bob', CID)
DEB = LAB_IMAGES['debian/13'][1]


@pytest.fixture
def fake():
    f = lab_fake().start()
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _posts(fake):
    return [c for c in fake.calls if c.method == 'POST' and c.path == '/1.0/instances']


def _writes(fake):
    return [c for c in fake.calls if c.method != 'GET']


def _ended(mgr, upid):
    return wait_for(lambda: (mgr.get_task_status('incus-1', upid) or {}).get('status') == 'stopped')


def _task(mgr, upid):
    return next(t for t in mgr.get_tasks(200) if t['upid'] == upid)


# -- the body -----------------------------------------------------------------------------------

def test_a_container_from_a_local_image_goes_out_as_one_post(mgr, fake, db):
    fake.clear_calls()
    got = mgr.create_container('incus-2', {'name': 'ct9', 'image': 'debian/13', 'cores': 2, 'memory': 512,
                                           'disk_size': 8, 'network': 'incusbr1', 'start': True,
                                           'description': 'made by the test'}, caller=USER)
    assert got['success'] is True, got
    assert got['vmid'] is None and got['node'] == 'incus-2' and got['project'] == 'default'
    (post,) = _posts(fake)
    assert post.query.get('target') == 'incus-2' and post.query.get('project') == 'default'
    assert post.json == {
        'name': 'ct9', 'type': 'container', 'source': {'type': 'image', 'fingerprint': DEB},
        'config': {'limits.cpu': '2', 'limits.memory': '512MiB'},
        # the profile's root disk and NIC, overridden under their own names
        'devices': {'root': {'path': '/', 'pool': 'local', 'type': 'disk', 'size': '8GiB'},
                    'eth0': {'type': 'nic', 'network': 'incusbr1', 'name': 'eth0'}},
        'profiles': ['default'], 'start': True, 'description': 'made by the test'}
    upid = got['task']
    assert got['data'] == upid and _ended(mgr, upid)
    task = _task(mgr, upid)
    assert task['status'] == 'OK' and task['type'] == 'vzcreate'
    inst = fake.instance('ct9')
    assert task['vmid'] == db.incus_get_vmid(CID, inst['config']['volatile.uuid'], 'default', 'ct9', 'container',
                                             create=False) is not None
    assert inst['location'] == 'incus-2' and inst['status'] == 'Running'
    # the name is free again for whoever asks next (Incus says it exists then)
    assert wait_for(lambda: mgr._lc_claims() == {})


def test_what_the_profiles_give_stays_when_the_body_does_not_ask(mgr, fake):
    got = mgr.create_container('incus-1', {'name': 'ct8', 'image': DEB}, caller=ADMIN)
    assert got['success'], got
    (post,) = _posts(fake)
    assert post.json['devices'] == {} and post.json['config'] == {} and post.json['profiles'] == ['default']


def test_a_body_of_proxmox_ve_is_taken_empty_only(mgr, fake):
    fake.clear_calls()
    ok = mgr.create_container('incus-1', {'name': 'ct7', 'image': 'debian/13', 'sockets': 1, 'vmid': '',
                                          'ostype': '', 'pool': None, 'node': 'incus-1', 'ha_enabled': False},
                              caller=ADMIN)
    assert ok['success'], ok
    fake.clear_calls()
    for body, field in (({'name': 'ct6', 'image': 'debian/13', 'sockets': 2}, 'sockets'),
                        ({'name': 'ct6', 'image': 'debian/13', 'ha_enabled': True}, 'ha_enabled'),
                        ({'name': 'ct6', 'image': 'debian/13', 'pool': 'gold'}, 'pool'),
                        ({'name': 'ct6', 'image': 'debian/13', 'rootfs': 'local:8'}, 'rootfs'),
                        ({'image': 'debian/13'}, 'needs a name'),
                        ({'name': '1234', 'image': 'debian/13'}, 'name'),
                        ({'name': 'ct6', 'image': 'debian/13', 'cores': 0}, 'cores'),
                        ({'name': 'ct6', 'image': 'debian/13', 'memory': '1G'}, 'memory'),
                        ({'name': 'ct6', 'image': 'debian/13', 'disk_size': -1}, 'disk_size'),
                        ({'name': 'ct6', 'image': 'debian/13', 'start': 'maybe'}, 'start'),
                        ({'name': 'ct6', 'image': 'debian/13', 'secureboot': False}, 'secureboot')):
        got = mgr.create_container('incus-1', body, caller=ADMIN)
        if field == 'needs a name':
            # Incus would pick one, a retry would make a second guest
            assert got['http_status'] == 400 and got['field'] == 'name' and field in got['error'], got
            continue
        assert got['success'] is False and got['http_status'] == 400 and got['field'] == field, (body, got)
    assert _writes(fake) == []


def test_no_caller_sends_and_reads_nothing(mgr, fake):
    fake.clear_calls()
    for caller in (None, 'root', pol.Caller(pol.PORTAL, 'p', CID), pol.Caller(pol.ADMIN, 'root', 'other')):
        got = mgr.create_vm('incus-1', {'name': 'vm9', 'image': 'alpine/3.22'}, caller=caller)
        assert got['http_status'] == 403 and got['code'] == pol.NO_CALLER, got
        got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=caller)
        assert got['http_status'] == 403, got
    assert fake.calls == []


def test_what_only_an_admin_asks_for_is_refused_before_anything_is_read(mgr, fake):
    fake.clear_calls()
    # MK Dec 2026 - phase 3b (B2): a project is no longer an admin's (any one the certificate
    # allows, tests/test_incus_confined_create_project.py), the profiles still are
    for body in ({'profiles': ['default', 'extra-nic']}, {'profiles': []}):
        got = mgr.create_container('incus-1', dict({'name': 'ct9', 'image': 'debian/13'}, **body), caller=USER)
        assert got['http_status'] == 403 and got['code'] == pol.ADMIN_ONLY, (body, got)
    assert fake.calls == []
    # hiding the NIC of the profile is an admin's too
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13', 'network': 'none'}, caller=USER)
    assert got['http_status'] == 403 and got['code'] == pol.ADMIN_ONLY, got
    assert _posts(fake) == []
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13', 'network': 'none'}, caller=ADMIN)
    assert got['success'], got
    assert _posts(fake)[0].json['devices'] == {'eth0': {'type': 'none'}}
    # a caller confined to some guests makes none
    fake.clear_calls()
    got = mgr.create_container('incus-1', {'name': 'ct10', 'image': 'debian/13'}, caller=CONFINED)
    assert got['http_status'] == 403 and got['code'] == 'INCUS_CONFINED' and fake.calls == []


def test_an_admin_creates_in_a_project_with_its_profiles(mgr, fake):
    got = mgr.create_container('incus-2', {'name': 'web2', 'image': 'debian/13', 'project': 'tenant-a',
                                           'profiles': ['default', 'extra-nic'], 'disk_size': 4}, caller=ADMIN)
    assert got['success'], got
    (post,) = _posts(fake)
    assert post.query.get('project') == 'tenant-a' and post.json['profiles'] == ['default', 'extra-nic']
    assert post.json['devices'] == {'root': {'path': '/', 'pool': 'local', 'type': 'disk', 'size': '4GiB'}}
    assert _ended(mgr, got['task'])
    assert fake.instance('web2', 'tenant-a')['profiles'] == ['default', 'extra-nic']


def test_two_nics_on_one_network_are_refused_for_an_admin_too(mgr, fake):
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13', 'profiles': ['default', 'extra-nic'],
                                           'network': 'incusbr1'}, caller=ADMIN)
    assert got['http_status'] == 400 and got['code'] == pol.NIC_TWICE, got
    assert _posts(fake) == []


def test_cloud_init_is_a_users_at_create_and_said_when_the_image_runs_none(mgr, fake):
    data = '#cloud-config\npackages: [htop]\n'
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13', 'cloudinit_user_data': data,
                                           'cloudinit_network_config': 'version: 2\n'}, caller=USER)
    assert got['success'], got
    (post,) = _posts(fake)
    assert post.json['config'] == {'cloud-init.user-data': data, 'cloud-init.network-config': 'version: 2\n'}
    assert got['warnings'] and 'no cloud image' in got['warnings'][0]
    fake.add_image('debian/13/cloud', 'container', properties={'os': 'Debian', 'release': 'trixie',
                                                              'variant': 'cloud', 'description': 'Debian cloud'})
    got = mgr.create_container('incus-1', {'name': 'ct10', 'image': 'debian/13/cloud',
                                           'cloudinit_user_data': data}, caller=USER)
    assert got['success'] and got['warnings'] == [], got


def test_a_dry_run_sends_nothing_and_masks_the_user_data(mgr, fake):
    fake.clear_calls()
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13', 'cloudinit_user_data': 'pw: x'},
                               dry_run=True, caller=USER)
    assert got['success'] and got['params']['config'] == {'cloud-init.user-data': '***'}, got
    assert got['target'] == 'incus-1' and _writes(fake) == []


# -- the image --------------------------------------------------------------------------------

def test_an_image_of_the_other_type_or_none_is_refused_before_the_post(mgr, fake):
    got = mgr.create_vm('incus-1', {'name': 'vm9', 'image': 'debian/13'}, caller=ADMIN)
    assert got['http_status'] == 400 and got['code'] == 'INCUS_IMAGE_TYPE', got
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'ubuntu/24.04'}, caller=ADMIN)
    assert got['http_status'] == 404 and got['code'] == 'INCUS_NO_IMAGE', got
    assert _posts(fake) == []
    got = mgr.create_vm('incus-1', {'name': 'vm9', 'image': 'alpine/3.22', 'secureboot': False}, caller=USER)
    assert got['success'], got
    (post,) = _posts(fake)
    assert post.json['source'] == {'type': 'image', 'fingerprint': LAB_IMAGES['alpine/3.22'][1]}
    assert post.json['config'] == {'security.secureboot': 'false'} and post.json['type'] == 'virtual-machine'


def test_an_image_only_offline_members_hold_is_refused_naming_them(mgr, fake):
    fake.add_image('only3', 'container', members=['incus-3'])
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'only3'}, caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_IMAGE_OFFLINE', got
    assert 'incus-3' in got['error'] and got['offline'] == ['incus-3']
    assert _posts(fake) == []
    # held by an online member too: Incus copies it from there
    fake.add_image('two', 'container', members=['incus-2', 'incus-3'])
    assert mgr.create_container('incus-1', {'name': 'ct9', 'image': 'two'}, caller=ADMIN)['success']


# -- the placement ------------------------------------------------------------------------------

def test_a_placement_on_an_offline_member_is_refused_naming_it(mgr, fake):
    got = mgr.create_container('incus-3', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_MEMBER_OFFLINE' and 'incus-3' in got['error']
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13', 'placement': 'incus-9'},
                               caller=ADMIN)
    assert got['http_status'] == 400 and got['code'] == 'INCUS_BAD_MEMBER', got
    assert _posts(fake) == []
    got = mgr.create_container('incus-3', {'name': 'ct9', 'image': 'debian/13', 'placement': 'auto'}, caller=ADMIN)
    assert got['success'], got
    (post,) = _posts(fake)
    assert 'target' not in post.query
    # members never read are no member that is not there
    mgr._step_ok.pop('members')
    got = mgr.create_container('incus-1', {'name': 'ct10', 'image': 'debian/13'}, caller=ADMIN)
    assert got['http_status'] == 503 and got['code'] == 'INCUS_UNREAD', got


# -- the ISO ----------------------------------------------------------------------------------

def test_an_iso_vm_boots_the_iso_on_the_member_that_holds_it(mgr, fake):
    fake.add_volume('local', 'alpine-virt', content_type='iso', config={'size': '60MiB'}, location='incus-2')
    got = mgr.create_vm('incus-1', {'name': 'vm9', 'install': 'iso', 'iso': 'local/alpine-virt', 'disk_size': 4,
                                    'memory': 512, 'placement': 'auto', 'secureboot': False}, caller=USER)
    assert got['success'], got
    (post,) = _posts(fake)
    assert post.query.get('target') == 'incus-2'
    assert post.json['source'] == {'type': 'none'} and post.json['type'] == 'virtual-machine'
    assert post.json['devices'] == {
        'root': {'path': '/', 'pool': 'local', 'type': 'disk', 'size': '4GiB'},
        'cdrom': {'type': 'disk', 'pool': 'local', 'source': 'alpine-virt', 'boot.priority': '10'}}
    assert _ended(mgr, got['task']) and _task(mgr, got['task'])['status'] == 'OK'
    assert fake.instance('vm9')['location'] == 'incus-2'


def test_an_iso_is_refused_where_it_cannot_boot(mgr, fake):
    fake.add_volume('local', 'alpine-virt', content_type='iso', location='incus-2')
    fake.add_volume('local', 'data', config={'size': '1GiB'}, location='incus-1')
    cases = (
        (mgr.create_container, {'name': 'ct9', 'iso': 'local/alpine-virt'}, ADMIN, 400, 'install'),
        (mgr.create_vm, {'name': 'vm9', 'iso': 'local/alpine-virt', 'image': 'alpine/3.22'}, ADMIN, 400, 'iso'),
        (mgr.create_vm, {'name': 'vm9', 'iso': 'alpine-virt'}, ADMIN, 400, 'iso'),
        (mgr.create_vm, {'name': 'vm9', 'iso': 'local/data'}, ADMIN, 400, 'iso'),
        (mgr.create_vm, {'name': 'vm9', 'iso': 'local/alpine-virt', 'placement': 'incus-1'}, ADMIN, 409, 'placement'),
        (mgr.create_vm, {'name': 'vm9', 'iso': 'local/nothere'}, ADMIN, 404, 'iso'),
    )
    for create, body, caller, status, field in cases:
        got = create('incus-1', body, caller=caller)
        assert got['http_status'] == status and got.get('field') == field, (body, got)
    # one on an offline member is said so
    fake.add_volume('local', 'on3', content_type='iso', location='incus-3')
    got = mgr.create_vm('incus-1', {'name': 'vm9', 'iso': 'local/on3', 'placement': 'auto'}, caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_MEMBER_OFFLINE' and 'incus-3' in got['error'], got
    # a missing one reads to a user as one that is not theirs
    got = mgr.create_vm('incus-1', {'name': 'vm9', 'iso': 'local/nothere'}, caller=USER)
    assert got['http_status'] == 403 and got['code'] == pol.FOREIGN_VOLUME, got
    assert _posts(fake) == []


# -- once, and the name claimed ---------------------------------------------------------------

def test_a_lost_202_does_not_create_twice(mgr, fake, db):
    fake.plan_operation(hold=True)
    fake.fail('/1.0/instances', kind='lost', method='POST', exact=True)
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)
    assert got['success'] is True and 'did not answer' in got['message'], got
    assert len(_posts(fake)) == 1, 'sent once'
    upid = got['task']
    assert upid and _task(mgr, upid)['status'] == 'running'
    # the user tries again meanwhile: refused here, not sent
    again = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)
    assert again['http_status'] == 409 and again['code'] == lc.CREATE_RUNNING and again['task'] == upid
    assert len(_posts(fake)) == 1
    fake.finish_operation(upid)
    assert _ended(mgr, upid)
    assert [k for k in fake.instances if k[1] == 'ct9'] == [('default', 'ct9')]
    uid = fake.instance('ct9')['config']['volatile.uuid']
    assert _task(mgr, upid)['vmid'] == db.incus_get_vmid(CID, uid, 'default', 'ct9', 'container', create=False)


def test_a_lost_202_of_a_create_that_ended_is_done_and_not_sent_again(mgr, fake):
    fake.fail('/1.0/instances', kind='lost', method='POST', exact=True)
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)
    assert got['success'] is True, got
    assert len(_posts(fake)) == 1 and ('default', 'ct9') in fake.instances
    # the operation found ended is followed like any other: its hook frees the name
    assert wait_for(lambda: mgr._lc_claims() == {})


def test_a_create_that_never_arrived_is_said_and_not_sent_again(mgr, fake):
    fake.fail('/1.0/instances', kind='reset', method='POST', exact=True)
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)
    assert got['success'] is False and got['http_status'] == 504 and got['code'] == 'INCUS_CREATE_LOST', got
    assert len(_posts(fake)) == 1 and ('default', 'ct9') not in fake.instances
    # nothing holds the name: the next try goes out
    assert mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)['success']
    assert len(_posts(fake)) == 2


def test_a_name_that_is_taken_is_refused_before_the_post(mgr, fake):
    got = mgr.create_container('incus-1', {'name': 'web1', 'image': 'debian/13'}, caller=ADMIN)
    assert got['http_status'] == 409 and got['code'] == lc.NAME_TAKEN, got
    # the same name in another project is another guest
    got = mgr.create_container('incus-1', {'name': 'web1', 'image': 'debian/13', 'project': 'tenant-b'},
                               caller=ADMIN)
    assert got['success'], got
    assert len(_posts(fake)) == 1


def test_a_create_that_fails_frees_its_name_and_is_audited(mgr, fake, monkeypatch):
    said = []
    monkeypatch.setattr('pegaprox.utils.audit.log_audit', lambda *a, **kw: said.append((a, kw)))
    fake.fail_next_create('Failed creating instance from image: no space left')
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)
    assert got['success'], got
    assert _ended(mgr, got['task'])
    task = _task(mgr, got['task'])
    assert task['status'] == 'failed' and 'no space left' in task['error'] and task['vmid'] is None
    assert wait_for(lambda: mgr._followers == 0)
    assert mgr._lc_claims() == {} and ('default', 'ct9') not in fake.instances
    assert any(a[1] == 'vm.create_failed' for a, _kw in said), said


def test_a_claim_whose_task_nobody_follows_any_more_frees_the_name(mgr, fake):
    fake.plan_operation(hold=True)
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)
    assert got['success'], got
    assert mgr._lc_claim(('default', 'ct9'))[1]['code'] == lc.CREATE_RUNNING
    # the manager gave its operations up (a pause): no hook said it, the task did
    mgr._abandon_ops()
    claim, refused = mgr._lc_claim(('default', 'ct9'))
    assert refused is None and claim is not None
    fake.finish_operation(got['task'])


# -- the routes -------------------------------------------------------------------------------------

ENDPOINTS = {'vms.create_vm_api', 'vms.create_container_api', 'vms.clone_vm_api'}


@pytest.fixture
def env(api, seed, db, fake, monkeypatch):
    import pegaprox.globals as ppglobals
    from _incus_env import stop_incus_managers
    from pegaprox.core import incus_routes
    from pegaprox.core.config import save_config
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    yield api, m
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_create_routes_hand_the_caller_on(env, seed, fake, db):
    from test_ha_api import _admin
    api, m = env
    admin = _admin(api, seed)
    r = admin.post(f'/api/clusters/{CID}/nodes/incus-2/lxc', json={'name': 'ct9', 'image': 'debian/13', 'cores': 1,
                                                                   'memory': 256, 'disk_size': 4,
                                                                   'project': 'tenant-a'})
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['success'] and body['task'] and body['vmid'] is None and body['project'] == 'tenant-a'
    assert _ended(m, body['task'])
    assert ('tenant-a', 'ct9') in fake.instances
    # MK Dec 2026 - phase 3b (B2): a user of the cluster creates in any project the certificate
    # allows (the owner's decision for 3b), with the profile default only
    user = api.as_user(seed.user('alice', role='user', permissions=['vm.create']))
    fake.clear_calls()
    r = user.post(f'/api/clusters/{CID}/nodes/incus-1/lxc', json={'name': 'ct8', 'image': 'debian/13',
                                                                  'project': 'tenant-a', 'profiles': ['extra-nic']})
    assert r.status_code == 403 and r.get_json()['code'] == pol.ADMIN_ONLY, r.data
    r = user.post(f'/api/clusters/{CID}/nodes/incus-1/lxc', json={'name': 'ct8', 'image': 'debian/13',
                                                                  'project': 'tenant-a'})
    assert r.status_code == 200 and r.get_json()['project'] == 'tenant-a', r.data
    r = user.post(f'/api/clusters/{CID}/nodes/incus-1/qemu', json={'name': 'vm8', 'image': 'alpine/3.22',
                                                                   'memory': 512})
    assert r.status_code == 200 and r.get_json()['task'], r.data
    assert len(_posts(fake)) == 2
    # the clone of the guest the admin made, by its vmid
    assert _ended(m, r.get_json()['task'])
    ct9 = db.incus_get_vmid(CID, fake.instance('ct9', 'tenant-a')['config']['volatile.uuid'], 'tenant-a', 'ct9',
                            'container', create=False)
    r = admin.post(f'/api/clusters/{CID}/vms/incus-2/lxc/{ct9}/clone', json={'name': 'ct9b'})
    assert r.status_code == 200 and r.get_json()['newid'] is None and r.get_json()['data'], r.data
    assert _ended(m, r.get_json()['data'])
    assert ('tenant-a', 'ct9b') in fake.instances
    r = admin.post(f'/api/clusters/{CID}/vms/incus-2/lxc/{ct9}/clone', json={'name': 'ct9c', 'newid': 300})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_NO_VMID'


# -- Lab (Incus 7.0.2, 24.12.2026) ------------------------------------------------------

def test_a_restricted_certificate_creates_nothing_outside_its_projects(db, fake):
    """The lab, a certificate restricted to tenant-a: Incus lists the images of project default
    as none (200 []), so the create in default ended in 404 "No local image alpine-3.22 in
    project default: pull it first". It is a 403 now, before anything is read; tenant-a goes."""
    store(db, CID, fake, trusted_identity(fake, restricted=True, projects=['tenant-a']))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    try:
        assert m.refresh_cache(force=True)
        fake.clear_calls()
        got = m.create_container('incus-2', {'name': 'ct9', 'image': 'debian/13', 'project': 'default'}, caller=ADMIN)
        assert got['http_status'] == 403 and got['code'] == 'INCUS_RESTRICTED', got
        assert 'restricted to the project tenant-a' in got['error'] and 'project default' in got['error']
        assert fake.calls == []
        got = m.create_container('incus-2', {'name': 'ct9', 'image': 'debian/13', 'project': 'tenant-a'}, caller=ADMIN)
        assert got['success'] and got['project'] == 'tenant-a', got
        assert _posts(fake)[0].query.get('project') == 'tenant-a'
        # MK Dec 2026 - phase 3b (B2): one that names no project goes where this certificate pulls,
        # its first project (the review of PR 1464), whoever asks
        got = m.create_container('incus-2', {'name': 'ct7', 'image': 'debian/13'}, caller=USER)
        assert got['success'] and got['project'] == 'tenant-a', got
        assert _posts(fake)[1].query.get('project') == 'tenant-a'
    finally:
        m.stop()
