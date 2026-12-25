"""The protocol fake for phase 2 (tests/_incus_fake.py, _incus_fake_store.py, _incus_fake_ws.py,
seed_lab in _incus_env.py), one case per upstream rule the other slices build on. Through the
real IncusClient over the pinned TLS port, websockets with websocket-client on a socket of
open_tls_socket().

Where a rule comes from is said at the case: lxc/incus main (file:line as of 23.12.2026) or
the lab probe of the same day (Incus 7.0.2).

MK Dec 2026
"""
import hashlib
import json
import time

import pytest
import websocket

from _incus_env import LAB_IMAGES, LAB_REMOTE, lab_fake
from _incus_fake import IncusFake
from pegaprox.core.incus_client import IncusClient, IncusError, api_path, instance_path
from pegaprox.core.incus_identity import generate_identity

POOL = '/1.0/storage-pools'
VOLS = '/1.0/storage-pools/local/volumes/custom'


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


@pytest.fixture(scope='module')
def other():
    return generate_identity('someone-else')


def _client(fake, ident):
    return IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem)


@pytest.fixture
def lab(ident):
    with lab_fake() as fake:
        fake.trust(ident.cert_pem)
        c = _client(fake, ident)
        try:
            yield fake, c
        finally:
            c.close()


@pytest.fixture
def plain(ident):
    with IncusFake() as fake:
        fake.trust(ident.cert_pem)
        c = _client(fake, ident)
        try:
            yield fake, c
        finally:
            c.close()


def _done(c, resp, timeout=10):
    return c.wait(resp, timeout=timeout, check=False)


def _err(fn):
    with pytest.raises(IncusError) as e:
        fn()
    return e.value.status, e.value.message


def _raw(fake, ident, method, path, body=b'', headers=None):
    """One request on a socket of our own: (status, headers, body) as they come."""
    import http.client
    c = _client(fake, ident)
    sock = c.open_tls_socket(timeout=5)
    try:
        head = [f'{method} {path} HTTP/1.1', f'Host: {fake.host}:{fake.port}', f'Content-Length: {len(body)}',
                'Connection: close'] + [f'{k}: {v}' for k, v in (headers or {}).items()]
        sock.sendall(('\r\n'.join(head) + '\r\n\r\n').encode() + body)
        resp = http.client.HTTPResponse(sock, method=method)
        resp.begin()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        sock.close()
        c.close()


def _ws(c, path, **params):
    sock = c.open_tls_socket(timeout=5)
    return websocket.create_connection(c.websocket_url(path, **params), socket=sock, timeout=5,
                                       suppress_origin=True)


def _ws_refused(c, path, **params):
    with pytest.raises(websocket.WebSocketBadStatusException) as e:
        _ws(c, path, **params)
    return e.value.status_code, json.loads(e.value.resp_body or b'{}').get('error')


def _until(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def _create(c, body, **kw):
    return c.post(api_path('instances'), body, **kw)


# ---------------------------------------------------------------------------
# seed_lab and the members
# ---------------------------------------------------------------------------

def test_seed_lab_is_the_lab(lab):
    """lab-facts.md: three members, incus-3 without internet (and offline here), tenant
    projects without their own images, profiles and volumes, the dir pool, two bridges, the
    local images and the four instances."""
    fake, c = lab
    members = {m['server_name']: m for m in c.get(api_path('cluster', 'members'), recursion=1)}
    assert set(members) == {'incus-1', 'incus-2', 'incus-3'} and members['incus-3']['status'] == 'Offline'
    assert fake.members['incus-3']['_internet'] is False and fake.members['incus-1']['_internet'] is True
    assert c.server()['environment']['server_version'] == '7.0.2'
    assert c.get(api_path('projects', 'tenant-a'))['config']['features.images'] == 'false'
    [pool] = c.get(api_path('storage-pools'), recursion=1)
    assert (pool['name'], pool['driver'], pool['status']) == ('local', 'dir', 'Created') and 'source' not in pool['config']
    nets = {n['name']: n for n in c.get(api_path('networks'), recursion=1)}
    assert nets['incusbr0']['config']['ipv4.address'] == '10.61.0.1/24' and nets['incusbr1']['config']['ipv4.nat'] == 'false'
    assert nets['eth0']['managed'] is False
    imgs = {i['fingerprint']: i for i in c.get(api_path('images'), recursion=1)}
    assert imgs[LAB_IMAGES['debian/13'][1]]['aliases'] == [{'name': 'debian/13', 'description': ''}]
    assert imgs[LAB_IMAGES['alpine/3.22'][1]]['type'] == 'virtual-machine'
    # tenant-a has no images of its own: it sees those of default
    assert {i['fingerprint'] for i in c.get(api_path('images'), project='tenant-a', recursion=1)} == set(imgs)
    rows = {(i['project'], i['name']): i for i in c.get(api_path('instances'), all_projects=True, recursion=1)}
    assert rows[('default', 'web1')]['location'] == 'incus-1' and rows[('tenant-a', 'web1')]['location'] == 'incus-2'
    assert rows[('default', 'vm1')]['type'] == 'virtual-machine' and fake.instance('vm1')['_agent'] is True
    assert rows[('default', 'alp1')]['status'] == 'Error'        # on the offline member
    disks = c.get(api_path('resources'), target='incus-2')['storage']['disks']
    assert [(d['id'], d['size'], d['partitions'] == []) for d in disks] == [
        ('sda', 24 << 30, False), ('sdb', 10 << 30, True)]


def test_api_extensions_of_phase_2_and_without_extensions(ident):
    with IncusFake(without_extensions=('cloud_init',)) as fake:
        fake.trust(ident.cert_pem)
        with _client(fake, ident) as c:
            ext = c.server()['api_extensions']
    for e in ('operation_wait', 'instance_create_start', 'custom_volume_iso', 'instance_get_full',
              'images_all_projects', 'storage_volumes_all_projects', 'agent_config_drive'):
        assert e in ext
    assert 'cloud_init' not in ext


def test_an_evacuated_member_refuses_a_create(lab):
    """instances_post.go:1119 LocalNodeIsEvacuated, and a target that is evacuated
    (forwarded there, the same check)."""
    fake, c = lab
    fake.set_member('incus-2', status='Evacuated')
    assert _err(lambda: _create(c, {'name': 'x', 'source': {'type': 'none'}}, target='incus-2')) == \
        (403, 'Cluster member is evacuated')
    fake.self_member = 'incus-2'
    assert _err(lambda: _create(c, {'name': 'x', 'source': {'type': 'none'}})) == (403, 'Cluster member is evacuated')


# ---------------------------------------------------------------------------
# POST /1.0/instances
# ---------------------------------------------------------------------------

def test_a_create_lands_on_the_emptiest_member_and_the_instance_is_there_at_once(lab):
    """GetCandidateMembers: online members, fewest instances first; the record exists from
    the POST on (CreateInternal in the operation's first step)."""
    fake, c = lab
    fake.op_duration = 0.5
    r = _create(c, {'name': 'ct1', 'source': {'type': 'image', 'alias': 'debian/13'}})
    seen = c.get(instance_path('ct1'))
    assert seen['status'] == 'Stopped' and seen['location'] == 'incus-1'     # incus-1 has 1, incus-2 has 2
    assert seen['config']['volatile.base_image'] == LAB_IMAGES['debian/13'][1]
    assert seen['config']['image.os'] == 'Debian' and seen['profiles'] == ['default']
    op = _done(c, r)
    assert (op['status'], op['description'], op['class']) == ('Success', 'Creating instance', 'task')
    assert op['resources'] == {'instances': ['/1.0/instances/ct1']} and op['location'] == 'incus-1'


def test_creating_may_not_be_cancelled_and_reports_the_unpack(lab):
    """Lab: may_cancel false, metadata {} at first, at the end
    create_instance_from_image_unpack_progress 'Unpacking image' and progress {speed, stage};
    while it runs operations.SetProgressMetadata (percent, speed)."""
    fake, c = lab
    now = [1000.0]
    fake.clock = lambda: now[0]
    fake.op_duration = 10.0
    r = _create(c, {'name': 'ct1', 'source': {'type': 'image', 'alias': 'alpine-3.22'}})
    assert r.metadata['may_cancel'] is False
    now[0] += 4.0
    md = c.operation(r)['metadata']
    assert md['create_instance_from_image_unpack_progress'].startswith('Unpacking image: 40%')
    assert md['progress']['stage'] == 'create_instance_from_image_unpack' and md['progress']['percent'] == '40'
    assert _err(lambda: c.cancel(r)) == (400, "This operation can't be cancelled")
    now[0] += 10.0
    op = _done(c, r)
    assert op['metadata'] == {'create_instance_from_image_unpack_progress': 'Unpacking image',
                              'progress': {'speed': '0', 'stage': 'create_instance_from_image_unpack'}}


@pytest.mark.parametrize('body, query, want', [
    ({'name': 'web1', 'source': {'type': 'image', 'alias': 'alpine-3.22'}}, {}, (500, 'Instance "web1" already exists')),
    ({'name': 'x', 'source': {'type': 'image', 'alias': 'alpine-3.22'}}, {'target': 'nosuch'},
     (404, 'Cluster member "nosuch" not found')),
    ({'name': 'x', 'source': {'type': 'copy'}}, {}, (400, 'Must specify a source instance')),
    ({'name': 'x', 'type': 'container', 'source': {'type': 'image', 'alias': 'no-such-alias'}}, {},
     (500, 'No fingerprint prefix specified for the image')),
    ({'name': 'x', 'source': {'type': 'none'}, 'profiles': ['default', 'default']}, {},
     (400, 'Duplicate profile found in request')),
    ({'name': 'x', 'source': {'type': 'none'}, 'profiles': ['gone']}, {}, (500, 'Requested profile "gone" doesn\'t exist')),
    ({'name': 'x', 'source': {'type': 'none'}, 'devices': {'d': None}}, {},
     (400, 'type <nil> is not supported in *api.DevicesMap')),
])
def test_a_create_is_refused_as_incus_refuses_it(lab, body, query, want):
    """Lab probe L1 (the first four), instances_post.go:1881,1885 and the DevicesMap decode."""
    fake, c = lab
    assert _err(lambda: _create(c, body, params=query)) == want
    assert ('default', 'x') not in fake.instances


def test_a_target_on_a_standalone_server_and_the_body_limits(ident):
    """instances_post.go:1757 and :1645 (a JSON body of 1 MiB at most); octet-stream is the
    backup import (:1639), which takes a tarball of the fake only."""
    with IncusFake(server_name='solo', clustered=False) as fake:
        fake.trust(ident.cert_pem)
        with _client(fake, ident) as c:
            assert _err(lambda: _create(c, {'name': 'x', 'source': {'type': 'none'}}, target='m1')) == \
                (400, 'Target only allowed when clustered')
            big = {'name': 'x', 'source': {'type': 'none'}, 'description': 'y' * (1 << 20)}
            assert _err(lambda: _create(c, big))[0] == 400
            st, _, out = _raw(fake, ident, 'POST', '/1.0/instances', b'\x00' * 16,
                              {'Content-Type': 'application/octet-stream'})
            # MK Dec 2026 - phase 3a: the fake speaks the import now (_incus_fake_ops.py), 16 zero bytes are no
            # archive at all (lab, 3a L1)
            assert (st, json.loads(out)['error']) == (500, 'Unsupported compression')
            assert ('default', 'x') not in fake.instances
            r = _create(c, {'name': 'x', 'source': {'type': 'none'}})
            assert _done(c, r)['location'] == 'none' and c.get(instance_path('x'))['location'] == 'none'


def test_no_name_gets_a_petname_and_none_or_empty_profiles_differ(lab):
    """instances_post.go:1946 petname.Generate(2, "-"); :1854 profiles nil -> default, [] none."""
    fake, c = lab
    r = _create(c, {'source': {'type': 'none'}, 'type': 'virtual-machine', 'profiles': []})
    _done(c, r)
    [url] = r.metadata['resources']['instances']
    name = url.rsplit('/', 1)[1]
    assert name.count('-') == 1 and name == name.lower()
    got = c.get(instance_path(name))
    assert got['profiles'] == [] and got['type'] == 'virtual-machine' and 'image.os' not in got['config']
    _done(c, _create(c, {'name': 'np', 'source': {'type': 'none'}}))
    assert c.get(instance_path('np'))['profiles'] == ['default']
    assert fake.instance(name)['_agent'] is False      # an empty VM has no agent


def test_a_server_source_pulls_on_the_member_it_lands_on(lab):
    """daemon_images.go: the member that creates the instance pulls; incus-3 has no
    internet (lab-facts.md), the operation fails and the record goes again."""
    fake, c = lab
    fake.set_member('incus-3', status='Online')
    src = {'type': 'image', 'mode': 'pull', 'server': LAB_REMOTE, 'protocol': 'simplestreams',
           'alias': 'debian/13/cloud'}
    op = _done(c, _create(c, {'name': 'far', 'source': src}, target='incus-3'))
    assert op['status'] == 'Failure' and op['err'].startswith('Failed getting remote image info: Get "')
    assert 'no such host' in op['err'] and ('default', 'far') not in fake.instances
    op = _done(c, _create(c, {'name': 'near', 'source': src}, target='incus-1'))
    assert op['status'] == 'Success'
    cfg = c.get(instance_path('near'))['config']
    cached = [i for i in c.get(api_path('images'), recursion=1) if i['fingerprint'] == cfg['volatile.base_image']]
    assert cached and cached[0]['cached'] is True and cached[0]['update_source']['alias'] == 'debian/13/cloud'
    assert cached[0]['aliases'] == []


def test_a_member_without_the_image_takes_it_from_an_online_holder(lab):
    """daemon_images.go:285-300: a local image the member lacks is transferred from a member
    that has it; when all holders are offline the creation fails and names the address."""
    fake, c = lab
    fake.set_member('incus-3', status='Online')
    only3 = fake.add_image('only3', 'container', members=['incus-3'])
    op = _done(c, _create(c, {'name': 'a', 'source': {'type': 'image', 'alias': 'only3'}}, target='incus-1'))
    assert op['status'] == 'Success' and 'incus-1' in fake.images[('default', only3['fingerprint'])]['_members']
    lone = fake.add_image('lone', 'container', members=['incus-3'])
    fake.set_member('incus-3', status='Offline')
    op = _done(c, _create(c, {'name': 'b', 'source': {'type': 'image', 'alias': 'lone'}}, target='incus-2'))
    assert op['status'] == 'Failure' and f'Failed transferring image "{lone["fingerprint"]}"' in op['err']
    assert 'incus-3' in op['err'] and ('default', 'b') not in fake.instances


def test_fail_next_create_takes_the_record_back_and_a_lost_answer_keeps_it(lab):
    fake, c = lab
    fake.fail_next_create('Failed creating instance from image: disk full')
    op = _done(c, _create(c, {'name': 'f1', 'source': {'type': 'image', 'alias': 'alpine-3.22'}}))
    assert (op['status'], op['err']) == ('Failure', 'Failed creating instance from image: disk full')
    assert ('default', 'f1') not in fake.instances
    # the 202 is lost: the instance is made all the same, a second POST is a duplicate
    fake.fail('/1.0/instances', kind='lost', method='POST', exact=True)
    with pytest.raises(IncusError):
        _create(c, {'name': 'f2', 'source': {'type': 'image', 'alias': 'alpine-3.22'}})
    assert fake.settle() and c.get(instance_path('f2'))['name'] == 'f2'
    assert _err(lambda: _create(c, {'name': 'f2', 'source': {'type': 'none'}})) == (500, 'Instance "f2" already exists')


def test_a_copy_gets_a_new_uuid_and_keeps_config_devices_and_snapshots(lab):
    """instances_post.go:876 createFromCopy: profiles of the source when none are given,
    volatile keys are not copied, instance_only leaves the snapshots behind."""
    fake, c = lab
    src = fake.instance('vm1')
    fake.add_snapshot('vm1', 'snap0')
    _done(c, _create(c, {'name': 'vm2', 'source': {'type': 'copy', 'source': 'vm1'}}, target='incus-1'))
    got = c.get(instance_path('vm2'), recursion=2)
    assert got['type'] == 'virtual-machine' and got['config']['volatile.uuid'] != src['config']['volatile.uuid']
    assert got['config']['limits.memory'] == '384MiB' and got['profiles'] == ['default']
    assert [s['name'] for s in got['snapshots']] == ['snap0']
    _done(c, _create(c, {'name': 'vm3', 'source': {'type': 'copy', 'source': 'vm1', 'instance_only': True}}))
    assert c.get(instance_path('vm3'), recursion=2)['snapshots'] == []
    _done(c, _create(c, {'name': 'vm4', 'source': {'type': 'copy', 'source': 'vm1/snap0'}}))
    assert c.get(instance_path('vm4'))['config']['limits.memory'] == '384MiB'
    assert _err(lambda: _create(c, {'name': 'x', 'source': {'type': 'copy', 'source': 'nope'}}))[0] == 404


def test_start_true_and_two_nics_on_one_managed_network(lab):
    """instance_create_start; nic_bridged.go:890 (lab: the second NIC is refused, at create
    when it comes with the instance the start fails)."""
    fake, c = lab
    op = _done(c, _create(c, {'name': 's1', 'source': {'type': 'image', 'alias': 'alpine-3.22'}, 'start': True}))
    assert op['status'] == 'Success' and c.get(instance_path('s1'))['status'] == 'Running'
    two = {'eth1': {'type': 'nic', 'network': 'incusbr0', 'name': 'eth1'}}
    op = _done(c, _create(c, {'name': 's2', 'source': {'type': 'image', 'alias': 'alpine-3.22'}, 'devices': two,
                              'start': True}))
    assert op['status'] == 'Failure' and 'conflict between "eth0" and "eth1" because both are connected to same network' in op['err']
    assert c.get(instance_path('s2'))['status'] == 'Stopped'


# ---------------------------------------------------------------------------
# ETag, PATCH, PUT
# ---------------------------------------------------------------------------

def test_the_etag_covers_volatile_and_changes_on_start_not_with_the_description(lab):
    """driver_common.go:2039 ETag: architecture, ephemeral, profiles, devices and config
    with volatile, no description; the lab: it changes on start."""
    fake, c = lab
    _done(c, c.put(instance_path('web1', 'state'), {'action': 'stop', 'force': True}))
    _, before = c.get_etag(instance_path('web1'))
    c.patch(instance_path('web1'), {'description': 'new words'}, etag=before)
    assert c.get_etag(instance_path('web1'))[1] == before
    _done(c, c.put(instance_path('web1', 'state'), {'action': 'start'}))
    meta, after = c.get_etag(instance_path('web1'))
    assert after != before and meta['config']['volatile.last_state.power'] == 'RUNNING'
    assert after.startswith('"') and len(after.strip('"')) == 64


def test_a_stale_if_match_is_412_with_the_current_etag_first(lab):
    """Lab: 'ETag doesn't match: <current> vs <sent>'."""
    fake, c = lab
    _, etag = c.get_etag(instance_path('web1'))
    st, msg = _err(lambda: c.patch(instance_path('web1'), {'config': {'limits.cpu': '2'}}, etag='"deadbeef"'))
    assert (st, msg) == (412, f"ETag doesn't match: {etag.strip(chr(34))} vs deadbeef")


def test_a_patch_merges_and_a_key_set_to_empty_is_gone(lab):
    """Lab probe (Incus 7.0.2): PATCH {"user.x": "1"} then {"user.x": ""} leaves no user.x;
    the other keys stay. instance_patch.go:156 merges, the database stores no empty value."""
    fake, c = lab
    c.patch(instance_path('web1'), {'config': {'user.x': '1', 'user.y': '2'}})
    assert c.patch(instance_path('web1'), {'config': {'user.x': ''}}).metadata == {}
    cfg = c.get(instance_path('web1'))['config']
    assert 'user.x' not in cfg and cfg['user.y'] == '2' and cfg['limits.memory'] == '256MiB'


def test_a_null_device_is_400_and_restore_has_no_patch(lab):
    """Lab: 'type <nil> is not supported in *api.DevicesMap' for PATCH (so a device is
    removed by PUT only), the same decode for PUT; instance_patch.go:122."""
    fake, c = lab
    fake.instance('web1')['devices']['data'] = {'type': 'disk', 'source': '/srv', 'path': '/srv'}
    for verb in (c.patch, c.put):
        assert _err(lambda: verb(instance_path('web1'), {'devices': {'data': None}})) == \
            (400, 'type <nil> is not supported in *api.DevicesMap')
    assert 'data' in fake.instance('web1')['devices']
    assert _err(lambda: c.patch(instance_path('web1'), {'restore': 'snap0'})) == (400, "Can't call PATCH in restore mode")


def test_a_put_replaces_all_volatile_included(lab):
    """instance_put.go:162 and driver_qemu.go Update: the body is the instance. A VM given a
    PUT without its volatile keys loses them (its uuid with them); a container fails
    "Volatile idmap keys can't be deleted by the user" and keeps everything (lab)."""
    fake, c = lab
    meta, etag = c.get_etag(instance_path('vm1'))
    keep = {k: v for k, v in meta['config'].items() if not k.startswith('volatile.')}
    body = {'config': keep, 'devices': meta['devices'], 'profiles': meta['profiles'],
            'architecture': meta['architecture'], 'ephemeral': False, 'description': ''}
    op = _done(c, c.put(instance_path('vm1'), body, etag=etag))
    assert (op['status'], op['description']) == ('Success', 'Updating instance')
    assert not any(k.startswith('volatile.') for k in c.get(instance_path('vm1'))['config'])
    meta, etag = c.get_etag(instance_path('web1'))
    body['config'] = {k: v for k, v in meta['config'].items() if not k.startswith('volatile.')}
    op = _done(c, c.put(instance_path('web1'), body, etag=etag))
    assert (op['status'], op['err']) == ('Failure', "Volatile idmap keys can't be deleted by the user")
    assert 'volatile.uuid' in c.get(instance_path('web1'))['config']
    # the whole of it, volatile keys back as they were read: goes through, and no profiles is none
    full = dict(body, config=dict(meta['config'], **{'limits.memory': '512MiB'}))
    full.pop('profiles')
    assert _done(c, c.put(instance_path('web1'), full))['status'] == 'Success'
    got = c.get(instance_path('web1'))
    assert got['config']['limits.memory'] == '512MiB' and got['profiles'] == []


@pytest.mark.parametrize('inst, dev, want', [
    ('web1', {'type': 'disk', 'pool': 'local', 'source': 'iso1'},
     (500, 'Failed add validation for device "d": Custom ISO volumes cannot be used on containers')),
    ('web1', {'type': 'disk', 'pool': 'local', 'source': 'blk1'},
     (500, 'Failed add validation for device "d": Custom block volumes cannot be used on containers')),
    ('vm1', {'type': 'disk', 'pool': 'local', 'source': 'iso1', 'path': '/mnt'},
     (500, 'Failed add validation for device "d": Custom ISO volumes cannot have a path defined')),
    ('vm1', {'type': 'disk', 'pool': 'local', 'source': 'blk1', 'path': '/mnt'},
     (500, 'Failed add validation for device "d": Custom block volumes cannot have a path defined')),
    ('web1', {'type': 'disk', 'pool': 'local', 'source': 'fs1'},
     (500, 'Failed add validation for device "d": Custom filesystem volumes require a path to be defined')),
    ('web1', {'type': 'disk', 'pool': 'local', 'source': 'nope', 'path': '/mnt'},
     (404, 'Failed add validation for device "d": Failed loading custom volume: Storage volume not found')),
    ('web1', {'type': 'nic', 'network': 'incusbr0', 'name': 'eth1'},
     (409, 'Failed add validation for device "d": Instance DNS name "web1" conflict between "d" and "eth0" '
           'because both are connected to same network')),
    ('web1', {'path': '/x'},
     (500, 'Invalid devices: Device validation failed for "d": Failed loading device "d": Missing device type in config')),
])
def test_what_a_device_may_be(lab, inst, dev, want):
    """disk.go:965-984 and nic_bridged.go:890, the texts as the lab answered them."""
    fake, c = lab
    loc = fake.instance(inst)['location']
    fake.add_volume('local', 'iso1', content_type='iso', config={'size': '2048'}, location=loc)
    fake.add_volume('local', 'blk1', content_type='block', config={'size': '64MiB'}, location=loc)
    fake.add_volume('local', 'fs1', config={'size': '64MiB'}, location=loc)
    assert _err(lambda: c.patch(instance_path(inst), {'devices': {'d': dev}})) == want
    assert 'd' not in fake.instance(inst)['devices']


def test_a_volume_that_fits_attaches(lab):
    fake, c = lab
    fake.add_volume('local', 'iso1', content_type='iso', location='incus-2')
    fake.add_volume('local', 'fs1', location='incus-1')
    c.patch(instance_path('vm1'), {'devices': {'cd': {'type': 'disk', 'pool': 'local', 'source': 'iso1',
                                                      'boot.priority': '10'}}})
    c.patch(instance_path('web1'), {'devices': {'d': {'type': 'disk', 'pool': 'local', 'source': 'fs1', 'path': '/mnt'}}})
    assert fake.instance('vm1')['devices']['cd']['source'] == 'iso1'
    # a local volume of another member reads as missing
    assert _err(lambda: c.patch(instance_path('web1', ), {'devices': {'e': {
        'type': 'disk', 'pool': 'local', 'source': 'iso1'}}}))[0] == 404


def test_a_rename_of_a_running_instance_fails_its_operation(lab):
    """instance_post.go:216 (409, sync) and driver_lxc.go:5019 (in the operation)."""
    fake, c = lab
    assert _err(lambda: c.post(instance_path('web1'), {'name': 'vm1'})) == (409, 'Name "vm1" already in use')
    op = _done(c, c.post(instance_path('web1'), {'name': 'web9'}))
    assert (op['status'], op['err']) == ('Failure', 'Renaming of running instance not allowed')
    assert ('default', 'web1') in fake.instances


# ---------------------------------------------------------------------------
# snapshots
# ---------------------------------------------------------------------------

def test_snapshot_names_count_up_from_the_highest_index(lab):
    """instance_utils.go NextSnapshotName and db GetNextInstanceSnapshotIndex: snap%d,
    the highest index + 1, from 0 on; the lab named them snap0, snap1."""
    fake, c = lab
    r = c.post(instance_path('web1', 'snapshots'), {})
    assert r.metadata['description'] == 'Snapshotting instance'
    assert r.metadata['resources']['instances_snapshots'] == ['/1.0/instances/web1/snapshots/snap0']
    _done(c, r)
    fake.add_snapshot('web1', 'snap7')
    _done(c, c.post(instance_path('web1', 'snapshots'), {}))
    assert c.get(instance_path('web1', 'snapshots')) == [f'/1.0/instances/web1/snapshots/{n}'
                                                        for n in ('snap0', 'snap7', 'snap8')]


def test_a_duplicate_snapshot_fails_its_operation(lab):
    """Lab: the 202 comes, the operation fails with the database's words."""
    fake, c = lab
    fake.add_snapshot('web1', 'snap0')
    op = _done(c, c.post(instance_path('web1', 'snapshots'), {'name': 'snap0'}))
    assert (op['status'], op['err']) == ('Failure', 'Failed creating instance snapshot record "snap0": Add snapshot info '
                                                    'to the database: This "Instance_snapshot" entry already exists')


def test_stateful_snapshots_need_the_flag_and_a_running_instance(lab):
    """driver_lxc.go:4436 (lab) and driver_qemu.go:8738 say it differently; :4451/:8749."""
    fake, c = lab
    op = _done(c, c.post(instance_path('web1', 'snapshots'), {'stateful': True}))
    assert op['err'] == 'Stateful snapshots require that the instance has migration.stateful be set to true'
    op = _done(c, c.post(instance_path('vm1', 'snapshots'), {'stateful': True}))
    assert op['err'] == 'Stateful snapshot requires migration.stateful to be set to true'
    c.patch(instance_path('vm1'), {'config': {'migration.stateful': 'true'}})
    _done(c, c.put(instance_path('vm1', 'state'), {'action': 'stop', 'force': True}))
    op = _done(c, c.post(instance_path('vm1', 'snapshots'), {'stateful': True}))
    assert op['err'] == "Unable to create a stateful snapshot. The instance isn't running"
    _done(c, c.put(instance_path('vm1', 'state'), {'action': 'start'}))
    assert _done(c, c.post(instance_path('vm1', 'snapshots'), {'stateful': True}))['status'] == 'Success'
    assert c.get(instance_path('vm1', 'snapshots', 'snap0'))['stateful'] is True


def test_a_project_that_blocks_snapshots(lab):
    """Lab: restricted.snapshots=block is a 500 (SmartError of a plain error)."""
    fake, c = lab
    fake.projects['tenant-a']['config'].update({'restricted': 'true', 'restricted.snapshots': 'block'})
    assert _err(lambda: c.post(instance_path('web1', 'snapshots'), {}, project='tenant-a')) == \
        (500, 'Project "tenant-a" doesn\'t allow for snapshot creation')


def test_snapshot_expiry_rows_delete_and_restore(lab):
    """instance_snapshot.go:174 expires_at from the body, else snapshots.expiry.manual or
    snapshots.expiry; recursion=1 rows; DELETE "Deleting snapshot"; PUT {restore} "Restoring
    snapshot" puts config and devices back with a new volatile.uuid.generation."""
    fake, c = lab
    _done(c, c.post(instance_path('web1', 'snapshots'), {'name': 'keep', 'expires_at': '2027-01-01T00:00:00Z'}))
    c.patch(instance_path('web1'), {'config': {'snapshots.expiry': '2d'}})
    _done(c, c.post(instance_path('web1', 'snapshots'), {'name': 'two-days'}))
    rows = {r['name']: r for r in c.get(instance_path('web1', 'snapshots'), recursion=1)}
    assert rows['keep']['expires_at'] == '2027-01-01T00:00:00Z' and rows['two-days']['expires_at'].startswith('20')
    assert rows['keep']['stateful'] is False and 'expanded_config' in rows['keep']
    assert [s['name'] for s in c.get(instance_path('web1'), recursion=2)['snapshots']] == ['keep', 'two-days']
    gen = fake.instance('web1')['config']['volatile.uuid.generation']
    c.patch(instance_path('web1'), {'config': {'limits.memory': '1GiB'}})
    r = c.put(instance_path('web1'), {'restore': 'keep'})
    assert r.metadata['description'] == 'Restoring snapshot'
    assert _done(c, r)['status'] == 'Success'
    cfg = c.get(instance_path('web1'))['config']
    assert cfg['limits.memory'] == '256MiB' and cfg['volatile.uuid.generation'] != gen
    assert cfg['volatile.uuid'] == fake.instance('web1')['config']['volatile.uuid']
    assert _done(c, c.put(instance_path('web1'), {'restore': 'gone'}))['err'] == 'Snapshot web1/gone does not exist'
    r = c.delete(instance_path('web1', 'snapshots', 'keep'))
    assert r.metadata['description'] == 'Deleting snapshot' and _done(c, r)['status'] == 'Success'
    assert _err(lambda: c.get(instance_path('web1', 'snapshots', 'keep')))[0] == 404


# ---------------------------------------------------------------------------
# images
# ---------------------------------------------------------------------------

def test_images_by_prefix_and_aliases_with_a_slash(lab):
    """db/images.go:404-433 and :701; GET /1.0/images/aliases/{name:.*}."""
    fake, c = lab
    fp = LAB_IMAGES['debian/13'][1]
    assert c.get(api_path('images', fp[:12]))['fingerprint'] == fp
    assert _err(lambda: c.get(api_path('images', '0000'))) == (404, 'Image "0000" not found')
    fake.add_image('twin', fingerprint=fp[:6] + 'f' * 58)
    assert _err(lambda: c.get(api_path('images', fp[:6]))) == (500, 'More than one image matches')
    alias = c.get('/1.0/images/aliases/debian%2F13')
    assert alias == {'name': 'debian/13', 'description': '', 'target': fp, 'type': 'container'}
    assert c.get('/1.0/images/aliases/debian/13') == alias
    assert c.get('/1.0/images/aliases/alpine%2F3.22')['type'] == 'virtual-machine'
    assert _err(lambda: c.get('/1.0/images/aliases/nope'))[0] == 404
    assert '/1.0/images/aliases/debian/13' in c.get(api_path('images', 'aliases'))


def test_an_image_pull_reports_its_download_and_ends_with_strings(lab):
    """images.go:199 metadata {fingerprint, size} as strings; daemon_images.go:518
    download_progress while it runs; "Downloading image"."""
    fake, c = lab
    now = [500.0]
    fake.clock = lambda: now[0]
    fake.op_duration = 10.0
    r = c.post(api_path('images'), {'source': {'type': 'image', 'mode': 'pull', 'server': LAB_REMOTE,
                                               'protocol': 'simplestreams', 'alias': 'debian/13/cloud',
                                               'image_type': 'virtual-machine'}, 'aliases': [{'name': 'deb-vm'}]})
    assert r.metadata['description'] == 'Downloading image' and r.metadata['location'] == 'incus-1'
    now[0] += 3.0
    assert c.operation(r)['metadata']['download_progress'].startswith('30% (')
    now[0] += 10.0
    op = _done(c, r)
    spec = fake.remotes[LAB_REMOTE][('debian/13/cloud', 'virtual-machine')]
    assert op['metadata'] == {'fingerprint': spec['fingerprint'], 'size': str(spec['size'])}
    img = c.get(api_path('images', spec['fingerprint']))
    assert img['cached'] is False and img['type'] == 'virtual-machine' and img['aliases'][0]['name'] == 'deb-vm'
    assert set(img['locations']) == {'incus-1', 'incus-2'}           # incus-3 is offline


def test_a_pull_without_internet_a_wrong_type_and_a_taken_alias_fail(lab):
    fake, c = lab
    fake.set_member('incus-3', status='Online')
    body = {'source': {'type': 'image', 'mode': 'pull', 'server': LAB_REMOTE, 'protocol': 'simplestreams',
                       'alias': 'alpine/3.22'}}
    fake.self_member = 'incus-3'
    assert 'no such host' in _done(c, c.post(api_path('images'), body))['err']
    fake.self_member = None
    fake.add_remote_image('only-ct', 'container')
    op = _done(c, c.post(api_path('images'), {'source': dict(body['source'], alias='only-ct',
                                                                 image_type='virtual-machine')}))
    assert op['err'] == ('The requested image couldn\'t be found for instance type "virtual-machine", but one was '
                         'found for instance type "container"')
    op = _done(c, c.post(api_path('images'), dict(body, aliases=[{'name': 'debian/13'}])))
    assert op['err'] == 'Alias already exists: debian/13'
    assert _err(lambda: c.post(api_path('images'), {'aliases': []})) == (400, 'Missing image source')


# ---------------------------------------------------------------------------
# storage pools
# ---------------------------------------------------------------------------

def _pending(c, name, members, driver='dir', **cfg):
    for m in members:
        c.post(api_path('storage-pools'), {'name': name, 'driver': driver, 'config': cfg.get(m, {})}, target=m)


def test_a_pool_is_pending_per_member_then_finalized(lab):
    """storage_pools.go:384-440 and :516 (lab: 201, Pending, locations of the rows; GET
    without target hides the member keys, with target shows them)."""
    fake, c = lab
    fake.set_member('incus-3', status='Online')
    r = c.post(api_path('storage-pools'), {'name': 'fast', 'driver': 'dir', 'config': {'source': '/srv/a'}},
               target='incus-1')
    assert r.http_status == 201 and r.location == '/1.0/storage-pools/fast' and r.metadata is None
    got = c.get(api_path('storage-pools', 'fast'))
    assert (got['status'], got['locations'], got['config']) == ('Pending', ['incus-1'], {})
    _pending(c, 'fast', ['incus-2', 'incus-3'])
    r = c.post(api_path('storage-pools'), {'name': 'fast', 'driver': 'dir', 'config': {'rsync.bwlimit': '10'}})
    assert r.http_status == 201
    assert c.get(api_path('storage-pools', 'fast'))['status'] == 'Created'
    assert c.get(api_path('storage-pools', 'fast'), target='incus-1')['config'] == {'rsync.bwlimit': '10', 'source': '/srv/a'}
    assert c.get(api_path('storage-pools', 'fast'))['config'] == {'rsync.bwlimit': '10'}


@pytest.mark.parametrize('target, body, want', [
    ('incus-1', {'name': 'p', 'driver': 'dir', 'config': {'rsync.bwlimit': '1'}},
     (500, 'Config key "rsync.bwlimit" may not be used as member-specific key')),
    ('incus-1', {'name': 'p', 'driver': 'dir', 'description': 'x'},
     (400, 'The storage pool description cannot be set for a specific member')),
    (None, {'name': 'p', 'driver': 'dir'}, (500, 'Pool not pending on any node (use --target <node> first)')),
    (None, {'name': 'local', 'driver': 'dir'}, (500, 'The storage pool is already created')),
    (None, {'driver': 'dir'}, (400, 'No name provided')),
    (None, {'name': 'p'}, (400, 'No driver provided')),
])
def test_a_pool_is_refused_as_incus_refuses_it(lab, target, body, want):
    fake, c = lab
    assert _err(lambda: c.post(api_path('storage-pools'), body, params={'target': target} if target else None)) == want


def test_a_pool_finalize_needs_a_row_on_every_member(lab):
    """db/storage_pools.go:535 (lab); a second row on a member 400 (lab); a member key in
    the finalize :524."""
    fake, c = lab
    _pending(c, 'p', ['incus-1'])
    assert _err(lambda: _pending(c, 'p', ['incus-1'])) == (400, 'The storage pool already defined on member "incus-1"')
    assert _err(lambda: c.post(api_path('storage-pools'), {'name': 'p', 'driver': 'dir'})) == \
        (500, 'Pool not defined on nodes: incus-2, incus-3')
    assert c.get(api_path('storage-pools', 'p'))['status'] == 'Pending'
    assert _err(lambda: c.post(api_path('storage-pools'), {'name': 'p', 'driver': 'dir', 'config': {'source': '/x'}})) == \
        (500, 'Config key "source" is cluster member specific')
    # a pending pool goes with a DELETE (lab), the offline member is no member then
    fake.set_member('incus-3', status='Online')
    c.delete(api_path('storage-pools', 'p'))
    assert 'p' not in fake.pools


def test_an_offline_member_stops_the_finalize_and_the_delete(lab):
    """cowsql gateway/notify.go:72 NotifyAll "peer node <address> is down"; the finalize
    marks the pool Errored before it reaches the members (storage_pools.go:582)."""
    fake, c = lab
    fake.set_member('incus-3', status='Online')
    _pending(c, 'p', ['incus-1', 'incus-2', 'incus-3'])
    fake.set_member('incus-3', status='Offline')
    st, msg = _err(lambda: c.post(api_path('storage-pools'), {'name': 'p', 'driver': 'dir'}))
    assert st == 500 and msg == f'peer node {fake.host}:{fake.port} is down'
    assert c.get(api_path('storage-pools', 'p'))['status'] == 'Errored'
    assert _err(lambda: c.delete(api_path('storage-pools', 'p'))) == (500, msg)
    fake.set_member('incus-3', status='Online')
    c.delete(api_path('storage-pools', 'p'))
    assert 'p' not in fake.pools


def test_a_member_that_fails_leaves_the_pool_errored(lab):
    fake, c = lab
    fake.set_member('incus-3', status='Online')
    _pending(c, 'p', ['incus-1', 'incus-2', 'incus-3'])
    fake.fail_pool_on('incus-3', 'Failed to run: mkfs.btrfs: not found')
    assert _err(lambda: c.post(api_path('storage-pools'), {'name': 'p', 'driver': 'dir'})) == \
        (500, 'Failed to run: mkfs.btrfs: not found')
    rows = fake.pools['p']['_members']
    assert c.get(api_path('storage-pools', 'p'))['status'] == 'Errored'
    assert (rows['incus-1']['state'], rows['incus-3']['state']) == ('Created', 'Pending')
    assert _err(lambda: c.post(api_path('storage-pools'), {'name': 'p', 'driver': 'dir', 'config': {'x': '1'}}))[1] \
        .startswith('Storage pool already partially created')
    fake.pool_failures.clear()
    c.post(api_path('storage-pools'), {'name': 'p', 'driver': 'dir'})
    assert c.get(api_path('storage-pools', 'p'))['status'] == 'Created'


def test_a_pool_in_use_or_with_volumes_stays(lab):
    """storage_pools.go:1146 (in use, 400) and :1166 (a custom volume, 500)."""
    fake, c = lab
    fake.set_member('incus-3', status='Online')
    assert _err(lambda: c.delete(api_path('storage-pools', 'local'))) == (400, 'The storage pool is currently in use')
    fake.add_pool('empty', driver='dir', config={})
    fake.add_volume('empty', 'v1')
    assert _err(lambda: c.delete(api_path('storage-pools', 'empty'))) == \
        (500, 'Volume "v1" of type "custom" in project "default" still exists in storage pool "empty"')


# ---------------------------------------------------------------------------
# volumes and the ISO import
# ---------------------------------------------------------------------------

def test_a_volume_create_is_sync_and_a_second_is_409(lab):
    """Lab: 200 with {} (storage_volumes.go:1271), then 409; the volume is on the member
    that got the request, content_type filesystem unless told."""
    fake, c = lab
    r = c.post(VOLS, {'name': 'v1', 'config': {'size': '64MiB'}})
    assert (r.kind, r.http_status, r.metadata) == ('sync', 200, {})
    assert _err(lambda: c.post(VOLS, {'name': 'v1'})) == (409, 'Volume by that name already exists')
    got = c.get(VOLS + '/v1')
    assert (got['content_type'], got['location'], got['config'], got['used_by']) == ('filesystem', 'incus-1',
                                                                                     {'size': '64MiB'}, [])
    assert _err(lambda: c.post(VOLS, {'name': 'a/b'}))[0] == 400


def test_a_block_volume_does_not_shrink_a_filesystem_one_does(lab):
    """Lab: 500 "Block volumes cannot be shrunk: Cannot be shrunk"; a dir fs volume takes
    the smaller size; If-Match on the volume's ETag."""
    fake, c = lab
    c.post(VOLS, {'name': 'b1', 'content_type': 'block', 'config': {'size': '64MiB'}})
    c.post(VOLS, {'name': 'f1', 'config': {'size': '64MiB'}})
    _, etag = c.get_etag(VOLS + '/b1')
    assert _err(lambda: c.patch(VOLS + '/b1', {'config': {'size': '32MiB'}}, etag=etag)) == \
        (500, 'Block volumes cannot be shrunk: Cannot be shrunk')
    c.patch(VOLS + '/b1', {'config': {'size': '128MiB'}}, etag=etag)
    assert _err(lambda: c.patch(VOLS + '/b1', {'config': {'size': '256MiB'}}, etag=etag))[0] == 412
    c.patch(VOLS + '/f1', {'config': {'size': '32MiB'}})
    assert c.get(VOLS + '/f1')['config']['size'] == '32MiB'


def test_a_volume_in_use_does_not_delete(lab):
    """Lab: 400 "The storage volume is still in use"; the volume list holds the instance
    volumes as well (type container / virtual-machine)."""
    fake, c = lab
    c.post(VOLS, {'name': 'f1'})
    c.patch(instance_path('web1'), {'devices': {'d': {'type': 'disk', 'pool': 'local', 'source': 'f1', 'path': '/m'}}})
    assert c.get(VOLS + '/f1')['used_by'] == ['/1.0/instances/web1']
    assert _err(lambda: c.delete(VOLS + '/f1')) == (400, 'The storage volume is still in use')
    rows = c.get(api_path('storage-pools', 'local', 'volumes'), recursion=1)
    assert {('virtual-machine', 'vm1'), ('container', 'web1'), ('custom', 'f1')} <= {(v['type'], v['name']) for v in rows}


def test_an_iso_import_reads_the_whole_body_then_answers_202(lab, ident):
    """storage_volumes.go:2980: the body is spooled, then "Creating storage volume"; the
    volume has content_type iso and config.size = the bytes (lab)."""
    fake, c = lab
    data = bytes(range(256)) * 4096          # 1 MiB
    st, _, out = _raw(fake, ident, 'POST', VOLS, data, {'Content-Type': 'application/octet-stream',
                                                      'X-Incus-type': 'iso', 'X-Incus-name': 'alpine.iso'})
    doc = json.loads(out)
    assert st == 202 and doc['metadata']['description'] == 'Creating storage volume'
    assert doc['metadata']['resources'] == {'storage_volumes': [VOLS + '/alpine.iso']}
    assert fake.settle()
    got = c.get(VOLS + '/alpine.iso')
    assert (got['content_type'], got['config']) == ('iso', {'size': str(len(data))})
    [rec] = fake.uploads
    assert rec['complete'] and rec['bytes'] == len(data) and rec['sha256'] == hashlib.sha256(data).hexdigest()


def test_an_iso_import_lands_on_the_member_of_its_target(lab, ident):
    """Incus forwards an import with ?target= to that member, which makes the volume of its
    pool there (and runs the operation)."""
    fake, c = lab
    st, _, out = _raw(fake, ident, 'POST', VOLS + '?target=incus-2', b'i' * 4096,
                      {'Content-Type': 'application/octet-stream', 'X-Incus-type': 'iso', 'X-Incus-name': 't.iso'})
    assert st == 202 and json.loads(out)['metadata']['location'] == 'incus-2'
    assert fake.settle()
    assert c.get(VOLS + '/t.iso', target='incus-2')['location'] == 'incus-2'
    assert _err(lambda: c.get(VOLS + '/t.iso', target='incus-1'))[0] == 404


def test_a_volume_of_a_member_is_used_by_the_guests_of_that_member(lab):
    """local is a pool of its own per member: data on incus-1 and data on incus-2 are two
    volumes, and web1 (incus-1) uses the one of incus-1 only."""
    fake, c = lab
    for m in ('incus-1', 'incus-2'):
        c.post(VOLS, {'name': 'data'}, target=m)
    c.patch(instance_path('web1'), {'devices': {'d': {'type': 'disk', 'pool': 'local', 'source': 'data',
                                                      'path': '/m'}}})
    assert c.get(VOLS + '/data', target='incus-1')['used_by'] == ['/1.0/instances/web1']
    assert c.get(VOLS + '/data', target='incus-2')['used_by'] == []
    c.delete(VOLS + '/data', target='incus-2')
    assert _err(lambda: c.delete(VOLS + '/data', target='incus-1')) == (400, 'The storage volume is still in use')


def test_an_iso_without_name_is_refused_before_the_body_and_a_cut_one_leaves_nothing(lab, ident):
    fake, c = lab
    st, _, out = _raw(fake, ident, 'POST', VOLS, b'x' * 4096, {'Content-Type': 'application/octet-stream',
                                                             'X-Incus-type': 'iso'})
    assert (st, json.loads(out)['error']) == (400, 'Missing volume name') and fake.uploads == []
    fake.cut_upload_after(64 << 10)
    with pytest.raises(Exception):
        _raw(fake, ident, 'POST', VOLS, b'y' * (1 << 20), {'Content-Type': 'application/octet-stream',
                                                          'X-Incus-type': 'iso', 'X-Incus-name': 'cut.iso'})
    [rec] = fake.uploads
    assert rec['cut'] and not rec['complete'] and rec['bytes'] < 1 << 20
    assert fake.settle() and not [k for k in fake.volumes if k[2] == 'cut.iso']


def test_the_import_keeps_only_the_first_bytes_of_the_body(lab, ident):
    """The fake runs in the process whose memory a streamed upload is measured by: it holds
    upload_keep bytes of the body at most."""
    fake, c = lab
    fake.upload_keep = 1000
    _raw(fake, ident, 'POST', VOLS, b'z' * 300000, {'Content-Type': 'application/octet-stream',
                                                  'X-Incus-type': 'iso', 'X-Incus-name': 'k.iso'})
    [call] = fake.calls_to(VOLS, 'POST')
    assert len(call.body) == 1000 and fake.uploads[0]['bytes'] == 300000


# ---------------------------------------------------------------------------
# networks
# ---------------------------------------------------------------------------

def test_a_bridge_is_pending_per_member_then_finalized(lab):
    """networks.go:545-575 and :604 (bridge.external_interfaces and parent are member keys)."""
    fake, c = lab
    fake.set_member('incus-3', status='Online')
    for m in ('incus-1', 'incus-2', 'incus-3'):
        r = c.post(api_path('networks'), {'name': 'br9', 'type': 'bridge',
                                          'config': {'bridge.external_interfaces': f'eth{m[-1]}'}}, target=m)
        assert r.http_status == 201
    assert c.get(api_path('networks', 'br9'))['status'] == 'Pending'
    c.post(api_path('networks'), {'name': 'br9', 'type': 'bridge', 'config': {'ipv4.address': '10.99.0.1/24'}})
    got = c.get(api_path('networks', 'br9'))
    assert got['status'] == 'Created' and got['config'] == {'ipv4.address': '10.99.0.1/24'}
    assert c.get(api_path('networks', 'br9'), target='incus-2')['config']['bridge.external_interfaces'] == 'eth2'


@pytest.mark.parametrize('target, body, want', [
    ('incus-1', {'name': 'br9', 'type': 'bridge', 'config': {'ipv4.address': '10.99.0.1/24'}},
     (400, 'Config key "ipv4.address" may not be used as member-specific key')),
    (None, {'name': 'none', 'type': 'bridge'}, (400, "Invalid network name: 'none' is a reserved name")),
    (None, {'name': 'incusbr0', 'type': 'bridge'}, (500, 'The network is already created')),
    (None, {'name': 'br9', 'type': 'bridge'}, (500, 'Network not pending on any node (use --target <node> first)')),
])
def test_a_network_is_refused_as_incus_refuses_it(lab, target, body, want):
    """The lab answered the first three."""
    fake, c = lab
    assert _err(lambda: c.post(api_path('networks'), body, params={'target': target} if target else None)) == want


def test_a_network_finalize_needs_every_member_and_unmanaged_ones_are_read_only(lab):
    fake, c = lab
    c.post(api_path('networks'), {'name': 'br9', 'type': 'bridge'}, target='incus-1')
    assert _err(lambda: c.post(api_path('networks'), {'name': 'br9', 'type': 'bridge'}, target='incus-1')) == \
        (409, 'Network "br9" is already defined on member "incus-1"')
    assert _err(lambda: c.post(api_path('networks'), {'name': 'br9', 'type': 'bridge'})) == \
        (500, 'Network not defined on nodes: incus-2, incus-3')
    assert _err(lambda: c.delete(api_path('networks', 'eth0'))) == (404, 'Failed loading network: Network not found')
    fake.set_member('incus-3', status='Online')
    assert _err(lambda: c.delete(api_path('networks', 'incusbr1'))) == (400, 'The network is currently in use')
    c.delete(api_path('networks', 'br9'))
    assert 'br9' not in fake.networks


# ---------------------------------------------------------------------------
# operation websockets: console and exec
# ---------------------------------------------------------------------------

def test_the_refusals_of_an_operation_socket(lab, ident, other):
    """Lab probe and operations.go:506-516, instance_console.go:105-124, cmd/incusd
    operations.go:1180 (no secret for an unknown operation)."""
    fake, c = lab
    r = c.post(instance_path('web1', 'console'), {'type': 'console'})
    path = f'/1.0/operations/{r.operation}/websocket'
    assert _ws_refused(c, path) == (500, 'missing secret')
    assert _ws_refused(c, path, secret='00') == (403, 'Forbidden')
    fake.trust(other.cert_pem, name='someone-else')
    with _client(fake, other) as c2:
        assert _ws_refused(c2, path, secret=r.metadata['metadata']['fds']['0']) == (403, 'Requestor mismatch')
    task = c.put(instance_path('web1', 'state'), {'action': 'freeze'})
    assert _ws_refused(c, f'/1.0/operations/{task.operation}/websocket', secret='00') == \
        (500, 'Only websocket operations can be connected')
    gone = '0b0c0d0e-0000-4000-8000-00000000000f'
    assert _ws_refused(c, f'/1.0/operations/{gone}/websocket') == (400, 'Missing websocket secret')
    assert _ws_refused(c, f'/1.0/operations/{gone}/websocket', secret='00') == (404, 'Operation not found')
    c.cancel(r)
    assert _ws_refused(c, path, secret=r.metadata['metadata']['fds']['0']) == \
        (500, 'Only running operations can be connected')


def test_a_console_shows_a_scripted_tty_that_follows_resizes(lab):
    """Lab: "Showing console", class websocket, may_cancel true, fds 0 and control; data in
    binary messages, window-resize on control (instance_console.go:344)."""
    fake, c = lab
    r = c.post(instance_path('web1', 'console'), {'type': 'console', 'width': 80, 'height': 24})
    md = r.metadata
    assert (md['class'], md['description'], md['may_cancel']) == ('websocket', 'Showing console', True)
    fds = md['metadata']['fds']
    assert set(fds) == {'0', 'control'} and all(len(v) == 64 for v in fds.values())
    path = f'/1.0/operations/{r.operation}/websocket'
    data = _ws(c, path, secret=fds['0'])
    ctl = _ws(c, path, secret=fds['control'])
    try:
        assert data.recv() == b'\r\nweb1 login: '
        data.send_binary(b'stty size\r')
        assert data.recv() == b'stty size\r\n24 80\r\n'
        ctl.send(json.dumps({'command': 'window-resize', 'args': {'width': '132', 'height': '43'}}))
        assert _until(lambda: fake.instance('web1').get('_resizes') == [(132, 43)])
        data.send_binary(b'stty size\r')
        assert data.recv() == b'stty size\r\n43 132\r\n'
    finally:
        data.close()
        ctl.close()
    assert _done(c, r)['status'] == 'Success'


@pytest.mark.parametrize('setup, body, want', [
    (None, {'type': 'vga'}, (400, 'VGA console is only supported by virtual machines')),
    (None, {'type': 'spice'}, (400, 'Unknown console type "spice"')),
    ('stop', {}, (400, 'Instance is not running')),
    ('freeze', {}, (400, 'Instance is frozen')),
])
def test_a_console_is_refused_as_incus_refuses_it(lab, setup, body, want):
    """instance_console.go:571-588, the lab for not running and VGA."""
    fake, c = lab
    if setup:
        _done(c, c.put(instance_path('web1', 'state'), {'action': setup, 'force': True}))
    assert _err(lambda: c.post(instance_path('web1', 'console'), body)) == want


def test_a_second_console_needs_force_and_force_cancels_the_first(lab):
    """Lab: 500 'This console is already connected. Force is required to take it over.';
    with force the first operation is Cancelled."""
    fake, c = lab
    first = c.post(instance_path('web1', 'console'), {})
    assert _err(lambda: c.post(instance_path('web1', 'console'), {})) == \
        (500, 'This console is already connected. Force is required to take it over.')
    second = c.post(instance_path('web1', 'console'), {'force': True})
    assert c.operation(first)['status'] == 'Cancelled' and c.operation(second)['status'] == 'Running'


def test_the_fds_connect_in_time_or_the_operation_fails(lab):
    """instance_console.go:280 and instance_exec.go:220 (lab: 10 s, then the text)."""
    fake, c = lab
    fake.ws_connect_timeout = 0.3
    r = c.post(instance_path('web1', 'exec'), {'command': ['su', '-l'], 'wait-for-websocket': True,
                                              'interactive': True})
    ctl = _ws(c, f'/1.0/operations/{r.operation}/websocket', secret=r.metadata['metadata']['fds']['control'])
    try:
        op = _done(c, r)
    finally:
        ctl.close()
    assert (op['status'], op['err']) == ('Failure', 'Timed out waiting for websockets to connect')


def test_an_interactive_shell_runs_until_exit(lab):
    """instance_exec.go: fds 0 and control both required when interactive; the 202 carries
    command, interactive and (Incus 7.0.2, the lab) the environment; "exit" ends it with
    return 0; a ping "keepalive" comes on connect."""
    fake, c = lab
    r = c.post(instance_path('web1', 'exec'), {'command': ['su', '-l'], 'wait-for-websocket': True,
                                              'interactive': True, 'environment': {'TERM': 'xterm-256color'},
                                              'width': 100, 'height': 30})
    md = r.metadata['metadata']
    assert (r.metadata['description'], r.metadata['class']) == ('Executing command', 'websocket')
    assert md['command'] == ['su', '-l'] and md['interactive'] is True and set(md['fds']) == {'0', 'control'}
    assert md['environment'] == {'TERM': 'xterm-256color', 'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                                 'HOME': '/root', 'USER': 'root', 'LANG': 'C.UTF-8'}
    path = f'/1.0/operations/{r.operation}/websocket'
    data = _ws(c, path, secret=md['fds']['0'])
    data.ping_seen = []
    try:
        assert _until(lambda: fake.sessions[-1].conns['0'] is not None)
        assert not fake.sessions[-1].started            # control is required as well
        data.send_binary(b'hostname\r')                 # typed early: it waits for the shell
        ctl = _ws(c, path, secret=md['fds']['control'])
        op_code, payload = data.recv_data(control_frame=True)
        assert (op_code, payload) == (websocket.ABNF.OPCODE_PING, b'keepalive')
        assert data.recv() == b'root@web1:~# '
        assert data.recv() == b'hostname\r\nweb1\r\nroot@web1:~# '
        data.send_binary(b'stty size\r')
        assert data.recv() == b'stty size\r\n30 100\r\nroot@web1:~# '
        data.send_binary(b'exit\r')
        assert data.recv() == b'exit\r\n'
        op = _done(c, r)
        assert (op['status'], op['metadata']['return']) == ('Success', 0)
        assert 'fds' not in op['metadata']
        ctl.close()
    finally:
        data.close()


def test_exec_is_refused_as_incus_refuses_it(lab):
    """Lab: record-output with wait-for-websocket, interactive with record-output, not running."""
    fake, c = lab
    assert _err(lambda: c.post(instance_path('web1', 'exec'), {'command': ['true'], 'wait-for-websocket': True,
                                                               'record-output': True})) == \
        (400, 'Cannot use "record-output" in combination with "wait-for-websocket"')
    assert _err(lambda: c.post(instance_path('web1', 'exec'), {'command': ['true'], 'interactive': True,
                                                               'record-output': True})) == \
        (400, 'Cannot use "interactive" in combination with "record-output"')
    _done(c, c.put(instance_path('web1', 'state'), {'action': 'stop', 'force': True}))
    assert _err(lambda: c.post(instance_path('web1', 'exec'), {'command': ['true']})) == (400, 'Instance is not running')


def test_exec_on_a_vm_without_its_agent_fails_once_the_fds_are_in(lab):
    """driver_qemu.go:153 errQemuAgentOffline: the 202 comes, the operation fails."""
    fake, c = lab
    fake.instance('vm1')['_agent'] = False
    r = c.post(instance_path('vm1', 'exec'), {'command': ['su', '-l'], 'wait-for-websocket': True, 'interactive': True})
    assert r.http_status == 202
    path = f'/1.0/operations/{r.operation}/websocket'
    socks = [_ws(c, path, secret=r.metadata['metadata']['fds'][fd]) for fd in ('0', 'control')]
    try:
        op = _done(c, r)
    finally:
        for s in socks:
            s.close()
    assert (op['status'], op['err']) == ('Failure', "VM agent isn't currently running")


def test_a_command_without_websockets_and_the_7_0_2_environment_knob(lab):
    fake, c = lab
    fake.exec_handler = lambda inst, cmd: (3, b'', b'')
    op = _done(c, c.post(instance_path('web1', 'exec'), {'command': ['false']}))
    assert (op['class'], op['metadata']['return']) == ('task', 3)
    fake.exec_env_in_metadata = False
    r = c.post(instance_path('web1', 'exec'), {'command': ['sh'], 'wait-for-websocket': True, 'interactive': True})
    assert 'environment' not in r.metadata['metadata']
    assert fake.instance('web1')['_execs'][-1]['environment']['LANG'] == 'C.UTF-8'


def test_the_secrets_are_in_the_create_answer_only(lab):
    """operations.go:569-610 (main, stable-7.0, stable-6.0) and the lab: GET, the list,
    /wait and the event stream leave fds out; leak_op_secrets puts them back; every secret
    handed out is in issued_secrets."""
    fake, c = lab
    events = _ws(c, '/1.0/events', type='operation')
    try:
        r = c.post(instance_path('web1', 'console'), {})
        fds = r.metadata['metadata']['fds']
        assert set(fds.values()) <= set(fake.issued_secrets)
        assert 'fds' not in c.operation(r)['metadata']
        listed = c.get(api_path('operations'), recursion=1)['running']
        assert [o for o in listed if o['id'] == r.operation][0]['metadata'] == {}
        frame = json.loads(events.recv())
        assert frame['type'] == 'operation' and frame['metadata']['id'] == r.operation
        assert fds['0'] not in json.dumps(frame) and fds['control'] not in json.dumps(frame)
        fake.leak_op_secrets = True
        assert c.operation(r)['metadata']['fds'] == fds
        # a server that leaks them puts them into its operation frames as well
        leaked = c.post(instance_path('vm1', 'console'), {})
        while True:
            frame = json.loads(events.recv())
            if frame['metadata']['id'] == leaked.operation:
                break
        assert frame['metadata']['metadata']['fds'] == leaked.metadata['metadata']['fds']
    finally:
        events.close()
    token = fake.issue_token('x')
    assert json.loads(__import__('base64').b64decode(token))['secret'] in fake.issued_secrets


# ---------------------------------------------------------------------------
# events
# ---------------------------------------------------------------------------

def test_the_refusals_of_the_event_stream(lab, ident, other):
    """Lab: project with all-projects 400, an unknown type 400; events.go:124 logging for a
    restricted certificate 403; a GET without upgrade is gorilla's 400 in plain text."""
    fake, c = lab
    assert _ws_refused(c, '/1.0/events', project='default', **{'all-projects': 'true'}) == \
        (400, 'Cannot specify a project when requesting all projects')
    assert _ws_refused(c, '/1.0/events', type='nonsense') == (400, '"nonsense" isn\'t a supported event type')
    fake.trust(other.cert_pem, name='tenant', restricted=True, projects=['tenant-a'])
    with _client(fake, other) as c2:
        assert _ws_refused(c2, '/1.0/events', type='logging', project='tenant-a') == (403, 'Forbidden')
        assert _ws_refused(c2, '/1.0/events', project='default')[0] == 403
    st, hdrs, out = _raw(fake, ident, 'GET', '/1.0/events')
    assert (st, out) == (400, b'Bad Request\n')


def test_lifecycle_and_operation_frames_by_project(lab):
    """events.go: one project or all; frames {type, timestamp, metadata, location, project};
    lifecycle as the lab showed it (instance-created with context, requestor)."""
    fake, c = lab
    mine = _ws(c, '/1.0/events', type='lifecycle', project='tenant-a')
    every = _ws(c, '/1.0/events', type='lifecycle,operation', **{'all-projects': 'true'})
    try:
        _done(c, _create(c, {'name': 'n1', 'source': {'type': 'image', 'alias': 'alpine-3.22'}}, target='incus-2'))
        _done(c, c.put(instance_path('web1', 'state'), {'action': 'stop', 'force': True}, project='tenant-a'))
        got = []
        while len(got) < 6:
            got.append(json.loads(every.recv()))
        ops = [(f['metadata']['description'], f['metadata']['status']) for f in got if f['type'] == 'operation']
        assert ops[:3] == [('Creating instance', 'Pending'), ('Creating instance', 'Running'),
                           ('Creating instance', 'Success')]
        created = [f for f in got if f['type'] == 'lifecycle'][0]
        assert created['metadata']['action'] == 'instance-created' and created['location'] == 'incus-2'
        assert created['metadata']['context'] == {'location': 'incus-2', 'storage-pool': 'local', 'type': 'container'}
        assert created['metadata']['requestor']['protocol'] == 'tls' and created['project'] == 'default'
        frame = json.loads(mine.recv())
        assert (frame['metadata']['action'], frame['metadata']['source'], frame['project']) == \
            ('instance-stopped', '/1.0/instances/web1?project=tenant-a', 'tenant-a')
        # what a CLI user does behind PegaProx's back shows up as well
        fake.add_snapshot('web1', 'cli0', project='tenant-a')
        frame = json.loads(mine.recv())
        assert (frame['metadata']['action'], frame['metadata']['name']) == ('instance-snapshot-created', 'web1/cli0')
    finally:
        mine.close()
        every.close()


def test_the_knobs_of_the_event_stream(lab):
    fake, c = lab
    ev = _ws(c, '/1.0/events', type='lifecycle')
    try:
        assert _until(lambda: fake.event_listener_count() == 1)
        fake.events_pause()
        fake.events_burst(3)
        ev.settimeout(0.3)
        with pytest.raises(websocket.WebSocketTimeoutException):
            ev.recv()
        fake.events_resume()
        ev.settimeout(5)
        assert [json.loads(ev.recv())['metadata']['name'] for _ in range(3)] == ['burst0', 'burst1', 'burst2']
        fake.events_garbage()
        with pytest.raises(ValueError):
            json.loads(ev.recv())
        fake.events_drop()
        with pytest.raises((websocket.WebSocketConnectionClosedException, ConnectionError, OSError)):
            ev.recv()
            ev.recv()
    finally:
        ev.close()
    assert _until(lambda: fake.event_listener_count() == 0)


def test_a_listener_that_answers_no_ping_is_dropped(lab):
    """connections.go:74-124: a ping "keepalive" each interval, more than two unanswered
    close the stream. websocket-client answers a ping only while it reads."""
    fake, c = lab
    fake.ws_ping_interval = 0.1
    quiet = _ws(c, '/1.0/events', type='lifecycle')
    talker = _ws(c, '/1.0/events', type='lifecycle')
    try:
        # recv() would wait past every ping for data; recv_data(control_frame=True) comes back
        # with each ping it answered
        talker.settimeout(0.5)
        pings, end = 0, time.monotonic() + 1.0
        while time.monotonic() < end:
            opcode, _ = talker.recv_data(control_frame=True)
            pings += opcode == websocket.ABNF.OPCODE_PING
        assert pings >= 5
        assert _until(lambda: fake.event_listener_count() == 1)
        assert not fake.listeners[0].conn.closed and fake.listeners[0].conn.pongs >= 3
    finally:
        quiet.close()
        talker.close()


# ---------------------------------------------------------------------------
# Lab (Incus 7.0.2, 24.12.2026)
# ---------------------------------------------------------------------------

def test_an_operation_that_ends_keeps_its_updated_at(lab):
    """A snapshot and a restart ended with updated_at = created_at in the lab: only a change
    of the metadata moves it."""
    fake, c = lab
    op = _done(c, c.post(instance_path('web1', 'snapshots'), {'name': 's-upd'}))
    assert op['status'] == 'Success' and op['updated_at'] == op['created_at']


def test_a_new_root_size_of_a_running_vm_waits_for_its_start(lab):
    """The lab VM kept 10 GiB after its root grew to 12 GiB, with volatile.root.apply_quota,
    and had 12 GiB after the next start."""
    fake, c = lab
    gib = 1 << 30

    def capacity(name):
        return c.get(instance_path(name, 'state'))['disk']['root']['total']
    root = {'type': 'disk', 'pool': 'local', 'path': '/'}
    c.patch(instance_path('vm1'), {'devices': {'root': dict(root, size='10GiB')}})
    _done(c, c.put(instance_path('vm1', 'state'), {'action': 'stop', 'force': True}))
    _done(c, c.put(instance_path('vm1', 'state'), {'action': 'start'}))
    assert capacity('vm1') == 10 * gib
    c.patch(instance_path('vm1'), {'devices': {'root': dict(root, size='12GiB')}})
    assert c.get(instance_path('vm1'))['config']['volatile.root.apply_quota'] == 'true'
    # what the guest has until its next start; a second growth meanwhile does not change it
    assert capacity('vm1') == 10 * gib
    c.patch(instance_path('vm1'), {'devices': {'root': dict(root, size='14GiB')}})
    assert capacity('vm1') == 10 * gib
    _done(c, c.put(instance_path('vm1', 'state'), {'action': 'stop', 'force': True}))
    _done(c, c.put(instance_path('vm1', 'state'), {'action': 'start'}))
    assert 'volatile.root.apply_quota' not in c.get(instance_path('vm1'))['config']
    assert capacity('vm1') == 14 * gib
    # a container takes it at once
    c.patch(instance_path('web1'), {'devices': {'root': dict(root, size='12GiB')}})
    assert 'volatile.root.apply_quota' not in c.get(instance_path('web1'))['config']
    assert capacity('web1') == 12 * gib


def test_a_block_volume_of_a_running_vm_takes_no_new_size(lab):
    """The lab: 500 "In use" for the PATCH and the CLI alike; stopped, it grows."""
    fake, c = lab
    fake.add_volume('local', 'b2', content_type='block', config={'size': '64MiB'}, location='incus-2')
    c.patch(instance_path('vm1'), {'devices': {'b2': {'type': 'disk', 'pool': 'local', 'source': 'b2'}}})
    assert _err(lambda: c.patch(VOLS + '/b2', {'config': {'size': '128MiB'}})) == (500, 'In use')
    _done(c, c.put(instance_path('vm1', 'state'), {'action': 'stop', 'force': True}))
    c.patch(VOLS + '/b2', {'config': {'size': '128MiB'}})
    assert c.get(VOLS + '/b2')['config']['size'] == '128MiB'


def test_a_stateful_vm_snapshot_needs_room_for_its_memory(lab):
    """The lab, migration.stateful on and the VM running: 400 MiB took a snapshot with RAM
    without size.state, 600 MiB was refused; size.state 1GiB let 512 MiB through."""
    fake, c = lab
    c.patch(instance_path('vm1'), {'config': {'migration.stateful': 'true', 'limits.memory': '600MiB'}})
    op = _done(c, c.post(instance_path('vm1', 'snapshots'), {'name': 'st1', 'stateful': True}))
    assert op['err'] == ('Stateful stop and snapshots require the instance limits.memory be less than or equal to '
                         'the root disk size.state property')
    c.patch(instance_path('vm1'), {'config': {'limits.memory': '400MiB'}})
    assert _done(c, c.post(instance_path('vm1', 'snapshots'), {'name': 'st2', 'stateful': True}))['status'] == 'Success'
    c.patch(instance_path('vm1'), {'config': {'limits.memory': '512MiB'},
                                   'devices': {'root': {'type': 'disk', 'pool': 'local', 'path': '/',
                                                        'size.state': '1GiB'}}})
    assert _done(c, c.post(instance_path('vm1', 'snapshots'), {'name': 'st3', 'stateful': True}))['status'] == 'Success'


def test_a_restricted_certificate_reads_the_images_of_another_project_as_none(lab, other):
    """The lab, a certificate restricted to tenant-a asking project default: the list is 200
    with nothing in it, an image by fingerprint 404 'Image "<fp>" not found', an alias 404."""
    fake, c = lab
    fake.trust(other.cert_pem, name='tenant', restricted=True, projects=['tenant-a'])
    t = _client(fake, other)
    try:
        fp = LAB_IMAGES['alpine/3.22'][1]
        assert t.get(api_path('images'), project='default', recursion=1) == []
        assert {i['fingerprint'] for i in t.get(api_path('images'), project='tenant-a', recursion=1)} >= {fp}
        assert _err(lambda: t.get(api_path('images', fp), project='default')) == (404, f'Image "{fp}" not found')
        assert _err(lambda: t.get('/1.0/images/aliases/debian%2F13', project='default')) == (404, 'Image alias not found')
    finally:
        t.close()


def test_a_vm_with_migration_stateful_takes_no_volume_of_a_local_pool(lab):
    """The lab refused the attach of a new block volume on the dir pool to a VM with
    migration.stateful=true with a 400; the VM without it took the volume."""
    fake, c = lab
    fake.add_volume('local', 'b3', content_type='block', config={'size': '64MiB'}, location='incus-2')
    c.patch(instance_path('vm1'), {'config': {'migration.stateful': 'true'}})
    dev = {'b3': {'type': 'disk', 'pool': 'local', 'source': 'b3'}}
    assert _err(lambda: c.patch(instance_path('vm1'), {'devices': dev})) == (
        400, 'Failed add validation for device "b3": Only additional disks coming from a shared storage pool are '
             'supported with migration.stateful=true')
    c.patch(instance_path('vm1'), {'config': {'migration.stateful': ''}})
    c.patch(instance_path('vm1'), {'devices': dev})
    assert fake.instance('vm1')['devices']['b3']['source'] == 'b3'
