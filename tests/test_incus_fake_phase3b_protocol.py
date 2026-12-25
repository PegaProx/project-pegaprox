"""The protocol fake for phase 3b (tests/_incus_fake.py and its mixins _incus_fake_ops.py,
_incus_fake_store.py, _incus_fake_ws.py), one case per rule the slices of 3b build on: what a
restricted certificate sees, same-name guests in two projects, the state and the limits of a
project, restricted.cluster.target, the server config with its ETag, the healing and the
rebalance Incus runs itself, and the vga console with its SPICE channels. Through the real
IncusClient over the pinned TLS port, websockets with websocket-client on a socket of
open_tls_socket().

Where a rule comes from is said in the module docstrings: lxc/incus v7.0.2 (the lab's
version), the lab probe of 24.12.2026 and the S0 spike of the same day.

MK Dec 2026
"""
import hashlib
import io
import json
import struct
import time

import pytest
import websocket

from _incus_env import lab_fake
from _incus_fake import GIB
from _incus_fake_ws import (SPICE_CHANNELS, SPICE_LINK_HEADER, SPICE_MINI_HEADER, VgaSession, spice_link,
                            spice_message)
from pegaprox.core.incus_client import IncusClient, IncusError, api_path, instance_path
from pegaprox.core.incus_identity import generate_identity

CT = {'name': 'n1', 'source': {'type': 'image', 'alias': 'alpine-3.22'}}
TICKET = struct.pack('<I', 1) + b'\0' * 128         # auth mechanism spice, a ticket QEMU does not read


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


@pytest.fixture(scope='module')
def tenant_ident():
    return generate_identity('tenant')


def _client(fake, ident):
    return IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem)


@pytest.fixture
def lab(ident):
    """The lab with all three members online, PegaProx's certificate unrestricted."""
    with lab_fake(incus3='Online') as fake:
        fake.trust(ident.cert_pem)
        c = _client(fake, ident)
        try:
            yield fake, c
        finally:
            c.close()


@pytest.fixture
def tenant(lab, tenant_ident):
    """A certificate restricted to tenant-a and tenant-b, as a confined token makes it."""
    fake, _ = lab
    fake.trust(tenant_ident.cert_pem, name='tenant', restricted=True, projects=['tenant-a', 'tenant-b'])
    t = _client(fake, tenant_ident)
    try:
        yield t
    finally:
        t.close()


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def _err(fn):
    with pytest.raises(IncusError) as e:
        fn()
    return e.value.status, e.value.message


def _done(c, resp, timeout=10):
    return c.wait(resp, timeout=timeout, check=False)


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


def _gone(ws, timeout=3.0):
    """True once the server dropped the socket: no close frame (Incus closes the TCP)."""
    ws.settimeout(timeout)
    try:
        while True:
            op, _ = ws.recv_data(control_frame=True)
            if op == websocket.ABNF.OPCODE_CLOSE:
                return 'close frame'
    except websocket.WebSocketConnectionClosedException:
        return True
    except websocket.WebSocketTimeoutException:
        return False


# ---------------------------------------------------------------------------
# restricted certificates and the projects they see
# ---------------------------------------------------------------------------

def test_a_restricted_certificate_lists_another_project_as_none_and_all_projects_as_its_own(lab, tenant):
    """driver_tls.go GetPermissionChecker, the lab of 24.12.2026: a list of another project is
    200 with nothing in it, all-projects the certificate's own projects; an operation without
    project (the member state) is none of its projects."""
    fake, c = lab
    fake.add_volume('local', 'v-default', config={'size': '1GiB'}, location='incus-1')
    _done(c, c.post('/1.0/cluster/members/incus-3/state', {'action': 'evacuate', 'mode': 'stop'}))
    fake.plan_operation(hold=True)        # mine stays in the list
    mine = c.put(instance_path('web1', 'state'), {'action': 'stop', 'force': True}, project='tenant-a')
    theirs = c.put(instance_path('vm1', 'state'), {'action': 'stop', 'force': True})
    assert tenant.get(api_path('instances'), project='default', recursion=1) == []
    assert tenant.get(api_path('operations'), project='default', recursion=1) == {}
    assert tenant.get('/1.0/storage-pools/local/volumes', project='default', recursion=1) == []
    everywhere = tenant.get(api_path('instances'), all_projects=True, recursion=1)
    assert sorted((i['project'], i['name']) for i in everywhere) == [('tenant-a', 'web1')]
    ops = tenant.get(api_path('operations'), all_projects=True, recursion=1)
    ids = {o['id'] for rows in ops.values() for o in rows}
    assert mine.operation in ids and theirs.operation not in ids
    assert not [o for rows in ops.values() for o in rows if o['description'] == 'Evacuating cluster member']
    # what a project inherits from default is listed for all-projects (images, volumes)
    imgs = tenant.get(api_path('images'), all_projects=True, recursion=1)
    assert imgs and {i['project'] for i in imgs} == {'default'}
    # the unrestricted certificate sees all of it
    assert {(i['project'], i['name']) for i in c.get(api_path('instances'), all_projects=True, recursion=1)} >= {
        ('default', 'web1'), ('tenant-a', 'web1')}
    assert any(o['description'] == 'Evacuating cluster member'
               for rows in c.get(api_path('operations'), recursion=1).values() for o in rows)


def test_one_object_or_a_write_of_another_project_is_a_403(lab, tenant):
    """driver_tls.go CheckPermission: one object of another project 403 'User does not have
    permission for project "x"', all-projects on one object "Certificate is restricted", a
    write as well; the server config may not be changed."""
    fake, c = lab
    assert _err(lambda: tenant.get(instance_path('web1'), project='default')) == (
        403, 'User does not have permission for project "default"')
    assert _err(lambda: tenant.get(instance_path('web1'), all_projects=True)) == (403, 'Certificate is restricted')
    assert _err(lambda: tenant.put(instance_path('web1', 'state'), {'action': 'stop'}, project='default')) == (
        403, 'User does not have permission for project "default"')
    assert _err(lambda: tenant.post(api_path('instances'), CT)) == (
        403, 'User does not have permission for project "default"')
    assert _err(lambda: tenant.patch('/1.0', {'config': {'cluster.healing_threshold': '30'}})) == (
        403, 'Certificate is restricted')
    assert _err(lambda: tenant.get('/1.0/projects/default/state')) == (
        403, 'User does not have permission for project "default"')
    assert fake.instance('web1')['status'] == 'Running' and 'cluster.healing_threshold' not in fake.server_config


def test_same_name_guests_in_two_projects_are_two_guests(lab, tenant):
    """The lab: web1 in default on incus-1 and web1 in tenant-a on incus-2, each its own uuid;
    a state change of one leaves the other."""
    fake, c = lab
    a, b = c.get(instance_path('web1')), c.get(instance_path('web1'), project='tenant-a')
    assert (a['project'], a['location']) == ('default', 'incus-1') and (b['project'], b['location']) == ('tenant-a', 'incus-2')
    assert a['config']['volatile.uuid'] != b['config']['volatile.uuid']
    _done(tenant, tenant.put(instance_path('web1', 'state'), {'action': 'stop', 'force': True}, project='tenant-a'))
    assert fake.instance('web1', 'tenant-a')['status'] == 'Stopped' and fake.instance('web1')['status'] == 'Running'


def test_a_restricted_certificate_pulls_and_creates_in_its_own_project(lab, tenant):
    """The create path of 3b: without a project the create goes to default, a 403 for a
    certificate without it; with tenant-a (features.images false) the pull lands in the images
    of default and the create in tenant-a finds it. A pull into a project the certificate has
    not is refused before any operation."""
    fake, c = lab
    before = len(fake.operations)
    assert _err(lambda: tenant.post(api_path('images'), {'source': {
        'type': 'image', 'mode': 'pull', 'server': 'https://images.linuxcontainers.org', 'protocol': 'simplestreams',
        'alias': 'debian/13/cloud'}}, project='default'))[0] == 403
    assert len(fake.operations) == before
    pull = tenant.post(api_path('images'), {'source': {
        'type': 'image', 'mode': 'pull', 'server': 'https://images.linuxcontainers.org', 'protocol': 'simplestreams',
        'alias': 'debian/13/cloud'}}, project='tenant-a')
    md = _done(tenant, pull)
    assert md['status'] == 'Success'
    fp = md['metadata']['fingerprint']
    assert ('default', fp) in fake.images and ('tenant-a', fp) not in fake.images
    made = _done(tenant, tenant.post(api_path('instances'), {'name': 'cloud1', 'source': {
        'type': 'image', 'fingerprint': fp}}, project='tenant-a'))
    assert made['status'] == 'Success' and fake.instance('cloud1', 'tenant-a')['config']['volatile.base_image'] == fp


# ---------------------------------------------------------------------------
# restricted.cluster.target
# ---------------------------------------------------------------------------

def test_restricted_cluster_target_binds_a_restricted_certificate_only(lab, tenant):
    """permissions.go CheckClusterTargetRestriction: in a restricted project (block unless it
    says allow) a ?target of a restricted certificate is 403, on a create and on a move; the
    unrestricted one may (the lab, 3a)."""
    fake, c = lab
    fake.projects['tenant-a']['config']['restricted'] = 'true'
    refused = (403, "This project doesn't allow cluster member targeting")
    assert _err(lambda: tenant.post(api_path('instances'), CT, project='tenant-a', target='incus-1')) == refused
    _done(tenant, tenant.put(instance_path('web1', 'state'), {'action': 'stop', 'force': True}, project='tenant-a'))
    assert _err(lambda: tenant.post(instance_path('web1'), {'migration': True}, project='tenant-a',
                                    target='incus-1')) == refused
    assert _done(tenant, tenant.post(api_path('instances'), CT, project='tenant-a'))['status'] == 'Success'
    assert _done(c, c.post(instance_path('web1'), {'migration': True}, project='tenant-a',
                           target='incus-1'))['status'] == 'Success'
    assert fake.instance('web1', 'tenant-a')['location'] == 'incus-1'
    fake.projects['tenant-a']['config']['restricted.cluster.target'] = 'allow'
    assert _done(tenant, tenant.post(instance_path('web1'), {'migration': True}, project='tenant-a',
                                     target='incus-2'))['status'] == 'Success'
    # a project that is not restricted binds nobody
    fake.projects['tenant-a']['config'].pop('restricted')
    fake.projects['tenant-a']['config']['restricted.cluster.target'] = 'block'
    assert _done(tenant, tenant.post(api_path('instances'), dict(CT, name='n2'), project='tenant-a',
                                     target='incus-3'))['status'] == 'Success'


# ---------------------------------------------------------------------------
# project state and limits
# ---------------------------------------------------------------------------

def test_the_state_of_a_project_is_its_usage_per_limit(lab):
    """state.go GetCurrentAllocations: every resource with limit -1 when unset; usage counts
    what has the key set (a VM's root counts size and size.state, 500MiB unset), and the
    custom volumes of the project itself; a pool limit shows as disk.<pool>."""
    fake, c = lab
    fake.add_project('tenant-x')     # its own volumes and profiles
    fake.projects['tenant-x']['config'].update({'limits.instances': '5', 'limits.memory': '4GiB',
                                                 'limits.disk.pool.local': '50GiB'})
    fake.add_instance('a1', project='tenant-x', config={'limits.memory': '1GiB', 'limits.cpu': '2'},
                      devices={'root': {'type': 'disk', 'path': '/', 'pool': 'local', 'size': '10GiB'}})
    fake.add_instance('v1', project='tenant-x', itype='virtual-machine', config={'limits.memory': '512MiB'},
                      devices={'root': {'type': 'disk', 'path': '/', 'pool': 'local', 'size': '8GiB'}})
    fake.add_instance('bare', project='tenant-x', status='Stopped')
    fake.add_volume('local', 'data', project='tenant-x', config={'size': '2GiB'}, location='incus-1')
    fake.add_volume('local', 'nosize', project='tenant-x', location='incus-1')
    wire = c.get('/1.0/projects/tenant-x/state')['resources']
    # 7.0.2 sends ProjectStateResource untagged (shared/api/project.go of v7.0.2)
    assert wire and all(set(v) == {'Limit', 'Usage'} for v in wire.values())
    st = {k: {'limit': v['Limit'], 'usage': v['Usage']} for k, v in wire.items()}
    assert st['instances'] == {'limit': 5, 'usage': 3}
    assert st['containers'] == {'limit': -1, 'usage': 2} and st['virtual-machines'] == {'limit': -1, 'usage': 1}
    assert st['memory'] == {'limit': 4 * GIB, 'usage': GIB + 512 * (1 << 20)}
    assert st['cpu'] == {'limit': -1, 'usage': 2}
    want_disk = 10 * GIB + 8 * GIB + 500 * (1 << 20) + 2 * GIB
    assert st['disk'] == {'limit': -1, 'usage': want_disk}
    assert st['disk.local'] == {'limit': 50 * GIB, 'usage': want_disk}
    assert st['processes'] == {'limit': -1, 'usage': 0} and st['networks']['limit'] == -1
    # default's volumes are not tenant-a's: features.storage.volumes is off there (the lab)
    assert c.get('/1.0/projects/tenant-a/state')['resources']['disk']['Usage'] == 0
    assert fake.project_state('tenant-x') == st
    # a later release tags them lowercase
    fake.project_state_tagged = True
    assert c.get('/1.0/projects/tenant-x/state')['resources'] == st


def test_the_instance_count_limits_refuse_the_next_create(lab):
    """permissions.go checkInstanceCountLimit and checkTotalInstanceCountLimit: a 500 before
    any operation; the type limit is asked first."""
    fake, c = lab
    fake.projects['tenant-a']['config']['limits.instances'] = '2'
    _done(c, c.post(api_path('instances'), CT, project='tenant-a'))
    before = len(fake.operations)
    assert _err(lambda: c.post(api_path('instances'), dict(CT, name='n2'), project='tenant-a')) == (
        500, 'Reached maximum number of instances in project "tenant-a"')
    assert len(fake.operations) == before and ('tenant-a', 'n2') not in fake.instances
    fake.projects['tenant-a']['config'].update({'limits.instances': '9', 'limits.containers': '2'})
    assert _err(lambda: c.post(api_path('instances'), dict(CT, name='n2'), project='tenant-a')) == (
        500, 'Reached maximum number of instances of type "container" in project "tenant-a"')
    assert c.get('/1.0/projects/tenant-a/state')['resources']['containers'] == {'Limit': 2, 'Usage': 2}


def test_an_aggregate_limit_refuses_a_create_an_update_and_a_volume(lab):
    """permissions.go checkAggregateLimits: the expanded config of every instance with the
    one being written; an instance without the key fails with its own text; a custom volume
    counts with its size."""
    fake, c = lab
    fake.add_project('tenant-x')
    fake.projects['tenant-x']['config'].update({'features.images': 'false', 'limits.memory': '1GiB'})
    body = dict(CT, config={'limits.memory': '768MiB'})
    assert _done(c, c.post(api_path('instances'), body, project='tenant-x'))['status'] == 'Success'
    assert _err(lambda: c.post(api_path('instances'), dict(body, name='n2'), project='tenant-x')) == (
        500, 'Failed checking if instance creation allowed: Reached maximum aggregate value "1GiB" for '
             '"limits.memory" in project "tenant-x"')
    assert _err(lambda: c.post(api_path('instances'), dict(CT, name='n3'), project='tenant-x')) == (
        500, 'Failed checking if instance creation allowed: Failed getting usage of project entities: Instance '
             '"n3" in project "tenant-x" has no "limits.memory" config, either directly or via a profile')
    assert _err(lambda: c.patch(instance_path('n1'), {'config': {'limits.memory': '2GiB'}}, project='tenant-x')) == (
        500, 'Failed checking if instance update allowed: Reached maximum aggregate value "1GiB" for '
             '"limits.memory" in project "tenant-x"')
    # the instance being updated counts as it would be, not beside itself
    c.patch(instance_path('n1'), {'config': {'limits.memory': '900MiB'}}, project='tenant-x')
    c.patch(instance_path('n1'), {'config': {'limits.memory': '768MiB'}}, project='tenant-x')
    inst = c.get(instance_path('n1'), project='tenant-x')
    put = {k: inst[k] for k in ('architecture', 'config', 'devices', 'ephemeral', 'profiles', 'description')}
    put['config'] = dict(put['config'], **{'limits.memory': '3GiB'})
    assert _err(lambda: c.put(instance_path('n1'), put, project='tenant-x'))[0] == 500
    assert fake.instance('n1', 'tenant-x')['config']['limits.memory'] == '768MiB'
    fake.projects['tenant-x']['config']['limits.disk'] = '5GiB'
    vols = '/1.0/storage-pools/local/volumes/custom'
    assert _err(lambda: c.post(vols, {'name': 'big', 'config': {'size': '9GiB'}}, project='tenant-x')) == (
        500, 'Failed checking if volume creation allowed: Failed getting usage of project entities: Instance "n1" '
             'in project "tenant-x" has no "size" config set on the root device either directly or via a profile')
    fake.instance('n1', 'tenant-x')['devices']['root'] = {'type': 'disk', 'path': '/', 'pool': 'local', 'size': '1GiB'}
    assert _err(lambda: c.post(vols, {'name': 'big', 'config': {'size': '9GiB'}}, project='tenant-x')) == (
        500, 'Failed checking if volume creation allowed: Reached maximum aggregate value "5GiB" for "limits.disk" '
             'in project "tenant-x"')
    assert _err(lambda: c.post(vols, {'name': 'nosize'}, project='tenant-x')) == (
        500, 'Failed checking if volume creation allowed: Failed getting usage of project entities: Custom volume '
             '"nosize" in project "tenant-x" has no "size" config set')
    c.post(vols, {'name': 'small', 'config': {'size': '2GiB'}}, project='tenant-x')
    assert c.get('/1.0/projects/tenant-x/state')['resources']['disk']['Usage'] == 3 * GIB


def test_a_size_of_an_instance_that_does_not_parse_fails_the_aggregate_check(lab):
    """getInstanceLimits: units.ParseByteSizeString fails on it, and the check says so (its
    value is no 0); the state of the project skips it."""
    fake, c = lab
    fake.add_project('tenant-x')
    fake.projects['tenant-x']['config'].update({'features.images': 'false', 'limits.memory': '1GiB'})
    assert _done(c, c.post(api_path('instances'), dict(CT, config={'limits.memory': '256MiB'}),
                           project='tenant-x'))['status'] == 'Success'
    fake.instance('n1', 'tenant-x')['config']['limits.memory'] = 'bogus'
    assert _err(lambda: c.post(api_path('instances'), dict(CT, name='n2', config={'limits.memory': '256MiB'}),
                               project='tenant-x')) == (
        500, 'Failed checking if instance creation allowed: Failed getting usage of project entities: Failed parsing '
             '"limits.memory" for instance "n1" in project "tenant-x"')
    assert c.get('/1.0/projects/tenant-x/state')['resources']['memory']['Usage'] == 0


def test_a_backup_import_is_held_to_the_limits_too(lab):
    """instances_post.go createFromBackup asks AllowInstanceCreation before the operation."""
    from _incus_fake_ops import backup_tarball
    fake, c = lab
    fake.projects['tenant-a']['config']['limits.instances'] = '1'
    blob = backup_tarball('imp1')
    with pytest.raises(IncusError) as e:
        c.upload(api_path('instances'), io.BytesIO(blob), length=len(blob), project='tenant-a',
                 headers={'Content-Type': 'application/octet-stream', 'X-Incus-name': 'imp1'})
    assert (e.value.status, e.value.message) == (500, 'Reached maximum number of instances in project "tenant-a"')


def test_a_backup_import_counts_a_device_only_the_header_names(lab):
    """The limit check before the operation takes the devices the restore installs: a root
    device the backup lacks and X-Incus-devices names whole (its size too) counts with that
    size: under the limit the import goes through, over it nothing is restored."""
    from _incus_fake_ops import backup_tarball
    fake, c = lab
    fake.add_project('tenant-x')
    fake.projects['tenant-x']['config'].update({'features.images': 'false', 'limits.disk': '2GiB'})
    blob = backup_tarball('imp2', devices={})
    root = 'root,type=disk root,path=/ root,pool=local root,size=1GiB'
    resp = c.upload(api_path('instances'), io.BytesIO(blob), length=len(blob), project='tenant-x',
                    headers={'Content-Type': 'application/octet-stream', 'X-Incus-name': 'imp2',
                             'X-Incus-devices': root})
    assert _done(c, resp)['status'] == 'Success'
    assert fake.instance('imp2', 'tenant-x')['devices']['root']['size'] == '1GiB'
    # MK Dec 2026 - and counts: with a header-only root of 3GiB the next one is over the 2GiB (imp2 alone is not)
    blob = backup_tarball('imp3', devices={})
    with pytest.raises(IncusError) as e:
        c.upload(api_path('instances'), io.BytesIO(blob), length=len(blob), project='tenant-x',
                 headers={'Content-Type': 'application/octet-stream', 'X-Incus-name': 'imp3',
                          'X-Incus-devices': root.replace('size=1GiB', 'size=3GiB')})
    assert (e.value.status, e.value.message) == (
        500, 'Failed checking if instance creation allowed: Reached maximum aggregate value "2GiB" for "limits.disk" '
             'in project "tenant-x"')
    assert ('tenant-x', 'imp3') not in fake.instances


# ---------------------------------------------------------------------------
# the server config: GET, PUT and PATCH of /1.0 with ETag
# ---------------------------------------------------------------------------

def _etag_of(cfg):
    return hashlib.sha256((json.dumps(cfg, sort_keys=True, separators=(',', ':')) + '\n').encode()).hexdigest()


def test_the_server_config_carries_the_etag_of_its_cluster_keys(lab, tenant):
    """api_1.0.go daemonConfigETag: clustered without target the ETag hashes the cluster keys
    (only what is set); the config shows them with the member keys of the member asked; a
    restricted certificate gets neither."""
    fake, c = lab
    fake.server_config['cluster.offline_threshold'] = '30'
    info, etag = c.get_etag('/1.0')
    assert etag.strip('"') == _etag_of({'cluster.offline_threshold': '30'})
    addr = fake.members['incus-1']['url'].split('://', 1)[1]
    assert info['config'] == {'cluster.offline_threshold': '30', 'core.https_address': addr,
                              'cluster.https_address': addr}
    _, other = c.get_etag('/1.0', target='incus-2')
    assert other.strip('"') == _etag_of(dict(fake.server_config, **fake._node_config('incus-2')))
    info, etag = tenant.get_etag('/1.0')
    assert info['config'] == {} and etag is None


def test_put_replaces_the_config_and_patch_merges_it(lab):
    """api10Put/doAPI10Update: a PUT is the whole config, a key left out is unset, and
    cluster.https_address left out is a 500; PATCH merges; If-Match must be the current ETag."""
    fake, c = lab
    info, etag = c.get_etag('/1.0')
    assert _err(lambda: c.put('/1.0', {'config': {'cluster.healing_threshold': '30'}}, etag=etag)) == (
        500, 'Changing cluster.https_address is currently not supported')
    c.put('/1.0', {'config': dict(info['config'], **{'cluster.healing_threshold': '30',
                                                     'cluster.offline_threshold': '25'})}, etag=etag)
    assert fake.server_config == {'cluster.healing_threshold': '30', 'cluster.offline_threshold': '25'}
    assert _err(lambda: c.patch('/1.0', {'config': {'cluster.healing_threshold': '60'}}, etag=etag)) == (
        412, f"ETag doesn't match: {fake.server_etag()} vs {etag.strip(chr(34))}")
    info, etag = c.get_etag('/1.0')
    c.patch('/1.0', {'config': {'cluster.healing_threshold': '60'}}, etag=etag)
    assert fake.server_config == {'cluster.healing_threshold': '60', 'cluster.offline_threshold': '25'}
    info, etag = c.get_etag('/1.0')
    left = {k: v for k, v in info['config'].items() if k != 'cluster.offline_threshold'}
    c.put('/1.0', {'config': left}, etag=etag)
    assert fake.server_config == {'cluster.healing_threshold': '60'}
    assert fake.server_value('cluster.offline_threshold') == '20'
    c.patch('/1.0', {'config': {'cluster.healing_threshold': ''}})
    assert fake.server_config == {}
    assert [e['metadata']['action'] for e in fake.event_log if e['type'] == 'lifecycle'][-1] == 'config-updated'


@pytest.mark.parametrize('cfg, want', [
    ({'cluster.offline_threshold': '5'}, "cannot set 'cluster.offline_threshold' to '5': Value must be greater than '10'"),
    ({'cluster.healing_threshold': 'soon'}, "cannot set 'cluster.healing_threshold' to 'soon': invalid integer"),
    ({'cluster.rebalance.threshold': '5'}, "cannot set 'cluster.rebalance.threshold' to '5': Value must be between 10 "
                                           "and 100"),
    ({'cluster.rebalance.cooldown': '6 hours'}, "cannot set 'cluster.rebalance.cooldown' to '6 hours': Invalid expiry "
                                                "expression"),
    ({'cluster.no_such_key': '1'}, "cannot set 'cluster.no_such_key' to '1': unknown key"),
    ({'cluster.offline_threshold': '5', 'cluster.healing_threshold': 'x'},
     "cannot set 'cluster.healing_threshold' to 'x': invalid integer (and 1 more errors)"),
])
def test_a_bad_value_of_the_server_config_is_a_400(lab, cfg, want):
    """config/map.go and errors.go: the first error by key name, then how many more."""
    fake, c = lab
    assert _err(lambda: c.patch('/1.0', {'config': cfg})) == (400, want)
    assert fake.server_config == {}


# ---------------------------------------------------------------------------
# healing and the rebalance Incus runs itself
# ---------------------------------------------------------------------------

def _shared_guests(fake):
    fake.add_pool('remote', driver='ceph', config={})
    fake.add_profile('shared', devices={'root': {'path': '/', 'pool': 'remote', 'type': 'disk'},
                                        'eth0': {'name': 'eth0', 'network': 'incusbr0', 'type': 'nic'}})
    fake.add_instance('db1', location='incus-3', profiles=('shared',))
    fake.add_instance('cold1', location='incus-3', profiles=('shared',), status='Stopped')
    fake.add_instance('loc1', location='incus-3')


def test_healing_brings_back_the_guests_of_a_remote_pool_only(lab):
    """api_cluster_evacuation.go autoHealClusterTask and healClusterMember: once a member is
    down for cluster.healing_threshold, "Healing cluster" moves what is on a remote pool and
    starts what ran; a guest on a local pool stays, the member is Evacuated even so."""
    fake, c = lab
    clock = Clock()
    fake.clock = clock
    _shared_guests(fake)
    c.patch('/1.0', {'config': {'cluster.healing_threshold': '30'}})
    fake.tick()
    fake.member_down('incus-3')
    clock.t += 25
    fake.tick()
    assert not fake.heals
    clock.t += 40
    fake.tick()
    assert [h['members'] for h in fake.heals] == [['incus-3']]
    assert c.get('/1.0/cluster/members/incus-3')['status'] == 'Evacuating'
    clock.t += 1
    fake.tick()
    db1, cold1, loc1 = (fake.instance(n) for n in ('db1', 'cold1', 'loc1'))
    assert db1['location'] != 'incus-3' and db1['status'] == 'Running'
    assert cold1['location'] != 'incus-3' and cold1['status'] == 'Stopped'
    assert loc1['location'] == 'incus-3' and loc1['config']['volatile.evacuate.origin'] == 'incus-3'
    assert db1['config']['volatile.evacuate.origin'] == 'incus-3'
    member = c.get('/1.0/cluster/members/incus-3')
    assert (member['status'], member['message']) == ('Evacuated', 'Unavailable due to maintenance')
    listed = {i['name']: i['status'] for i in c.get(api_path('instances'), recursion=1)}
    assert listed['loc1'] == 'Error'
    ops = [o for rows in c.get(api_path('operations'), recursion=1).values() for o in rows
           if o['description'] == 'Healing cluster']
    assert ops and ops[0]['status'] == 'Success' and ops[0]['location'] == 'incus-2'
    healed = [e for e in fake.event_log if e['type'] == 'lifecycle' and e['metadata']['action'] == 'cluster-member-healed']
    assert healed and healed[0]['metadata']['source'] == '/1.0/cluster/members/incus-3'
    # it comes back as what Incus made of it
    fake.member_up('incus-3')
    assert c.get('/1.0/cluster/members/incus-3')['status'] == 'Evacuated'


def test_the_state_of_a_member_that_is_down_is_a_503_also_once_it_is_healed(lab):
    """Seen on Incus 7.0.2: GET /1.0/cluster/members/<m>/state of a member without heartbeat is
    503 "Cluster member "incus-3" is offline", while the list says Offline and once the healing
    made it Evacuated, still down; the state comes again with the member."""
    fake, c = lab
    clock = Clock()
    fake.clock = clock
    c.patch('/1.0', {'config': {'cluster.healing_threshold': '30'}})
    fake.tick()
    assert c.get('/1.0/cluster/members/incus-3/state')['sysinfo']
    fake.member_down('incus-3')
    down = (503, 'Cluster member "incus-3" is offline')
    assert _err(lambda: c.get('/1.0/cluster/members/incus-3/state')) == down
    clock.t += 65
    fake.tick()
    clock.t += 1
    fake.tick()
    member = c.get('/1.0/cluster/members/incus-3')
    assert (member['status'], member['message']) == ('Evacuated', 'Unavailable due to maintenance')
    assert _err(lambda: c.get('/1.0/cluster/members/incus-3/state')) == down
    fake.member_up('incus-3', rebooted=False)
    assert c.get('/1.0/cluster/members/incus-3/state')['sysinfo']


@pytest.mark.parametrize('case', ['off', 'pings', 'below the offline threshold'])
def test_no_healing_while_it_is_off_the_member_pings_or_the_offline_threshold_is_not_reached(lab, case):
    """ClusterHealingThreshold: 0 is off; below cluster.offline_threshold that one counts; a
    member that still answers a ping is not healed."""
    fake, c = lab
    clock = Clock()
    fake.clock = clock
    _shared_guests(fake)
    if case == 'off':
        pass
    elif case == 'pings':
        fake.server_config['cluster.healing_threshold'] = '30'
    else:
        fake.server_config.update({'cluster.healing_threshold': '15', 'cluster.offline_threshold': '150'})
    fake.tick()
    fake.member_down('incus-3', pingable=case == 'pings')
    for _ in range(2):
        clock.t += 61
        fake.tick()
    assert not fake.heals and fake.instance('db1')['location'] == 'incus-3'
    if case == 'below the offline threshold':
        clock.t += 61
        fake.tick()
        assert fake.heals


def test_a_held_heal_is_running_and_a_failed_one_sets_the_member_back(lab):
    """plan_heal: the operation can be held (the member Evacuating meanwhile); one that fails
    is reverted to the state it had (evacuateClusterSetState Created: Offline while down)."""
    fake, c = lab
    clock = Clock()
    fake.clock = clock
    _shared_guests(fake)
    fake.server_config['cluster.healing_threshold'] = '30'
    fake.tick()
    plan = fake.plan_heal(hold=True)
    assert plan.hold
    fake.member_down('incus-3')
    clock.t += 61
    fake.tick()
    op = next(o for o in fake.operations.values() if o.description == 'Healing cluster')
    clock.t += 600
    fake.tick()
    assert op.status == 'Running' and fake.members['incus-3']['status'] == 'Evacuating'
    fake.finish_operation(op.id, 'failure', 'Failed to evacuate instances (fake)')
    assert c.get('/1.0/cluster/members/incus-3')['status'] == 'Offline'
    assert fake.instance('db1')['location'] == 'incus-3'


def test_incus_moves_a_live_guest_itself_once_rebalance_has_an_interval(lab):
    """api_cluster_rebalance.go: with cluster.rebalance.interval the leader moves a running
    guest that would move live from the busiest member to the least busy one, records
    volatile.rebalance.last_move and leaves it alone for the cooldown. The first round after
    the start is skipped."""
    fake, c = lab
    clock = Clock()
    fake.clock = clock
    vm1 = fake.instance('vm1')
    vm1['config']['migration.stateful'] = 'true'
    fake.set_member('incus-2', _load=[6.0, 6.0, 6.0])
    fake.server_config.update({'cluster.rebalance.interval': '1', 'cluster.rebalance.threshold': '10'})
    fake.tick()
    assert vm1['location'] == 'incus-2'
    clock.t += 61
    fake.tick()
    assert vm1['location'] != 'incus-2' and fake.moves[-1]['live'] is True
    last = vm1['config']['volatile.rebalance.last_move']
    assert int(last) > 0
    vm1['location'] = 'incus-2'
    clock.t += 61
    fake.tick()
    assert vm1['location'] == 'incus-2' and vm1['config']['volatile.rebalance.last_move'] == last
    # a container is never one that moves live, nor is a guest while the interval is 0
    fake.server_config['cluster.rebalance.interval'] = '0'
    vm1['config'].pop('volatile.rebalance.last_move')
    clock.t += 61
    fake.tick()
    assert vm1['location'] == 'incus-2'


# ---------------------------------------------------------------------------
# the vga console: SPICE channels
# ---------------------------------------------------------------------------

class _Chan:
    """The client side of one SPICE channel over a websocket to fd 0."""

    def __init__(self, ws):
        self.ws = ws
        self.buf = b''

    def take(self, n):
        while len(self.buf) < n:
            self.buf += self.ws.recv()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def link(self, ctype, cid=0, connection_id=0):
        """(link error, auth result) of the link; the main channel's session id as .session."""
        self.ws.send_binary(spice_link(ctype, cid, connection_id))
        magic, major, minor, size = SPICE_LINK_HEADER.unpack(self.take(SPICE_LINK_HEADER.size))
        assert (magic, major, minor) == (b'REDQ', 2, 2)
        self.reply_size = size
        body = self.take(size)
        error = struct.unpack('<I', body[:4])[0]
        if error:
            return error, None
        self.ws.send_binary(TICKET)
        result = struct.unpack('<I', self.take(4))[0]
        if result == 0 and ctype == 1:
            mtype, msize = SPICE_MINI_HEADER.unpack(self.take(SPICE_MINI_HEADER.size))
            assert (mtype, msize) == (103, 32)
            self.session = struct.unpack('<8I', self.take(32))[0]
        return error, result

    def channels(self):
        self.ws.send_binary(spice_message(104))
        mtype, msize = SPICE_MINI_HEADER.unpack(self.take(SPICE_MINI_HEADER.size))
        body = self.take(msize)
        n = struct.unpack('<I', body[:4])[0]
        return mtype, [tuple(body[4 + 2 * i:6 + 2 * i]) for i in range(n)]


def _vga(c, **body):
    r = c.post(instance_path('vm1', 'console'), dict({'type': 'vga'}, **body))
    return r, f'/1.0/operations/{r.operation}/websocket', r.metadata['metadata']['fds']


def test_every_fd0_socket_of_a_vga_console_is_a_spice_channel_of_its_own(lab):
    """instance_console.go connectVGA and S0: data may come before control, every socket to
    fd 0 links as its own channel (link reply 186 bytes), closing one leaves the rest and the
    operation; no ping comes from Incus."""
    fake, c = lab
    r, path, fds = _vga(c)
    assert set(fds) == {'0', 'control'} and all(len(s) == 64 for s in fds.values())
    main = _Chan(_ws(c, path, secret=fds['0']))
    assert main.link(1) == (0, 0) and main.reply_size == 186
    ctl = _ws(c, path, secret=fds['control'])
    disp = _Chan(_ws(c, path, secret=fds['0']))
    curs = _Chan(_ws(c, path, secret=fds['0']))
    try:
        assert disp.link(2, 0, main.session) == (0, 0) and curs.link(4, 0, main.session) == (0, 0)
        session = fake.sessions[-1]
        assert isinstance(session, VgaSession)
        assert [(ch.name, ch.linked) for ch in session.channels] == [('main', True), ('display', True), ('cursor', True)]
        disp.ws.close()
        assert _until(lambda: session.channels[1].closed_by == 'client')
        assert c.operation(r)['status'] == 'Running'
        curs.ws.send_binary(spice_message(101, b'\x01\x02'))
        assert _until(lambda: session.channels[2].messages == [(101, 2)])
        assert all(ch.conn.pings_sent == 0 for ch in session.channels)
        assert [e['metadata']['context'] for e in fake.event_log if e['type'] == 'lifecycle'
                and e['metadata']['action'] == 'instance-console'] == [{'type': 'vga'}]
    finally:
        for ws in (main.ws, curs.ws, ctl):
            ws.close()


def test_the_main_channel_lists_the_channels_spice_html5_links(lab):
    """S0: QEMU lists 9 channels to the main channel (display, cursor, record, playback,
    usbredir 2/1/0, webdav, inputs last): 10 links for one session, all through one operation."""
    fake, c = lab
    r, path, fds = _vga(c)
    ctl = _ws(c, path, secret=fds['control'])
    main = _Chan(_ws(c, path, secret=fds['0']))
    others = []
    try:
        main.link(1)
        mtype, listed = main.channels()
        assert mtype == 104 and listed == list(SPICE_CHANNELS) and len(listed) == 9
        for t, i in listed:
            ch = _Chan(_ws(c, path, secret=fds['0']))
            others.append(ch)
            assert ch.link(t, i, main.session) == (0, 0)
        names = [ch.name for ch in fake.sessions[-1].linked()]
        assert len(names) == 10 and names[0] == 'main' and names[-1] == 'inputs'
    finally:
        for ch in [main] + others:
            ch.ws.close()
        ctl.close()


def test_closing_control_ends_the_operation_and_drops_every_channel(lab):
    """doVGA: control closing ends the operation as Success and closeConns drops every
    channel without a close frame (S0: code None); fd 0 then answers 500."""
    fake, c = lab
    r, path, fds = _vga(c)
    ctl = _ws(c, path, secret=fds['control'])
    chans = [_Chan(_ws(c, path, secret=fds['0'])) for _ in range(3)]
    chans[0].link(1)
    session = fake.sessions[-1]
    assert _until(lambda: len(session.channels) == 3)
    ctl.close()
    op = _done(c, r)
    assert (op['status'], op['err']) == ('Success', '')
    assert all(_gone(ch.ws) is True for ch in chans)
    assert [ch.closed_by for ch in session.channels] == ['incus'] * 3
    assert _ws_refused(c, path, secret=fds['0']) == (500, 'Only running operations can be connected')


def test_main_channel_closing_drops_the_channels_of_its_session(lab):
    """spice-server drops a client with its main channel: the other channels of that session
    go, the operation stays (control is what ends it)."""
    fake, c = lab
    r, path, fds = _vga(c)
    ctl = _ws(c, path, secret=fds['control'])
    main = _Chan(_ws(c, path, secret=fds['0']))
    disp = _Chan(_ws(c, path, secret=fds['0']))
    try:
        main.link(1)
        disp.link(2, 0, main.session)
        main.ws.close()
        assert _gone(disp.ws) is True
        assert c.operation(r)['status'] == 'Running'
    finally:
        ctl.close()


def test_control_has_ten_seconds_to_connect(lab):
    """doVGA consoleConnectTimeout: a channel may link before control, but without control the
    operation fails "Timed out waiting for control websocket to connect" and drops it."""
    fake, c = lab
    fake.ws_connect_timeout = 0.4
    r, path, fds = _vga(c)
    main = _Chan(_ws(c, path, secret=fds['0']))
    assert main.link(1) == (0, 0)
    op = _done(c, r)
    assert (op['status'], op['err']) == ('Failure', 'Timed out waiting for control websocket to connect')
    assert _gone(main.ws) is True
    assert _ws_refused(c, path, secret=fds['0']) == (500, 'Only running operations can be connected')


def test_the_console_lock_is_shared_and_force_cancels_the_holder(lab):
    """instanceConsolePost, S0: a vga console holds the text console off and the other way
    round (500, recognised by its text); force cancels the holder (Cancelled, sockets
    dropped); a DELETE of a vga operation ends it as Success."""
    fake, c = lab
    held = (500, 'This console is already connected. Force is required to take it over.')
    r, path, fds = _vga(c)
    ctl = _ws(c, path, secret=fds['control'])
    main = _Chan(_ws(c, path, secret=fds['0']))
    main.link(1)
    assert _err(lambda: c.post(instance_path('vm1', 'console'), {'type': 'console'})) == held
    text = c.post(instance_path('vm1', 'console'), {'type': 'console', 'force': True})
    assert c.operation(r)['status'] == 'Cancelled'
    assert _gone(main.ws) is True and _gone(ctl) is True
    assert _err(lambda: c.post(instance_path('vm1', 'console'), {'type': 'vga'})) == held
    c.cancel(text)
    r2, path2, fds2 = _vga(c)
    _ws(c, path2, secret=fds2['control'])
    c.cancel(r2)
    assert _done(c, r2)['status'] == 'Success'


def test_a_host_without_spice_drops_every_channel(lab):
    """driver_qemu.go Console("vga"): "SPICE is not supported by the host" after the upgrade:
    the socket goes at once, the operation runs on."""
    fake, c = lab
    fake.spice_supported = False
    r, path, fds = _vga(c)
    ctl = _ws(c, path, secret=fds['control'])
    try:
        data = _ws(c, path, secret=fds['0'])
        assert _gone(data) is True
        assert fake.vga_refusals == ['SPICE is not supported by the host']
        assert c.operation(r)['status'] == 'Running'
    finally:
        ctl.close()


def test_link_errors_and_the_frames_a_channel_sends(lab):
    """A wrong magic gets the link error 2 (INVALID_MAGIC), a channel with a connection id no
    main channel gave 8 (BAD_CONNECTION_ID, fake), then the socket goes; to the client a
    channel sends 32 KiB frames at most (S0)."""
    fake, c = lab
    r, path, fds = _vga(c)
    ctl = _ws(c, path, secret=fds['control'])
    try:
        bad = _ws(c, path, secret=fds['0'])
        bad.send_binary(b'RFB 003.008\n' + b'\0' * 4)
        head = bad.recv()
        assert head[:4] == b'REDQ' and struct.unpack('<I', head[16:20])[0] == 2
        assert _gone(bad) is True
        stray = _Chan(_ws(c, path, secret=fds['0']))
        assert stray.link(2, 0, 12345) == (0, 8)
        assert _gone(stray.ws) is True
        main = _Chan(_ws(c, path, secret=fds['0']))
        main.link(1)
        session = fake.sessions[-1]
        ch = session.linked()[-1]
        assert ch.push(b'x' * (70 << 10))
        got = []
        while sum(got) < (70 << 10):
            got.append(len(main.ws.recv()))
        assert got == [32 << 10, 32 << 10, 6 << 10] == ch.frames_out[-3:]
        main.ws.close()
    finally:
        ctl.close()


def test_a_plain_relay_test_may_take_the_bytes_itself(lab):
    """vga_raw: every message on fd 0 goes to the knob, its answer back, no SPICE model."""
    fake, c = lab
    fake.vga_raw = lambda ch, data: b'echo:' + data
    r, path, fds = _vga(c)
    ctl = _ws(c, path, secret=fds['control'])
    data = _ws(c, path, secret=fds['0'])
    try:
        data.send_binary(b'hello')
        assert data.recv() == b'echo:hello'
        assert fake.sessions[-1].channels[0].up == 5
    finally:
        data.close()
        ctl.close()
