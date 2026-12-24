"""The Incus arms of the phase 2 routes (api/vms.py, nodes.py, storage.py, datacenter.py):
a caller who is not signed in gets the 401 and one without the permission on the guest the
403 before anything reaches the manager or the cluster; one who may gets the manager method
called with the PVE arguments and caller=, the Caller (core/incus_policy.py) of the identity
the route checked. The manager refuses a write without one (fail closed) and the route
answers what it said: its http_status and code.

The manager methods are those of slices still to come (config, lifecycle, storage): here a
recorder stands in for each, on a real IncusManager on the protocol fake, and the routes are
let through the gate as the integrator lists them. A route whose method the manager does not
have answers NOT_ON_INCUS and never falls through to the code of Proxmox VE.

MK Dec 2026 (#542)
"""
import io

import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from pegaprox.core.incus_policy import ADMIN, CONFINED, USER, Caller, caller_refusal
from pegaprox.core.manager import UnreadList
from test_ha_api import _admin

CID = 'inc0seam'

# (method, path below /api/clusters/<cid>, body, manager method, permission it needs)
WRITES = [
    ('put', '/vms/incus1/lxc/{ct}/config', {'limits.cpu': '2'}, 'update_vm_config', 'vm.config'),
    ('put', '/vms/incus1/lxc/{ct}/resize', {'disk': 'root', 'size': '+1G'}, 'resize_vm_disk', 'vm.config'),
    ('post', '/vms/incus1/lxc/{ct}/disks', {'storage': 'local', 'volume': 'data1'}, 'add_disk', 'vm.config'),
    ('delete', '/vms/incus1/lxc/{ct}/disks/data1', None, 'remove_disk', 'vm.config'),
    ('put', '/vms/incus1/qemu/{vm}/cdrom', {'iso': 'local/alpine.iso', 'drive': 'cdrom'}, 'set_cdrom', 'vm.config'),
    ('post', '/vms/incus1/lxc/{ct}/networks', {'network': 'incusbr0'}, 'add_network', 'vm.config'),
    ('put', '/vms/incus1/lxc/{ct}/networks/eth1', {'network': 'incusbr0'}, 'update_network', 'vm.config'),
    ('delete', '/vms/incus1/lxc/{ct}/networks/eth1', None, 'remove_network', 'vm.config'),
    ('post', '/vms/incus1/lxc/{ct}/snapshots', {'snapname': 's1'}, 'create_snapshot', 'vm.snapshot'),
    ('delete', '/vms/incus1/lxc/{ct}/snapshots/s1', None, 'delete_snapshot', 'vm.snapshot'),
    ('post', '/vms/incus1/lxc/{ct}/snapshots/s1/rollback', {}, 'rollback_snapshot', 'vm.snapshot'),
    ('post', '/vms/incus1/lxc/{ct}/clone', {'name': 'web2'}, 'clone_vm', 'vm.clone'),
    ('delete', '/vms/incus1/lxc/{ct}', {}, 'delete_vm', 'vm.delete'),
    ('post', '/nodes/incus1/lxc', {'name': 'c1', 'image': 'debian/13'}, 'create_container', 'vm.create'),
    ('post', '/nodes/incus1/qemu', {'name': 'v1', 'image': 'alpine/3.22', 'cores': 2, 'memory': 1024},
     'create_vm', 'vm.create'),
    ('delete', '/datastores/local/content/custom/data1', None, 'delete_datastore_content', 'storage.delete'),
    ('post', '/templates/download', {'template': 'debian/13/cloud'}, 'download_template', 'storage.download'),
]

# (path, manager method, permission)
READS = [
    ('/vms/incus1/lxc/{ct}/snapshots', 'get_snapshots'),
    ('/vms/incus1/lxc/{ct}/snapshot-capability', 'check_snapshot_capability'),
    ('/nodes/incus1/templates', 'get_templates'),
    ('/nodes/incus1/storage', 'get_storage_list'),
    ('/datacenter/storage', 'get_cluster_storages'),       # MK Dec 2026 - unread is no []
    ('/datastores', 'get_datastores'),
    ('/datastores/local/content', 'get_datastore_content'),
    ('/nodes/incus1/isos', 'get_iso_list'),
    ('/nodes/incus1/networks', 'get_network_list'),
    ('/networks', 'get_cluster_networks'),
    ('/nodes/incus1/disks', 'get_node_disks'),
    ('/templates/available', 'get_available_templates'),
]

ENDPOINTS = {
    'vms.update_vm_config_api', 'vms.resize_vm_disk_api', 'vms.add_disk_api', 'vms.remove_disk_api',
    'vms.set_cdrom_api', 'vms.add_network_api', 'vms.update_network_api', 'vms.remove_network_api',
    'vms.create_vm_api', 'vms.create_container_api', 'vms.clone_vm_api', 'vms.delete_vm_api',
    'vms.get_templates_api', 'vms.check_snapshot_capability_api', 'vms.get_snapshots_api',
    'vms.create_snapshot_api', 'vms.delete_snapshot_api', 'vms.rollback_snapshot_api',
    'storage.get_available_templates', 'storage.download_template',
    'vms.get_storage_list_api', 'vms.get_storage_list', 'vms.get_datastores', 'vms.get_datastore_content',
    'vms.delete_datastore_content', 'vms.upload_to_datastore', 'vms.get_iso_list_api', 'vms.get_network_list_api',
    'nodes.get_cluster_networks_api', 'datacenter.get_node_disks_api',
}


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    f.add_instance('vm1', itype='virtual-machine')
    yield f
    f.stop()


@pytest.fixture
def env(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    rows = {r['name']: r['vmid'] for r in mgr.get_vm_resources()}
    yield api, mgr, {'ct': rows['web1'], 'vm': rows['vm1']}
    stop_incus_managers(ppglobals.cluster_managers)


class Recorder:
    """A manager method as the slices build it: refuses a write without a valid caller with
    the Refusal of incus_policy, else answers with a task."""

    def __init__(self, write=True, answer=None):
        self.calls = []
        self.write = write
        self.answer = answer

    def __call__(self, *args, **kw):
        self.calls.append((args, kw))
        if self.write:
            no = caller_refusal(kw.get('caller'), CID)
            if no is not None:
                return no.result()
        if self.answer is not None:
            return self.answer
        return {'success': True, 'task': '00000000-0000-4000-8000-0000000000aa', 'message': 'done'} \
            if self.write else [{'name': 'row'}]


def _stub(monkeypatch, mgr, name, rec=None):
    rec = rec or Recorder()
    monkeypatch.setattr(mgr, name, rec, raising=False)
    return rec


def _hit(client, method, path, body):
    kw = {} if body is None else {'json': body}
    return getattr(client, method)(f'/api/clusters/{CID}{path}', **kw)


def _acls_changed():
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    invalidate_vm_acls_cache()


@pytest.mark.parametrize('method,path,body,name,perm', WRITES, ids=[w[3] for w in WRITES])
def test_a_write_asks_who_before_it_calls_and_hands_the_caller_on(env, seed, fake, monkeypatch, method, path,
                                                                  body, name, perm):
    api, mgr, ids = env
    path = path.format(**ids)
    rec = _stub(monkeypatch, mgr, name)
    fake.clear_calls()

    r = _hit(api.anon(), method, path, body)
    assert r.status_code == 401, r.data
    viewer = api.as_user(seed.user('looker', role='viewer'))
    r = _hit(viewer, method, path, body)
    assert r.status_code == 403, (r.status_code, r.data)
    assert rec.calls == [] and [c for c in fake.calls if c.method != 'GET'] == []

    admin = _admin(api, seed)
    r = _hit(admin, method, path, body)
    assert r.status_code == 200, (r.status_code, r.data)
    assert len(rec.calls) == 1
    args, kw = rec.calls[0]
    caller = kw.get('caller')
    assert isinstance(caller, Caller) and caller.kind == ADMIN and caller.username == 'root' \
        and caller.cluster_id == CID, caller
    # the PVE arguments in their place: node first, the guest second where there is one
    if '/vms/' in path:
        assert args[0] == 'incus1' and args[1] in ids.values(), args
    # nothing of the Proxmox VE code ran: the recorder answered and nothing went to Incus
    assert [c for c in fake.calls if c.method != 'GET'] == []


def test_the_guest_arguments_are_the_ones_of_proxmox_ve(env, seed, monkeypatch):
    api, mgr, ids = env
    admin = _admin(api, seed)
    cases = [
        ('update_vm_config', 'put', '/vms/incus1/lxc/{ct}/config', {'limits.cpu': '2'},
         ('incus1', ids['ct'], 'lxc', {'limits.cpu': '2'})),
        ('resize_vm_disk', 'put', '/vms/incus1/lxc/{ct}/resize', {'disk': 'root', 'size': '+1G'},
         ('incus1', ids['ct'], 'lxc', 'root', '+1G')),
        ('remove_disk', 'delete', '/vms/incus1/lxc/{ct}/disks/data1?delete_data=true', None,
         ('incus1', ids['ct'], 'lxc', 'data1', True)),
        ('set_cdrom', 'put', '/vms/incus1/qemu/{vm}/cdrom', {'iso': None}, ('incus1', ids['vm'], None, 'ide2')),
        ('update_network', 'put', '/vms/incus1/lxc/{ct}/networks/eth1', {'network': 'incusbr0'},
         ('incus1', ids['ct'], 'lxc', 'eth1', {'network': 'incusbr0'})),
        ('create_snapshot', 'post', '/vms/incus1/lxc/{ct}/snapshots', {'snapname': 's1', 'vmstate': True},
         ('incus1', ids['ct'], 'lxc', 's1', '', True)),
        ('rollback_snapshot', 'post', '/vms/incus1/lxc/{ct}/snapshots/s1/rollback', {},
         ('incus1', ids['ct'], 'lxc', 's1')),
        ('delete_vm', 'delete', '/vms/incus1/lxc/{ct}', {'purge': True}, ('incus1', ids['ct'], 'lxc', True, False)),
        ('delete_datastore_content', 'delete', '/datastores/local/content/custom/data1?node=incus1', None,
         ('local', 'custom/data1', 'incus1')),
        ('download_template', 'post', '/templates/download', {'template': 'debian/13/cloud', 'node': 'incus1'},
         ('incus1', None, 'debian/13/cloud')),
    ]
    for name, method, path, body, want in cases:
        rec = _stub(monkeypatch, mgr, name)
        r = _hit(admin, method, path.format(**ids), body)
        assert r.status_code == 200, (name, r.data)
        assert rec.calls[0][0] == want, (name, rec.calls[0][0])
    rec = _stub(monkeypatch, mgr, 'clone_vm')
    assert _hit(admin, 'post', f"/vms/incus1/lxc/{ids['ct']}/clone", {'name': 'web2', 'full': False}).status_code == 200
    args, kw = rec.calls[0]
    assert args == ('incus1', ids['ct'], 'lxc', None)
    assert kw['name'] == 'web2' and kw['full'] is False and kw['target_node'] is None
    rec = _stub(monkeypatch, mgr, 'create_container')
    body = {'name': 'c1', 'image': 'debian/13'}
    assert _hit(admin, 'post', '/nodes/incus1/lxc', body).status_code == 200
    args, kw = rec.calls[0]
    assert args == ('incus1', body) and kw.get('dry_run') is False


def test_a_plain_user_writes_as_user_and_an_acl_row_as_confined(env, seed, monkeypatch):
    api, mgr, ids = env
    rec = _stub(monkeypatch, mgr, 'update_vm_config')
    plain = api.as_user(seed.user('plain', role='user'))
    r = _hit(plain, 'put', f"/vms/incus1/lxc/{ids['ct']}/config", {'limits.cpu': '1'})
    assert r.status_code == 200, r.data
    assert rec.calls[-1][1]['caller'].kind == USER

    narrow = api.as_user(seed.user('narrow', role='viewer'))
    seed.vm_acl(CID, ids['ct'], ['narrow'])
    _acls_changed()
    r = _hit(narrow, 'put', f"/vms/incus1/lxc/{ids['ct']}/config", {'limits.cpu': '1'})
    assert r.status_code == 200, r.data
    assert rec.calls[-1][1]['caller'].kind == CONFINED
    # and only on that guest
    r = _hit(narrow, 'put', f"/vms/incus1/qemu/{ids['vm']}/config", {'limits.cpu': '1'})
    assert r.status_code == 403 and len(rec.calls) == 2


def test_what_the_manager_refuses_goes_out_with_its_status_and_code(env, seed, monkeypatch):
    api, mgr, ids = env
    admin = _admin(api, seed)
    _stub(monkeypatch, mgr, 'update_vm_config', Recorder(answer={
        'success': False, 'error': 'The guest changed meanwhile', 'code': 'INCUS_CHANGED', 'http_status': 409}))
    r = _hit(admin, 'put', f"/vms/incus1/lxc/{ids['ct']}/config", {'limits.cpu': '2'})
    assert r.status_code == 409 and r.get_json() == {'error': 'The guest changed meanwhile', 'code': 'INCUS_CHANGED'}
    # a caller the manager refuses (here: none at all) is its 403, never a 500
    refused = Recorder(answer=caller_refusal(None).result())
    _stub(monkeypatch, mgr, 'add_network', refused)
    r = _hit(admin, 'post', f"/vms/incus1/lxc/{ids['ct']}/networks", {'network': 'incusbr0'})
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_NO_CALLER'


def test_a_method_the_manager_has_not_is_not_on_incus(env, seed, fake, monkeypatch):
    """Each method taken from the manager (incus_method takes what is not callable for one it
    has not; the manager of phase 2 has them all, and a skip of those it has left nothing
    asked). Each route answers 400 NOT_ON_INCUS and nothing of the PVE code behind the arm
    runs (it would end in a 500)."""
    api, mgr, ids = env
    admin = _admin(api, seed)
    for name in {w[3] for w in WRITES} | {r[1] for r in READS}:
        monkeypatch.setattr(mgr, name, None, raising=False)
    fake.clear_calls()
    for method, path, body, name, _perm in WRITES:
        r = _hit(admin, method, path.format(**ids), body)
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', (name, r.status_code, r.data)
    for path, name in READS:
        r = admin.get(f'/api/clusters/{CID}{path.format(**ids)}')
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', (name, r.status_code, r.data)
    assert [c for c in fake.calls if c.method != 'GET'] == []


def test_the_template_download_hands_on_the_image_type_of_the_row(env, seed, monkeypatch):
    """An alias the remote has as a container and a VM image (debian/13): the row of the
    template list carries image_type, and the pull is of that one. Without it the manager
    takes the type the catalogue lists the alias as."""
    api, mgr, _ids = env
    admin = _admin(api, seed)
    for itype in ('virtual-machine', 'container', None):
        rec = _stub(monkeypatch, mgr, 'download_template')
        body = {'template': 'debian/13', 'node': 'incus1'}
        if itype:
            body['image_type'] = itype
        r = _hit(admin, 'post', '/templates/download', body)
        assert r.status_code == 200, (itype, r.data)
        assert rec.calls[0][1].get('itype') == itype, (itype, rec.calls[0])
    rec = _stub(monkeypatch, mgr, 'download_template')
    r = _hit(admin, 'post', '/templates/download', {'template': 'debian/13', 'image_type': 'qemu'})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_BAD_TYPE' and rec.calls == [], r.data


@pytest.mark.parametrize('path,name', READS, ids=[r[1] for r in READS])
def test_a_read_answers_its_rows_and_an_unread_one_is_no_empty_list(env, seed, monkeypatch, path, name):
    api, mgr, ids = env
    admin = _admin(api, seed)
    rows = {'shared': [], 'local': {}} if name == 'get_datastores' else \
        ({'networks': [], 'storage_assignments': []} if name == 'get_cluster_networks' else [{'name': 'row1'}])
    rec = _stub(monkeypatch, mgr, name, Recorder(write=False, answer=rows))
    r = admin.get(f'/api/clusters/{CID}{path.format(**ids)}')
    assert r.status_code == 200 and r.get_json() == rows, (r.status_code, r.data)
    assert len(rec.calls) == 1
    _stub(monkeypatch, mgr, name, Recorder(write=False, answer=UnreadList('not read yet')))
    r = admin.get(f'/api/clusters/{CID}{path.format(**ids)}')
    assert r.status_code >= 500 and r.get_json()['code'] == 'PVE_READ_FAILED', (r.status_code, r.data)


def test_the_new_guest_takes_no_vmid_and_no_tenant_range(env, seed, monkeypatch):
    api, mgr, ids = env
    admin = _admin(api, seed)
    rec = _stub(monkeypatch, mgr, 'create_container')
    r = _hit(admin, 'post', '/nodes/incus1/lxc', {'name': 'c1', 'image': 'debian/13', 'vmid': 4242})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_NO_VMID'
    r = _hit(admin, 'post', f"/vms/incus1/lxc/{ids['ct']}/clone", {'name': 'w2', 'newid': 4243})
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_NO_VMID'
    # no root password: an image brings its own login, cloud-init sets one
    assert _hit(admin, 'post', '/nodes/incus1/lxc', {'name': 'c1', 'image': 'debian/13'}).status_code == 200
    assert _hit(admin, 'post', '/nodes/incus1/lxc', {'name': 'c1', 'cores': 'many'}).status_code == 400
    assert len(rec.calls) == 1

    # a tenant that keeps its guests to a VMID range: the map cannot keep to it, refused
    from pegaprox.utils import rbac
    monkeypatch.setattr(rbac, 'tenant_vmid_range', lambda tid: (5000, 5999))
    r = _hit(admin, 'post', '/nodes/incus1/lxc', {'name': 'c2', 'image': 'debian/13'})
    assert r.status_code == 403 and r.get_json()['code'] == 'TENANT_VMID_RANGE', r.data
    # and one whose range cannot be read is not let through either
    def unread(tid):
        raise rbac.TenantRangeUnknown(tid)
    monkeypatch.setattr(rbac, 'tenant_vmid_range', unread)
    r = _hit(admin, 'post', '/nodes/incus1/lxc', {'name': 'c2', 'image': 'debian/13'})
    assert r.status_code == 503 and r.get_json()['code'] == 'TENANT_VMID_RANGE', r.data
    assert len(rec.calls) == 1


def test_the_upload_streams_the_file_with_its_length(env, seed, monkeypatch):
    api, mgr, _ids = env
    seen = {}

    def upload(node, storage, filename, stream, content, *, length, caller, claimed=False):
        # claimed: the route holds the cluster's upload from before it read the body
        seen.update(node=node, storage=storage, filename=filename, body=stream.read(), content=content,
                    length=length, caller=caller, claimed=claimed)
        return {'success': True, 'task': '00000000-0000-4000-8000-0000000000bb'}
    monkeypatch.setattr(mgr, 'upload_to_storage', upload, raising=False)
    admin = _admin(api, seed)
    data = b'\x00ISO' * 4096
    r = admin.post(f'/api/clusters/{CID}/datastores/local/upload',
                   data={'file': (io.BytesIO(data), 'alpine.iso'), 'content': 'iso', 'node': 'incus1'},
                   content_type='multipart/form-data')
    assert r.status_code == 200, r.data
    assert seen['body'] == data and seen['length'] == len(data) and seen['filename'] == 'alpine.iso'
    assert seen['node'] == 'incus1' and seen['storage'] == 'local' and seen['caller'].kind == ADMIN
    assert seen['claimed'] is True
    assert r.get_json()['task'] == '00000000-0000-4000-8000-0000000000bb'
    seen.clear()
    r = admin.post(f'/api/clusters/{CID}/datastores/local/upload',
                   data={'file': (io.BytesIO(data), 'alpine.qcow2'), 'content': 'iso'},
                   content_type='multipart/form-data')
    assert r.status_code == 400 and not seen


def test_the_terminal_of_an_incus_guest_goes_to_the_relay(env, seed, monkeypatch):
    """After the socket's sign-in, _console_authz and the manager lookup, before anything of
    the termproxy path: no ticket parameters are asked for."""
    import json as _json
    from urllib.parse import urlencode
    from pegaprox.api import incus_console_api
    from pegaprox.utils.realtime import create_ws_token
    api, mgr, ids = env
    seed.user('root', role='admin')
    got = []
    monkeypatch.setattr(incus_console_api, 'relay', lambda ws, m, **kw: got.append((m, kw)))

    class _Ws:
        sent, closed = [], None

        def send(self, data):
            self.sent.append(data)

        def close(self, reason=None, message=None):
            self.closed = (reason, message)
    view = api.app.view_functions['__flask_sock.vm_terminal_websocket_proxy'].__wrapped__
    q = urlencode({'token': create_ws_token('root', 'admin')})
    path = f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/termwebsocket?{q}"
    with api.app.test_request_context(path):
        view(_Ws(), CID, 'incus1', 'lxc', ids['ct'])
    assert len(got) == 1, _Ws.sent
    m, kw = got[0]
    assert m is mgr and kw['cluster_id'] == CID and kw['vmid'] == ids['ct'] and kw['vm_type'] == 'lxc'
    assert kw['user']['username'] == 'root' and kw['by_session'] is False
    # not signed in: refused before the relay
    ws = _Ws()
    ws.sent = []
    with api.app.test_request_context(f"/api/clusters/{CID}/vms/incus1/lxc/{ids['ct']}/termwebsocket"):
        view(ws, CID, 'incus1', 'lxc', ids['ct'])
    assert len(got) == 1 and _json.loads(ws.sent[0])['status'] == 'error'


def test_manager_failed_keeps_the_status_the_manager_said(api):
    from pegaprox.api.vms import _manager_failed
    with api.app.test_request_context('/'):
        resp, status = _manager_failed({'success': False, 'error': 'changed', 'code': 'INCUS_CHANGED',
                                        'http_status': 409})
        assert status == 409 and resp.get_json() == {'error': 'changed', 'code': 'INCUS_CHANGED'}
        resp, status = _manager_failed({'success': False, 'error': 'boom'})
        assert status == 500 and resp.get_json() == {'error': 'boom'}


def test_the_quota_asks_the_manager_what_a_write_adds(env, seed, monkeypatch):
    """The tenant quota of an Incus write counts what the manager says it adds (its config is
    no PVE one); a write whose growth the manager cannot say is not made."""
    from pegaprox.api import vms
    api, mgr, ids = env
    admin = _admin(api, seed)
    counted = []

    def gate(user, what, adds, cluster='', hold=None):
        counted.append((what, adds() if callable(adds) else adds, hold))
        return None, None
    monkeypatch.setattr(vms, 'tenant_quota_gate', gate)
    _stub(monkeypatch, mgr, 'update_vm_config')
    grow = Recorder(write=False, answer={'cores': 2, 'memory_gb': 1.0})
    _stub(monkeypatch, mgr, 'config_growth', grow)
    r = _hit(admin, 'put', f"/vms/incus1/lxc/{ids['ct']}/config", {'limits.cpu': '4'})
    assert r.status_code == 200, r.data
    assert grow.calls == [(('incus1', ids['ct'], 'lxc', {'limits.cpu': '4'}), {})]
    assert counted[-1][1] == {'cores': 2, 'memory_gb': 1.0} and counted[-1][2]['grow'] is True

    _stub(monkeypatch, mgr, 'clone_vm')
    foot = Recorder(write=False, answer={'cores': 1, 'memory_gb': 0.5, 'disk_gb': 8.0})
    _stub(monkeypatch, mgr, 'guest_footprint', foot)
    assert _hit(admin, 'post', f"/vms/incus1/lxc/{ids['ct']}/clone", {'name': 'w2'}).status_code == 200
    assert foot.calls == [(('incus1', ids['ct'], 'lxc'), {})]
    assert counted[-1][1] == {'cores': 1, 'memory_gb': 0.5, 'disk_gb': 8.0, 'vms': 1}

    _stub(monkeypatch, mgr, 'add_disk')
    disk = Recorder(write=False, answer={'disk_gb': 10.0})
    _stub(monkeypatch, mgr, 'add_disk_growth', disk)
    body = {'storage': 'local', 'size': 10}
    assert _hit(admin, 'post', f"/vms/incus1/lxc/{ids['ct']}/disks", body).status_code == 200
    assert disk.calls == [(('incus1', ids['ct'], 'lxc', body), {})] and counted[-1][1] == {'disk_gb': 10.0}

    # no growth method: the write is not made, whatever the quota would have said
    monkeypatch.setattr(mgr, 'config_growth', None, raising=False)
    rec = _stub(monkeypatch, mgr, 'update_vm_config')
    r = _hit(admin, 'put', f"/vms/incus1/lxc/{ids['ct']}/config", {'limits.cpu': '4'})
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS' and rec.calls == []
