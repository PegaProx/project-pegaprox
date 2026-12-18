"""What a create, its preview and a pinned replication run say holds to what Proxmox VE does.

- A pinned local replication run stopped and removed a replica that runs: brought up after its
  source failed it is the guest now. The run leaves it and says how to go on.
- A tenant range the cluster's next-id range cuts was given up at the first ID Proxmox VE
  refused; the part it leaves is searched now, and an ID refused for that range is passed over.
- Two creates without a VM ID could pick the same ID of a range: the one a create picks is held
  for a moment, the next takes the one after.
- The preview asked only the guest list about the VM ID; it asks Proxmox VE now, as the create
  will, and says when it refuses one (outside its next-id range, or used before).
- A disk the OCFS2 subcluster placement makes on the node goes to Proxmox VE as a volume: the
  preview says so instead of showing parameters that do not go out.
- An image to import that the import storage does not list is refused with its field.
- Native async IO with a caching mode that leaves out O_DIRECT is refused: QEMU would not start.
- A whole number of thousands of digits is refused as too large, not a server error.
- The OpenAPI bodies say the MTU gap of a VM and what a container needs.

MK Dec 2026
"""
import json
import os

import pytest

import pegaprox.api.vms as vms
from pegaprox.core import migration_tunnel, target_vmid
from pegaprox.core.manager import CreateRefused, create_storage_refused, vm_create_params
from test_a_clone_or_a_local_replica_without_a_vm_id_keeps_to_the_tenant_range import _Cluster, _R
from test_start_after_create import CID, CT, VM, _manager


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    target_vmid.reset_for_tests()
    migration_tunnel.reset_for_tests()
    monkeypatch.setattr(vms, '_wait_for_task', lambda *a, **k: (True, 'OK'))
    yield
    target_vmid.reset_for_tests()
    migration_tunnel.reset_for_tests()


# --- a replica that runs ------------------------------------------------------------------------

class _Running(_Cluster):
    def _api_get(self, url, **kw):
        if url.endswith('/nodes/n2/qemu/1002/status/current'):
            return _R(200, {'name': self.name, 'status': 'running'})
        return super()._api_get(url, **kw)

    def _api_post(self, url, data=None, **kw):
        self.posts = getattr(self, 'posts', []) + [url]
        return _R(200, 'UPID:post')


def test_a_running_replica_is_left_and_the_run_says_how_to_go_on():
    mgr = _Running('web', 'pegaprox-replica;xcrepl-job-j1')
    ok, why = vms._free_local_target_vmid(mgr, 1002, 100, 'qemu', 'n2', 'j1', 1002)
    assert not ok and 'is running' in why and 'Stop it' in why
    assert mgr.deletes == [] and getattr(mgr, 'posts', []) == []


# --- an ID of a tenant range ---------------------------------------------------------------------

class _Pve:
    """A cluster whose guests are `rows`, whose next-id option is `nid` (None: not readable) and
    whose nextid refuses the IDs in `taken` and, when it enforces its range, those outside it"""

    def __init__(self, rows=(), nid=None, taken=(), refuse_outside=True):
        self.host, self.api_port = 'pve.example', 8006
        self.rows, self.nid, self.taken, self.refuse_outside = list(rows), nid, set(taken), refuse_outside

    def get_vm_resources(self, max_age=0):
        return [{'vmid': v, 'type': 'qemu', 'node': 'n1'} for v in self.rows]

    def _api_get(self, url, **kw):
        path = url.split('/api2/json', 1)[1]
        if path == '/cluster/options':
            return _R(200, {'next-id': self.nid}) if self.nid is not None else _R(500)
        if path.startswith('/cluster/nextid?vmid='):
            vmid = int(path.rsplit('=', 1)[1])
            low, up = (int(self.nid['lower']), int(self.nid['upper'])) if self.nid else (6000, 10 ** 6)
            if vmid in self.taken:
                return _Answer(400, {'vmid': f'VM {vmid} already exists'})
            if self.refuse_outside and not low <= vmid < up:
                return _Answer(400, {'vmid': f'vmid {vmid} is outside the lower boundary {low}'})
            return _R(200, vmid)
        return _R(404)


class _Answer(_R):
    def __init__(self, status, errors):
        super().__init__(status)
        self.errors, self.reason = errors, ''

    def json(self):
        return {'data': None, 'errors': self.errors}


ENFORCED = {'enforce': '1', 'lower': '5003', 'upper': '1000000'}


def test_a_range_the_next_id_range_cuts_is_searched_where_it_leaves_it():
    vmid, refused = vms._free_vmid_in_range(_Pve(nid=ENFORCED), CID, 5000, 5009)
    assert (vmid, refused) == (5003, None)


def test_a_range_the_next_id_range_leaves_nothing_of_says_both():
    vmid, (body, status) = vms._free_vmid_in_range(_Pve(nid=dict(ENFORCED, lower='6000')), CID, 5000, 5009)
    assert vmid is None and status == 409 and '6000-999999' in body['error'] and body['range'] == [5000, 5009]


def test_an_id_refused_for_the_range_is_passed_over_where_the_options_cannot_be_read():
    # the options do not answer; Proxmox VE refuses 5000 to 5002 for its range, 5003 it takes
    pve = _Pve(nid=None)
    pve._api_get_orig = pve._api_get

    def get(url, **kw):
        if '/cluster/nextid?vmid=' in url:
            vmid = int(url.rsplit('=', 1)[1])
            if vmid < 5003:
                return _Answer(400, {'vmid': f'vmid {vmid} is outside the lower boundary 5003'})
            return _R(200, vmid)
        return pve._api_get_orig(url, **kw)
    pve._api_get = get
    assert vms._free_vmid_in_range(pve, CID, 5000, 5009) == (5003, None)
    # refused all the way: the answer says why
    vmid, (body, status) = vms._free_vmid_in_range(_Pve(nid=None), CID, 5000, 5004)
    assert vmid is None and status == 409 and 'boundary' in body['error']


def test_a_create_holds_the_id_it_picked_and_the_next_takes_the_one_after():
    pve = _Pve(rows=[5000], refuse_outside=False)
    first, _ = vms._free_vmid_in_range(pve, CID, 5000, 5009, hold=True)
    second, _ = vms._free_vmid_in_range(pve, CID, 5000, 5009, hold=True)
    assert (first, second) == (5001, 5002)
    assert target_vmid.held_by(target_vmid.holder(CID, 5001)) == 'another create'
    # nextid only offers one: it holds nothing
    assert vms._free_vmid_in_range(pve, CID, 5000, 5009) == (5003, None)
    assert target_vmid.holder(CID, 5003) is None


# --- the preview ---------------------------------------------------------------------------------

@pytest.fixture
def rig(api, seed):
    m = _manager()
    m.get_vm_resources = lambda max_age=0: []
    api.set_manager(CID, m)
    admin = api.as_user(seed.user('root', role='admin'))

    def post(kind, body):
        return admin.post(f"/api/clusters/{CID}/nodes/n1/{kind}/preview", json=body)
    return m, post


@pytest.mark.parametrize('said', ['VM 100 already exists', 'guest ID 100 was used before',
                                  'vmid 100 is outside the lower boundary 5000'])
def test_the_preview_says_an_id_proxmox_refuses(rig, said):
    m, post = rig
    plain = m._api_get

    def get(url, **kw):
        if '/cluster/nextid?vmid=100' in url:
            return _Answer(400, {'vmid': said})
        return plain(url, **kw)
    m._api_get = get
    r = post('qemu', dict(VM))
    assert r.status_code == 400, r.get_data(as_text=True)
    got = r.get_json()
    assert got['field'] == 'vmid' and said in got['error']


def test_without_an_answer_of_proxmox_the_preview_stands(rig):
    m, post = rig
    assert post('qemu', dict(VM)).status_code == 200


def test_the_preview_says_a_disk_the_subcluster_placement_makes(rig, monkeypatch):
    from pegaprox.core import ocfs2_subclusters
    m, post = rig
    monkeypatch.setattr(ocfs2_subclusters, 'candidates',
                        lambda cid, config: [('scsi0', 'san-ds1', '32', [], None, None)])
    r = post('qemu', dict(VM))
    assert r.status_code == 200, r.get_data(as_text=True)
    warnings = r.get_json()['warnings']
    assert any(w.startswith('scsi0 on san-ds1: made on the node first with subclusters') for w in warnings), warnings


# --- the values ----------------------------------------------------------------------------------

BASE = {'vmid': 100, 'name': 'a', 'cores': 1, 'sockets': 1, 'memory': 512, 'storage': 'local-lvm', 'disk_size': '8'}


@pytest.mark.parametrize('cache', ['writeback', 'writethrough', 'unsafe'])
def test_native_async_io_needs_a_direct_cache_mode(cache):
    with pytest.raises(CreateRefused) as e:
        vm_create_params(dict(BASE, disk_aio='native', disk_cache=cache), 100)
    assert e.value.field == 'disk_aio' and cache in str(e.value)
    with pytest.raises(CreateRefused) as e:
        vm_create_params(dict(BASE, additional_disks=[{'size': '4', 'aio': 'native', 'cache': cache}]), 100)
    assert e.value.field == 'additional_disks[0].aio'
    for fine in ('none', 'directsync', ''):
        assert 'aio=native' in vm_create_params(dict(BASE, disk_aio='native', disk_cache=fine), 100)['scsi0']
    assert 'aio=threads' in vm_create_params(dict(BASE, disk_aio='threads', disk_cache=cache), 100)['scsi0']


@pytest.mark.parametrize('field', ['startup_order', 'startup_up', 'disk_iops_rd'])
def test_a_number_of_thousands_of_digits_is_refused_not_a_server_error(rig, field):
    m, post = rig
    big = '9' * 5000
    r = post('qemu', dict(VM, **{field: big}))
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'INVALID_CREATE'


def test_a_value_the_builder_cannot_read_is_a_400(rig, monkeypatch):
    m, post = rig

    def broken(config, vmid):
        raise ValueError('Exceeds the limit (4300 digits) for integer string conversion')
    monkeypatch.setattr('pegaprox.core.manager.vm_create_params', broken)
    r = post('qemu', dict(VM))
    assert r.status_code == 400 and r.get_json()['code'] == 'INVALID_CREATE'


# --- an image to import --------------------------------------------------------------------------

class _Node:
    host, api_port = 'pve.example', 8006

    def __init__(self, listed):
        self.listed = listed

    def get_storage_list(self, node, formats=False, strict=False):
        return [{'storage': 'local', 'type': 'dir', 'content': 'images,import,iso', 'enabled': 1, 'active': 1},
                {'storage': 'local-lvm', 'type': 'lvmthin', 'content': 'images,rootdir', 'enabled': 1, 'active': 1}]

    def _api_get(self, url, **kw):
        if url.endswith('/nodes/n1/storage/local/content') and (kw.get('params') or {}).get('content') == 'import':
            return _R(200, [{'volid': v} for v in self.listed]) if self.listed is not None else _R(500)
        return _R(404)


IMPORT = {'scsi0': 'local-lvm:0,import-from=local:import/debian.qcow2'}


@pytest.mark.parametrize('listed, refused', [(['local:import/other.qcow2'], True),
                                             (['local:import/debian.qcow2'], False), (None, False)],
                         ids=['not-there', 'there', 'list-unread'])
def test_an_image_the_import_storage_does_not_list_is_refused(listed, refused):
    if refused:
        with pytest.raises(CreateRefused) as e:
            create_storage_refused(_Node(listed), 'n1', dict(IMPORT), 'qemu')
        assert 'has no image import/debian.qcow2' in str(e.value)
    else:
        create_storage_refused(_Node(listed), 'n1', dict(IMPORT), 'qemu')


# --- the published bodies ------------------------------------------------------------------------

def test_the_bodies_say_the_mtu_gap_and_what_a_container_needs():
    from pegaprox.api import create_openapi as c
    mtu = c.vm_body()['properties']['net_mtu']
    assert mtu['anyOf'] == [{'enum': [1]}, {'minimum': 576, 'maximum': 65520}]
    ct = c.ct_body()
    assert ct['required'] == ['template']
    assert ct['anyOf'] == c.CT_CREDENTIAL
    doc = json.load(open(os.path.join(os.path.dirname(__file__), '..', 'docs', 'openapi.json'), encoding='utf-8'))
    for kind in ('qemu', 'lxc'):
        for tail in ('', '/preview'):
            sch = doc['paths'][f'/api/clusters/{{cluster_id}}/nodes/{{node}}/{kind}{tail}']['post']['requestBody'][
                'content']['application/json']['schema']
            if kind == 'qemu':
                assert sch['properties']['net_mtu'] == mtu
            else:
                assert sch['required'] == ['template'] and sch['anyOf'] == ct['anyOf']


def _holds(schema, value):
    """The part of JSON Schema the credential rule of the container body uses: type,
    required, properties, anyOf, minLength, maxLength and pattern (searched, not anchored)."""
    import re
    kind = schema.get('type')
    if kind == 'string' and not isinstance(value, str):
        return False
    if kind == 'object' and not isinstance(value, dict):
        return False
    if isinstance(value, str):
        if len(value) < schema.get('minLength', 0) or len(value) > schema.get('maxLength', len(value)):
            return False
        if 'pattern' in schema and not re.search(schema['pattern'], value):
            return False
    if isinstance(value, dict):
        if any(k not in value for k in schema.get('required', ())):
            return False
        if any(k in value and not _holds(sub, value[k]) for k, sub in schema.get('properties', {}).items()):
            return False
    return all(any(_holds(alt, value) for alt in schema[key]) for key in ('anyOf',) if key in schema)


KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl root@lab'


@pytest.mark.parametrize('given', [
    {'ssh_public_keys': '   '}, {'ssh_public_keys': '', 'ssh_key': ' \n'}, {'password': ''},
    {'password': 'abc'}, {'password': 'abc', 'ssh_public_keys': KEY},
    {'password': 'abc\x00de'},
    {'password': '', 'ssh_public_keys': KEY}, {'ssh_public_keys': '', 'ssh_key': KEY}, {'password': 'secret'},
    {'password': 'secret', 'ssh_public_keys': '  '}, {'ssh_key': KEY},
], ids=['blank-key', 'two-blank-keys', 'empty-password', 'short-password',
        'short-password-and-key', 'nul-in-password', 'empty-password-and-key', 'old-name-holds-the-key',
        'password', 'password-and-blank-key', 'old-name'])
def test_the_published_credential_rule_takes_what_the_create_takes(given):
    """MK Dec 2026 - the container body said a blank key alone was enough and an empty password
    next to a key was not, the reverse of the check the create runs first."""
    from pegaprox.api import create_openapi as c
    from pegaprox.core.manager import ct_root_credentials
    body = dict(given, template='local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst')
    pw, keys, err = ct_root_credentials(body)
    server_takes = not err and bool(pw or keys)
    assert _holds(c.ct_body(), body) is server_takes, (body, err)
