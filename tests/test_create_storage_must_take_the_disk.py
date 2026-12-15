"""A new disk goes only where its storage takes it, checked by the server as well.

The create dialogs listed every storage of the node for a VM disk or a container volume,
PBS and ISO-only ones included, and offered qcow2 on LVM-thin. PVE refused all of that at
the very end ("does not support vm images", "unsupported format 'qcow2'").

- GET /nodes/<node>/storage carries each storage's formats ({supported, default}, from
  PVE's format=1, an older PVE's 'format' pair read into it), and ?content=images|rootdir
  lists only the storages a new volume of that content can go to: enabled, active and
  holding it, 'vm-vol'/'ct-vol' read as pve-storage's content_allows reads them.
- A create whose new volume the node's storage list says cannot go there is refused with
  the reason before anything is sent. A storage the list does not show, or a list that
  cannot be read, is left to PVE.
"""
import types

import pytest

from pegaprox.core.manager import PegaProxManager
from test_start_after_create import VM, CT, CID, _manager

STORES = [
    {'storage': 'local', 'type': 'dir', 'content': 'iso,vztmpl,backup', 'enabled': 1, 'active': 1,
     'formats': {'supported': ['qcow2', 'raw', 'subvol', 'vmdk'], 'default': 'raw'}},
    {'storage': 'local-lvm', 'type': 'lvmthin', 'content': 'rootdir,images', 'enabled': 1, 'active': 1,
     'formats': {'supported': ['raw'], 'default': 'raw'}},
    {'storage': 'nfs-img', 'type': 'nfs', 'content': 'images', 'enabled': 1, 'active': 1,
     'formats': {'supported': ['qcow2', 'raw', 'vmdk'], 'default': 'raw'}},
    {'storage': 'ct-only', 'type': 'zfspool', 'content': 'rootdir', 'enabled': 1, 'active': 1,
     'formats': {'supported': ['raw', 'subvol'], 'default': 'raw'}},
    {'storage': 'off', 'type': 'dir', 'content': 'images,rootdir', 'enabled': 0, 'active': 0},
    {'storage': 'gone', 'type': 'nfs', 'content': 'images,rootdir', 'enabled': 1, 'active': 0},
    {'storage': 'pbs-wui', 'type': 'pbs', 'content': 'backup', 'enabled': 1, 'active': 1},
    {'storage': 'newer', 'type': 'dir', 'content': 'vm-vol,ct-vol', 'enabled': 1, 'active': 1,
     'formats': {'supported': ['qcow2', 'raw'], 'default': 'qcow2'}},
    # an older PVE: no 'formats', the [supported, default] pair
    {'storage': 'old-dir', 'type': 'dir', 'content': 'images', 'enabled': 1, 'active': 1,
     'format': [{'raw': 1, 'qcow2': 1, 'vmdk': 1}, 'raw']},
]


def _ok(data):
    return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': data})


def _node(stores=STORES):
    m = _manager()
    m.asked = []

    def get(url, **kw):
        m.asked.append((url, kw.get('params')))
        if url.endswith('/nodes/n1/storage') and stores is not None:
            return _ok([dict(s) for s in stores])
        return types.SimpleNamespace(status_code=500, text='', json=lambda: {'data': None})
    m._api_get = get
    return m


def _vm(m=None, **config):
    m = m or _node()
    return m.create_vm('n1', dict(dict(VM, storage='local-lvm', disk_size='8'), **config)), m


def _ct(m=None, **config):
    m = m or _node()
    return m.create_container('n1', dict(dict(CT, storage='local-lvm'), **config)), m


def _refused(res_m, *words):
    res, m = res_m
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    for w in words:
        assert w in res['error'], res['error']


def _sent(res_m):
    res, m = res_m
    assert res['success'] is True, res
    return m.posted[0][1]


# ---- VM disks -----------------------------------------------------------------------------------

@pytest.mark.parametrize('store', ['local', 'ct-only', 'pbs-wui'])
def test_a_vm_disk_on_a_storage_without_images_is_refused(store):
    _refused(_vm(storage=store), f"'{store}'", 'holds no VM disks')


def test_qcow2_on_lvm_thin_is_refused_and_raw_is_not():
    _refused(_vm(disk_format='qcow2'), "'local-lvm'", 'takes raw and no qcow2')
    assert _sent(_vm(disk_format='raw'))['scsi0'] == 'local-lvm:8,format=raw'
    assert _sent(_vm())['scsi0'] == 'local-lvm:8'


@pytest.mark.parametrize('config', [{'bios': 'ovmf', 'efi_storage': 'local-lvm', 'efi_format': 'qcow2'},
                                    {'tpm_storage': 'local-lvm', 'tpm_format': 'qcow2'},
                                    {'additional_disks': [{'storage': 'local-lvm', 'size': '4', 'format': 'vmdk'}]}],
                         ids=['efi', 'tpm', 'additional'])
def test_every_new_volume_is_checked(config):
    _refused(_vm(storage='nfs-img', disk_format='qcow2', **config), "'local-lvm'", 'takes raw')


@pytest.mark.parametrize('store', ['off', 'gone'])
def test_a_disabled_or_inactive_storage_is_refused(store):
    _refused(_vm(storage=store), f"'{store}'", 'disabled or not active')


def test_the_formats_of_an_older_pve_are_read():
    assert _sent(_vm(storage='old-dir', disk_format='qcow2'))['scsi0'] == 'old-dir:8,format=qcow2'


def test_vm_vol_content_takes_vm_disks():
    assert _sent(_vm(storage='newer', disk_format='qcow2'))['scsi0'] == 'newer:8,format=qcow2'


def test_the_iso_drive_is_not_a_disk_of_the_storage():
    data = _sent(_vm(iso='local:iso/debian-13.iso'))
    assert data['ide2'] == 'local:iso/debian-13.iso,media=cdrom'


@pytest.mark.parametrize('stores', [None, []], ids=['unread', 'empty'])
def test_a_list_that_tells_nothing_leaves_it_to_pve(stores):
    _sent(_vm(_node(stores), storage='local', disk_format='qcow2'))


def test_a_storage_the_list_does_not_show_is_left_to_pve():
    assert _sent(_vm(storage='elsewhere'))['scsi0'] == 'elsewhere:8'


def test_the_list_is_read_once_with_formats():
    res, m = _vm(additional_disks=[{'size': '4'}, {'size': '4'}], bios='ovmf', tpm_storage='local-lvm')
    assert res['success'] is True
    assert [a for a in m.asked if a[0].endswith('/storage')] == [(
        'https://pve:8006/api2/json/nodes/n1/storage', {'format': 1})]


# ---- container volumes --------------------------------------------------------------------------

@pytest.mark.parametrize('store', ['nfs-img', 'local', 'pbs-wui'])
def test_a_rootfs_on_a_storage_without_rootdir_is_refused(store):
    _refused(_ct(storage=store), f"'{store}'", 'holds no container volumes')


def test_a_mount_point_is_checked_as_well():
    _refused(_ct(additional_disks=[{'storage': 'nfs-img', 'size': '4', 'path': '/srv'}]), "'nfs-img'", '(mp0)')


@pytest.mark.parametrize('store', ['ct-only', 'local-lvm', 'newer'])
def test_storages_with_container_content_take_it(store):
    assert _sent(_ct(storage=store))['rootfs'] == f'{store}:4'


# ---- the storage list route ---------------------------------------------------------------------

@pytest.fixture
def route(api, seed):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = 'pve', 8006
    m.get_storage_list = types.MethodType(PegaProxManager.get_storage_list, m)
    m._api_get = lambda url, **kw: _ok([dict(s) for s in STORES])
    api.set_manager(CID, m)
    client = api.as_user(seed.user('root', role='admin'))
    return lambda q='': client.get(f'/api/clusters/{CID}/nodes/n1/storage{q}')


def test_images_lists_where_a_vm_disk_can_go(route):
    rows = route('?content=images').get_json()
    assert [r['storage'] for r in rows] == ['local-lvm', 'nfs-img', 'newer', 'old-dir']
    assert {r['storage']: r['formats']['supported'] for r in rows} == {
        'local-lvm': ['raw'], 'nfs-img': ['qcow2', 'raw', 'vmdk'], 'newer': ['qcow2', 'raw'],
        'old-dir': ['qcow2', 'raw', 'vmdk']}
    assert next(r for r in rows if r['storage'] == 'old-dir')['formats']['default'] == 'raw'


def test_rootdir_lists_where_a_container_volume_can_go(route):
    assert [r['storage'] for r in route('?content=rootdir').get_json()] == ['local-lvm', 'ct-only', 'newer']


def test_iso_and_template_storages(route):
    assert [r['storage'] for r in route('?content=iso').get_json()] == ['local']
    assert [r['storage'] for r in route('?content=vztmpl').get_json()] == ['local']


def test_without_content_every_storage_comes_with_its_formats(route):
    rows = route().get_json()
    assert [r['storage'] for r in rows] == [s['storage'] for s in STORES]
    assert rows[-1]['formats'] == {'supported': ['qcow2', 'raw', 'vmdk'], 'default': 'raw'}


def test_a_content_pve_does_not_have_is_a_400(route):
    assert route('?content=images,rootdir').status_code == 400
    assert route('?content=disk').status_code == 400


@pytest.mark.parametrize('answer', [types.SimpleNamespace(status_code=500, text='', json=lambda: {'data': None}),
                                    _ok({'not': 'a list'})], ids=['pve-500', 'no-list'])
def test_a_list_proxmox_did_not_give_is_no_empty_list(api, seed, answer):
    """MK Dec 2026 - the route answered [] for a list it could not read, and the create wizard
    said no storage takes the disk, with no Retry. Now 502; a list read empty stays []."""
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = 'pve', 8006
    m.get_storage_list = types.MethodType(PegaProxManager.get_storage_list, m)
    m._api_get = lambda url, **kw: answer
    api.set_manager(CID, m)
    client = api.as_user(seed.user('root', role='admin'))
    for q in ('', '?content=images'):
        r = client.get(f'/api/clusters/{CID}/nodes/n1/storage{q}')
        assert r.status_code == 502 and 'could not be read' in r.get_json()['error'], (q, r.get_json())
    m._api_get = lambda url, **kw: _ok([])
    r = client.get(f'/api/clusters/{CID}/nodes/n1/storage?content=images')
    assert (r.status_code, r.get_json()) == (200, [])


def test_an_xcpng_cluster_lists_as_before(api, seed):
    m = api.make_fake_manager(CID, cluster_type='xcpng', get_storage_list=[{'uuid': 'sr-1'}])
    m.is_connected = True
    api.set_manager(CID, m)
    r = api.as_user(seed.user('root', role='admin')).get(f'/api/clusters/{CID}/nodes/h1/storage?content=images')
    assert r.get_json() == [{'uuid': 'sr-1'}]
    m.get_storage_list.assert_called_once_with('h1')
