"""A disk of a new VM filled from an image of an import storage, as PVE's wizard offers it.

PVE's disk step can import a disk instead of making an empty one: STORAGE:0 with
import-from=<image>. The create had no way to ask for it. It takes disk_import_from (first
disk) and import_from (additional disks) now, and keeps it to what the wizard is for:

- only an image of an 'import' storage, by its volume ID as pve-storage lists it
  (storage:import/name.qcow2, .raw or .vmdk): never a path of the host, nothing with a
  directory in it (no '..', no disk inside an OVA, which needs an extraction storage), never
  another guest's volume (that is a clone), never an ISO;
- from a storage of the node that is enabled, active and has 'import' content, read from
  the node's storage list;
- with no size of its own, the image brings it;
- for someone with storage.view, as the content route that lists the images asks;
- counted in the tenant quota at the size the storage lists for the image, and as more than
  any quota when that cannot be read (the config route does the same, with the same helper).
"""
import types

import pytest

import pegaprox.api.vms as vms
import pegaprox.utils.rbac as rbac
from test_start_after_create import VM, CID, _manager

IMG = 'imp:import/debian-13.qcow2'
STORES = [
    {'storage': 'local-lvm', 'type': 'lvmthin', 'content': 'rootdir,images', 'enabled': 1, 'active': 1,
     'formats': {'supported': ['raw'], 'default': 'raw'}},
    {'storage': 'nfs-img', 'type': 'nfs', 'content': 'images', 'enabled': 1, 'active': 1,
     'formats': {'supported': ['qcow2', 'raw', 'vmdk'], 'default': 'qcow2'}},
    {'storage': 'imp', 'type': 'dir', 'content': 'import,iso', 'enabled': 1, 'active': 1},
    {'storage': 'isos', 'type': 'dir', 'content': 'iso', 'enabled': 1, 'active': 1},
    {'storage': 'imp-off', 'type': 'nfs', 'content': 'import', 'enabled': 1, 'active': 0},
]
GIB = 1024 ** 3


def _ok(data):
    return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': data})


def _node(stores=STORES, sizes=None):
    """A manager whose node lists `stores` and whose import images have these sizes (bytes)"""
    m = _manager()
    sizes = {IMG: 20 * GIB} if sizes is None else sizes
    m.get_vm_resources = lambda max_age=0: []

    def get(url, **kw):
        if url.endswith('/nodes/n1/storage') and stores is not None:
            return _ok([dict(s) for s in stores])
        for volid, size in sizes.items():
            if url.endswith('/content/' + volid.replace(':', '%3A').replace('/', '%2F')):
                return _ok({'size': size, 'format': 'qcow2'})
        return types.SimpleNamespace(status_code=500, text='', json=lambda: {'data': None})
    m._api_get = get
    return m


def _create(m=None, **config):
    m = m or _node()
    return m.create_vm('n1', dict(dict(VM, storage='nfs-img'), **config)), m


def _sent(**config):
    res, m = _create(**config)
    assert res['success'] is True, res
    return m.posted[0][1]


def _field(m=None, **config):
    res, m = _create(m, **config)
    assert res['success'] is False and res['code'] == 'INVALID_CREATE', res
    assert m.posted == []
    return res['field']


def test_the_first_disk_is_imported():
    data = _sent(disk_import_from=IMG, disk_format='qcow2', disk_discard=True)
    assert data['scsi0'] == f'nfs-img:0,import-from={IMG},format=qcow2,discard=on'


def test_an_additional_disk_is_imported():
    data = _sent(disk_size='8', additional_disks=[{'storage': 'local-lvm', 'import_from': 'imp:import/a.raw',
                                                   'format': 'raw', 'discard': False, 'iothread': False}])
    assert data['scsi0'] == 'nfs-img:8'
    assert data['scsi1'] == 'local-lvm:0,import-from=imp:import/a.raw,format=raw'


@pytest.mark.parametrize('source', ['imp:import/a.vmdk', 'imp:import/web_01+x=1.qcow2', 'Imp-2:import/a.raw'])
def test_pve_import_names_are_taken(source):
    stores = STORES + [{'storage': 'Imp-2', 'type': 'dir', 'content': 'import', 'enabled': 1, 'active': 1}]
    res, m = _create(_node(stores), disk_import_from=source)
    assert res['success'] is True, res
    assert m.posted[0][1]['scsi0'] == f'nfs-img:0,import-from={source}'


@pytest.mark.parametrize('source', [
    '/var/lib/vz/import/a.qcow2',                    # a path of the host
    'imp:import/../images/100/vm-100-disk-0.qcow2',  # out of the import directory
    'imp:import/sub/a.qcow2',
    'local-lvm:vm-100-disk-0',                       # another guest's disk: that is a clone
    'nfs-img:100/vm-100-disk-0.qcow2',
    'imp:import/appliance.ova',                      # needs an extraction storage
    'imp:import/appliance.ova/disk-0.vmdk',
    'isos:iso/debian.iso',
    'imp:import/a.qcow2,format=raw',                 # options of its own
    'imp:import/a b.qcow2',
    'imp:import/a.QCOW2',
    'imp:import/.qcow2x',
    ['imp:import/a.qcow2'],
])
def test_anything_but_an_import_image_is_refused(source):
    assert _field(disk_import_from=source) == 'disk_import_from'
    assert _field(additional_disks=[{'import_from': source}]) == 'additional_disks[0].import_from'


@pytest.mark.parametrize('source, why', [
    ('isos:import/a.qcow2', 'no import content'),
    ('imp-off:import/a.qcow2', 'inactive'),
    ('elsewhere:import/a.qcow2', 'not on the node'),
])
def test_the_source_must_be_an_import_storage_of_the_node(source, why):
    assert _field(disk_import_from=source) == 'disk_import_from', why
    assert _field(additional_disks=[{'import_from': source}]) == 'additional_disks[0].import_from', why


def test_an_unread_storage_list_leaves_it_to_pve():
    res, m = _create(_node(stores=None), disk_import_from='elsewhere:import/a.qcow2')
    assert res['success'] is True, res
    assert m.posted[0][1]['scsi0'] == 'nfs-img:0,import-from=elsewhere:import/a.qcow2'


def test_the_target_storage_is_checked_as_for_a_new_disk():
    assert _field(storage='isos', disk_import_from=IMG) == 'storage'
    assert _field(storage='local-lvm', disk_import_from=IMG, disk_format='qcow2') == 'disk_format'


@pytest.mark.parametrize('size', ['8', 8, '0'])
def test_an_imported_disk_takes_no_size(size):
    res, m = _create(disk_size=size, disk_import_from=IMG)
    assert res['field'] == 'disk_size' and 'size of its image' in res['error'], res
    res, m = _create(additional_disks=[{'size': size, 'import_from': IMG}])
    assert res['field'] == 'additional_disks[0].size' and 'size of its image' in res['error'], res
    assert m.posted == []


def test_efi_and_tpm_take_no_import():
    data = _sent(storage='local-lvm', bios='ovmf', tpm_storage='local-lvm', efi_import_from=IMG,
                 tpm_import_from=IMG)
    assert 'import-from' not in data['efidisk0'] and 'import-from' not in data['tpmstate0']


# ---- the routes -----------------------------------------------------------------------------

@pytest.fixture
def route(api, seed):
    m = _node()
    api.set_manager(CID, m)
    return m


def _post(client, body, preview=False):
    return client.post(f"/api/clusters/{CID}/nodes/n1/qemu{'/preview' if preview else ''}",
                       json=dict(VM, storage='nfs-img', **body))


def test_an_import_needs_storage_view(api, seed, route):
    perms = ['vm.create', 'vm.view', 'cluster.view']
    # a viewer reads storages by role; this one has it taken away
    without = api.as_user(seed.user('op', role='viewer', permissions=perms, denied=['storage.view']))
    for preview in (True, False):
        for body in ({'disk_import_from': IMG}, {'disk_size': '8', 'additional_disks': [{'import_from': IMG}]}):
            r = _post(without, body, preview)
            assert r.status_code == 403, r.get_data(as_text=True)
            assert r.get_json()['code'] == 'MISSING_PERMISSION' and r.get_json()['required'] == 'storage.view'
    assert route.posted == []
    assert _post(without, {'disk_size': '8'}).status_code == 200
    holder = api.as_user(seed.user('reader', role='viewer', permissions=perms + ['storage.view']))
    assert _post(holder, {'disk_import_from': IMG}).status_code == 200


def _tenant(db, disk_gb):
    db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': [CID], 'quota_enforcement': 'block',
                            'quota_max_vms': 0, 'quota_max_cores': 0, 'quota_max_memory_gb': 0,
                            'quota_max_disk_gb': disk_gb})
    rbac.invalidate_tenants_cache()


@pytest.fixture
def tina(api, seed):
    seed.tenant('default', [])
    return api.as_user(seed.user('tina', role='admin', tenant_id='acme'))


def test_the_quota_counts_the_image_size(seed, route, tina):
    _tenant(seed.db, 30)
    ok = {'disk_size': '8', 'additional_disks': [{'import_from': IMG}]}          # 8 + 20, not 8 + 32
    assert _post(tina, ok, preview=True).status_code == 200
    big = {'disk_size': '16', 'additional_disks': [{'import_from': IMG}]}        # 16 + 20
    r = _post(tina, big)
    assert r.status_code == 403 and r.get_json()['quota']['violations'] == ['disk'], r.get_data(as_text=True)
    assert route.posted == []
    assert _post(tina, ok).status_code == 200


def test_an_image_of_unknown_size_is_more_than_a_disk_quota(api, seed, tina):
    m = _node(sizes={})
    api.set_manager(CID, m)
    _tenant(seed.db, 10 ** 6)
    r = _post(tina, {'disk_import_from': IMG})
    assert r.status_code == 403 and r.get_json()['quota']['violations'] == ['disk']
    assert m.posted == []


def test_without_a_quota_an_unknown_size_is_no_reason_to_refuse(api, seed, tina):
    m = _node(sizes={})
    api.set_manager(CID, m)
    _tenant(seed.db, 0)
    assert _post(tina, {'disk_import_from': IMG}).status_code == 200
    assert m.posted[0][1]['scsi0'] == f'nfs-img:0,import-from={IMG}'


def test_create_and_config_count_imports_with_the_same_helper(monkeypatch):
    seen = []
    monkeypatch.setattr(vms, '_imported_size_gb', lambda mgr, node, value: seen.append(value) or 7.0)
    value = f'nfs-img:0,import-from={IMG}'
    assert vms._new_volumes_gb(None, 'n1', {'scsi0': value, 'scsi1': 'nfs-img:3'}) == 10.0
    mgr = types.SimpleNamespace(get_vm_config=lambda node, vmid, kind: {'config': {'raw': {'cores': 1}}})
    growth = vms._config_growth(mgr, 'n1', 'qemu', 100, {'scsi2': value})
    assert seen == [value, value]
    assert growth == {'disk_gb': 7.0}
