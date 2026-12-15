"""A disk imported onto an OCFS2 datastore counts at the size of its image in the fill check.

A new disk filled from an image of an import storage goes to Proxmox VE as STORAGE:0 with
import-from=<image>. The fill check read the 0 and counted nothing, so a create or config change
could import a 40 GiB image onto a datastore with room for 10. The image is copied whatever the
datastore preallocates, so it counts at the size its storage gives for the volume, the figure
the tenant quota counts it with too. Where that size cannot be read, PegaProx imports nothing
onto an OCFS2 datastore with a fill limit and says why; onto any other storage nothing is read
and nothing changes.

Proxmox VE takes the volume of a drive string bare or as file= (volume=) in any of its parts,
and import-from in any part too. The fill check only looked at the first part, so a config
change sent as 'import-from=IMAGE,ocfsdata:0' or 'discard=on,ocfsdata:5' put a disk on the
datastore unchecked. It reads a drive the way the tenant quota does now (rbac.drive_property),
in every order.

MK Dec 2026
"""
import types

import pytest

from pegaprox.core import ocfs2_fill as FI
from pegaprox.utils import rbac
from test_ocfs2_fill_lock_refuses_every_way_a_disk_lands import DISK, GIB, VM, _locked, rig  # noqa: F401

IMG = 'local:import/appliance.qcow2'
IMG2 = 'local:import/data.raw'


def _images(rig, sizes):
    """The node's import storage gives these sizes (bytes) for its images; None: no answer"""
    real = rig.m._api_get
    rig.content = []

    def get(url, timeout=None, **kw):
        for volid, size in sizes.items():
            if url.endswith('/content/' + volid.replace(':', '%3A').replace('/', '%2F')):
                rig.content.append(volid)
                if size is None:
                    return types.SimpleNamespace(status_code=500, text='', json=lambda: {'data': None})
                return types.SimpleNamespace(status_code=200, text='', json=lambda s=size: {'data': {'size': s}})
        return real(url, timeout=timeout, **kw)
    rig.m._api_get = get


def _vm(vmid, storage='ocfsdata', fmt='qcow2', **more):
    body = dict(VM, vmid=vmid, storage=storage, disk_format=fmt, **more)
    if 'disk_import_from' in more:
        body.pop('disk_size')         # an imported disk takes the size of its image
    return body


def test_an_image_that_does_not_fit_below_the_limit_is_refused(rig):
    rig.used = 50 * GIB                   # 62 % with the windows of the nodes, limit 90 %
    _images(rig, {IMG: 40 * GIB})
    res = rig.m.create_vm('node1', _vm(300, disk_import_from=IMG))
    assert _locked(res) and 'after copying 40.0 GiB' in res['error'], res
    assert rig.posts == []


def test_an_image_that_fits_goes_and_an_empty_disk_still_counts_nothing(rig):
    rig.used = 50 * GIB
    _images(rig, {IMG: 10 * GIB})
    assert rig.m.create_vm('node1', _vm(301, disk_import_from=IMG))['success'] is True
    # an empty qcow2 disk of the same datastore takes no space at create: still allowed at any size
    assert rig.m.create_vm('node1', _vm(302, disk_size='500'))['success'] is True


def test_every_imported_disk_counts(rig):
    rig.used = 50 * GIB
    _images(rig, {IMG: 15 * GIB, IMG2: 15 * GIB})
    two = _vm(303, disk_import_from=IMG, additional_disks=[{'import_from': IMG2, 'format': 'qcow2'}])
    res = rig.m.create_vm('node1', two)
    assert _locked(res) and 'after copying 30.0 GiB' in res['error'], res
    assert rig.m.create_vm('node1', _vm(304, disk_import_from=IMG))['success'] is True


def test_an_image_whose_size_cannot_be_read_is_not_imported_onto_ocfs2(rig):
    rig.used = 10 * GIB
    _images(rig, {IMG: None})
    res = rig.m.create_vm('node1', _vm(305, disk_import_from=IMG))
    assert _locked(res), res
    assert IMG in res['error'] and 'size' in res['error'] and 'ocfsdata' in res['error'], res
    assert rig.posts == []


def test_onto_another_storage_no_size_is_read(rig):
    rig.used = 78 * GIB                   # ocfsdata at its limit: nothing of it matters here
    _images(rig, {IMG: None})
    assert rig.m.create_vm('node1', _vm(306, storage='local-lvm', fmt='raw', disk_import_from=IMG))['success']
    assert rig.content == []


def test_a_config_change_that_imports_counts_the_image(rig):
    rig.used = 50 * GIB
    rig.add(310, config={'scsi0': DISK.format(v=310)})
    _images(rig, {IMG: 40 * GIB, IMG2: 5 * GIB})
    res = rig.m.update_vm_config('node1', 310, 'qemu', {'scsi1': f'ocfsdata:0,import-from={IMG},format=qcow2'})
    assert _locked(res) and 'after copying 40.0 GiB' in res['error'], res
    assert rig.puts == []
    assert rig.m.update_vm_config('node1', 310, 'qemu',
                                  {'scsi1': f'ocfsdata:0,import-from={IMG2},format=qcow2'})['success'] is True


# --- the same drive in another order ------------------------------------------------------------

IMPORTS = [
    'ocfsdata:0,import-from={img},format=qcow2',
    'import-from={img},ocfsdata:0',
    'import-from={img},format=qcow2,ocfsdata:0',
    'format=qcow2,file=ocfsdata:0,import-from={img}',
    'import-from={img},format=qcow2,file=ocfsdata:0',
    'import-from={img},volume=ocfsdata:0',
]
NEW_DISKS = ['ocfsdata:5,discard=on', 'discard=on,ocfsdata:5', 'discard=on,file=ocfsdata:5,ssd=1',
             'volume=ocfsdata:5', 'ssd=1,volume=ocfsdata:5']


@pytest.mark.parametrize('drive', IMPORTS)
def test_a_config_change_that_imports_counts_the_image_in_any_order(rig, drive):
    rig.used = 50 * GIB
    rig.add(311, config={'scsi0': DISK.format(v=311)})
    _images(rig, {IMG: 40 * GIB, IMG2: 5 * GIB})
    res = rig.m.update_vm_config('node1', 311, 'qemu', {'scsi1': drive.format(img=IMG)})
    assert _locked(res) and 'after copying 40.0 GiB' in res['error'], res
    assert rig.puts == []
    assert rig.m.update_vm_config('node1', 311, 'qemu', {'scsi1': drive.format(img=IMG2)})['success'] is True


@pytest.mark.parametrize('drive', IMPORTS)
def test_an_image_of_unknown_size_is_not_imported_in_any_order(rig, drive):
    rig.used = 10 * GIB
    rig.add(312, config={'scsi0': DISK.format(v=312)})
    _images(rig, {IMG: None})
    res = rig.m.update_vm_config('node1', 312, 'qemu', {'scsi1': drive.format(img=IMG)})
    assert _locked(res) and IMG in res['error'], res
    assert rig.puts == []


@pytest.mark.parametrize('drive', NEW_DISKS)
def test_a_new_disk_on_a_locked_datastore_is_refused_in_any_order(rig, drive):
    # 78 GiB of 100 with the windows of the nodes: at the limit
    rig.add(313, config={'scsi0': DISK.format(v=313)})
    res = rig.m.update_vm_config('node1', 313, 'qemu', {'scsi1': drive})
    assert _locked(res), res
    assert rig.puts == []
    elsewhere = drive.replace('ocfsdata', 'local-lvm')
    assert rig.m.update_vm_config('node1', 313, 'qemu', {'scsi1': elsewhere})['success'] is True


def test_the_manager_checks_an_added_disk_by_the_string_it_sends(rig):
    """The route lets no comma into the fields of an added disk; the manager's own check reads
    the string it would send all the same, whatever reached it."""
    rig.used = 50 * GIB
    rig.add(314, config={'scsi0': DISK.format(v=314)})
    _images(rig, {IMG: 40 * GIB})
    res = rig.m.add_disk('node1', 314, 'qemu', {'disk_id': 'scsi1', 'size': '0',
                                                'storage': f'import-from={IMG},ocfsdata'})
    assert _locked(res) and 'after copying 40.0 GiB' in res['error'], res
    assert rig.puts == []


def test_a_create_reads_its_drives_the_same_way(rig):
    """What a create sends is built in one order; the check reads it like any other"""
    rig.used = 50 * GIB
    _images(rig, {IMG: 40 * GIB})
    body = _vm(315, disk_import_from=IMG, disk_cache='none', disk_discard=True, disk_ssd=True)
    res = rig.m.create_vm('node1', body)
    assert _locked(res) and 'after copying 40.0 GiB' in res['error'], res
    assert rig.posts == []


@pytest.mark.parametrize('key, drive, vol', [
    ('scsi1', 'import-from={img},ocfsdata:0', 'ocfsdata:0'),
    ('scsi1', 'format=qcow2,file=ocfsdata:0,import-from={img}', 'ocfsdata:0'),
    ('scsi1', 'discard=on,ocfsdata:5', 'ocfsdata:5'),
    ('scsi1', 'ssd=1,volume=ocfsdata:5', 'ocfsdata:5'),
    ('mp0', 'mp=/data,ocfsdata:5', 'ocfsdata:5'),
    ('mp0', 'mp=/data,volume=ocfsdata:5,backup=1', 'ocfsdata:5'),
    ('rootfs', 'size=8G,ocfsdata:8', 'ocfsdata:8'),
])
def test_the_fill_check_and_the_quota_read_a_drive_alike(key, drive, vol):
    drive = drive.format(img=IMG)
    got, opts = rbac.drive_property(key, drive)
    assert got == vol
    store, size = vol.split(':')
    assert FI.new_volumes({key: drive}) == {store: int(size) * GIB}
    assert FI.imports({key: drive}) == ([(store, IMG)] if 'import-from' in drive else [])
    want = float(rbac.QUOTA_UNKNOWN) if 'import-from' in drive else float(size)
    assert rbac.drive_new_gb(key, drive) == want


def test_a_guest_config_with_its_volume_not_first_is_read_too():
    cfg = {'scsi0': 'cache=none,ocfsdata:150/vm-150-disk-0.qcow2,size=32G',
           'scsi1': 'iothread=1,file=local-lvm:vm-150-disk-1,size=8G',
           'ide2': 'media=cdrom,local:iso/x.iso'}
    assert FI._volumes(cfg) == [('scsi0', 'ocfsdata', 32 * GIB), ('scsi1', 'local-lvm', 8 * GIB)]


def test_a_clone_counts_a_disk_whose_volume_is_not_first(rig):
    rig.used = 50 * GIB       # 62 % with the windows; 32 GiB more would be 94 %
    rig.add(316, config={'scsi0': 'iothread=1,ocfsdata:316/vm-316-disk-0.qcow2,size=32G'})
    res = rig.m.clone_vm('node1', 316, 'qemu', 317, target_storage='ocfsdata')
    assert _locked(res) and 'after copying 32.0 GiB' in res['error'], res
