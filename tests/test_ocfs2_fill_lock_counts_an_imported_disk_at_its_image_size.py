"""A disk imported onto an OCFS2 datastore counts at the size of its image in the fill check.

A new disk filled from an image of an import storage goes to Proxmox VE as STORAGE:0 with
import-from=<image>. The fill check read the 0 and counted nothing, so a create or config change
could import a 40 GiB image onto a datastore with room for 10. The image is copied whatever the
datastore preallocates, so it counts at the size its storage gives for the volume, the figure
the tenant quota counts it with too. Where that size cannot be read, PegaProx imports nothing
onto an OCFS2 datastore with a fill limit and says why; onto any other storage nothing is read
and nothing changes.

MK Dec 2026
"""
import types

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
