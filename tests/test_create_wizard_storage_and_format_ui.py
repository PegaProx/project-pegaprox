"""The create wizard offers a disk only the storages that take it, and the formats each one takes.

The VM wizard listed every dir, LVM, ZFS and RBD storage whatever its content (a dir without
'images', an inactive NFS, an iSCSI LUN it cannot make a disk on), the container wizard every
storage of the node (PBS and iSCSI too), and the first row of that list as the default. The
format came from a table by storage type that offered QCOW2 on LVM-thin, which PVE refuses at
the end of the create, and sent no format on dir/NFS/CIFS, where PVE's wizard preselects qcow2.

Now the wizard asks the node list with ?content=images (VM disks, EFI, TPM) or ?content=rootdir
(rootfs, mount points), as PVE's own wizard does, leaves out a storage whose volumes are picked
rather than made (select_existing), and builds the format select from the storage's
formats.supported without subvol: qcow2 preselected where the storage has it, else raw, a
single format greyed out. A storage change goes back to that preselect, and the create sends
what the select shows.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import (NODE, STORAGES, TEMPLATE, browser, card, create_button, open_app,  # noqa: F401
                                open_wizard, options, select_of, sent, step)

VM_DISK_STORAGES = ['local-lvm', 'nfs-vm', 'tank']
CT_STORAGES = ['local-lvm', 'ct-dir', 'tank']


def _to_vm_disks(app, layout):
    page = open_wizard(app, layout)
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page, times=3)
    page.get_by_text('Disk 0 (scsi0)').first.wait_for(timeout=5000)
    return page


def _disk_storage(page, title=r'Disk 0 \('):
    return select_of(card(page, title), 'local-lvm')


def _disk_format(page, title=r'Disk 0 \('):
    # the one select of the card with a raw choice
    return select_of(card(page, title), 'raw')


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_a_vm_disk_is_offered_the_storages_that_take_vm_disks(open_app, layout):
    app = open_app(layout)
    page = _to_vm_disks(app, layout)
    storage = _disk_storage(page)
    assert options(storage) == VM_DISK_STORAGES
    assert storage.input_value() == 'local-lvm'
    asked = [u for u in app.server.urls if u.split('?')[0].endswith(f'{NODE}/storage')]
    assert any(u.endswith('/storage?content=images') for u in asked), asked
    page.locator('button', has_text='Add Disk').last.click()
    assert options(_disk_storage(page, r'Disk 1 \(')) == VM_DISK_STORAGES
    assert not app.errors, app.errors


def test_runtime_the_default_storage_is_one_of_the_list(open_app):
    # no local-lvm on this node: the first storage that takes a disk, not the first row of the node
    rows = [r for r in STORAGES if r['storage'] != 'local-lvm']
    app = open_app('modern', storages=rows)
    page = _to_vm_disks(app, 'modern')
    storage = select_of(card(page, r'Disk 0 \('), 'nfs-vm')
    assert options(storage) == ['nfs-vm', 'tank']
    assert storage.input_value() == 'nfs-vm'


def test_runtime_a_node_without_a_disk_storage_says_so(open_app):
    rows = [r for r in STORAGES if 'images' not in r['content'] or r['storage'] in ('proxmox', 'old-nfs')]
    app = open_app('modern', storages=rows)
    page = open_wizard(app, 'modern')
    note = page.locator('[data-create-no-storage]')
    assert note.inner_text().strip() == 'No active storage on pve1 holds VM disks.'
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page, times=3)
    page.get_by_text('Disk 0 (scsi0)').first.wait_for(timeout=5000)
    step(page)
    # the disk step keeps the wizard: there is no storage to put the disk on
    assert page.locator('[data-step-error="storage"]').count() == 1
    assert page.get_by_text('Disk 0 (scsi0)').count() > 0


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_a_container_volume_is_offered_the_storages_that_take_one(open_app, layout):
    app = open_app(layout)
    page = open_wizard(app, layout, 'Container')
    page.locator('input[placeholder="my-container"]').fill('ct-new')
    step(page)
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    page.locator('textarea[placeholder^="ssh-rsa"]').fill('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yTestKey ops@example')
    step(page, times=2)
    page.get_by_text('Root Filesystem').first.wait_for(timeout=5000)
    rootfs = select_of(card(page, r'\(rootfs\)'), 'local-lvm')
    assert options(rootfs) == CT_STORAGES
    assert rootfs.input_value() == 'local-lvm'
    page.locator('button', has_text='Add Mount Point').last.click()
    assert options(select_of(card(page, r'\(mp0\)'), 'local-lvm')) == CT_STORAGES
    asked = [u for u in app.server.urls if u.split('?')[0].endswith(f'{NODE}/storage')]
    assert asked and all(u.endswith('/storage?content=rootdir') for u in asked), asked
    assert not app.errors, app.errors


def test_runtime_the_format_is_what_the_storage_takes_with_qcow2_first(open_app):
    app = open_app('modern')
    page = _to_vm_disks(app, 'modern')
    fmt = _disk_format(page)
    # LVM-thin takes raw only: no QCOW2 to pick, the one format greyed out
    assert options(fmt) == ['raw'] and fmt.is_disabled()
    _disk_storage(page).select_option('nfs-vm')
    assert options(fmt) == ['raw', 'qcow2', 'vmdk']
    assert fmt.input_value() == 'qcow2' and not fmt.is_disabled()
    fmt.select_option('raw')
    # ZFS: subvol is the container format, raw is left
    _disk_storage(page).select_option('tank')
    assert options(fmt) == ['raw'] and fmt.is_disabled()
    # back on NFS the format starts again from the preselect
    _disk_storage(page).select_option('nfs-vm')
    assert fmt.input_value() == 'qcow2'

    page.locator('button', has_text='Add Disk').last.click()
    extra = card(page, r'Disk 1 \(')
    assert _disk_format(page, r'Disk 1 \(').input_value() == 'qcow2'     # on the main disk's storage
    _disk_storage(page, r'Disk 1 \(').select_option('local-lvm')
    assert options(_disk_format(page, r'Disk 1 \(')) == ['raw']
    assert extra.count() == 1

    step(page, times=2)
    bios = select_of(page, 'ovmf')
    bios.select_option('ovmf')
    efi_fmt = page.locator('select[data-disk-format="nfs-vm"]').first
    assert efi_fmt.input_value() == 'qcow2'
    tpm = page.locator('label', has_text='Enable TPM').locator('input')
    tpm.check()
    tpm_storage = page.locator('select').filter(has=page.locator('option[value="tank"]')).last
    tpm_storage.select_option('local-lvm')
    assert options(page.locator('select[data-disk-format="local-lvm"]').last) == ['raw']

    create = page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last
    create.click()
    page.wait_for_timeout(500)
    [body] = sent(app)
    assert body['storage'] == 'nfs-vm' and body['disk_format'] == 'qcow2', body
    assert [(d['storage'], d['format']) for d in body['additional_disks']] == [('local-lvm', 'raw')], body
    assert body['efi_format'] == 'qcow2' and body['tpm_storage'] == 'local-lvm' and body['tpm_format'] == 'raw', body
    assert '_isoFilter' not in body
    assert not app.errors, app.errors


def test_runtime_the_create_sends_the_preselect_without_a_visit_of_the_disk_step(open_app):
    # Modern opens any step from its tabs: what goes out is what the disk step would show
    app = open_app('modern', storages=[r for r in STORAGES if r['storage'] != 'local-lvm'])
    page = open_wizard(app, 'modern')
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    page.get_by_role('button', name='Advanced', exact=True).last.click()
    page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last.click()
    page.wait_for_timeout(500)
    [body] = sent(app)
    assert body['storage'] == 'nfs-vm' and body['disk_format'] == 'qcow2', body
