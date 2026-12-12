"""The Windows quick templates of the VM create wizard make a VM Windows setup can install on.

The Windows 11 preset set the TPM version but no TPM storage, and the wizard only adds a TPM
with a storage, so the VM had none and Windows 11 setup refused it (the wizard warned about its
own preset). Both Windows presets put the disk on SCSI and the NIC on VirtIO without the VirtIO
driver CD, so setup found no disk. Now a Windows preset takes the node's VirtIO driver ISO, and
without one it falls back to SATA and an Intel E1000, which Windows drives itself; Windows 11
gets its TPM on the disk storage. Picking a Windows guest OS by hand preselects the driver ISO
too, and another OS drops it, so a Linux VM does not get a second CD drive. The driver select
lists a driver ISO once: its All ISOs group listed every ISO again, the driver ISOs above it
included, and holds the others now.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import (OTHER_ISO, VIRTIO_ISO, browser, open_app, open_wizard, options, select_of,  # noqa: F401
                                sent, step)


def _create(page):
    page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last.click()
    page.wait_for_timeout(500)


def _drivers(page):
    # the second select with the ISO in it, after the install ISO
    return page.locator('select').filter(has=page.locator(f'option[value="{VIRTIO_ISO}"]')).last


def _preset(page, label):
    page.locator('input[placeholder="my-virtual-machine"]').fill('win-new')
    page.locator('button', has_text=label).first.click()


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_the_windows_11_preset_brings_its_tpm_and_the_driver_cd(open_app, layout):
    app = open_app(layout)
    page = open_wizard(app, layout)
    _preset(page, 'Windows 11')
    step(page)
    drivers = _drivers(page)
    assert drivers.input_value() == VIRTIO_ISO
    step(page, times=4)
    tpm = page.locator('label', has_text='Enable TPM').locator('input')
    assert tpm.is_checked()
    assert page.get_by_text('Windows 11 requires TPM 2.0').count() == 0
    _create(page)
    [body] = sent(app)
    assert body['tpm_storage'] == 'local-lvm' and body['tpm_version'] == 'v2.0', body
    assert body['virtio_iso'] == VIRTIO_ISO, body
    assert (body['disk_type'], body['net_model'], body['bios']) == ('scsi', 'virtio', 'ovmf'), body
    assert not app.errors, app.errors


def test_runtime_the_windows_11_preset_turns_its_tpm_on(open_app):
    app = open_app('modern')
    page = open_wizard(app, 'modern')
    _preset(page, 'Windows 11')
    page.get_by_role('button', name='Advanced', exact=True).last.click()
    assert page.locator('label', has_text='Enable TPM').locator('input').is_checked()
    assert page.get_by_text('Windows 11 requires TPM 2.0').count() == 0
    _create(page)
    [body] = sent(app)
    assert body['tpm_storage'] == 'local-lvm', body


def test_runtime_without_a_driver_iso_a_windows_preset_uses_what_windows_drives(open_app):
    app = open_app('modern', isos=[OTHER_ISO])
    page = open_wizard(app, 'modern')
    _preset(page, 'Windows Server 2022')
    page.get_by_role('button', name='Advanced', exact=True).last.click()
    _create(page)
    [body] = sent(app)
    assert (body['disk_type'], body['net_model']) == ('sata', 'e1000'), body
    assert body['virtio_iso'] == '' and body['ostype'] == 'win11', body
    assert body['tpm_storage'] == '', body        # Server 2022 needs none
    assert not app.errors, app.errors


def test_runtime_a_windows_guest_os_picks_the_driver_cd_and_another_os_drops_it(open_app):
    app = open_app('modern')
    page = open_wizard(app, 'modern')
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page)
    guest = select_of(page, 'win10')
    guest.select_option('win10')
    drivers = _drivers(page)
    assert drivers.input_value() == VIRTIO_ISO
    guest.select_option('l26')
    page.get_by_role('button', name='Advanced', exact=True).last.click()
    _create(page)
    [body] = sent(app)
    assert body['ostype'] == 'l26' and body['virtio_iso'] == '', body


@pytest.mark.parametrize('isos,others', [([VIRTIO_ISO, OTHER_ISO], [OTHER_ISO]), ([VIRTIO_ISO], [])])
def test_runtime_the_driver_select_lists_a_driver_iso_once(open_app, isos, others):
    app = open_app('modern', isos=isos)
    page = open_wizard(app, 'modern')
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page)
    select_of(page, 'win10').select_option('win10')
    drivers = _drivers(page)
    assert options(drivers) == ['', VIRTIO_ISO] + others
    group = drivers.locator('optgroup')
    assert group.count() == (1 if others else 0)
    if others:
        assert group.get_attribute('label') == 'All ISOs'
        assert group.locator('option').evaluate_all('os => os.map(o => o.value)') == others
    assert not app.errors, app.errors
