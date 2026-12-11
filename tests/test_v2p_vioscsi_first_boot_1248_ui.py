"""The ESXi wizard warns before a Windows 11 / Server 2025 boot disk lands on VirtIO SCSI (#1248).

Such a guest stops with INACCESSIBLE_BOOT_DEVICE (0x7B) when its boot disk is on VirtIO SCSI
from the first boot on Proxmox VE: Windows binds vioscsi only after a boot that saw the device.
The two-stage boot gives it that boot on SATA. When it does not run (unticked, Live Mirror, no
guest agent, no drivers) and the controller is VirtIO SCSI, the Hardware step says so right
under the controller and the bus. It never blocks: the choice is sent as picked. The default
controller stays auto, which boots on SATA first with the two-stage boot.

Runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py; they skip where Playwright is not installed.
MK Dec 2026
"""
import pytest

from test_ha_ui import browser  # noqa: F401 (a fixture)
from test_esxi_mapping_verify import PLAN_SOURCE, WIZ_PLAN, _pick_target
from test_v2p_windows_prep_ui import WIN_DRY, _review, _sent, _start_button, _wait_for, wizard_win  # noqa: F401

RUNBOOK = 'Move a Windows 11 / Server 2025 boot disk to VirtIO SCSI'
HW = {'firmware': 'efi', 'disk_bus': 'scsi', 'scsi_controller': 'ParaVirtual', 'scsi_controller_pve': 'pvscsi'}


def _plan(name):
    return dict(WIZ_PLAN, source=dict(PLAN_SOURCE, name='win01', guest_os=name, guest_OS=name, hardware=dict(HW)))


S2025 = _plan('Microsoft Windows Server 2025 (64-bit)')
W11 = _plan('Microsoft Windows 11 (64-bit)')
S2022 = _plan('Microsoft Windows Server 2022 (64-bit)')
LINUX = dict(WIZ_PLAN, source=dict(PLAN_SOURCE, hardware=dict(HW)))


def _hardware(page):
    page.locator('button', has_text='\N{WRENCH}').first.click()
    page.locator('select:has(option[value="megasas"])').first.wait_for(timeout=3000)


def _controller(page):
    return page.locator('select:has(option[value="megasas"])').first


def _bus(page):
    return page.locator('select:has(option[value="ide"])').first


def _warning(page):
    return page.locator('[data-v2p-vioscsi-first-boot]')


def _gone(page):
    page.wait_for_timeout(150)
    return _warning(page).count() == 0


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_the_warning_follows_the_controller_and_the_two_stage_boot(wizard_win, layout):
    app, page = wizard_win(plan=S2025, dry=WIN_DRY, layout=layout)
    _hardware(page)
    hw, two = _controller(page), page.locator('[data-v2p-two-stage]')
    # the default: auto, and the two-stage boot that boots on SATA first
    assert hw.input_value() == 'auto' and two.is_checked()
    assert _gone(page)
    hw.select_option('virtio-scsi-single')
    assert _gone(page), 'the two-stage boot moves the disk'
    two.uncheck()
    warn = _warning(page)
    warn.wait_for(timeout=2000)
    text = warn.inner_text()
    assert 'Windows 11 / Server 2025 will not boot this way' in text, text
    assert 'INACCESSIBLE_BOOT_DEVICE (0x7B)' in text and 'PVSCSI (pvscsi)' in text and RUNBOOK in text, text
    assert warn.is_visible()
    hw.select_option('pvscsi')
    assert _gone(page)
    hw.select_option('virtio-scsi-pci')
    warn.wait_for(timeout=2000)
    _bus(page).select_option('sata')
    assert _gone(page)
    _bus(page).select_option('auto')
    warn.wait_for(timeout=2000)
    two.check()
    assert _gone(page)
    # Live Mirror boots the guest itself: no two-stage boot
    page.locator('button', has_text='\N{DIRECT HIT}').first.click()
    page.locator('select', has=page.locator('option[value="sshfs_boot"]')).first.select_option('sshfs_boot')
    _hardware(page)
    warn.wait_for(timeout=2000)
    # a warning, no block: the review and the start take the choice as it is
    page.locator('button', has_text='\N{DIRECT HIT}').first.click()
    _pick_target(page)
    page.locator('input[placeholder="ESXi password"]').fill('pw')
    _review(page)
    page.get_by_text('The plan fits the target node.').first.wait_for(timeout=5000)
    page.locator('label', has_text='keep this in mind').locator('input').check()
    start = _start_button(page)
    assert start.is_enabled()
    start.click()
    _wait_for(page, lambda: _sent(app), 'started')
    sent = _sent(app)[-1]
    assert sent['scsihw'] == 'virtio-scsi-pci' and sent['transfer_mode'] == 'sshfs_boot'
    assert not app.errors, app.errors


@pytest.mark.parametrize('plan', [S2022, LINUX], ids=['server-2022', 'linux'])
def test_runtime_no_warning_for_guests_that_bind_it_on_their_own(wizard_win, plan):
    app, page = wizard_win(plan=plan, dry=WIN_DRY)
    two = page.locator('[data-v2p-two-stage]')
    if two.count():
        two.uncheck()
    _hardware(page)
    _controller(page).select_option('virtio-scsi-single')
    assert _gone(page)
    assert not app.errors, app.errors


def test_runtime_the_preparation_in_the_guest_makes_auto_virtio_scsi(wizard_win):
    app, page = wizard_win(plan=W11, dry=WIN_DRY)
    page.locator('[data-v2p-guest-prep-section] summary').click()
    page.locator('[data-v2p-guest-prep]').check()
    page.locator('[data-v2p-two-stage]').uncheck()
    _hardware(page)
    assert _controller(page).input_value() == 'auto'
    _warning(page).wait_for(timeout=2000)
    # Live Mirror boots a guest prepared in ESXi on SATA first
    page.locator('button', has_text='\N{DIRECT HIT}').first.click()
    page.locator('select', has=page.locator('option[value="sshfs_boot"]')).first.select_option('sshfs_boot')
    _hardware(page)
    assert _gone(page)
    assert not app.errors, app.errors
