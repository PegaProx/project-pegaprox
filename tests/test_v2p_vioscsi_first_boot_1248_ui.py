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
from test_v2p_windows_prep_ui import OWN_WIZARD, WIN_DRY, _review, _sent, _start_button, _wait_for, wizard_win  # noqa: F401

RUNBOOK = 'Move a Windows 11 / Server 2025 boot disk to VirtIO SCSI'
# the words of core/v2p_twostage.guest_refusal, as the route answers them
REFUSAL = ('Windows 11 / Server 2025 prepared in the guest boots from no SCSI controller auto can pick while '
           'the two-stage boot is off (turned off): VirtIO SCSI single stops with INACCESSIBLE_BOOT_DEVICE '
           '(0x7B) until vioscsi was bound to a device once, and the preparation uninstalls the ESXi guest '
           'tools, which bring the pvscsi driver. Leave the two-stage boot on (two_stage_boot), or pick the '
           'SCSI controller yourself (scsihw).')
HW = {'firmware': 'efi', 'disk_bus': 'scsi', 'scsi_controller': 'ParaVirtual', 'scsi_controller_pve': 'pvscsi'}


def _plan(name):
    return dict(WIZ_PLAN, source=dict(PLAN_SOURCE, name='win01', guest_os=name, guest_OS=name, hardware=dict(HW)))


S2025 = _plan('Microsoft Windows Server 2025 (64-bit)')
W11 = _plan('Microsoft Windows 11 (64-bit)')
S2022 = _plan('Microsoft Windows Server 2022 (64-bit)')
LINUX = dict(WIZ_PLAN, source=dict(PLAN_SOURCE, hardware=dict(HW)))


def test_the_refusal_the_fake_answers_is_the_servers():
    from pegaprox.core import v2p_twostage as ts
    vd = {'guest_id': 'windows11_64Guest', 'guest_OS': 'Microsoft Windows 11 (64-bit)', 'hardware': dict(HW)}
    assert ts.guest_refusal({'guest_prep': True, 'two_stage_boot': False, 'transfer_mode': 'auto'}, vd) == REFUSAL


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


# Corporate Redesigned has a wizard of its own: the warning under its controller is tested in
# test_esxi_wizard_corp_redesigned_ui.py
@pytest.mark.parametrize('layout', ['modern', pytest.param('corporate-redesigned', marks=pytest.mark.skip(reason=OWN_WIZARD))])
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
    # without the preparation in the guest pvscsi is the advice, the ESXi guest tools stay
    assert 'uninstalls the ESXi guest tools' not in text, text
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


def test_runtime_with_the_preparation_in_the_guest_it_says_leave_the_two_stage_boot_on(wizard_win):
    # the preparation makes auto VirtIO SCSI single and uninstalls the ESXi guest tools, which bring
    # the pvscsi driver: the advice is the two-stage boot, and the server refuses auto without it
    app, page = wizard_win(plan=W11, dry=WIN_DRY)
    page.locator('[data-v2p-guest-prep-section] summary').click()
    page.locator('[data-v2p-guest-prep]').check()
    page.locator('[data-v2p-two-stage]').uncheck()
    _hardware(page)
    hw = _controller(page)
    assert hw.input_value() == 'auto'
    warn = _warning(page)
    warn.wait_for(timeout=2000)
    text = warn.inner_text()
    assert 'PVSCSI is no way out either: the preparation uninstalls the ESXi guest tools' in text, text
    assert '"First boot on SATA, then VirtIO SCSI" on' in text and 'does not start without it' in text, text
    assert 'PVSCSI (pvscsi)' not in text and RUNBOOK in text, text
    # picked by hand it stays a warning, with the same advice
    hw.select_option('virtio-scsi-single')
    warn.wait_for(timeout=2000)
    assert 'uninstalls the ESXi guest tools' in warn.inner_text()
    # back on auto, the review shows the server's refusal and Start stays off
    hw.select_option('auto')
    app.server.extra[('POST', '/api/vmware/v1/vms/vm-1/migrate')] = (400, {'error': REFUSAL})
    page.locator('button', has_text='\N{DIRECT HIT}').first.click()
    _pick_target(page)
    page.locator('input[placeholder="ESXi password"]').fill('pw')
    page.locator('[data-v2p-guest-user]').fill('Administrator')
    page.locator('[data-v2p-guest-password]').fill('Gu3st-pw')
    page.locator('label', has_text='keep this in mind').locator('input').check()
    _review(page)
    page.get_by_text(REFUSAL[:60]).first.wait_for(timeout=5000)
    assert _start_button(page).is_disabled()
    assert _sent(app) == []
    # Live Mirror boots a guest prepared in ESXi on SATA first
    page.locator('button', has_text='\N{DIRECT HIT}').first.click()
    page.locator('select', has=page.locator('option[value="sshfs_boot"]')).first.select_option('sshfs_boot')
    _hardware(page)
    assert _gone(page)
    assert not app.errors, app.errors
