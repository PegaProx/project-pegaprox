"""The VM create wizard sets up its disks and its memory the way the server and PVE read them.

- One SCSI controller for the VM, offered while any disk is on SCSI. Each extra disk had a
  controller select of its own that went nowhere (the server reads one scsihw per VM), and the
  VM-wide one sat on disk 0 only while that one was SCSI.
- IO thread is offered on VirtIO Block too, ticked as PVE's dialog ticks it, and on SCSI only
  behind VirtIO SCSI single, where qemu-server uses it.
- An extra disk is named by the slot the server gives it: per bus from 1 in list order, so a
  VirtIO disk after a SCSI one is virtio1, not virtio2.
- Minimum memory and shares are greyed out with the ballooning device off, the shares also
  without a minimum below the memory, as in PVE's MemoryEdit. A minimum above the memory and a
  disk size the server would refuse stop at their own step. The memory goes out in whole MiB.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import (browser, card, open_app, open_wizard, options, select_of, sent,  # noqa: F401
                                step)


IO = 'IO Thread'


def _to(app, layout, steps):
    page = open_wizard(app, layout)
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page, times=steps)
    return page


def _create(page):
    page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last.click()
    page.wait_for_timeout(500)


def _bus(scope):
    return select_of(scope, 'virtio')


def _controllers(page):
    # the controller select is the one with PVE's PVSCSI choice
    return page.locator('select').filter(has=page.locator('option[value="pvscsi"]'))


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_one_scsi_controller_for_the_vm(open_app, layout):
    app = open_app(layout)
    page = _to(app, layout, 3)
    main = card(page, r'Disk 0 \(')
    assert _controllers(page).count() == 1
    assert main.locator('option[value="virtio-scsi-single"]').count() == 0     # not on the disk card
    _bus(main).select_option('virtio')
    page.get_by_text('Disk 0 (virtio0)').first.wait_for(timeout=3000)
    assert _controllers(page).count() == 0                                     # no SCSI disk, no controller

    page.locator('button', has_text='Add Disk').last.click()
    extra = card(page, r'Disk 1 \(')
    assert extra.locator('option[value="virtio-scsi-single"]').count() == 0
    assert extra.locator('option[value="megasas"]').count() == 0
    # a SCSI disk next to a VirtIO first disk brings the VM's controller back
    assert _controllers(page).count() == 1
    _controllers(page).first.select_option('megasas')
    step(page, times=2)
    _create(page)
    [body] = sent(app)
    assert body['scsihw'] == 'megasas', body
    assert [d['type'] for d in body['additional_disks']] == ['scsi']
    assert all('scsihw' not in d for d in body['additional_disks']), body
    assert not app.errors, app.errors


def test_runtime_io_thread_on_virtio_block_and_on_scsi_behind_single(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 3)
    main = card(page, r'Disk 0 \(')
    io = main.locator('label', has_text=IO).locator('input')
    assert io.is_checked() and not io.is_disabled()
    # behind another SCSI controller qemu-server ignores it
    _controllers(page).first.select_option('virtio-scsi-pci')
    assert io.is_disabled() and not io.is_checked()
    _bus(main).select_option('virtio')
    page.get_by_text('Disk 0 (virtio0)').first.wait_for(timeout=3000)
    io = main.locator('label', has_text=IO).locator('input')
    assert io.count() == 1 and io.is_checked() and not io.is_disabled()

    page.locator('button', has_text='Add Disk').last.click()
    extra = card(page, r'Disk 1 \(')
    _bus(extra).select_option('virtio')
    extra_io = extra.locator('label', has_text=IO).locator('input')
    assert extra_io.count() == 1 and extra_io.is_checked() and not extra_io.is_disabled()
    _bus(extra).select_option('sata')
    assert extra.locator('label', has_text=IO).count() == 0

    step(page, times=2)
    _create(page)
    [body] = sent(app)
    assert body['disk_type'] == 'virtio' and body['disk_iothread'] is True, body
    assert not app.errors, app.errors


def test_runtime_extra_disks_are_named_by_the_slot_the_server_gives_them(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 3)
    add = page.locator('button', has_text='Add Disk').last
    add.click()
    page.get_by_text('Disk 1 (scsi1)').first.wait_for(timeout=3000)
    add.click()
    _bus(card(page, r'Disk 2 \(')).select_option('virtio')
    page.get_by_text('Disk 2 (virtio1)').first.wait_for(timeout=3000)
    add.click()
    _bus(card(page, r'Disk 3 \(')).select_option('sata')
    page.get_by_text('Disk 3 (sata1)').first.wait_for(timeout=3000)
    add.click()
    page.get_by_text('Disk 4 (scsi2)').first.wait_for(timeout=3000)
    titles = page.locator('h4').evaluate_all('hs => hs.map(h => h.textContent.trim())')
    assert [x for x in titles if x.startswith('Disk ')] == ['Disk 1 (scsi1)', 'Disk 2 (virtio1)', 'Disk 3 (sata1)',
                                                           'Disk 4 (scsi2)'], titles


def _memory_fold(page):
    page.locator('summary', has_text='Advanced Memory').click()
    return (page.locator('input[placeholder^="Same as Memory"]'),
            page.locator('label', has_text='Ballooning Device').locator('input'),
            page.locator('input[type="number"][max="50000"]'))


def test_runtime_ballooning_off_greys_the_minimum_and_the_shares(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 2)
    minimum, balloon, shares = _memory_fold(page)
    assert balloon.is_checked() and not minimum.is_disabled()
    assert shares.is_disabled()              # no minimum below the memory: the shares count for nothing
    minimum.fill('1024')
    assert not shares.is_disabled()
    minimum.fill('2048')                     # equal to the memory (2 GB): no ballooning target
    assert shares.is_disabled()
    minimum.fill('1024')
    balloon.uncheck()
    assert minimum.is_disabled() and shares.is_disabled()
    step(page, times=3)
    _create(page)
    [body] = sent(app)
    assert body['ballooning'] is False, body
    assert not app.errors, app.errors


def test_runtime_a_minimum_above_the_memory_stops_at_the_hardware_step(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 2)
    minimum, _balloon, _shares = _memory_fold(page)
    minimum.fill('4096')
    step(page)
    err = page.locator('[data-step-error="min_memory"]')
    assert err.inner_text().strip() == 'The minimum memory cannot be more than the memory'
    assert page.get_by_text('Disk 0 (scsi0)').count() == 0
    minimum.fill('1024')
    step(page)
    page.get_by_text('Disk 0 (scsi0)').first.wait_for(timeout=3000)


def test_runtime_a_disk_size_the_server_refuses_stops_at_the_disk_step(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 3)
    size = card(page, r'Disk 0 \(').locator('input[type="number"]').first
    size.fill('')
    page.locator('button', has_text='Add Disk').last.click()
    card(page, r'Disk 1 \(').locator('input[type="number"]').first.fill('0')
    step(page)
    assert page.locator('[data-step-error="disk_size"]').inner_text().strip() == 'Enter a size in GiB, 0.001 or more'
    assert page.locator('[data-step-error="disk0_size"]').count() == 1
    assert page.get_by_text('Disk 0 (scsi0)').count() > 0
    size.fill('40.5')
    card(page, r'Disk 1 \(').locator('input[type="number"]').first.fill('8')
    step(page)
    assert page.locator('[data-step-error]').count() == 0
    step(page)
    _create(page)
    [body] = sent(app)
    assert body['disk_size'] == '40.5' and body['additional_disks'][0]['size'] == '8', body


def test_runtime_the_memory_goes_out_in_whole_mib(open_app):
    app = open_app('modern')
    page = _to(app, 'modern', 2)
    page.locator('select').filter(has=page.locator('option[value="GB"]')).first.select_option('MB')
    page.locator('input[type="number"][step="128"]').first.fill('1000.5')
    step(page, times=3)
    _create(page)
    [body] = sent(app)
    assert body['memory'] == 1001, body
