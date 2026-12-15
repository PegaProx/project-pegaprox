"""The VM steps of the Corporate Redesigned create wizard (web/src/cr_create.js): what each one starts
with, what it refuses before the server does, the Proxmox VE defaults a guest OS brings, the disks
with their slots, an imported disk, and the body each choice sends.

The body is the one the preview route gets; the fake server answers it with the parameters the
create route builds (vm_create_params), so the tests read what Proxmox VE would be sent. The
runtime tests drive the built bundle in headless Chromium against tests/_cr_create_rig.py and skip
where Playwright is not installed. MK Dec 2026
"""
import pytest

from _cr_create_rig import (DIALOG, IMAGE, NODE, OTHER_ISO, VIRTIO_ISO, browser, cr_app, error_of, field, kv,  # noqa: F401
                            next_step, open_cr, previews, step_id, to_step, wait_preview)


def _confirm(page):
    to_step(page, 'confirm')
    wait_preview(page)
    return kv(page)


def _pick_iso(page):
    to_step(page, 'os')
    field(page, 'iso').select_option(OTHER_ISO)


def test_runtime_a_vm_clicked_through_is_what_pves_wizard_makes(cr_app):
    app = cr_app()
    page = open_cr(app)
    assert field(page, 'vmid').input_value() == '105' and field(page, 'name').input_value() == ''
    _pick_iso(page)
    rows = _confirm(page)
    [body] = previews(app)
    assert body == {
        'vmid': 105, 'protection': False, 'onboot': False, 'ostype': 'l26', 'cd_mode': 'iso', 'iso': OTHER_ISO,
        'bios': 'seabios', 'scsihw': 'virtio-scsi-single', 'agent': True,
        'disk_type': 'scsi', 'storage': 'local-lvm', 'disk_size': '32', 'disk_format': 'raw', 'disk_discard': True,
        'disk_iothread': True, 'disk_ssd': False, 'sockets': 1, 'cores': 2, 'cpu': 'x86-64-v2-AES', 'numa': False,
        'memory': 2048, 'ballooning': True, 'allow_ksm': True, 'net_bridge': 'vmbr0', 'net_model': 'virtio',
        'net_firewall': True, 'net_disconnect': False, 'start': False}, body
    assert rows['scsi0'] == 'local-lvm:32,format=raw,discard=on,iothread=1', rows
    assert rows['ide2'] == f'{OTHER_ISO},media=cdrom' and rows['boot'] == 'order=scsi0;ide2;net0', rows
    assert rows['net0'] == 'virtio,bridge=vmbr0,firewall=1' and rows['name'] == 'vm-105', rows
    assert not app.errors, app.errors


def test_runtime_a_bad_id_or_name_holds_general_and_takes_the_focus(cr_app):
    app = cr_app(taken={106})
    page = open_cr(app)
    field(page, 'vmid').fill('99')
    next_step(page)
    assert step_id(page) == 'general'
    assert error_of(page, 'vmid').inner_text() == 'An ID is a whole number from 100 to 999999999'
    assert page.evaluate('() => document.activeElement.dataset.crCwField') == 'vmid'
    assert 'Fix the 1 marked fields' in page.locator(f'{DIALOG} [data-cr-cw-why]').inner_text()
    field(page, 'vmid').fill('106')
    field(page, 'name').fill('my vm')
    next_step(page)
    assert step_id(page) == 'general'
    assert error_of(page, 'vmid').inner_text() == 'ID 106 is in use on this cluster'
    assert 'not a DNS name' in error_of(page, 'name').inner_text()
    asked = [u for u in app.server.urls if 'nextid?vmid=' in u]
    assert asked and asked[-1].endswith('nextid?vmid=106'), asked
    # a fixed field loses its mark at once
    field(page, 'name').fill('web-01')
    assert error_of(page, 'name').count() == 0
    field(page, 'vmid').fill('107')
    next_step(page)
    assert step_id(page) == 'os'


def test_runtime_the_cd_drive_wants_an_iso_or_says_no_media(cr_app):
    app = cr_app()
    page = open_cr(app)
    next_step(page)
    assert field(page, 'cd_mode').locator('[aria-checked="true"]').get_attribute('data-cr-cw-choice') == 'iso'
    next_step(page)
    assert step_id(page) == 'os' and error_of(page, 'iso').inner_text() == 'Pick an ISO image or choose No media'
    field(page, 'cd_mode').locator('[data-cr-cw-choice="none"]').click()
    assert error_of(page, 'iso').count() == 0
    rows = _confirm(page)
    assert previews(app)[-1]['cd_mode'] == 'none' and 'iso' not in previews(app)[-1]
    assert rows['ide2'] == 'none,media=cdrom', rows


def test_runtime_windows_11_brings_pves_defaults_for_every_field_not_set_by_hand(cr_app):
    app = cr_app()
    page = open_cr(app)
    _pick_iso(page)
    to_step(page, 'disks')
    field(page, 'disk_type').select_option('virtio')       # set by hand: Windows leaves it
    page.locator(f'{DIALOG} [data-cr-step="os"] button').click()
    field(page, 'ostype').select_option('win11')
    note = page.locator(f'{DIALOG} [data-cr-upd-note="osdefaults"]').inner_text()
    assert note.startswith('Set for ') and 'OVMF (UEFI)' in note and 'q35' in note and 'TPM' in note and '4 GiB' in note, note
    assert 'Bus' not in note, note
    assert field(page, 'virtio_cd').is_checked() and field(page, 'virtio_iso').input_value() == VIRTIO_ISO
    # the driver drive off: the NIC goes to an Intel E1000 Windows drives itself
    field(page, 'virtio_cd').uncheck(force=True)
    rows = _confirm(page)
    body = previews(app)[-1]
    assert body['bios'] == 'ovmf' and body['machine'] == 'q35' and body['memory'] == 4096, body
    assert body['tpm_storage'] == 'local-lvm' and body['tpm_version'] == 'v2.0', body
    assert body['disk_type'] == 'virtio' and body['net_model'] == 'e1000' and 'virtio_iso' not in body, body
    assert rows['tpmstate0'] == 'local-lvm:1,version=v2.0,format=raw', rows
    assert rows['efidisk0'] == 'local-lvm:1,efitype=4m,pre-enrolled-keys=1,format=raw', rows
    assert not app.errors, app.errors


def test_runtime_the_windows_11_quick_start_takes_the_driver_iso(cr_app):
    app = cr_app()
    page = open_cr(app)
    page.locator(f'{DIALOG} [data-cr-cw-preset="win11"]').click()
    _pick_iso(page)
    assert field(page, 'virtio_cd').is_checked()
    rows = _confirm(page)
    body = previews(app)[-1]
    assert body['virtio_iso'] == VIRTIO_ISO and body['disk_type'] == 'scsi' and body['net_model'] == 'virtio', body
    assert body['memory'] == 8192 and body['cores'] == 4 and body['disk_size'] == '64', body
    assert rows['ide3'] == f'{VIRTIO_ISO},media=cdrom' and 'tpmstate0' in rows, rows


def test_runtime_windows_picked_before_the_iso_list_gets_the_driver_drive_when_it_comes(cr_app):
    # the ISO list comes after Windows was picked: the driver drive and its defaults come with it,
    # as they would have with the list there
    app = cr_app()
    listed = app.server.extra[('GET', f'{NODE}/isos')]
    app.server.extra[('GET', f'{NODE}/isos')] = (500, {'error': 'the storage did not answer'})
    page = open_cr(app)
    to_step(page, 'os')
    field(page, 'ostype').select_option('win10')
    assert not field(page, 'virtio_cd').is_checked()
    app.server.extra[('GET', f'{NODE}/isos')] = listed
    page.locator(f'{DIALOG} [data-cr-cw-field="cd_mode"] [data-cr-cw-choice="iso"]').click()
    page.locator(f'{DIALOG} [data-cr-nc-retry="isos"]').click()
    page.wait_for_function(f"""() => {{
        const c = document.querySelector('{DIALOG} [data-cr-cw-field="virtio_cd"]');
        return c && c.checked; }}""", timeout=8000)
    assert field(page, 'virtio_iso').input_value() == VIRTIO_ISO
    note = page.locator(f'{DIALOG} [data-cr-upd-note="osdefaults"]').inner_text()
    assert 'SCSI' in note and 'VirtIO' in note, note
    field(page, 'iso').select_option(OTHER_ISO)
    _confirm(page)
    body = previews(app)[-1]
    assert body['virtio_iso'] == VIRTIO_ISO and body['disk_type'] == 'scsi' and body['net_model'] == 'virtio', body
    assert not app.errors, app.errors


def test_runtime_a_field_with_an_error_points_at_it(cr_app):
    # a screen reader reads the error again when the field gets the focus back
    app = cr_app()
    page = open_cr(app)
    field(page, 'name').fill('no spaces here')
    next_step(page)
    error_of(page, 'name').wait_for(timeout=5000)
    got = page.evaluate("""() => { const c = document.querySelector('[data-cr-upd-dialog="create-qemu"] [data-cr-cw-field="name"]');
        const e = document.getElementById(c.getAttribute('aria-describedby') || '');
        return [c.getAttribute('aria-invalid'), e && e.dataset.crCwError]; }""")
    assert got == ['true', 'name'], got
    field(page, 'name').fill('app-01')
    page.wait_for_function("""() => !document.querySelector('[data-cr-upd-dialog="create-qemu"] [data-cr-cw-field="name"]')
        .hasAttribute('aria-describedby')""", timeout=5000)
    assert not app.errors, app.errors


def test_runtime_extra_disks_show_the_slot_the_server_gives_them(cr_app):
    app = cr_app()
    page = open_cr(app)
    _pick_iso(page)
    to_step(page, 'disks')
    add = page.locator(f'{DIALOG} [data-cr-cw-add="disk"]')
    add.click()
    add.click()
    field(page, 'additional_disks[1].type').select_option('sata')
    slots = page.locator(f'{DIALOG} [data-cr-cw-slot]').evaluate_all('els => els.map(e => e.dataset.crCwSlot)')
    assert slots == ['scsi0', 'scsi1', 'sata1'], slots
    page.locator(f'{DIALOG} [data-cr-cw-remove="1"]').click()
    slots = page.locator(f'{DIALOG} [data-cr-cw-slot]').evaluate_all('els => els.map(e => e.dataset.crCwSlot)')
    assert slots == ['scsi0', 'sata1'], slots
    # the storage decides the formats: qcow2 where it takes it
    field(page, 'additional_disks[0].storage').select_option('nfs-vm')
    fmt = field(page, 'additional_disks[0].format')
    assert fmt.input_value() == 'qcow2'
    assert fmt.locator('option').evaluate_all('os => os.map(o => o.value)') == ['raw', 'qcow2', 'vmdk']
    assert field(page, 'disk_format').is_disabled()
    rows = _confirm(page)
    assert {k for k in rows if k in ('scsi0', 'scsi1', 'sata1', 'sata2')} == set(slots), rows
    assert rows['sata1'] == 'nfs-vm:32,format=qcow2,discard=on', rows


def test_runtime_ssd_emulation_is_offered_off_virtio_block_only(cr_app):
    # Proxmox VE has no ssd on virtioN and refuses the whole drive with it: the switch goes away on
    # VirtIO Block and a ticked one is not sent, for the first disk and an added one alike
    app = cr_app()
    page = open_cr(app)
    _pick_iso(page)
    to_step(page, 'disks')
    field(page, 'disk_ssd').check(force=True)
    field(page, 'disk_type').select_option('virtio')
    assert field(page, 'disk_ssd').count() == 0
    page.locator(f'{DIALOG} [data-cr-cw-add="disk"]').click()
    field(page, 'additional_disks[0].ssd').check(force=True)
    field(page, 'additional_disks[0].type').select_option('virtio')
    assert field(page, 'additional_disks[0].ssd').count() == 0
    # on SATA the switch is there and a ticked one goes out
    page.locator(f'{DIALOG} [data-cr-cw-add="disk"]').click()
    field(page, 'additional_disks[1].type').select_option('sata')
    field(page, 'additional_disks[1].ssd').check(force=True)
    rows = _confirm(page)
    body = previews(app)[-1]
    assert body['disk_type'] == 'virtio' and body['disk_ssd'] is False, body
    virtio, sata = body['additional_disks']
    assert virtio['type'] == 'virtio' and virtio['ssd'] is False, body
    assert sata['type'] == 'sata' and sata['ssd'] is True, body
    assert 'ssd' not in rows['virtio0'] and 'ssd' not in rows['virtio1'], rows
    assert [v for k, v in rows.items() if k.startswith('sata') and 'ssd=1' in v], rows
    assert not app.errors, app.errors


def test_runtime_an_imported_disk_lists_disk_images_only_and_takes_their_size(cr_app):
    app = cr_app()
    page = open_cr(app)
    _pick_iso(page)
    to_step(page, 'disks')
    page.locator(f'{DIALOG} [data-cr-cw-add="import"]').click()
    image = field(page, 'additional_disks[0].import_from')
    page.wait_for_function("""() => document.querySelectorAll('[data-cr-cw-field="additional_disks[0].import_from"] option').length > 1""")
    values = image.locator('option').evaluate_all('os => os.map(o => o.value)')
    assert values == ['', IMAGE, 'local:import/win-disk.vmdk'], values
    assert field(page, 'additional_disks[0].size').count() == 0
    next_step(page)
    assert step_id(page) == 'disks' and error_of(page, 'additional_disks[0].import_from').inner_text() == 'Pick an image to import'
    image.select_option(IMAGE)
    assert page.locator(f'{DIALOG} [data-cr-cw-disk="1"] [data-cr-cw-import-size]').inner_text() == '3'
    # binary units as every other size of the wizard: the head, the hint and the image's option
    card = page.locator(f'{DIALOG} [data-cr-cw-disk="1"]')
    assert card.locator('.cr-vc-card-meta').inner_text() == '3 GiB'
    assert 'Size of the image: 3 GiB' in card.inner_text() and image.locator('option:checked').inner_text().endswith('· 3 GiB')
    assert ' GB' not in card.inner_text() + ''.join(image.locator('option').all_inner_texts())
    rows = _confirm(page)
    extra = previews(app)[-1]['additional_disks'][0]
    assert extra['import_from'] == IMAGE and 'size' not in extra, extra
    assert rows['scsi1'] == f'local-lvm:0,import-from={IMAGE},format=raw,discard=on,iothread=1', rows


def test_runtime_a_burst_without_its_limit_opens_the_fold_and_holds_the_step(cr_app):
    app = cr_app()
    page = open_cr(app)
    _pick_iso(page)
    to_step(page, 'disks')
    page.locator(f'{DIALOG} [data-cr-cw-fold^="disk-"] > button').click()
    field(page, 'disk_mbps_rd_max').fill('200')
    page.locator(f'{DIALOG} [data-cr-cw-fold^="disk-"] > button').click()     # closed again
    next_step(page)
    assert step_id(page) == 'disks'
    assert page.locator(f'{DIALOG} [data-cr-cw-fold^="disk-"]').get_attribute('data-open') == '1'
    assert error_of(page, 'disk_mbps_rd_max').inner_text() == 'A burst needs its limit, and is at least that limit'
    field(page, 'disk_mbps_rd').fill('100')
    field(page, 'disk_iops_wr').fill('500')
    field(page, 'disk_ro').check(force=True)
    field(page, 'disk_backup').uncheck(force=True)
    rows = _confirm(page)
    assert rows['scsi0'] == ('local-lvm:32,format=raw,discard=on,iothread=1,ro=1,backup=0,mbps_rd=100,mbps_rd_max=200,'
                             'iops_wr=500'), rows


def test_runtime_cpu_flags_and_the_advanced_cpu_options_go_into_the_body(cr_app):
    app = cr_app()
    page = open_cr(app)
    _pick_iso(page)
    to_step(page, 'cpu')
    field(page, 'cores').fill('4')
    page.locator(f'{DIALOG} [data-cr-cw-fold="cpu-adv"] > button').click()
    field(page, 'vcpus').fill('9')
    next_step(page)
    assert step_id(page) == 'cpu' and error_of(page, 'vcpus').inner_text() == 'A whole number from 1 to 4'
    field(page, 'vcpus').fill('3')
    field(page, 'cpu_affinity').fill('5-2')
    next_step(page)
    assert error_of(page, 'cpu_affinity').count() == 1
    field(page, 'cpu_affinity').fill('0-3')
    page.locator(f'{DIALOG} [data-cr-cw-fold="cpu-flags"] > button').click()
    page.locator(f'{DIALOG} [data-cr-cw-flag="aes"] button', has_text='On').click()
    page.locator(f'{DIALOG} [data-cr-cw-flag="pcid"] button', has_text='Off').click()
    rows = _confirm(page)
    body = previews(app)[-1]
    assert body['cpu_flags'] == {'aes': '+', 'pcid': '-'} and body['vcpus'] == '3' and body['cpu_affinity'] == '0-3', body
    assert rows['cpu'] == 'x86-64-v2-AES,flags=+aes;-pcid' and rows['vcpus'] == '3' and rows['affinity'] == '0-3', rows


def test_runtime_ballooning_off_takes_the_minimum_and_shares_away(cr_app):
    app = cr_app()
    page = open_cr(app)
    _pick_iso(page)
    to_step(page, 'memory')
    page.locator(f'{DIALOG} [data-cr-cw-fold="memory-adv"] > button').click()
    assert field(page, 'shares').is_disabled()
    page.locator(f'{DIALOG} [data-cr-cw-field="min_memory"] input').fill('1024')
    assert not field(page, 'shares').is_disabled()
    field(page, 'shares').fill('500')
    field(page, 'allow_ksm').uncheck(force=True)
    rows = _confirm(page)
    assert rows['balloon'] == '1024' and rows['shares'] == '500' and rows['allow-ksm'] == '0', rows
    page.locator(f'{DIALOG} [data-cr-step="memory"] button').click()
    field(page, 'ballooning').uncheck(force=True)
    assert page.locator(f'{DIALOG} [data-cr-cw-field="min_memory"] input').is_disabled() and field(page, 'shares').is_disabled()
    rows = _confirm(page)
    assert rows['balloon'] == '0' and 'shares' not in rows, rows
    assert 'min_memory' not in previews(app)[-1]


def test_runtime_no_network_device_and_the_virtio_only_options(cr_app):
    app = cr_app()
    page = open_cr(app)
    _pick_iso(page)
    to_step(page, 'network')
    page.locator(f'{DIALOG} [data-cr-cw-fold="network-adv"] > button').click()
    field(page, 'net_mtu').fill('500')
    next_step(page)
    assert error_of(page, 'net_mtu').inner_text() == "MTU is 1 (the bridge's) or from 576 to 65520"
    field(page, 'net_model').select_option('e1000')
    assert field(page, 'net_mtu').is_disabled() and field(page, 'net_queues').is_disabled()
    rows = _confirm(page)
    assert rows['net0'] == 'e1000,bridge=vmbr0,firewall=1' and 'net_mtu' not in previews(app)[-1], rows
    page.locator(f'{DIALOG} [data-cr-step="network"] button').click()
    field(page, 'net_none').check(force=True)
    rows = _confirm(page)
    assert 'net0' not in rows and rows['boot'] == 'order=scsi0;ide2', rows
    assert previews(app)[-1]['net_none'] is True


@pytest.mark.parametrize('kind', ['pool', 'tags'])
def test_runtime_pool_and_tags_are_sent_as_the_server_takes_them(cr_app, kind):
    app = cr_app()
    page = open_cr(app)
    if kind == 'pool':
        field(page, 'pool').select_option('team/web')
    else:
        field(page, 'tags').fill('Bad,Tag')
        field(page, 'tags').press('Enter')
        assert '"Bad,Tag" is no tag' in error_of(page, 'tags').inner_text()
        field(page, 'tags').fill('Web_1')
        field(page, 'tags').press('Enter')
        field(page, 'startup_order').fill('2')
        field(page, 'startup_up').fill('30')
    _pick_iso(page)
    rows = _confirm(page)
    if kind == 'pool':
        assert rows['pool'] == 'team/web', rows
    else:
        assert rows['tags'] == 'Web_1' and rows['startup'] == 'order=2,up=30', rows
