"""The configuration of an Incus guest in the web UI (#542, phase 2, S8).

An Incus guest opens its own dialog (IncusConfigModal, vm_config.js), never the Proxmox VE one: General
(rename while stopped, description, boot and protection keys), Resources (limits), Devices (root disk,
volumes, CD-ROM, NICs, each marked as the guest's own or a profile's), Snapshots and the config keys.
A key goes by PUT .../config with its Incus name and only when it changed; '' takes the guest's own
value away, a profile's value is never "removed" by an empty field. Disks, the CD-ROM and NICs go by
their routes with the bodies the manager reads (incus_config.py). What the server refuses is shown with
its reason, a write that crossed another one reads the guest again, and a configuration that was not
read is said with a retry, not drawn as an empty form. Modern, Corporate Redesigned and Cloud, with the
Proxmox VE guest as the counterproof.

The built bundle in headless Chromium against the fake of tests/_incus_ui2.py. LW Dec 2026
"""
import pytest

from _incus_ui2 import open_app, say  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait

CFG = {'web1': ('incus-1', 'lxc', 100), 'vm1': ('incus-2', 'qemu', 102), 'alp1': ('incus-1', 'lxc', 103)}


def _open(app, guest='web1'):
    page = _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text(guest, exact=True).first.wait_for(timeout=8000)
    row = page.locator('tr', has=page.get_by_text(guest, exact=True)).first
    row.locator('button[title="Configuration"]').first.click()
    modal = page.locator(f'[data-incus-config="{CFG[guest][2]}"]')
    modal.wait_for(timeout=8000)
    return page, modal


def _tab(modal, tab):
    modal.locator(f'[data-incus-cfg-tab="{tab}"]').click()


def _key(modal, key):
    return modal.locator(f'[data-incus-key="{key}"]')


def _writes(app, method=None, tail=''):
    return [(m, p, q, b) for m, p, q, b in app.server.writes if (method is None or m == method) and p.endswith(tail)]


def _config_reads(app, guest):
    node, kind, vmid = CFG[guest]
    return app.server.calls.count(('GET', f'/api/clusters/i1/vms/{node}/{kind}/{vmid}/config'))


def test_runtime_modern_limits_and_description_go_by_their_incus_names_and_only_what_changed(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'web1')
    _wait(page, lambda: modal.locator('[data-incus-desc]').count() == 1)
    assert not [c for c in app.server.calls if c[1].endswith(('/hardware-options', '/pending', '/firewall/rules'))]
    modal.locator('[data-incus-desc]').fill('the web front')
    _tab(modal, 'resources')
    cpu = _key(modal, 'limits.cpu').locator('input')
    mem = _key(modal, 'limits.memory').locator('input')
    assert cpu.input_value() == '2' and mem.input_value() == '2GiB'
    # limits.memory comes from the default profile, and the form says so
    assert _key(modal, 'limits.memory').locator('[data-incus-key-profile]').count() == 1
    assert _key(modal, 'limits.cpu').locator('[data-incus-key-profile]').count() == 0
    cpu.fill('4')
    mem.fill('lots')
    assert _key(modal, 'limits.memory').locator('[data-incus-key-problem="incusCfgSizeRule"]').count() == 1
    assert modal.locator('[data-incus-cfg-save]').is_disabled()
    mem.fill('4GiB')
    before = _config_reads(app, 'web1')
    modal.locator('[data-incus-cfg-save]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config')), app.server.writes
    assert _writes(app, 'PUT', '/config')[0][3] == {'limits.cpu': '4', 'limits.memory': '4GiB', 'description': 'the web front'}
    assert _writes(app, 'PUT', '/config')[0][1] == '/vms/incus-1/lxc/100/config'
    # read again after the write
    assert _wait(page, lambda: _config_reads(app, 'web1') > before)
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_an_emptied_key_takes_the_guests_own_value_and_leaves_a_profiles_alone(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'web1')
    _tab(modal, 'resources')
    _key(modal, 'limits.cpu').locator('input').wait_for(timeout=5000)
    _key(modal, 'limits.cpu').locator('input').fill('')
    _key(modal, 'limits.memory').locator('input').fill('')
    modal.locator('[data-incus-cfg-save]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config')), app.server.writes
    assert [w[3] for w in _writes(app, 'PUT', '/config')] == [{'limits.cpu': ''}]


def test_runtime_a_running_vm_says_what_it_takes_live(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'vm1')
    _tab(modal, 'resources')
    cpu = _key(modal, 'limits.cpu').locator('input')
    cpu.wait_for(timeout=5000)
    assert _key(modal, 'limits.cpu.allowance').count() == 0          # a container's key
    cpu.fill('0-3')
    assert _key(modal, 'limits.cpu').locator('[data-incus-key-live="incusLiveCpu"]').count() == 1
    _tab(modal, 'general')
    sel = _key(modal, 'migration.stateful').locator('select')
    sel.select_option('true')
    assert _key(modal, 'migration.stateful').locator('[data-incus-key-live="incusLiveStopped"]').count() == 1
    assert _key(modal, 'security.secureboot').count() == 1


@pytest.mark.parametrize('guest, may', [('web1', False), ('alp1', True)])
def test_runtime_a_rename_goes_alone_and_only_while_stopped(open_app, guest, may):
    app = open_app(layout='modern')
    page, modal = _open(app, guest)
    box = modal.locator('[data-incus-new-name]')
    box.wait_for(timeout=5000)
    assert box.is_disabled() == (not may)
    assert (modal.locator('[data-incus-rename-stopped]').count() == 1) == (not may)
    if not may:
        return
    box.fill('alp2')
    modal.locator('[data-incus-rename-go]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config'))
    assert _writes(app, 'PUT', '/config')[0][3] == {'name': 'alp2'}


def test_runtime_a_refusal_is_said_with_its_reason_and_a_crossed_write_reads_again(open_app):
    refused = 'security.nesting is set by an admin only'
    app = open_app(layout='modern', answers={('PUT', r'/config$'): (403, {'error': refused, 'code': 'INCUS_KEY_REFUSED'})})
    page, modal = _open(app, 'web1')
    _tab(modal, 'resources')
    _key(modal, 'limits.cpu').locator('input').fill('8')
    modal.locator('[data-incus-cfg-save]').click()
    note = modal.locator('[data-incus-refusal="INCUS_KEY_REFUSED"]')
    note.wait_for(timeout=5000)
    assert note.inner_text().strip() == refused
    # the form keeps what was typed
    assert _key(modal, 'limits.cpu').locator('input').input_value() == '8'

    app.server.answers = {('PUT', r'/config$'): (409, {'error': 'The guest changed meanwhile', 'code': 'INCUS_CHANGED'})}
    before = _config_reads(app, 'web1')
    modal.locator('[data-incus-cfg-save]').click()
    changed = modal.locator('[data-incus-refusal="INCUS_CHANGED"]')
    changed.wait_for(timeout=5000)
    assert changed.inner_text().strip() in say('incusCfgChanged')
    assert _wait(page, lambda: _config_reads(app, 'web1') > before)
    assert not app.errors, app.errors


def test_runtime_a_crossed_write_and_the_retry_of_its_read_keep_the_drafts(open_app):
    """A write crossed by another (409 INCUS_CHANGED) reads the guest again and keeps every draft, to
    be sent again on top of what the guest is now; a read again that fails keeps them for its retry."""
    fails = []
    app = open_app(layout='modern', reads={'config': lambda: fails[0] if fails else None})
    page, modal = _open(app, 'web1')
    modal.locator('[data-incus-desc]').wait_for(timeout=5000)
    modal.locator('[data-incus-desc]').fill('the web front')
    _tab(modal, 'resources')
    _key(modal, 'limits.cpu').locator('input').fill('6')
    app.server.answers = {('PUT', r'/config$'): (409, {'error': 'The guest changed meanwhile', 'code': 'INCUS_CHANGED'})}
    before = _config_reads(app, 'web1')
    modal.locator('[data-incus-cfg-save]').click()
    modal.locator('[data-incus-refusal="INCUS_CHANGED"]').wait_for(timeout=5000)
    assert _wait(page, lambda: _config_reads(app, 'web1') > before)
    page.wait_for_timeout(300)
    assert _key(modal, 'limits.cpu').locator('input').input_value() == '6'
    _tab(modal, 'general')
    assert modal.locator('[data-incus-desc]').input_value() == 'the web front'
    # crossed again, and the read after it fails: its retry still keeps them
    fails.append((503, {'error': 'Incus did not answer in time'}))
    modal.locator('[data-incus-cfg-save]').click()
    modal.locator('[data-incus-read-error]').wait_for(timeout=5000)
    fails.clear()
    modal.locator('[data-incus-read-retry]').click()
    modal.locator('[data-incus-desc]').wait_for(timeout=5000)
    assert modal.locator('[data-incus-desc]').input_value() == 'the web front'
    _tab(modal, 'resources')
    assert _key(modal, 'limits.cpu').locator('input').input_value() == '6'
    assert not app.errors, app.errors


def test_runtime_a_configuration_that_was_not_read_is_said_not_drawn_empty(open_app):
    answers = [(503, {'error': 'Incus did not answer in time'})]
    app = open_app(layout='modern', reads={'config': lambda: answers[0] if answers else None})
    page, modal = _open(app, 'web1')
    err = modal.locator('[data-incus-read-error]')
    err.wait_for(timeout=5000)
    assert 'Incus did not answer in time' in err.inner_text()
    assert modal.locator('[data-incus-key]').count() == 0 and modal.locator('[data-incus-cfg-save]').count() == 0
    answers.clear()
    err.locator('button').click()
    modal.locator('[data-incus-desc]').wait_for(timeout=5000)
    assert modal.locator('[data-incus-read-error]').count() == 0


def test_runtime_devices_their_source_and_their_routes(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'web1')
    _tab(modal, 'devices')
    table = modal.locator('[data-incus-devices]')
    table.wait_for(timeout=5000)
    src = {d: table.locator(f'[data-incus-dev="{d}"] [data-incus-dev-from]').get_attribute('data-incus-dev-from')
           for d in ('root', 'data', 'eth0')}
    assert src == {'root': 'local', 'data': 'local', 'eth0': 'profile'}, src
    assert table.locator('[data-incus-dev-detach="root"]').count() == 0      # the root disk stays
    assert table.locator('[data-incus-dev-add="iso"]').count() == 0          # a container has no CD-ROM

    table.locator('[data-incus-dev-resize="root"]').click()
    dlg = page.locator('[data-incus-dev-dialog="resize"]')
    dlg.locator('[data-incus-resize-size]').fill('+5G')
    dlg.locator('[data-incus-dev-go="resize"]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/resize'))
    assert _writes(app, 'PUT', '/resize')[0][3] == {'disk': 'root', 'size': '+5G'}

    table.locator('[data-incus-dev-add="disk"]').click()
    dlg = page.locator('[data-incus-dev-dialog="disk"]')
    dlg.locator('select[data-incus-disk-pool]').wait_for(timeout=5000)
    dlg.locator('[data-incus-disk-size]').fill('8')
    # a container mounts the volume somewhere
    assert dlg.locator('[data-incus-dev-go="disk"]').is_disabled()
    dlg.locator('[data-incus-disk-path]').fill('/srv')
    dlg.locator('[data-incus-dev-go="disk"]').click()
    assert _wait(page, lambda: _writes(app, 'POST', '/disks'))
    assert _writes(app, 'POST', '/disks')[0][3] == {'storage': 'local', 'size': '8G', 'path': '/srv'}

    table.locator('[data-incus-dev-detach="data"]').click()     # both questions answered yes: with its volume
    assert _wait(page, lambda: _writes(app, 'DELETE', '/disks/data'))
    assert _writes(app, 'DELETE', '/disks/data')[0][2] == {'delete_data': 'true'}

    table.locator('[data-incus-dev-edit="eth0"]').click()
    dlg = page.locator('[data-incus-dev-dialog="nic"]')
    dlg.locator('[data-incus-nic-field="mtu"]').fill('1400')
    dlg.locator('[data-incus-dev-go="nic"]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/networks/eth0'))
    assert _writes(app, 'PUT', '/networks/eth0')[0][3] == {'mtu': '1400'}

    table.locator('[data-incus-dev-add="nic"]').click()
    dlg = page.locator('[data-incus-dev-dialog="nic"]')
    dlg.locator('select[data-incus-nic-field="network"]').wait_for(timeout=5000)
    # only the networks Incus manages are offered
    opts = dlg.locator('select[data-incus-nic-field="network"] option').all_inner_texts()
    assert 'enp1s0' not in opts and 'incusbr1' in opts, opts
    dlg.locator('select[data-incus-nic-field="network"]').select_option('incusbr1')
    dlg.locator('[data-incus-nic-device]').fill('eth1')
    dlg.locator('[data-incus-dev-go="nic"]').click()
    assert _wait(page, lambda: _writes(app, 'POST', '/networks'))
    assert _writes(app, 'POST', '/networks')[0][3] == {'network': 'incusbr1', 'net_id': 'eth1'}

    table.locator('[data-incus-dev-nic-remove="eth0"]').click()
    assert _wait(page, lambda: _writes(app, 'DELETE', '/networks/eth0'))
    assert [w[1] for w in app.server.writes] == [
        '/vms/incus-1/lxc/100/resize', '/vms/incus-1/lxc/100/disks', '/vms/incus-1/lxc/100/disks/data',
        '/vms/incus-1/lxc/100/networks/eth0', '/vms/incus-1/lxc/100/networks', '/vms/incus-1/lxc/100/networks/eth0']
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_vm_mounts_an_iso_volume_and_ejects_it(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'vm1')
    _tab(modal, 'devices')
    table = modal.locator('[data-incus-devices]')
    table.wait_for(timeout=5000)
    assert table.locator('[data-incus-dev="cdrom"]').get_attribute('data-incus-dev-kind') in say('incusDevCdrom')
    assert table.locator('[data-incus-dev-live]').count() == 1         # a running VM
    table.locator('[data-incus-dev-add="iso"]').click()
    dlg = page.locator('[data-incus-dev-dialog="iso"]')
    dlg.locator('select[data-incus-iso-pick]').wait_for(timeout=5000)
    dlg.locator('select[data-incus-iso-pick]').select_option('local/debian-13-netinst')
    dlg.locator('[data-incus-dev-go="iso"]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/cdrom'))
    table.locator('[data-incus-dev-eject]').click()
    assert _wait(page, lambda: len(_writes(app, 'PUT', '/cdrom')) == 2)
    assert [(w[1], w[3]) for w in _writes(app, 'PUT', '/cdrom')] == [
        ('/vms/incus-2/qemu/102/cdrom', {'iso': 'local/debian-13-netinst'}), ('/vms/incus-2/qemu/102/cdrom', {'iso': None, 'drive': 'cdrom'})]


def test_runtime_a_device_written_keeps_the_settings_typed_before_it(open_app):
    """A disk added sends no config key: the CPU limit and the description typed before it stay as
    typed once the guest is read again, and Save still sends them."""
    app = open_app(layout='modern')
    page, modal = _open(app, 'web1')
    modal.locator('[data-incus-desc]').wait_for(timeout=5000)
    modal.locator('[data-incus-desc]').fill('the web front')
    _tab(modal, 'resources')
    _key(modal, 'limits.cpu').locator('input').fill('4')
    _tab(modal, 'devices')
    modal.locator('[data-incus-dev-add="disk"]').click()
    dlg = page.locator('[data-incus-dev-dialog="disk"]')
    dlg.locator('select[data-incus-disk-pool]').wait_for(timeout=5000)
    dlg.locator('[data-incus-disk-size]').fill('8')
    dlg.locator('[data-incus-disk-path]').fill('/srv')
    before = _config_reads(app, 'web1')
    dlg.locator('[data-incus-dev-go="disk"]').click()
    assert _wait(page, lambda: _writes(app, 'POST', '/disks'))
    assert _wait(page, lambda: _config_reads(app, 'web1') > before)
    page.wait_for_timeout(300)
    _tab(modal, 'resources')
    assert _key(modal, 'limits.cpu').locator('input').input_value() == '4'
    _tab(modal, 'general')
    assert modal.locator('[data-incus-desc]').input_value() == 'the web front'
    modal.locator('[data-incus-cfg-save]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config'))
    assert _writes(app, 'PUT', '/config')[0][3] == {'limits.cpu': '4', 'description': 'the web front'}
    # saved and read again: those drafts are done
    assert _wait(page, lambda: modal.locator('[data-incus-cfg-save]').is_disabled())
    assert not app.errors, app.errors


def _vm1_with(cfg_patch):
    from _incus_ui2 import config2
    from test_incus_cluster_views_ui import GUESTS
    vm1 = next(g for g in GUESTS if g['vmid'] == 102)

    def read():
        cfg = config2(vm1)
        cfg_patch(cfg)
        return 200, cfg
    return read


def test_runtime_the_eject_of_a_cd_rom_names_that_one(open_app):
    def two(cfg):
        cfg['disks'].insert(0, {'id': 'installer', 'storage': 'local', 'path': '', 'size': '', 'size_bytes': None, 'volume': 'debian-13-netinst',
                                'host_path': False, 'boot_priority': '', 'root': False, 'media': 'cdrom', 'local': True})
    app = open_app(layout='modern', reads={'config': _vm1_with(two)})
    page, modal = _open(app, 'vm1')
    _tab(modal, 'devices')
    table = modal.locator('[data-incus-devices]')
    table.locator('[data-incus-dev="installer"]').wait_for(timeout=5000)
    table.locator('[data-incus-dev="installer"] [data-incus-dev-eject]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/cdrom'))
    table.locator('[data-incus-dev="cdrom"] [data-incus-dev-eject]').click()
    assert _wait(page, lambda: len(_writes(app, 'PUT', '/cdrom')) == 2)
    assert [w[3] for w in _writes(app, 'PUT', '/cdrom')] == [{'iso': None, 'drive': 'installer'}, {'iso': None, 'drive': 'cdrom'}]


def test_runtime_a_nic_on_no_managed_network_is_edited_where_it_is(open_app):
    def bridged(cfg):
        cfg['networks'].append({'id': 'eth1', 'network': '', 'nictype': 'bridged', 'parent': 'br0', 'name': 'eth1', 'hwaddr': '',
                                'mtu': '', 'ipv4': '', 'ipv6': '', 'limits_max': '', 'local': True})
    app = open_app(layout='modern', reads={'config': _vm1_with(bridged)})
    page, modal = _open(app, 'vm1')
    _tab(modal, 'devices')
    table = modal.locator('[data-incus-devices]')
    table.locator('[data-incus-dev-edit="eth1"]').click()
    dlg = page.locator('[data-incus-dev-dialog="nic"]')
    dlg.locator('[data-incus-nic-field="mtu"]').fill('9000')
    go = dlg.locator('[data-incus-dev-go="nic"]')
    assert go.is_enabled()
    go.click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/networks/eth1'))
    assert _writes(app, 'PUT', '/networks/eth1')[0][3] == {'mtu': '9000'}
    # a new one goes on a managed network
    table.locator('[data-incus-dev-add="nic"]').click()
    dlg = page.locator('[data-incus-dev-dialog="nic"]')
    dlg.locator('select[data-incus-nic-field="network"]').wait_for(timeout=5000)
    assert dlg.locator('[data-incus-dev-go="nic"]').is_disabled()


def test_runtime_a_picker_list_that_was_not_read_takes_a_typed_name(open_app):
    app = open_app(layout='modern', reads={'storage': (503, {'error': 'not read'})})
    page, modal = _open(app, 'vm1')
    _tab(modal, 'devices')
    modal.locator('[data-incus-dev-add="disk"]').click()
    dlg = page.locator('[data-incus-dev-dialog="disk"]')
    box = dlg.locator('input[data-incus-disk-pool]')
    box.wait_for(timeout=5000)
    assert dlg.inner_text().count('\n') > 0 and any(x in dlg.inner_text() for x in say('incusPickUnread'))
    box.fill('fast')
    dlg.locator('[data-incus-dev-go="disk"]').click()
    assert _wait(page, lambda: _writes(app, 'POST', '/disks'))
    assert _writes(app, 'POST', '/disks')[0][3] == {'storage': 'fast', 'size': '10G'}


def test_runtime_the_config_keys_of_the_guest_and_of_its_profiles(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'web1')
    _tab(modal, 'advanced')
    keys = modal.locator('[data-incus-cfg-keys]')
    keys.wait_for(timeout=5000)
    rows = {r.get_attribute('data-incus-cfg-key'): r.get_attribute('data-incus-dev-from')
            for r in keys.locator('[data-incus-cfg-key]').all()}
    assert rows == {'limits.cpu': 'local', 'user.note': 'local', 'image.os': 'local',
                    'limits.memory': 'profile', 'snapshots.schedule': 'profile'}, rows
    assert 'volatile.uuid' not in rows
    modal.locator('[data-incus-cfg-new-key]').fill('volatile.idmap.next')
    assert modal.locator('[data-incus-cfg-key-set]').is_disabled()
    modal.locator('[data-incus-cfg-new-key]').fill('user.owner')
    modal.locator('[data-incus-cfg-new-value]').fill('lw')
    modal.locator('[data-incus-cfg-key-set]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config'))
    keys.locator('[data-incus-cfg-key-remove="user.note"]').click()
    assert _wait(page, lambda: len(_writes(app, 'PUT', '/config')) == 2)
    assert [w[3] for w in _writes(app, 'PUT', '/config')] == [{'user.owner': 'lw'}, {'user.note': ''}]


def test_runtime_the_snapshot_keys_are_saved_with_the_others(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'web1')
    _tab(modal, 'snapshots')
    sched = _key(modal, 'snapshots.schedule')
    sched.wait_for(timeout=5000)
    assert sched.locator('input').input_value() == '@daily' and sched.locator('[data-incus-key-profile]').count() == 1
    _key(modal, 'snapshots.expiry').locator('input').fill('2w')
    modal.locator('[data-incus-cfg-save]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config'))
    assert _writes(app, 'PUT', '/config')[0][3] == {'snapshots.expiry': '2w'}


def test_runtime_corporate_redesigned_configure_opens_the_incus_dialog(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='vm1').first.click()
    head = page.locator('[data-cr-objhead]').first
    head.wait_for(timeout=10000)
    head.locator('[data-incus-tool="config"]').first.click()
    modal = page.locator('[data-incus-config="102"]')
    modal.wait_for(timeout=8000)
    assert modal.locator('.corp-vm-modal').count() == 1
    _tab(modal, 'resources')
    _key(modal, 'limits.cpu').locator('input').fill('3')
    modal.locator('[data-incus-cfg-save]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config'))
    assert _writes(app, 'PUT', '/config')[0][3] == {'limits.cpu': '3'}
    assert not app.errors, app.errors


def test_runtime_cloud_edit_opens_the_incus_dialog(open_app):
    from test_incus_cluster_views_ui import INCUS
    from test_ha_ui import VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Containers').first.click()
    page.get_by_text('web1', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('web1', exact=True)).first.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.cloud-menu-item', has_text='Edit').first.click()
    page.locator('[data-incus-config]').first.wait_for(timeout=8000)
    assert not app.errors, app.errors


def test_runtime_a_proxmox_guest_keeps_its_own_dialog(open_app):
    """Counterproof: the Proxmox VE guest of the same page opens the classic configuration dialog."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text('web01', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('web01', exact=True)).first.locator('button[title="Configuration"]').first.click()
    page.wait_for_timeout(1500)
    assert page.locator('[data-incus-config]').count() == 0
    assert any(c[1].endswith('/config') and '/c1/' in c[1] for c in app.server.calls), app.server.calls[-20:]
