"""The bulk migration of ESXi guests in Corporate Redesigned (web/src/cr_esxi_bulk.js).

- the steps Target and transfer, Windows (only with a Windows guest among them), Guests and Review in
  the frame of the migration wizard of one guest; a step with a wrong field stays and says why
- every option of the bulk dialog goes into the request: target, migrations at once, bridge and VLAN,
  the transfer mode, verify, the switches, the SSH user, the Windows preparation of the run, and per
  guest its own VMID (numbered in order or by hand), adapters, disks and Windows login
- the check is a dry run of exactly what Start sends: no ESXi password and no Windows login in it,
  and nothing of them in the storage of the browser; a change makes it out of date
- Review lists what is still missing (the ESXi password, the Windows login of the preparation in the
  guest) with the way to the step, the guests that do not fit with Leave out, and Start waits for all
- deleting the source needs vmware.vm.manage; a check the server refused says the server's words
- a click beside the dialog keeps it, Cancel asks before choices or a password go
- after the start the Migrations tab shows the run as its group row, opened

Source checks read web/src; the runtime tests drive the built bundle in headless Chromium against the
fake server of tests/test_ha_ui.py and skip without Playwright. MK Dec 2026
"""
import json
import os
import re

import pytest

from test_ha_ui import CLUSTER, VM, _FakeServer, _classes, browser  # noqa: F401
from test_corp_redesigned_guard_ui import _GuardApp
import test_esxi_page_corp_redesigned_ui as P
import test_esxi_wizard_corp_redesigned_ui as W

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
GiB = 1024 ** 3
LAYOUT = 'corporate-redesigned'
ESXI_PW = 'Bulk-root-pw'
RUN_PW = 'Run-Adm1n-pw'
OWN_PW = 'Own-Adm1n-pw'
BULK = '/api/vmware/v1/bulk-migrate'


def _item(vm_id, name, nics=1, disks=1, errors=(), warnings=(), **kw):
    out = {'vm_id': vm_id, 'name': name, 'ok': not errors, 'errors': list(errors), 'warnings': list(warnings),
           'custom_network': False, 'custom_storage': False, 'verify': 'sample', 'transfer_mode': 'vmkfstools_clone',
           'nics': [{'index': i, 'net': f'net{i}', 'label': f'Network adapter {i + 1}', 'source_network': ['VM Network', 'Backup'][i % 2],
                     'skip': False, 'bridge': 'vmbr0', 'vlan': None} for i in range(nics)],
           'disks': [{'index': i, 'label': f'Hard disk {i + 1}', 'size_bytes': (40 if i == 0 else 4) * GiB, 'boot': i == 0,
                      'skip': False, 'storage': 'local-lvm'} for i in range(disks)],
           'storages': []}
    out.update(kw)
    return out


WIN_ITEM = _item('vm-2', 'win2025', nics=2, disks=2,
                 windows_prep={'windows': True, 'on': True, 'offline': True, 'guest_prep': False, 'scsihw': 'virtio-scsi-single',
                               'net_driver': 'virtio', 'iso': 'present', 'errors': [], 'warnings': []},
                 two_stage={'on': True, 'why': 'a Windows guest', 'first_bus': 'sata', 'final_bus': 'scsi'})
LINUX_ITEM = _item('vm-3', 'churn01')
CHECK = {'dry_run': True, 'ok': True, 'errors': [], 'warnings': [], 'width': 2, 'items': [WIN_ITEM, LINUX_ITEM],
         'storages': [{'storage': 'local-lvm', 'type': 'lvmthin', 'needed_bytes': 48 * GiB, 'avail_bytes': 380 * GiB,
                       'guests': 2, 'ok': True}],
         'target': {'cluster': 'c1', 'node': 'pve1', 'storage': 'local-lvm'}, 'vmid_range': [100, 999999],
         'available': W.AVAILABLE,
         'node_packages': {'node': 'pve1', 'checked': True, 'error': None, 'allow_install': True, 'apt_command': None,
                           'items': [{'package': 'sshfs', 'feature': 'sshfs', 'needed': True, 'installed': True}]}}
REFUSED = "NIC 2: bridge 'dmz99' does not exist on the target node"
BAD_CHECK = dict(CHECK, ok=False, items=[dict(WIN_ITEM, ok=False, errors=[REFUSED]), LINUX_ITEM])
RUN = {'id': 'run-new', 'vmware_id': 'v1', 'vmware_name': 'esx01', 'user': 'admin', 'mine': True, 'width': 2,
       'settings': {'target_cluster': 'c1', 'target_node': 'pve1', 'target_storage': 'local-lvm'},
       'state': 'running', 'reason': '', 'cancelled_by': '', 'holds_password': True, 'created': 1765890000,
       'finished': None, 'total': 2, 'counts': {'starting': 1, 'wait': 1}, 'current': ['vm-2'], 'may_cancel': True,
       'items': [{'vm_id': 'vm-2', 'name': 'win2025', 'state': 'starting', 'note': '', 'migration_id': None,
                  'proxmox_vmid': None, 'phase': None, 'progress': 0},
                 {'vm_id': 'vm-3', 'name': 'churn01', 'state': 'wait', 'note': '', 'migration_id': None,
                  'proxmox_vmid': None, 'phase': None, 'progress': 0}]}
STORAGE_JS = W.STORAGE_JS


def reads(extra=None):
    out = W.reads({('GET', '/api/vmware/v1/vms/vm-3/migration-plan'): (200, dict(W.LINUX_PLAN, source=dict(W.LINUX_SOURCE, vm_id='vm-3', name='churn01'))),
                   ('POST', '/api/vmware/v1/vms/vm-3/migrate'): (200, W.LINUX_DRY),
                   ('POST', BULK): (200, CHECK)})
    out.update(extra or {})
    return out


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


# --- the way through it ----------------------------------------------------------------------------

def open_bulk(page, vms=('vm-2', 'vm-3')):
    P.open_host(page)
    for vm in vms:
        page.locator(f'[data-esxi-bulk-pick="{vm}"]').check()
    page.locator('[data-esxi-bulk-open]').click()
    page.locator('[data-esxi-bulk]').wait_for(timeout=8000)
    page.locator('[data-esxi-bulk-step="target"] [data-esxi-bulk-target-cluster]').wait_for(timeout=8000)


def step(page):
    return page.locator('[data-esxi-bulk-step]').get_attribute('data-esxi-bulk-step')


def steps(page):
    return [re.sub(r'\s+', ' ', x).strip() for x in page.locator('[data-cr-steps="esxi-bulk"] li').all_inner_texts()]


def pick_target(page, node='pve1', storage='local-lvm'):
    page.locator('[data-esxi-bulk-target-node]').select_option(node)
    page.locator('[data-esxi-bulk-target-storage]').select_option(storage)
    # the node's bridges come with a dry run of the first guest without maps
    page.locator('select[data-esxi-bulk-bridge] option', has_text='dmz10 (vnet)').wait_for(state='attached', timeout=5000)


def next_step(page, want):
    page.locator('[data-esxi-bulk-next]').click()
    page.locator(f'[data-esxi-bulk-step="{want}"]').wait_for(timeout=5000)


def to_step(page, want):
    page.locator(f'[data-cr-steps="esxi-bulk"] [data-cr-step="{want}"] button').click()
    page.locator(f'[data-esxi-bulk-step="{want}"]').wait_for(timeout=5000)


def checked(page, state='ok'):
    page.locator(f'[data-esxi-bulk-checklist] [data-v2p-check="check"][data-v2p-check-state="{state}"]').wait_for(timeout=5000)


def to_review(page):
    while step(page) != 'review':
        page.locator('[data-esxi-bulk-next]').click()
        page.wait_for_timeout(80)
    page.locator('[data-esxi-bulk-checklist] [data-v2p-check="check"]:not([data-v2p-check-state="busy"])').first.wait_for(timeout=5000)


def guest_rows(page):
    return page.locator('[data-esxi-bulk-guest]').evaluate_all('els => els.map(e => [e.dataset.esxiBulkGuest, e.dataset.esxiBulkGuestState])')


def _started(app):
    """the server takes the start: the run, and from then on the list of bulk runs has it"""
    app.server.extra[('POST', BULK)] = (202, {'run': RUN})
    app.server.extra[('GET', '/api/vmware/bulk-migrate')] = (200, {'runs': [RUN]})


def bodies(app):
    return app.server.bodies.get(BULK, [])


def checks(app):
    return [b for b in bodies(app) if b.get('dry_run')]


def starts(app):
    return [b for b in bodies(app) if not b.get('dry_run')]


def why(page):
    return page.locator('[data-cr-upd-dialog="esxi-bulk"] [data-cr-cw-why]').inner_text().strip()


@pytest.fixture
def bulk(browser):  # noqa: F811
    apps = []

    def _open(language='en', extra=None, theme='', vms=('vm-2', 'vm-3'), **kw):
        kw.setdefault('role', 'standalone')
        server = _FakeServer(layout=LAYOUT, language=language, extra=reads(extra), clusters=[CLUSTER], resources=[VM], **kw)
        app = _GuardApp(browser, server, corp_theme=theme)
        apps.append(app)
        if vms:
            open_bulk(app.page, vms)
        return app
    yield _open
    for app in apps:
        app.close()


# --- source ------------------------------------------------------------------------------------

def test_every_word_of_the_bulk_wizard_is_in_english_and_german_once_ahead_of_the_pinned_chain():
    src = _read('web', 'src', 'cr_esxi_bulk.js')
    keys = sorted(set(re.findall(r"'(crEsxiBulk[A-Za-z]+)'", src)))
    assert len(keys) >= 20, keys
    blocks = W._blocks()
    for lang in ('en', 'de'):
        block = blocks[lang]
        chain = block.index('// LW Oct 2026 (#625) - the banners of a group that fails over automatically')
        for key in keys:
            found = list(re.finditer(rf"^\s*{key}: '((?:[^'\\]|\\.)*)',$", block, re.M))
            assert len(found) == 1, (lang, key, len(found))
            assert found[0].start() < chain, (lang, key)
            assert chr(0x2014) not in found[0].group(1), (lang, key)
    for key in keys:
        marks = [set(re.findall(r'\{[a-z]+\}', re.search(rf"^\s*{key}: '((?:[^'\\]|\\.)*)',$", blocks[lang], re.M).group(1)))
                 for lang in ('en', 'de')]
        assert marks[0] == marks[1], (key, marks)
    # the words of the concept, and the keys of the bulk dialog before it that still fit
    de = {k: re.search(rf"^\s*{k}: '((?:[^'\\]|\\.)*)',$", blocks['de'], re.M).group(1)
          for k in ('crEsxiBulkStepTarget', 'crEsxiBulkTitle')}
    assert de == {'crEsxiBulkStepTarget': 'Ziel und Übertragung', 'crEsxiBulkTitle': '{n} Gäste nach Proxmox VE migrieren'}
    for old in ('esxiBulkWidth', 'esxiBulkVmidFrom', 'esxiBulkVmidFill', 'esxiBulkLeaveOut', 'esxiBulkGuestPrepNeedsLogin',
                'esxiBulkReviewOk', 'esxiBulkStart', 'esxiBulkTagWinAuto', 'esxiBulkGuestLoginOwn'):
        assert f"t('{old}')" in src, old


def test_the_bulk_wizard_keeps_its_passwords_to_itself():
    src = _read('web', 'src', 'cr_esxi_bulk.js')
    for call in ('localStorage', 'sessionStorage', 'console.', 'location.', 'confirm(', 'prompt(', 'alert(', 'crWrite('):
        assert call not in src, call
    assert chr(0x2014) not in src and not re.search(r"t\('[A-Za-z]+'\)\s*\|\|", src)
    body = src[src.index('function crEbBody('):src.index('const crEbUrl')]
    # the check returns before a password or a login is put in
    dry = body.index('if (dryRun) {')
    assert 'esxi_password' not in body[:dry] and 'guest_password' not in body[:body.index('if (!dryRun && opt.win && f.guest_prep)')]
    assert body.index('body.esxi_password = f.esxi_password;') > dry
    # what is sent is built from a list, never from the whole form
    assert 'CR_EB_SHARED.forEach' in body and '...f' not in body
    assert "const key = JSON.stringify(crEbBody(f, guests, rows, vmids, logins, opt, true));" in src
    assert "JSON.stringify(crEbBody(f, guests, rows, vmids, logins, opt, false))" in src


def test_the_page_hands_the_selection_over_and_the_old_dialog_stays_modern_s():
    page = _read('web', 'src', 'cr_esxi.js')
    assert '<CrEsxiBulk key={srv.id} esxi={x} picked={x.bulkGuests} />' in page
    dash = _read('web', 'src', 'dashboard.js')
    assert '{esxiBulk && !isCorpRedesigned && (' in dash
    obj = dash[dash.index('const crEsxi = isCorpRedesigned && selectedVMware ? {'):]
    obj = obj[:obj.index('} : undefined;')]
    for part in ('bulkGuests: esxiBulk && !esxiBulk.runId ? (esxiBulk.vms || []) : null', 'closeBulk: () => setEsxiBulk(null)',
                 'bulkStarted: esxiBulkStarted', 'focusGroup: esxiGroupFocus'):
        assert part in obj, part


def test_the_markup_uses_classes_the_redesign_has():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    missing = sorted(n for n in _classes(_read('web', 'src', 'cr_esxi_bulk.js')) if n not in have)
    assert not missing, missing


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('function CrEsxiBulk(', 'data-esxi-bulk-step', 'data-esxi-bulk-guest-detail', 'cr-esxi-bulk-detail'):
        assert needle in bundle, needle
    assert 'web/src/cr_esxi_bulk.js' in _read('version.json')
    build = _read('web', 'Dev', 'build.sh')
    assert build.index('    cr_esxi_migrate.js\n') < build.index('    cr_esxi_bulk.js\n') < build.index('    dashboard.js\n')


# --- runtime -----------------------------------------------------------------------------------

def test_runtime_the_steps_and_the_way_through_them(bulk):
    app = bulk()
    page = app.page
    dlg = page.locator('[data-cr-upd-dialog="esxi-bulk"]')
    assert dlg.locator('.cr-sp-title').inner_text().strip() == 'Migrate 2 guests to Proxmox VE'
    assert dlg.locator('.cr-sp-sub').inner_text().strip() == 'From esx01 · win2025, churn01'
    # a Windows guest is among them: its step is there
    assert steps(page) == ['1 Target and transfer', '2 Windows', '3 Guests', '4 Review']
    # the plan of the first guest named the targets: one cluster, preset
    assert page.locator('[data-esxi-bulk-target-cluster]').input_value() == 'c1'
    assert ('GET', '/api/vmware/v1/vms/vm-2/migration-plan') in app.server.calls
    # a step with a field still to pick stays and says so
    page.locator('[data-esxi-bulk-next]').click()
    assert step(page) == 'target'
    assert page.locator('[data-cr-cw-error="target_node"]').count() == 1
    assert why(page).startswith('Fix the')
    pick_target(page)
    page.locator('[data-esxi-bulk-vlan]').fill('5000')
    page.locator('[data-esxi-bulk-next]').click()
    assert step(page) == 'target' and page.locator('[data-cr-cw-error="net_vlan_tag"]').count() == 1
    page.locator('[data-esxi-bulk-vlan]').fill('')
    next_step(page, 'windows')
    assert not checks(app), 'nothing is checked before the guests are'
    next_step(page, 'guests')
    # entering Guests checks every guest once, without a password
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    assert len(checks(app)) == 1
    assert guest_rows(page) == [['vm-2', 'ok'], ['vm-3', 'ok']]
    row = page.locator('[data-esxi-bulk-guest="vm-2"]')
    assert '2 disks, 44 GiB' in row.inner_text() and 'Fits' in row.inner_text()
    next_step(page, 'review')
    checked(page)
    # nothing changed since: Review asks the server no second time
    assert len(checks(app)) == 1
    assert [p for p in page.locator('[data-v2p-check]').evaluate_all('els => els.map(e => e.dataset.v2pCheck)')] == ['check', 'packages', 'password']
    assert page.locator('[data-esxi-bulk-start]').is_disabled()
    assert page.locator('[data-esxi-bulk-start-why]').inner_text().strip() == 'The ESXi password is missing.'
    # the way back to the step that has the field
    page.locator('[data-v2p-check-go="password"]').click()
    page.locator('[data-esxi-bulk-step="target"]').wait_for(timeout=3000)
    page.locator('[data-esxi-bulk-password]').fill(ESXI_PW)
    to_step(page, 'review')
    checked(page)
    assert page.locator('[data-esxi-bulk-start]').is_enabled()
    assert page.locator('[data-esxi-bulk-start]').inner_text().strip() == 'Start migrations (2)'
    assert len(checks(app)) == 1, 'a password is no part of the check'
    _shot(page, 'bulk-review.png')
    assert not app.errors, app.errors


def test_runtime_every_option_goes_into_the_request_and_start_sends_what_was_checked(bulk):
    app = bulk()
    page = app.page
    pick_target(page)
    page.locator('[data-esxi-bulk-width] [data-cr-cw-choice="4"]').click()
    page.locator('select[data-esxi-bulk-bridge]').select_option('vmbr1')
    page.locator('[data-esxi-bulk-vlan]').fill('20')
    page.locator('[data-cr-cw-field="transfer_mode"] [data-cr-cw-choice="snapshot_zero"]').click()
    page.locator('[data-cr-cw-field="verify"] [data-cr-cw-choice="full"]').click()
    page.locator('[data-esxi-bulk-user]').fill('migrator')
    page.locator('[data-esxi-bulk-password]').fill(ESXI_PW)
    for hook, on in (('wait', True), ('start-after', False), ('preserve-mac', False), ('allow-packages', False), ('remove-source', True)):
        box = page.locator(f'[data-esxi-bulk-{hook}]')
        box.check(force=True) if on else box.uncheck(force=True)
    next_step(page, 'windows')
    page.locator('[data-esxi-bulk-win-auto]').uncheck(force=True)
    page.locator('[data-esxi-bulk-win-auto]').check(force=True)
    page.locator('[data-esxi-bulk-virtio-iso]').fill('/var/lib/vz/template/iso/virtio-win.iso')
    page.locator('[data-esxi-bulk-two-stage]').uncheck(force=True)
    next_step(page, 'guests')
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    # numbered in order, then one changed by hand
    page.locator('[data-esxi-bulk-vmid-from]').fill('1300')
    page.locator('[data-esxi-bulk-vmid-fill]').click()
    assert page.locator('[data-esxi-bulk-vmid="vm-3"]').input_value() == '1301'
    page.locator('[data-esxi-bulk-vmid="vm-3"]').fill('1305')
    # win2025 opens to its own adapters and disks: its second adapter on dmz10 with a VLAN, its second disk left behind
    page.locator('[data-esxi-bulk-guest="vm-2"]').click()
    detail = page.locator('[data-esxi-bulk-guest-detail="vm-2"]')
    detail.wait_for(timeout=3000)
    detail.locator('[data-esxi-bulk-nic-bridge="1"]').select_option('dmz10')
    detail.locator('[data-esxi-bulk-nic-vlan="1"]').fill('30')
    detail.locator('[data-esxi-bulk-disk-storage="0"]').select_option('fast-lvm')
    detail.locator('[data-esxi-bulk-disk-skip="1"]').check()
    assert detail.locator('[data-esxi-bulk-disk-skip="0"]').count() == 0, 'the boot disk always comes along'
    page.locator('[data-esxi-bulk-guest="vm-2"] [data-esxi-bulk-own]').wait_for(timeout=2000)
    next_step(page, 'review')
    checked(page)
    last = checks(app)[-1]
    assert last == {
        'target_cluster': 'c1', 'target_node': 'pve1', 'target_storage': 'local-lvm', 'network_bridge': 'vmbr1',
        'net_vlan_tag': '20', 'transfer_mode': 'snapshot_zero', 'verify': 'full', 'start_after': False,
        'remove_source': True, 'wait_for_confirmation': True, 'preserve_mac': False, 'esxi_user': 'migrator',
        'allow_package_install': False, 'two_stage_boot': False, 'virtio_iso_path': '/var/lib/vz/template/iso/virtio-win.iso',
        'width': 4, 'dry_run': True,
        'vms': [{'vm_id': 'vm-2', 'target_vmid': 1300,
                 'nic_map': [{'index': 0, 'skip': False}, {'index': 1, 'skip': False, 'bridge': 'dmz10', 'vlan': '30'}],
                 'disk_map': [{'index': 0, 'skip': False, 'storage': 'fast-lvm'}, {'index': 1, 'skip': True}]},
                {'vm_id': 'vm-3', 'target_vmid': 1305}]}, last
    what = {r.get_attribute('data-esxi-bulk-what-row'): re.sub(r'\s+', ' ', r.inner_text()).strip()
            for r in page.locator('[data-esxi-bulk-what-row]').all()}
    assert what['width'].startswith('Migrations at once 4 at a time'), what
    assert 'Snapshot-Iterative, verify: Full' in what['mode'], what
    assert 'On confirmation, the VM stays off, the source guest is deleted on the ESXi host' in what['switch'], what
    _started(app)
    page.locator('[data-esxi-bulk-start]').click()
    page.locator('[data-esxi-group-row="run-new"]').wait_for(timeout=5000)
    sent = dict(starts(app)[-1])
    assert sent.pop('esxi_password') == ESXI_PW
    expect = dict(last)
    expect.pop('dry_run')
    assert sent == expect, 'Start sent something other than what the review checked'
    assert ESXI_PW not in page.evaluate(STORAGE_JS)
    assert not app.errors, app.errors


def test_runtime_after_the_start_the_run_is_its_group_row_opened(bulk):
    app = bulk()
    page = app.page
    pick_target(page)
    page.locator('[data-esxi-bulk-password]').fill(ESXI_PW)
    to_review(page)
    _started(app)
    page.locator('[data-esxi-bulk-start]').click()
    group = page.locator('[data-esxi-group-row="run-new"]')
    group.wait_for(timeout=5000)
    assert page.locator('[data-cr-upd-dialog="esxi-bulk"]').count() == 0
    assert page.locator('[data-esxi-tab="migrations"]').get_attribute('aria-selected') == 'true'
    assert group.get_attribute('aria-expanded') == 'true'
    page.locator('[data-esxi-group="run-new"] [data-esxi-bulk-item="vm-3"]').wait_for(timeout=3000)
    # the selection that went into it is gone
    page.locator('[data-esxi-tab="guests"]').click()
    assert page.locator('[data-esxi-bulk-bar]').count() == 0
    page.get_by_text('Bulk migration started').first.wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_a_guest_that_does_not_fit_holds_the_start_until_it_is_left_out(bulk):
    app = bulk(extra={('POST', BULK): (200, BAD_CHECK)})
    page = app.page
    pick_target(page)
    page.locator('[data-esxi-bulk-password]').fill(ESXI_PW)
    next_step(page, 'windows')
    next_step(page, 'guests')
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="problems"]').wait_for(timeout=5000)
    assert 'Problems: 1' in page.locator('[data-esxi-bulk-guest="vm-2"]').inner_text()
    # its row opens to what the check found
    page.locator('[data-esxi-bulk-guest="vm-2"]').click()
    assert REFUSED in page.locator('[data-esxi-bulk-guest-detail="vm-2"] .cr-callout-error').inner_text()
    next_step(page, 'review')
    checked(page, 'error')
    assert '1 of 2 guests do not fit as asked' in page.locator('[data-v2p-check="check"]').inner_text()
    review = page.locator('[data-esxi-bulk-review="vm-2"]')
    assert review.get_attribute('data-esxi-bulk-review-state') == 'problems' and REFUSED in review.inner_text()
    assert page.locator('[data-esxi-bulk-leave-out="vm-3"]').count() == 0, 'a guest that fits is not offered to leave out'
    start = page.locator('[data-esxi-bulk-start]')
    assert start.is_disabled()
    _shot(page, 'bulk-review-problems.png')
    n = len(checks(app))
    review.locator('[data-esxi-bulk-leave-out="vm-2"]').click()
    # one guest less is another request: the check before no longer counts
    page.locator('[data-v2p-check="check"][data-v2p-check-state="todo"]').wait_for(timeout=3000)
    assert start.is_disabled() and start.inner_text().strip() == 'Start migrations (1)'
    app.server.extra[('POST', BULK)] = (200, dict(CHECK, items=[LINUX_ITEM]))
    page.locator('[data-v2p-check-go="check"]').click()
    checked(page)
    assert checks(app)[-1]['vms'] == ['vm-3'] and len(checks(app)) == n + 1
    # no Windows guest is left: its step and its choices go
    assert steps(page) == ['1 Target and transfer', '2 Guests', '3 Review']
    assert start.is_enabled()
    assert not starts(app), 'started without a click'
    assert not app.errors, app.errors


def test_runtime_the_windows_preparation_in_the_guest_needs_a_login_that_goes_with_the_start_only(bulk):
    win_check = dict(CHECK, items=[dict(WIN_ITEM, guest_prep={'on': True, 'tools_running': False, 'os': 'Windows Server 2025'}),
                                   LINUX_ITEM])
    app = bulk(extra={('POST', BULK): (200, win_check)})
    page = app.page
    pick_target(page)
    page.locator('[data-esxi-bulk-password]').fill(ESXI_PW)
    next_step(page, 'windows')
    assert page.locator('[data-esxi-bulk-win-auto]').is_checked() and page.locator('[data-esxi-bulk-two-stage]').is_checked()
    assert page.locator('[data-esxi-bulk-win-count]').inner_text().strip() == 'Windows guests: 1'
    page.locator('[data-esxi-bulk-guest-prep-section] [data-cr-cw-fold="bulk-guest-prep"] button').first.click()
    page.locator('[data-esxi-bulk-guest-prep]').check(force=True)
    # Live Clone would copy what the preparation writes in the downtime: Auto, and it says so
    page.locator('[data-esxi-bulk-mode-switched]').wait_for(timeout=2000)
    next_step(page, 'guests')
    page.locator('[data-esxi-bulk-guest="vm-3"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    page.locator('[data-esxi-bulk-guest="vm-3"]').click()
    own = page.locator('[data-esxi-bulk-guest-login="vm-3"]')
    own.locator('[data-esxi-bulk-own-user]').fill('LAB\\deploy')
    own.locator('[data-esxi-bulk-own-password]').fill(OWN_PW)
    assert own.locator('[data-esxi-bulk-own-password]').get_attribute('type') == 'password'
    next_step(page, 'review')
    checked(page)
    assert checks(app)[-1]['guest_prep'] is True and checks(app)[-1]['transfer_mode'] == 'auto'
    # win2025 has no login of its own and the run has none: a point of the review, the way to the Windows step
    page.locator('[data-esxi-bulk-needs-login]').wait_for(timeout=2000)
    assert page.locator('[data-esxi-bulk-start]').is_disabled()
    assert page.locator('[data-esxi-bulk-win-tag="vm-2"]').inner_text().strip() == 'Windows: automatic'
    assert page.locator('[data-esxi-bulk-tools-tag="vm-2"]').inner_text().strip() == 'guest tools not running'
    page.locator('[data-v2p-check-go="login"]').click()
    page.locator('[data-esxi-bulk-step="windows"]').wait_for(timeout=3000)
    page.locator('[data-esxi-bulk-guest-user]').fill('Administrator')
    page.locator('[data-esxi-bulk-guest-password]').fill(RUN_PW)
    n = len(checks(app))
    to_step(page, 'review')
    page.locator('[data-esxi-bulk-start]:not([disabled])').wait_for(timeout=3000)
    assert len(checks(app)) == n, 'a login is no part of the check'
    for b in checks(app):
        text = repr(b)
        assert RUN_PW not in text and OWN_PW not in text and ESXI_PW not in text and 'guest_user' not in text
    stored = page.evaluate(STORAGE_JS)
    assert RUN_PW not in stored and OWN_PW not in stored
    _started(app)
    page.locator('[data-esxi-bulk-start]').click()
    page.locator('[data-esxi-group-row="run-new"]').wait_for(timeout=5000)
    sent = dict(starts(app)[-1])
    assert (sent.pop('guest_user'), sent.pop('guest_password'), sent.pop('esxi_password')) == ('Administrator', RUN_PW, ESXI_PW)
    assert sent['vms'] == ['vm-2', {'vm_id': 'vm-3', 'guest_user': 'LAB\\deploy', 'guest_password': OWN_PW}]
    assert not app.errors, app.errors


def test_runtime_linux_guests_only_have_no_windows_step_and_send_no_windows_choice(bulk):
    app = bulk(vms=('vm-1', 'vm-3'), extra={('GET', '/api/vmware/v1/vms/vm-1/migration-plan'): (200, W.LINUX_PLAN),
                                           ('POST', BULK): (200, dict(CHECK, items=[_item('vm-1', 'legacy01'), LINUX_ITEM]))})
    page = app.page
    assert steps(page) == ['1 Target and transfer', '2 Guests', '3 Review']
    pick_target(page)
    next_step(page, 'guests')
    page.locator('[data-esxi-bulk-guest="vm-1"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    body = checks(app)[-1]
    for k in ('install_virtio_drivers', 'two_stage_boot', 'guest_prep', 'virtio_iso_path', 'guest_user', 'esxi_password'):
        assert k not in body, k
    assert body['vms'] == ['vm-1', 'vm-3'] and body['width'] == 2 and body['verify'] == 'sample'
    assert not app.errors, app.errors


def test_runtime_a_check_the_server_refused_says_its_words_and_can_be_asked_again(bulk):
    app = bulk(extra={('POST', BULK): (400, {'error': "'foo' is not a setting of a bulk migration"})})
    page = app.page
    pick_target(page)
    next_step(page, 'windows')
    next_step(page, 'guests')
    failed = page.locator('[data-esxi-bulk-check-failed]')
    failed.wait_for(timeout=5000)
    assert "'foo' is not a setting of a bulk migration" in failed.inner_text()
    # the guests are still listed, as not checked: never as fitting
    assert guest_rows(page) == [['vm-2', 'unchecked'], ['vm-3', 'unchecked']]
    app.server.extra[('POST', BULK)] = (200, CHECK)
    failed.locator('[data-cr-nc-retry]').click()
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    assert page.locator('[data-esxi-bulk-check-failed]').count() == 0
    assert not app.errors, app.errors


def test_runtime_targets_that_could_not_be_read_say_so(bulk):
    app = bulk(vms=None, extra={('GET', '/api/vmware/v1/vms/vm-2/migration-plan'): (502, {'error': 'ESXi did not answer: read timed out'})})
    page = app.page
    P.open_host(page)
    page.locator('[data-esxi-bulk-pick="vm-2"]').check()
    page.locator('[data-esxi-bulk-pick="vm-3"]').check()
    page.locator('[data-esxi-bulk-open]').click()
    state = page.locator('[data-esxi-bulk-plan="error"]')
    state.wait_for(timeout=8000)
    assert 'ESXi did not answer: read timed out' in state.inner_text()
    assert page.locator('[data-esxi-bulk-next]').is_disabled()
    app.server.extra[('GET', '/api/vmware/v1/vms/vm-2/migration-plan')] = (200, W.WIN_PLAN)
    state.locator('[data-cr-nc-retry]').click()
    page.locator('[data-esxi-bulk-target-cluster]').wait_for(timeout=5000)
    assert not app.errors, app.errors


def test_runtime_a_refused_start_stays_with_the_servers_words(bulk):
    app = bulk()
    page = app.page
    pick_target(page)
    page.locator('[data-esxi-bulk-password]').fill(ESXI_PW)
    to_review(page)
    app.server.extra[('POST', BULK)] = (409, {'error': 'You have 3 bulk migrations running on this ESXi server already'})
    page.locator('[data-esxi-bulk-start]').click()
    err = page.locator('[data-esxi-bulk-start-error]')
    err.wait_for(timeout=5000)
    assert 'You have 3 bulk migrations running' in err.inner_text()
    assert page.locator('[data-cr-upd-dialog="esxi-bulk"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_a_click_beside_keeps_it_and_cancel_asks_before_choices_go(bulk):
    app = bulk()
    page = app.page
    page.locator('[data-esxi-bulk-password]').fill(ESXI_PW)
    page.mouse.click(6, 500)
    page.wait_for_timeout(250)
    assert page.locator('[data-esxi-bulk]').is_visible()
    assert page.locator('[data-esxi-bulk-password]').input_value() == ESXI_PW
    page.keyboard.press('Escape')
    page.locator('[data-cr-nc-confirm="esxi-bulk-leave"]').wait_for(timeout=3000)
    page.locator('[data-cr-nc-confirm-cancel="esxi-bulk-leave"]').click()
    assert page.locator('[data-esxi-bulk-password]').input_value() == ESXI_PW
    page.locator('[data-esxi-bulk-cancel]').click()
    page.locator('[data-cr-nc-confirm-go="esxi-bulk-leave"]').click()
    page.locator('[data-cr-upd-dialog="esxi-bulk"]').wait_for(state='detached', timeout=3000)
    # the selection stays for another try; the next dialog starts empty
    page.locator('[data-esxi-bulk-open]').click()
    page.locator('[data-esxi-bulk-password]').wait_for(timeout=8000)
    assert page.locator('[data-esxi-bulk-password]').input_value() == ''
    assert not app.errors, app.errors


def test_runtime_without_the_manage_right_the_source_stays(bulk):
    app = bulk(admin=False, permissions=['vmware.view', 'vmware.vm.view', 'vmware.vm.migrate'])
    page = app.page
    box = page.locator('[data-esxi-bulk-remove-source]')
    assert box.is_disabled() and not box.is_checked()
    assert 'vmware.vm.manage' in page.locator('[data-cr-ew-switch="remove_source"]').inner_text()
    pick_target(page)
    next_step(page, 'windows')
    next_step(page, 'guests')
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    assert checks(app)[-1]['remove_source'] is False
    assert not app.errors, app.errors


def test_runtime_live_mirror_says_how_many_at_once_suit_it(bulk):
    app = bulk()
    page = app.page
    page.locator('[data-cr-cw-field="verify"] [data-cr-cw-choice="full"]').click()
    page.locator('[data-cr-cw-field="transfer_mode"] [data-cr-cw-choice="sshfs_boot"]').click()
    # Live Mirror has no full verify: back to the spot check
    assert page.locator('[data-cr-cw-field="verify"] [data-cr-cw-choice="sample"]').get_attribute('aria-checked') == 'true'
    assert page.locator('[data-cr-cw-field="verify"] [data-cr-cw-choice="full"]').is_disabled()
    assert page.locator('[data-esxi-bulk-mirror-wide]').count() == 0
    page.locator('[data-esxi-bulk-width] [data-cr-cw-choice="3"]').click()
    page.locator('[data-esxi-bulk-mirror-wide]').wait_for(timeout=2000)
    assert not app.errors, app.errors


def test_runtime_a_guest_the_check_could_not_read_gets_its_adapters_from_the_next_check(bulk):
    unread = _item('vm-2', 'win2025', nics=0, disks=0, errors=['The guest could not be read on ESXi: read timed out'])
    app = bulk(extra={('POST', BULK): (200, dict(CHECK, ok=False, items=[unread, LINUX_ITEM]))})
    page = app.page
    pick_target(page)
    next_step(page, 'windows')
    next_step(page, 'guests')
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="problems"]').wait_for(timeout=5000)
    page.locator('[data-esxi-bulk-guest="vm-2"]').click()
    detail = page.locator('[data-esxi-bulk-guest-detail="vm-2"]')
    detail.wait_for(timeout=3000)
    assert detail.locator('[data-esxi-bulk-nic-vlan]').count() == 0
    # the host answers again: the check that read the guest brings its adapters and disks
    app.server.extra[('POST', BULK)] = (200, CHECK)
    page.locator('[data-esxi-bulk-check-again]').click()
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    detail.locator('[data-esxi-bulk-nic-vlan="1"]').wait_for(timeout=3000)
    # a VLAN typed for an adapter that is then left behind does not go: the server checks it
    detail.locator('[data-esxi-bulk-nic-vlan="1"]').fill('5000')
    detail.locator('[data-esxi-bulk-nic-skip="1"]').check()
    next_step(page, 'review')
    checked(page)
    vm2 = checks(app)[-1]['vms'][0]
    assert vm2 == {'vm_id': 'vm-2', 'nic_map': [{'index': 0, 'skip': False}, {'index': 1, 'skip': True}]}, vm2
    assert not app.errors, app.errors


def test_runtime_after_another_node_the_bridges_are_that_node_s(bulk):
    app = bulk()
    page = app.page

    def _inventory(route, request):
        if (json.loads(request.post_data or '{}')).get('target_node') == 'pve2':
            return route.fulfill(status=200, body=json.dumps(dict(W.DRY, available=W.PVE2)), headers={'Content-Type': 'application/json'})
        return route.fallback()
    page.route('**/api/vmware/v1/vms/vm-2/migrate', _inventory)
    pick_target(page)
    next_step(page, 'windows')
    next_step(page, 'guests')
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    # back on the target: pve2 has bridges of its own, the check of pve1 does not stand in for them
    to_step(page, 'target')
    page.locator('[data-esxi-bulk-target-node]').select_option('pve2')
    page.locator('[data-esxi-bulk-target-storage]').select_option('local-lvm')
    page.locator('select[data-esxi-bulk-bridge] option', has_text='vmbr7').wait_for(state='attached', timeout=5000)
    assert page.locator('select[data-esxi-bulk-bridge] option', has_text='dmz10 (vnet)').count() == 0
    assert not app.errors, app.errors


def test_runtime_it_speaks_german(bulk):
    app = bulk(language='de')
    page = app.page
    dlg = page.locator('[data-cr-upd-dialog="esxi-bulk"]')
    assert dlg.locator('.cr-sp-title').inner_text().strip() == '2 Gäste nach Proxmox VE migrieren'
    assert steps(page) == ['1 Ziel und Übertragung', '2 Windows', '3 Gäste', '4 Prüfen']
    pick_target(page)
    next_step(page, 'windows')
    next_step(page, 'guests')
    page.locator('[data-esxi-bulk-guest="vm-2"][data-esxi-bulk-guest-state="ok"]').wait_for(timeout=5000)
    assert 'Passt' in page.locator('[data-esxi-bulk-guest="vm-2"]').inner_text()
    next_step(page, 'review')
    checked(page)
    assert page.locator('[data-esxi-bulk-start]').inner_text().strip() == 'Migrationen starten (2)'
    assert page.locator('[data-esxi-bulk-start-why]').inner_text().strip() == 'Das ESXi-Passwort fehlt.'
    _shot(page, 'bulk-review-de.png')
    assert not app.errors, app.errors
