"""The move of an Incus guest to another member in the web UI (#542, phase 3a, A6).

The guest list (Modern), the tree menu (Corporate Redesigned) and the Actions menu of a row (Cloud)
offer Migrate for an Incus guest, and it opens the Incus dialog (IncusMigrateModal, vm_modals.js):
it reads GET .../migrate-check once for the guest and again for the member picked, nothing of the
Proxmox VE config, and sends POST .../migrate with the member, online for a live move and restart
for a running guest that moves cold. A running VM that Incus can move live moves live unless the
tick is taken off; a running container, or a VM that cannot, is sent only with restart ticked; a
block of the check (a guest with backups) keeps the move from being sent; a check that did not come
is said, and then only the move with restart is offered. The bulk dialog of an Incus cluster has
no local-disk tick and no Check, and sends restart. The Proxmox VE guest of the same page keeps its
own dialog (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui3a.py. LW Dec 2026
"""
import pytest

from _incus_ui3a import BACKUPS_BLOCK, NOT_STATEFUL, open_app, say3a, seen, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait


def _list(app, cluster='Lab', guest='vm1'):
    page = app.page
    if cluster == 'Lab':
        _modern_cluster(app)
    else:
        page.get_by_text(cluster, exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text(guest, exact=True).first.wait_for(timeout=8000)
    return page


def _row_migrate(page, guest):
    row = page.locator('tr', has=page.get_by_text(guest, exact=True)).first
    row.locator('button[title="Migrate"]').first.click()


def _dialog(page, vmid):
    dlg = page.locator(f'[data-incus-migrate="{vmid}"]')
    dlg.wait_for(timeout=6000)
    return dlg


def _checked(page, dlg):
    return _wait(page, lambda: dlg.get_attribute('data-incus-mig-check') in ('ok', 'error'))


def test_runtime_modern_a_running_vm_moves_live_to_the_member_picked(open_app):
    app = open_app(layout='modern')
    page = _list(app)
    _row_migrate(page, 'vm1')
    dlg = _dialog(page, 102)
    assert _checked(page, dlg)
    # the members but its own, and the move check of the guest; no config of Proxmox VE is read
    opts = dlg.locator('[data-incus-mig-target] option').all_inner_texts()
    assert [o for o in opts if o.startswith('incus-')] == ['incus-1', 'incus-3'], opts
    assert seen(app, 'GET', '/vms/incus-2/qemu/102/migrate-check') == [('/vms/incus-2/qemu/102/migrate-check', {})]
    assert not [c for c in app.server.calls if c[1].endswith('/config')], app.server.calls
    assert dlg.locator('[data-incus-mig-go]').is_disabled()
    dlg.locator('[data-incus-mig-target]').select_option('incus-1')
    assert _wait(page, lambda: ('/vms/incus-2/qemu/102/migrate-check', {'target': 'incus-1'})
                 in seen(app, 'GET', '/migrate-check'))
    assert _checked(page, dlg)
    live = dlg.locator('[data-incus-mig-live]')
    assert live.get_attribute('data-incus-mig-live') == 'ok' and live.is_checked()
    assert dlg.locator('[data-incus-mig-restart]').count() == 0
    dlg.locator('[data-incus-mig-go]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/migrate'))
    path, _q, body = writes(app, 'POST', '/migrate')[0]
    assert path == '/vms/incus-2/qemu/102/migrate'
    assert body['target'] == 'incus-1' and body['online'] is True and body['restart'] is False, body
    assert body['targetstorage'] is None, body
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_modern_a_cold_move_of_a_running_guest_needs_restart(open_app):
    app = open_app(layout='modern')
    page = _list(app, guest='web1')
    _row_migrate(page, 'web1')
    dlg = _dialog(page, 100)
    dlg.locator('[data-incus-mig-target]').select_option('incus-2')
    assert _checked(page, dlg)
    # a container has no live move, and its INCUS_RUNNING block is what restart answers
    assert dlg.locator('[data-incus-mig-live]').count() == 0 and dlg.locator('[data-incus-mig-ct]').count() == 1
    assert dlg.locator('[data-incus-mig-block]').count() == 0
    assert dlg.locator('[data-incus-mig-soft="INCUS_RUNNING"]').count() == 1
    go = dlg.locator('[data-incus-mig-go]')
    assert go.is_disabled()
    dlg.locator('[data-incus-mig-restart]').check()
    assert not go.is_disabled()
    go.click()
    assert _wait(page, lambda: writes(app, 'POST', '/migrate'))
    _path, _q, body = writes(app, 'POST', '/migrate')[0]
    assert body['online'] is False and body['restart'] is True and body['target'] == 'incus-2', body
    assert not app.errors, app.errors


def test_runtime_a_vm_without_live_is_moved_cold_with_restart_only(open_app):
    """The check says it cannot move live (migration.stateful): no live tick, restart needed."""
    check = {'supported': True, 'live_ok': False, 'blocks': [dict(NOT_STATEFUL)], 'warnings': ['The guest is copied']}
    app = open_app(layout='modern', checks={102: check})
    page = _list(app)
    _row_migrate(page, 'vm1')
    dlg = _dialog(page, 102)
    dlg.locator('[data-incus-mig-target]').select_option('incus-1')
    assert _checked(page, dlg)
    live = dlg.locator('[data-incus-mig-live]')
    assert live.get_attribute('data-incus-mig-live') == 'no' and live.is_disabled() and not live.is_checked()
    assert NOT_STATEFUL['text'] in dlg.locator('[data-incus-mig-live-why]').inner_text()
    assert 'The guest is copied' in dlg.locator('[data-incus-mig-warning]').inner_text()
    assert dlg.locator('[data-incus-mig-go]').is_disabled()
    dlg.locator('[data-incus-mig-restart]').check()
    dlg.locator('[data-incus-mig-go]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/migrate'))
    body = writes(app, 'POST', '/migrate')[0][2]
    assert body['online'] is False and body['restart'] is True, body


def test_runtime_a_guest_with_backups_is_not_sent(open_app):
    check = {'supported': True, 'live_ok': True, 'blocks': [dict(BACKUPS_BLOCK)], 'warnings': []}
    app = open_app(layout='modern', checks={102: check})
    page = _list(app)
    _row_migrate(page, 'vm1')
    dlg = _dialog(page, 102)
    # the block of the guest shows before a member is picked
    dlg.locator('[data-incus-mig-block="INCUS_HAS_BACKUPS"]').wait_for(timeout=5000)
    assert BACKUPS_BLOCK['text'] in dlg.inner_text()
    dlg.locator('[data-incus-mig-target]').select_option('incus-1')
    assert _checked(page, dlg)
    assert dlg.locator('[data-incus-mig-go]').is_disabled()
    page.wait_for_timeout(300)
    assert not writes(app, 'POST', '/migrate')


def test_runtime_a_paused_guest_is_not_moved_with_restart(open_app):
    """INCUS_RUNNING of a paused guest is no block restart lifts: Incus wants it resumed or stopped."""
    why = 'CT 104 is paused: resume or stop it before it moves'
    check = {'supported': True, 'live_ok': False, 'blocks': [{'code': 'INCUS_RUNNING', 'text': why}], 'warnings': []}
    app = open_app(layout='modern', checks={104: check})
    page = _list(app, guest='cold1')
    _row_migrate(page, 'cold1')
    dlg = _dialog(page, 104)
    dlg.locator('[data-incus-mig-target]').select_option('incus-2')
    assert _checked(page, dlg)
    assert dlg.locator('[data-incus-mig-block="INCUS_RUNNING"]').inner_text().strip() == why
    assert dlg.locator('[data-incus-mig-restart]').count() == 0 and dlg.locator('[data-incus-mig-go]').is_disabled()


def test_runtime_a_check_that_did_not_come_is_said_and_offers_restart_only(open_app):
    answers = [(503, {'error': 'Incus did not answer in time'})]
    app = open_app(layout='modern', checks={102: lambda target: answers[0] if answers else None})
    page = _list(app)
    _row_migrate(page, 'vm1')
    dlg = _dialog(page, 102)
    dlg.locator('[data-incus-mig-target]').select_option('incus-1')
    err = dlg.locator('[data-incus-read-error]')
    err.wait_for(timeout=5000)
    assert 'Incus did not answer in time' in err.inner_text()
    # no live move on a check that was not read, and it is never "nothing blocks"
    live = dlg.locator('[data-incus-mig-live]')
    assert live.is_disabled() and not live.is_checked()
    assert dlg.locator('[data-incus-mig-go]').is_disabled()
    answers.clear()
    err.locator('button').click()
    assert _wait(page, lambda: dlg.get_attribute('data-incus-mig-check') == 'ok')
    assert dlg.locator('[data-incus-mig-live]').is_checked() and not dlg.locator('[data-incus-mig-go]').is_disabled()


def test_runtime_modern_the_bulk_dialog_of_an_incus_cluster(open_app):
    app = open_app(layout='modern')
    page = _list(app)
    page.locator('table tbody input[type="checkbox"]').nth(0).check()
    page.locator('table tbody input[type="checkbox"]').nth(2).check()
    page.locator('[data-bulk="migrate"]').first.click()
    modal = page.locator('[data-testid="bulk-migrate-modal"]')
    modal.wait_for(timeout=5000)
    assert modal.locator('[data-testid="bulk-migrate-local"]').count() == 0
    assert modal.locator('[data-testid="bulk-migrate-check"]').count() == 0
    assert modal.locator('[data-incus-bulk-note]').count() == 1
    modal.locator('[data-testid="bulk-migrate-target"]').select_option('incus-3')
    modal.locator('[data-incus-bulk-restart]').check()
    modal.locator('[data-testid="bulk-migrate-run"]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/vms/bulk-migrate'))
    body = writes(app, 'POST', '/vms/bulk-migrate')[0][2]
    assert body['target'] == 'incus-3' and body['restart'] is True and body['with_local_disks'] is False, body
    assert len(body['vms']) == 2, body
    assert not [c for c in app.server.calls if c[1].endswith('/migration-preflight')]
    assert not _refused(app), _refused(app)


def test_runtime_corporate_redesigned_the_tree_menu_moves_an_incus_guest(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.wait_for_timeout(300)
    page.locator('.corp-tree-child', has_text='vm1').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    items = [x.strip() for x in menu.locator('.corp-ctx-item').all_inner_texts() if x.strip()]
    assert items == ['Power', 'Console', 'Settings', 'Migrate', 'Clone', 'Snapshot', 'Add to favorites', 'Delete'], items
    menu.locator('.corp-ctx-item', has_text='Migrate').first.click()
    dlg = _dialog(page, 102)
    assert dlg.get_attribute('class').startswith('corp-vm-modal-overlay')
    dlg.locator('[data-incus-mig-target]').select_option('incus-1')
    assert _checked(page, dlg)
    dlg.locator('[data-incus-mig-go]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/vms/incus-2/qemu/102/migrate'))
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_move_of_a_guest_of_another_cluster_offers_its_members(open_app):
    """A guest of a cluster other than the one selected (its sidebar menu): the members it may move
    to are that cluster's, read from there, not the nodes of the selected one."""
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='web1').first.wait_for(timeout=8000)
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('.corp-tree-child', has_text='web1').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.corp-ctx-item', has_text='Migrate').first.click()
    dlg = _dialog(page, 100)
    opts = dlg.locator('[data-incus-mig-target] option')
    assert _wait(page, lambda: opts.all_inner_texts()[1:] == ['incus-2', 'incus-3']), opts.all_inner_texts()
    assert ('GET', '/api/clusters/i1/nodes-status') in app.server.calls
    assert not app.errors, app.errors


def test_runtime_a_move_offers_the_members_of_the_tree_when_their_list_may_not_be_read(open_app):
    """nodes-status wants node.view, which a role that may move guests need not have: the members
    the tree has of the guest's cluster are offered then, and nothing is said to be missing."""
    import re
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.route(re.compile(r'.*/api/clusters/i1/nodes-status$'), lambda route: route.fulfill(
        status=403, body='{"error": "Permission denied"}', headers={'Content-Type': 'application/json'}))
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='web1').first.wait_for(timeout=8000)
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('.corp-tree-child', has_text='web1').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.corp-ctx-item', has_text='Migrate').first.click()
    dlg = _dialog(page, 100)
    opts = dlg.locator('[data-incus-mig-target] option')
    assert _wait(page, lambda: opts.all_inner_texts()[1:] == ['incus-2', 'incus-3']), opts.all_inner_texts()
    assert dlg.locator('[data-incus-mig-members-unread]').count() == 0
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_move_reads_the_members_when_the_metrics_of_the_cluster_name_none(open_app, layout):
    """A role may move guests and read the nodes (vm.migrate, node.view) without cluster.view: the
    metrics of the selected cluster are refused and name no node. The dialog (of the guest list, of
    the tree menu) reads the members from nodes-status then, it offers no empty list. LW Dec 2026"""
    import re
    app = open_app(layout=layout)
    page = app.page
    page.route(re.compile(r'.*/api/clusters/i1/metrics(\?.*)?$'), lambda route: route.fulfill(
        status=403, body='{"error": "Permission denied"}', headers={'Content-Type': 'application/json'}))
    if layout == 'modern':
        page.get_by_text('Lab', exact=True).first.click()
        page.locator('button', has_text='Resources').first.click()
        page.locator('button[title="List View"]').first.click()
        page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
        _row_migrate(page, 'vm1')
        dlg, want = _dialog(page, 102), ['incus-1', 'incus-3']
    else:
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('.corp-tree-child', has_text='web1').first.click(button='right')
        menu = page.locator('.corp-context-menu').first
        menu.wait_for(timeout=3000)
        menu.locator('.corp-ctx-item', has_text='Migrate').first.click()
        dlg, want = _dialog(page, 100), ['incus-2', 'incus-3']
    opts = dlg.locator('[data-incus-mig-target] option')
    assert _wait(page, lambda: [o for o in opts.all_inner_texts() if o.startswith('incus-')] == want), \
        opts.all_inner_texts()
    assert ('GET', '/api/clusters/i1/nodes-status') in app.server.calls
    assert dlg.locator('[data-incus-mig-members-unread]').count() == 0
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_the_guest_page_offers_migrate(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='web1').first.click()
    page.locator('[data-cr-objhead]').first.wait_for(timeout=10000)
    page.locator('[data-cr-objhead] button', has_text='Actions').first.click()
    page.locator('[data-incus-tool="migrate"]').first.click()
    dlg = _dialog(page, 100)
    assert _checked(page, dlg)
    assert dlg.locator('[data-incus-mig-ct]').count() == 1
    assert not app.errors, app.errors


def test_runtime_cloud_the_actions_menu_moves_an_incus_guest(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Virtual Machines').first.click()
    page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('vm1', exact=True)).first.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.cloud-menu-item', has_text='Migrate').first.click()
    dlg = _dialog(page, 102)
    dlg.locator('[data-incus-mig-target]').select_option('incus-3')
    assert _checked(page, dlg)
    dlg.locator('[data-incus-mig-go]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/vms/incus-2/qemu/102/migrate'))
    assert writes(app, 'POST', '/migrate')[0][2]['target'] == 'incus-3'
    assert not _refused(app), _refused(app)


def test_runtime_a_proxmox_guest_keeps_the_proxmox_dialogs(open_app):
    """Counterproof: the PVE guest of the same page opens the Proxmox VE dialog, which reads its config,
    and its bulk dialog keeps the local-disk tick and the Check."""
    app = open_app(layout='modern')
    page = _list(app, cluster='Testi', guest='web01')
    _row_migrate(page, 'web01')
    page.get_by_text(say3a('migrateVm') if say3a('migrateVm') != 'migrateVm' else 'Migrate VM').first.wait_for(timeout=5000)
    assert page.locator('[data-incus-migrate]').count() == 0
    assert _wait(page, lambda: any(c[1] == '/api/clusters/c1/vms/pve1/qemu/100/config' for c in app.server.calls))
    page.keyboard.press('Escape')
    page.locator('button', has_text='Cancel').first.click()
    page.locator('table tbody input[type="checkbox"]').first.check()
    page.locator('[data-bulk="migrate"]').first.click()
    modal = page.locator('[data-testid="bulk-migrate-modal"]')
    modal.wait_for(timeout=5000)
    assert modal.locator('[data-testid="bulk-migrate-local"]').count() == 1
    assert modal.locator('[data-testid="bulk-migrate-check"]').count() == 1
    assert modal.locator('[data-incus-bulk-restart]').count() == 0
