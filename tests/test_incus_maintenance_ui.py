"""Maintenance of an Incus member in the web UI (#542, phase 3a, A6).

The node card (Modern), the tree menu and the Actions menu of the member page (Corporate
Redesigned) and the host menu (Cloud) take an Incus member into maintenance through the
maintenance dialog in its Incus mode: no what-if is run (Incus evacuates the member itself), the
capacity preview of the member is read, the evacuation mode is one of cluster.evacuate's (or what
each guest says), and the dialog says that a guest with backups is moved away but not back. PUT
.../maintenance carries enable, skip_evacuation and the mode. Out of maintenance goes through the
restore dialog: DELETE .../maintenance, with ?restore_mode=skip when the guests are left where they
are. A refusal of the server (the last online member) is said. The Proxmox VE node of the same page
keeps the what-if, its evacuation options and its confirmation (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui3a.py. LW Dec 2026
"""
import copy

from _incus_ui3a import maint_task, open_app, say3a, seen, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import STATUS_MAP, _modern_cluster, _refused, _wait


def _in_maintenance(node='incus-1'):
    st = copy.deepcopy(STATUS_MAP)
    st[node]['maintenance_mode'] = True
    st[node]['maintenance_task'] = maint_task(node)
    return st


def _card_enter(app, node='incus-1'):
    page = _modern_cluster(app)
    card = page.locator('div.bg-proxmox-card', has=page.locator('h3', has_text=node)).last
    card.locator('button[title="Enter Maintenance Mode"]').first.click()
    dlg = page.locator('[data-testid="maint-dialog"]')
    dlg.wait_for(timeout=5000)
    return page, dlg


def test_runtime_modern_the_incus_dialog_sends_the_evacuation_mode(open_app):
    app = open_app(layout='modern')
    page, dlg = _card_enter(app)
    assert _wait(page, lambda: dlg.locator('[data-testid="maint-check"]').get_attribute('data-state') == 'fallback')
    # the preview of the member, no what-if and no plan of Proxmox VE
    assert seen(app, 'GET', '/nodes/incus-1/maintenance-preview')
    assert not [c for c in app.server.calls if c[1].endswith(('/whatif', '/maintenance-plan'))], app.server.calls
    assert dlg.locator('[data-incus-maint-preview]').count() == 1
    modes = [o.get_attribute('value') for o in dlg.locator('[data-incus-evac-mode] option').all()]
    assert modes == ['', 'auto', 'live-migrate', 'migrate', 'stop', 'stateful-stop', 'force-stop'], modes
    assert 'refresh-migrate' not in modes
    assert dlg.locator('[data-incus-evac-backups]').count() == 1
    assert say3a('incusMaintBackups') in dlg.inner_text()
    dlg.locator('[data-incus-evac-mode]').select_option('live-migrate')
    dlg.locator('[data-testid="maint-enable"]').click()
    assert _wait(page, lambda: writes(app, 'PUT', '/nodes/incus-1/maintenance'))
    body = writes(app, 'PUT', '/nodes/incus-1/maintenance')[0][2]
    assert body == {'enable': True, 'skip_evacuation': False, 'mode': 'live-migrate'}, body
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_modern_no_evacuation_sends_no_mode(open_app):
    app = open_app(layout='modern')
    page, dlg = _card_enter(app, 'incus-2')
    dlg.locator('[data-incus-evac-mode]').select_option('stop')
    dlg.locator('[data-incus-evac-skip]').check()
    assert dlg.locator('[data-incus-evac-skip-warn]').count() == 1
    assert dlg.locator('[data-incus-evac-mode]').is_disabled()
    dlg.locator('[data-testid="maint-enable"]').click()
    assert _wait(page, lambda: writes(app, 'PUT', '/nodes/incus-2/maintenance'))
    assert writes(app, 'PUT', '/nodes/incus-2/maintenance')[0][2] == {'enable': True, 'skip_evacuation': True}


def test_runtime_a_refused_evacuation_is_said(open_app):
    why = 'incus-1 is the last online member: Incus would stop its guests'
    app = open_app(layout='modern', answers={('PUT', r'/nodes/incus-1/maintenance$'): (409, {'error': why, 'code': 'INCUS_MAINTENANCE_REFUSED'})})
    page, dlg = _card_enter(app)
    dlg.locator('[data-testid="maint-enable"]').click()
    page.get_by_text(why).first.wait_for(timeout=6000)


def test_runtime_a_preview_that_did_not_come_is_said(open_app):
    app = open_app(layout='modern', reads={'preview': (503, {'error': 'the members of this cluster were not read'})})
    page, dlg = _card_enter(app)
    note = dlg.locator('[data-incus-maint-preview]')
    note.wait_for(timeout=5000)
    assert note.inner_text().strip() == say3a('incusMaintPreviewFailed')


def test_runtime_modern_an_evacuation_shows_what_incus_says_of_it(open_app):
    st = copy.deepcopy(STATUS_MAP)
    st['incus-1']['maintenance_mode'] = True
    st['incus-1']['maintenance_task'] = maint_task('incus-1', status='evacuating', migrated_vms=0, progress_percent=0.0,
                                                   current_vm={'vmid': 100, 'name': 'web1', 'progress': 'Migrating "web1" in project "default"'},
                                                   note='1 running guest(s) stop on incus-1, as the mode or their cluster.evacuate says')
    app = open_app(layout='modern', status_map=st)
    page = _modern_cluster(app)
    card = page.locator('div.bg-proxmox-card', has=page.locator('h3', has_text='incus-1')).last
    card.locator('[data-incus-evac-progress]').wait_for(timeout=5000)
    assert card.locator('[data-incus-evac-progress]').inner_text().strip() == 'Migrating "web1" in project "default"'
    assert 'stop on incus-1' in card.locator('[data-incus-evac-note]').inner_text()


def test_runtime_modern_the_restore_dialog_and_its_skip(open_app):
    app = open_app(layout='modern', status_map=_in_maintenance())
    page = _modern_cluster(app)
    card = page.locator('div.bg-proxmox-card', has=page.locator('h3', has_text='incus-1')).last
    # the full menu of a member in maintenance: update and exit, no reboot, shutdown, move or remove
    card.locator('button', has_text='Exit Maintenance Mode').first.wait_for(timeout=5000)
    assert card.locator('[data-node-update="incus-1"]').count() == 1
    texts = card.inner_text()
    for gone in ('Reboot Node', 'Shutdown Node', 'Move to Cluster', 'Remove'):
        assert gone not in texts, gone
    card.locator('button', has_text='Exit Maintenance Mode').first.click()
    dlg = page.locator('[data-incus-restore="incus-1"]')
    dlg.wait_for(timeout=5000)
    dlg.locator('[data-incus-restore-skip]').check()
    dlg.locator('[data-incus-restore-go]').click()
    assert _wait(page, lambda: writes(app, 'DELETE', '/nodes/incus-1/maintenance'))
    assert writes(app, 'DELETE', '/nodes/incus-1/maintenance')[0][1] == {'restore_mode': 'skip'}
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_modern_guests_incus_stopped_in_place_are_said_as_such(open_app):
    """A guest Incus could not move it stopped on the member: the card says that, not the text of
    Proxmox VE that the guests will be stopped by the reboot (an update reboots a member only
    when it is due)."""
    st = copy.deepcopy(STATUS_MAP)
    st['incus-1']['maintenance_mode'] = True
    st['incus-1']['maintenance_acknowledged'] = True
    st['incus-1']['maintenance_task'] = maint_task('incus-1', status='completed_with_errors', migrated_vms=1,
                                                   acknowledged=True,
                                                   failed_vms=[{'vmid': 102, 'name': 'vm1', 'error': 'a proxy device'}])
    app = open_app(layout='modern', status_map=st)
    page = _modern_cluster(app)
    card = page.locator('div.bg-proxmox-card', has=page.locator('h3', has_text='incus-1')).last
    card.locator('button', has_text='Exit Maintenance Mode').first.wait_for(timeout=5000)
    text = card.inner_text()
    assert say3a('incusVmsStayStopped').replace('{n}', '1') in text, text
    assert say3a('vmsWillBeStopped') not in text, text
    assert not app.errors, app.errors


def test_runtime_a_full_restore_sends_no_mode(open_app):
    app = open_app(layout='modern', status_map=_in_maintenance())
    page = _modern_cluster(app)
    card = page.locator('div.bg-proxmox-card', has=page.locator('h3', has_text='incus-1')).last
    card.locator('button', has_text='Exit Maintenance Mode').first.click()
    page.locator('[data-incus-restore-go]').click()
    assert _wait(page, lambda: writes(app, 'DELETE', '/nodes/incus-1/maintenance'))
    assert writes(app, 'DELETE', '/nodes/incus-1/maintenance')[0][1] == {}


def test_runtime_corporate_redesigned_the_member_page_and_the_tree(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.wait_for_timeout(300)
    page.locator('.corp-tree-child', has_text='incus-1').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    items = [x.strip() for x in menu.locator('.corp-ctx-item').all_inner_texts() if x.strip()]
    # its shell is the Shell tab of its page (test_incus_node_shell_syslog_ui.py), not the node console of Proxmox VE
    assert items == ['New VM', 'New Container', 'Enter Maintenance Mode', 'Add to favorites', 'Refresh'], items
    menu.locator('.corp-ctx-item', has_text='Enter Maintenance Mode').first.click()
    dlg = page.locator('[data-testid="maint-dialog"]')
    dlg.wait_for(timeout=5000)
    assert dlg.locator('[data-incus-evac]').count() == 1
    dlg.locator('[data-testid="maint-cancel"]').click()

    # the member page: Maintenance and Update in its Actions menu, no reboot or shutdown
    page.locator('.corp-tree-child', has_text='incus-1').first.click()
    head = page.locator('[data-cr-objhead]').first
    head.wait_for(timeout=10000)
    head.locator('button', has_text='Actions').first.click()
    acts = page.locator('.corp-dropdown').first
    acts.wait_for(timeout=3000)
    labels = [x.strip() for x in acts.locator('button').all_inner_texts() if x.strip()]
    assert 'Reboot Node' not in labels and 'Shutdown Node' not in labels, labels
    assert acts.locator('[data-corp-node-update]').count() == 1
    acts.locator('[data-incus-node-maint="enter"]').click()
    dlg.wait_for(timeout=5000)
    dlg.locator('[data-incus-evac-mode]').select_option('migrate')
    dlg.locator('[data-testid="maint-enable"]').click()
    assert _wait(page, lambda: writes(app, 'PUT', '/nodes/incus-1/maintenance'))
    assert writes(app, 'PUT', '/nodes/incus-1/maintenance')[0][2]['mode'] == 'migrate'
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_cloud_the_host_menu_has_maintenance_and_update(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Hosts', exact=True).first.click()
    page.locator('.cloud-node-card').first.wait_for(timeout=8000)
    page.locator('.cloud-node-card').first.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    items = [x.strip() for x in menu.locator('.cloud-menu-item').all_inner_texts() if x.strip()]
    # the update only from maintenance: the route refuses it otherwise
    assert items == ['Manage host', 'Maintenance mode'], items
    menu.locator('.cloud-menu-item', has_text='Maintenance mode').first.click()
    dlg = page.locator('[data-testid="maint-dialog"]')
    dlg.wait_for(timeout=5000)
    assert dlg.locator('[data-incus-evac]').count() == 1
    dlg.locator('[data-testid="maint-enable"]').click()
    assert _wait(page, lambda: writes(app, 'PUT', '/nodes/incus-1/maintenance'))
    assert writes(app, 'PUT', '/nodes/incus-1/maintenance')[0][2] == {'enable': True, 'skip_evacuation': False}
    assert not _refused(app), _refused(app)


def test_runtime_cloud_a_member_in_maintenance_has_its_update_in_the_host_menu(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM], status_map=_in_maintenance())
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Hosts', exact=True).first.click()
    card = page.locator('.cloud-node-card', has_text='incus-1').first
    card.wait_for(timeout=8000)
    card.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    items = [x.strip() for x in menu.locator('.cloud-menu-item').all_inner_texts() if x.strip()]
    assert items[0] == 'Manage host' and items[-1] == 'Update (apt)' and len(items) == 3, items


def test_runtime_modern_a_failed_evacuation_keeps_its_restore(open_app):
    """An evacuation that failed stays registered while the member is online again and some guests
    moved: the card offers the restore that brings them back, and no update."""
    st = copy.deepcopy(STATUS_MAP)
    st['incus-1']['maintenance_mode'] = True
    st['incus-1']['maintenance_task'] = maint_task('incus-1', status='failed', migrated_vms=1,
                                                   error='Incus could not evacuate incus-1, the member is online again')
    app = open_app(layout='modern', status_map=st)
    page = _modern_cluster(app)
    card = page.locator('div.bg-proxmox-card', has=page.locator('h3', has_text='incus-1')).last
    card.locator('[data-incus-evac-restore="incus-1"]').first.wait_for(timeout=5000)
    assert 'the member is online again' in card.inner_text()
    assert card.locator('[data-node-update="incus-1"]').count() == 0
    card.locator('[data-incus-evac-restore="incus-1"]').first.click()
    page.locator('[data-incus-restore-go]').click()
    assert _wait(page, lambda: writes(app, 'DELETE', '/nodes/incus-1/maintenance'))
    assert not app.errors, app.errors


def test_runtime_a_proxmox_node_keeps_the_what_if_and_its_options(open_app):
    """Counterproof: the PVE node of the same page asks the what-if and its plan, and shows no Incus mode."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.wait_for_timeout(400)
    page.locator('button[title="Enter Maintenance Mode"]').first.click()
    dlg = page.locator('[data-testid="maint-dialog"]')
    dlg.wait_for(timeout=5000)
    assert _wait(page, lambda: any(c[1] == '/api/clusters/c1/whatif' for c in app.server.calls))
    assert _wait(page, lambda: any(c[1].endswith('/nodes/pve1/maintenance-plan') for c in app.server.calls))
    assert dlg.locator('[data-incus-evac]').count() == 0 and dlg.locator('[data-incus-maint-preview]').count() == 0
