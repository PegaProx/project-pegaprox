"""The updates of the members of an Incus cluster in the web UI (#542, phase 3a, A6).

The update manager (UpdateManagerSection, security.js) is there for an Incus cluster: in its
Settings tab (Modern), as the Updates page (Corporate Redesigned, which mounts it in its frame: the
overview the page is drawn from leaves Incus clusters out) and as the Updates page of Cloud. The
check goes by POST .../updates/check, a member whose list was not read is a failed check and never
"up to date", the rolling run is started by POST .../updates/rolling without the local-disk and
Ceph options of Proxmox VE (an Incus guest takes its disks along, and Incus has no Ceph gate here)
and says how a member is evacuated, upgraded and proven rebooted. A member in maintenance is updated
from its node card by POST .../nodes/<member>/update. The Proxmox VE cluster of the same page keeps
its section with those options (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui3a.py. LW Dec 2026
"""
import copy
import re

import pytest

from _incus_ui3a import maint_task, open_app, say3a, seen, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import NOW, STATUS_MAP, _modern_cluster, _refused, _wait


def _settings(app, cluster='Lab'):
    page = app.page
    if cluster == 'Lab':
        _modern_cluster(app)
    else:
        page.get_by_text(cluster, exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Settings').first.click()
    sec = page.locator('[data-update-kind]').first
    sec.wait_for(timeout=8000)
    return page, sec


def test_runtime_modern_the_settings_have_the_update_manager_of_the_members(open_app):
    app = open_app(layout='modern')
    page, sec = _settings(app)
    assert sec.get_attribute('data-update-kind') == 'incus'
    # balancing and SMBIOS stay out, and the note no longer names the update manager
    note = page.locator('[data-incus-settings-na]')
    # LW Dec 2026 (phase 3b, B5) - nor the balancer, which an Incus cluster has since 3b (test_incus_ha_balancer_ui.py)
    assert note.inner_text().strip() == say3a('incusSettingsNaBal')
    assert page.locator('[data-incus-updates-note]').count() == 1
    # no cached check: the section checks once on its own
    assert _wait(page, lambda: writes(app, 'POST', '/updates/check'))
    sec.locator('h3', has_text='Update Manager').first.click()
    sec.get_by_text('incus-1').first.wait_for(timeout=5000)
    # a member whose list was not read is a failed check, never up to date
    text = sec.inner_text()
    row3 = text[text.index('incus-3'):]
    assert say3a('checkFailed') in row3.split('\n')[1], row3[:200]
    sec.locator('button', has_text='Start Rolling Update').first.click()
    dlg = page.locator('[data-testid="rolling-confirm"]')
    dlg.wait_for(timeout=5000)
    assert dlg.locator('[data-incus-rolling-note]').count() == 1
    dlg.locator('button', has_text='Advanced Options').first.click()
    # no Ceph gate (its select) and no local-disk tick
    assert dlg.locator('option[value="degraded"]').count() == 0 and say3a('allowLocalDisks') not in dlg.inner_text()
    assert dlg.locator('option[value="1800"]').count() >= 1          # the advanced options are open
    dlg.locator('button', has_text='Start Rolling Update').last.click()
    assert _wait(page, lambda: writes(app, 'POST', '/updates/rolling'))
    body = writes(app, 'POST', '/updates/rolling')[0][2]
    assert body['allow_local_disks'] is False and body['ceph_health_gate'] == 'off', body
    assert body['include_reboot'] is True, body
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_modern_the_update_manager_of_an_incus_cluster_asks_no_overview(open_app):
    """The overview leaves Incus clusters out and an Incus cluster has no PBS rows: the section
    of an Incus cluster does not read it (the Proxmox VE one does, for its PBS rows)."""
    def overviews():
        return len([c for c in app.server.calls if c[1] == '/api/updates-overview'])
    app = open_app(layout='modern')
    page = _modern_cluster(app)
    page.wait_for_timeout(1000)
    before = overviews()
    page.locator('button', has_text='Settings').first.click()
    page.locator('[data-update-kind="incus"]').first.wait_for(timeout=8000)
    assert _wait(page, lambda: writes(app, 'POST', '/updates/check'))
    page.wait_for_timeout(500)
    assert overviews() == before, (before, overviews())


def test_runtime_corporate_redesigned_the_updates_page_of_an_incus_cluster(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tab="updates"]').first.wait_for(timeout=8000)
    page.locator('[data-cr-tab="updates"]').first.click()
    upd = page.locator('[data-cr-updates]')
    upd.wait_for(timeout=8000)
    assert upd.get_attribute('data-cr-upd-state') == 'incus'
    assert upd.locator('[data-update-kind="incus"]').count() == 1
    assert say3a('incusUpdatesNa') not in upd.inner_text()
    assert _wait(page, lambda: writes(app, 'POST', '/updates/check'))
    # the settings link to it
    page.locator('[data-cr-tab="settings"]').first.click()
    page.locator('[data-incus-updates] [data-cr-upd-link]').first.wait_for(timeout=5000)
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_cloud_the_updates_page_is_there_for_an_incus_cluster(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    nav = [x.strip() for x in page.locator('.cloud-nav-item').all_inner_texts()]
    assert 'Update Manager' in nav, nav
    page.locator('.cloud-nav-item', has_text='Update Manager').first.click()
    page.locator('[data-update-kind="incus"]').first.wait_for(timeout=8000)
    assert _wait(page, lambda: writes(app, 'POST', '/updates/check'))
    assert not _refused(app), _refused(app)


def test_runtime_modern_a_member_in_maintenance_is_updated_from_its_card(open_app):
    st = copy.deepcopy(STATUS_MAP)
    st['incus-2']['maintenance_mode'] = True
    st['incus-2']['maintenance_task'] = maint_task('incus-2')
    app = open_app(layout='modern', status_map=st)
    page = _modern_cluster(app)
    card = page.locator('div.bg-proxmox-card', has=page.locator('h3', has_text='incus-2')).last
    card.locator('[data-node-update="incus-2"]').first.click()
    page.locator('button', has_text='Start Update').last.click()
    assert _wait(page, lambda: writes(app, 'POST', '/nodes/incus-2/update'))
    assert writes(app, 'POST', '/nodes/incus-2/update')[0][2] == {'reboot': True}
    assert not _refused(app), _refused(app)


def test_runtime_modern_the_card_of_a_member_shows_its_update_and_why_it_failed(open_app):
    """The node status of a member carries its update_task as on Proxmox VE (incus_nodes.py): the
    card draws the banner, the last lines and the failure from it."""
    st = copy.deepcopy(STATUS_MAP)
    st['incus-2']['maintenance_mode'] = True
    st['incus-2']['maintenance_task'] = maint_task('incus-2')
    st['incus-2']['is_updating'] = True
    st['incus-2']['update_task'] = {'node': 'incus-2', 'status': 'failed', 'phase': 'apt_update', 'reboot': True,
                                    'error': 'apt-get on incus-2 ended with exit code 100: E: Could not get lock',
                                    'output_lines': [{'time': NOW, 'text': 'SSH connection established'},
                                                     {'time': NOW, 'text': 'Running apt-get update...'}],
                                    'packages_upgraded': 0}
    app = open_app(layout='modern', status_map=st)
    page = _modern_cluster(app)
    card = page.locator('div.bg-proxmox-card', has=page.locator('h3', has_text='incus-2')).last
    card.get_by_text('E: Could not get lock').first.wait_for(timeout=8000)
    text = card.inner_text()
    assert say3a('updateFailed') in text and 'Running apt-get update...' in text, text
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_the_update_question_reads_the_members_own_list(open_app):
    """The overview the question reads on Proxmox VE leaves Incus clusters out: the member's own
    list (GET .../nodes/<member>/apt/updates) says how many and that a kernel is among them, so
    the reboot is ticked."""
    st = copy.deepcopy(STATUS_MAP)
    st['incus-1']['maintenance_mode'] = True
    st['incus-1']['maintenance_task'] = maint_task('incus-1')
    app = open_app(layout='corporate-redesigned', status_map=st)
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='incus-1').first.click()
    head = page.locator('[data-cr-objhead]').first
    head.wait_for(timeout=10000)
    head.locator('button', has_text='Actions').first.click()
    page.locator('.corp-dropdown [data-corp-node-update]').first.click()
    count = page.locator('[data-cr-upd-node-count]').first
    assert _wait(page, lambda: '2' in count.inner_text()), count.inner_text()
    assert seen(app, 'GET', '/nodes/incus-1/apt/updates')
    # linux-image-amd64 is among them: the kernel note, and the reboot ticked
    dlg = page.locator('[data-cr-upd-node-count]').first.locator('xpath=ancestor::*[.//input[@type="checkbox"]][1]')
    assert say3a('kernelUpdateDetected') in dlg.inner_text()
    assert dlg.locator('input[type="checkbox"]').first.is_checked()
    assert not app.errors, app.errors


def test_runtime_a_check_another_account_left_in_this_browser_is_not_shown(open_app):
    """The check of the section is kept in this browser: an account that comes after another one
    does not see the hosts and packages that one checked, it checks for itself."""
    app = open_app(layout='modern')
    page = _modern_cluster(app)
    page.evaluate("""() => localStorage.setItem('updateCheck_i1', JSON.stringify({time: new Date().toISOString(),
        user: 'someone-else', summary: {total_nodes: 1, nodes_with_updates: 1, nodes_failed: 0, total_updates: 1},
        nodes: {'incus-9': {success: true, count: 1, updates: [{Package: 'their-pkg', Version: '1'}]}}}))""")
    held = []
    page.route(re.compile(r'.*/api/clusters/i1/updates/check$'), lambda route: held.append(route))
    page.locator('button', has_text='Settings').first.click()
    sec = page.locator('[data-update-kind="incus"]').first
    sec.wait_for(timeout=8000)
    assert _wait(page, lambda: held)
    sec.locator('h3', has_text='Update Manager').first.click()
    # while its own check is on the way, the copy of the other account is not shown
    page.wait_for_timeout(800)
    assert 'incus-9' not in sec.inner_text()
    held[0].fallback()
    sec.get_by_text('incus-1').first.wait_for(timeout=5000)
    assert 'incus-9' not in sec.inner_text()
    assert not app.errors, app.errors


def _cached(page, user):
    page.evaluate("""(user) => localStorage.setItem('updateCheck_i1', JSON.stringify({time: new Date().toISOString(),
        user, summary: {total_nodes: 1, nodes_with_updates: 1, nodes_failed: 0, total_updates: 1},
        nodes: {'incus-9': {success: true, count: 1, updates: [{Package: 'old-pkg', Version: '1'}]}}}))""", user)


# what the check route answers from its own cache (cached: true), for nodes the copy of the browser does not have
CACHED_CHECK = {'success': True, 'cached': True, 'cached_age_sec': 600,
                'summary': {'total_nodes': 1, 'nodes_with_updates': 1, 'nodes_failed': 0, 'total_updates': 1},
                'nodes': {'incus-7': {'success': True, 'count': 1, 'updates': [{'Package': 'cached-pkg', 'Version': '2'}]}}}


@pytest.mark.parametrize('may_read', [True, False])
def test_runtime_a_check_of_this_account_is_shown_while_it_may_read_it(open_app, may_read):
    """The same account's copy is shown at once, and the answer of a check once it came. Not for an
    account that may no longer read the update status (node.view): neither the copy nor an answer the
    check route gave from its cache is shown, and no check is started for it (LW Dec 2026)."""
    import json
    perms = ['node.update', 'cluster.config'] + (['node.view'] if may_read else [])
    app = open_app(layout='modern', admin=False, permissions=perms)
    page = _modern_cluster(app)
    _cached(page, 'viewer')
    held = []
    page.route(re.compile(r'.*/api/clusters/i1/updates/check$'), lambda route: held.append(route))
    page.locator('button', has_text='Settings').first.click()
    sec = page.locator('[data-update-kind="incus"]').first
    sec.wait_for(timeout=8000)
    sec.locator('h3', has_text='Update Manager').first.click()
    page.wait_for_timeout(1200)
    sent = len(held)
    for route in held:
        route.fulfill(status=200, headers={'Content-Type': 'application/json'}, body=json.dumps(CACHED_CHECK))
    page.wait_for_timeout(1000)
    text = sec.inner_text()
    assert ('incus-9' in text) is may_read and 'incus-7' not in text, text
    assert sent == 0
    check = sec.locator('button', has_text=say3a('checkForUpdates'))
    assert check.count() == (1 if may_read else 0)
    if may_read:
        check.first.click()
        assert _wait(page, lambda: len(held) == 1)
        held[0].fulfill(status=200, headers={'Content-Type': 'application/json'}, body=json.dumps(CACHED_CHECK))
        assert _wait(page, lambda: not sec.locator('button', has_text=say3a('checkForUpdates')).first.is_disabled()
                     if check.count() else True)
        if 'incus-7' not in sec.inner_text():
            sec.locator('h3', has_text='Update Manager').first.click()    # a check folds the section
        sec.get_by_text('incus-7').first.wait_for(timeout=5000)
        assert 'incus-9' not in sec.inner_text()
    assert not app.errors, app.errors


@pytest.mark.parametrize('perms, offered', [
    (['node.view', 'node.update', 'node.maintenance', 'cluster.config'], True),
    (['node.view', 'node.update', 'cluster.config', 'backup.schedule'], False),
], ids=['maintenance', 'backup-schedule'])
def test_runtime_the_schedule_button_asks_what_the_schedule_of_the_cluster_asks(open_app, perms, offered):
    """The schedule of a rolling update is armed with node.update, and node.maintenance on an Incus
    cluster (each member is evacuated): the button of the Incus section goes by those, not by
    backup.schedule. The Proxmox VE section keeps backup.schedule (counterproof). LW Dec 2026"""
    app = open_app(layout='modern', admin=False, permissions=perms)
    page, sec = _settings(app)
    sec.locator('h3', has_text='Update Manager').first.click()
    sec.locator('button', has_text=say3a('checkForUpdates')).first.wait_for(timeout=5000)
    assert (sec.locator('[data-update-schedule]').count() == 1) is offered
    assert not app.errors, app.errors
    app = open_app(layout='modern', admin=False, permissions=perms)
    page, sec = _settings(app, 'Testi')
    assert sec.get_attribute('data-update-kind') == 'proxmox'
    sec.locator('h3', has_text='Update Manager').first.click()
    sec.locator('button', has_text=say3a('checkForUpdates')).first.wait_for(timeout=5000)
    assert (sec.locator('[data-update-schedule]').count() == 1) is ('backup.schedule' in perms)
    assert not app.errors, app.errors


def test_runtime_modern_a_member_update_that_fails_later_says_why(open_app):
    """The start of a member's update is answered at once; apt or the reboot fail later, in its
    task: the section says so with the reason of the task."""
    st = copy.deepcopy(STATUS_MAP)
    st['incus-2']['maintenance_mode'] = True
    st['incus-2']['maintenance_task'] = maint_task('incus-2')
    app = open_app(layout='modern', status_map=st,
                   answers={('GET', r'^/nodes/incus-2/update$'): (200, {'status': 'failed', 'error': 'E: Could not get lock'})})
    page, sec = _settings(app)
    assert _wait(page, lambda: writes(app, 'POST', '/updates/check'))
    sec.locator('h3', has_text='Update Manager').first.click()
    sec.get_by_text('incus-2', exact=True).first.click()
    sec.locator('button', has_text='Update this Node').first.click()
    page.locator('button', has_text='Start Update').last.click()
    assert _wait(page, lambda: writes(app, 'POST', '/nodes/incus-2/update'))
    assert _wait(page, lambda: page.get_by_text('E: Could not get lock').count() > 0, timeout=15)
    assert say3a('updateFailed') in page.get_by_text('E: Could not get lock').first.inner_text()


def test_runtime_a_proxmox_cluster_keeps_its_rolling_options(open_app):
    """Counterproof: the PVE cluster's section is a Proxmox one and its rolling run offers Ceph and local disks."""
    app = open_app(layout='modern', extra={
        ('POST', '/api/clusters/c1/updates/check'): (200, {'success': True, 'summary': {'total_nodes': 1, 'nodes_with_updates': 1,
                                                                                          'nodes_failed': 0, 'total_updates': 1},
                                                           'nodes': {'pve1': {'success': True, 'count': 1,
                                                                              'updates': [{'Package': 'pve-manager', 'OldVersion': '9.0.3',
                                                                                           'Version': '9.0.4'}]}}})})
    page, sec = _settings(app, 'Testi')
    assert sec.get_attribute('data-update-kind') == 'proxmox'
    assert page.locator('[data-incus-updates-note]').count() == 0
    sec.locator('h3', has_text='Update Manager').first.click()
    sec.locator('button', has_text='Start Rolling Update').first.click()
    dlg = page.locator('[data-testid="rolling-confirm"]')
    dlg.wait_for(timeout=5000)
    assert dlg.locator('[data-incus-rolling-note]').count() == 0
    dlg.locator('button', has_text='Advanced Options').first.click()
    assert dlg.locator('option[value="degraded"]').count() == 1 and say3a('allowLocalDisks') in dlg.inner_text()
