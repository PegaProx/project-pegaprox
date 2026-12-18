"""A backup server row of the pending updates overview lands where its updates are (#1444).

MK Dec 2026 - each row of the overview opens the update manager of its cluster; for a PBS that
is the cluster whose check read it last. Corporate Redesigned lists the PBS there (its Updates
tab filters the overview's hosts by cluster), the Modern update manager listed one only after a
check ran in that browser session: its own copy of a check keeps the nodes, so the row opened
an update manager without the PBS. It lists the backup servers of the stored check now, with
their packages and the upgrade, and the row opens it at that server. Runtime tests drive the
built bundle in headless Chromium against the fake server of tests/test_ha_ui.py; they skip
where Playwright is not installed.
"""
import json
import os
import time

import pytest

from test_ha_ui import _read, _wait_for_call, browser  # noqa: F401 (fixture)
from test_overviews_updates_ceph_ui import UPDATES, UP, _on, open_app  # noqa: F401 (fixture)

SHOTS = os.environ.get('PEGAPROX_SHOTS', '')
PKGS = [{'Package': 'proxmox-backup-server', 'Version': '4.1.2-1', 'OldVersion': '4.1.1-1'}]
# what this browser keeps of a check of c1 from an hour ago: summary and nodes, no backup servers
KEPT = {'time': None, 'user': 'admin', 'summary': {'total_updates': 13, 'nodes_with_updates': 1, 'nodes_failed': 0,
                                                     'total_nodes': 1, 'total_pbs': 1},
        'nodes': {'pve1': {'success': True, 'count': 12, 'updates': [{'Package': 'pve-manager', 'OldVersion': '9.1.1',
                                                                      'Version': '9.1.2'}]}}}
READS = {('GET', '/api/clusters/c1/updates/status'): (200, {'success': True}),
         ('GET', '/api/clusters/c1/updates/schedule'): (200, {'enabled': False}),
         ('GET', '/api/pbs/p1/apt/updates'): (200, {'updates': PKGS, 'count': 1}),
         ('GET', '/api/pbs/p1/update'): (200, {'status': 'idle'}),
         ('POST', '/api/pbs/p1/update'): (200, {'status': 'starting'})}


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


def _kept_check(page):
    kept = dict(KEPT, time=time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(time.time() - 3600)))
    page.evaluate('k => localStorage.setItem("updateCheck_c1", k)', json.dumps(kept))


def _open_row(app, key):
    page = app.page
    _on(app, 'updates')
    _kept_check(page)
    page.locator(f'[data-updates-overview-row="{key}"] td').first.click()
    page.locator('[data-update-manager]').wait_for(timeout=8000)
    return page


def test_the_bundle_carries_it():
    html = _read('web', 'index.html')
    assert 'data-update-manager-pbs' in html and 'pegaprox-update-focus' in html


def _expanded(page):
    """the update manager, unfolded by hand where it is not"""
    manager = page.locator('[data-update-manager]')
    # the row unfolds it 300 ms after it opened the tab: a click before that would fold it again
    page.wait_for_timeout(1000)
    if not manager.locator('button', has_text='Check for Updates').count():
        manager.locator('h3', has_text='Update Manager').click()
    manager.locator('button', has_text='Check for Updates').wait_for(timeout=5000)
    return manager


def test_runtime_the_modern_update_manager_lists_the_backup_server_and_applies_its_updates(open_app):
    app = open_app(layout='modern', extra=READS)
    page = _open_row(app, 'c1:pbs:p1')
    manager = _expanded(page)
    page.wait_for_timeout(800)
    text = manager.inner_text()
    assert 'Proxmox Backup Server' in text and 'backup-a' in text, text[:400]
    # the kept check of this browser was used, no check was started to get it
    assert ('POST', '/api/clusters/c1/updates/check') not in app.server.calls
    if not manager.get_by_text('proxmox-backup-server', exact=True).count():
        manager.get_by_text('backup-a', exact=True).click()
    manager.get_by_text('proxmox-backup-server', exact=True).wait_for(timeout=5000)
    assert _wait_for_call(app, ('GET', '/api/pbs/p1/apt/updates'))
    assert '4.1.2-1' in manager.inner_text()
    manager.locator('button', has_text='Update this PBS Server').click()
    page.locator('button', has_text='Start Update').first.click()
    assert _wait_for_call(app, ('POST', '/api/pbs/p1/update'))
    assert app.server.bodies['/api/pbs/p1/update'][-1] == {'reboot': False}
    assert not app.errors, app.errors


def test_runtime_the_row_opens_the_update_manager_at_that_backup_server(open_app):
    app = open_app(layout='modern', extra=READS)
    page = _open_row(app, 'c1:pbs:p1')
    manager = page.locator('[data-update-manager]')
    # nothing clicked here: unfolded, and that server's packages shown with its upgrade
    manager.get_by_text('proxmox-backup-server', exact=True).wait_for(timeout=5000)
    card = page.locator('[data-update-manager-pbs="backup-a"]')
    assert card.get_attribute('data-update-manager-pbs-source') == 'stored'
    assert '1 updates' in card.inner_text() and 'Update this PBS Server' in card.inner_text()
    page.wait_for_timeout(500)
    card.scroll_into_view_if_needed()
    _shot(page, '1444_modern_pbs_listed.png')
    assert not app.errors, app.errors


def test_runtime_a_node_row_opens_the_update_manager_at_that_node(open_app):
    app = open_app(layout='modern', extra=READS)
    page = _open_row(app, 'c1:node:pve1')
    page.get_by_text('pve-manager').first.wait_for(timeout=5000)
    # the backup server of the stored check is listed, closed
    card = page.locator('[data-update-manager-pbs="backup-a"]')
    card.wait_for(timeout=5000)
    assert page.locator('[data-update-manager-pbs-pkg]').count() == 0
    assert ('GET', '/api/pbs/p1/apt/updates') not in app.server.calls
    assert not app.errors, app.errors


def test_runtime_a_check_of_this_session_is_what_the_backup_server_shows(open_app):
    # the answer of a check has the packages itself: nothing is read from the PBS, no row twice
    check = {'success': True, 'summary': dict(KEPT['summary']), 'nodes': KEPT['nodes'],
             'pbs': {'backup-a': {'success': True, 'pbs_id': 'p1', 'count': 2,
                                  'updates': PKGS + [{'Package': 'proxmox-widget-toolkit', 'Version': '5.1.3'}]}}}
    extra = dict(READS)
    extra[('POST', '/api/clusters/c1/updates/check')] = (200, check)
    app = open_app(layout='modern', extra=extra)
    page = app.page
    _on(app, 'updates')
    page.locator('[data-updates-overview-row="c1:pbs:p1"] td').first.click()
    card = page.locator('[data-update-manager-pbs="backup-a"]')
    card.wait_for(timeout=8000)
    page.locator('[data-update-manager-pbs-pkg="proxmox-widget-toolkit"]').wait_for(timeout=5000)
    assert card.get_attribute('data-update-manager-pbs-source') == 'check'
    assert page.locator('[data-update-manager-pbs]').count() == 1
    assert ('GET', '/api/pbs/p1/apt/updates') not in app.server.calls
    assert not app.errors, app.errors


def test_runtime_a_backup_server_of_another_cluster_is_not_listed(open_app):
    hosts = [dict(h, cluster_id='c2', cluster_name='Branch') if h['kind'] == 'pbs' else h for h in UPDATES['hosts']]
    app = open_app(layout='modern', updates=(200, dict(UPDATES, hosts=hosts)), extra=READS)
    page = _open_row(app, 'c1:node:pve1')
    page.get_by_text('pve-manager').first.wait_for(timeout=5000)
    assert page.locator('[data-update-manager-pbs]').count() == 0
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_lists_it_in_its_updates_tab_as_before(open_app):
    app = open_app(layout='corporate', extra=READS)
    page = app.page
    _on(app, 'updates')
    page.locator('[data-updates-overview-row="c1:pbs:p1"] td').first.click()
    page.locator('[data-cr-upd-pbs-row="backup-a"]').wait_for(timeout=8000)
    assert page.locator('[data-update-manager]').count() == 0
    assert not app.errors, app.errors
