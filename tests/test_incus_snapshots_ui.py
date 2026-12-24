"""The snapshots of an Incus guest in the web UI (#542, phase 2, S8).

The snapshot tab of the guest view (Corporate Redesigned) and the Snapshots tab of its configuration
dialog (Modern) draw the same list (IncusSnapshotsPanel, vm_modals.js): the rows of GET .../snapshots
(name, description, snaptime, vmstate, expires_at, no 'current' row), newest first, a stateful one
marked, the expiry or Never. A snapshot is taken by POST .../snapshots (no name: the route names it;
stateful only for a running guest), restored by POST .../snapshots/<name>/rollback and deleted by
DELETE; a list that was not read is said with a retry, never shown as no snapshots. Nothing of the
Proxmox VE snapshot tab is asked (efficient snapshots, the compare). The tree menu takes one through
the dialog of the dashboard. With the Proxmox VE guest as the counterproof.

The built bundle in headless Chromium against the fake of tests/_incus_ui2.py. LW Dec 2026
"""
from _incus_ui2 import open_app, say  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait

BASE = '/vms/incus-1/lxc/100/snapshots'


def _cr_snapshots(app, guest='web1'):
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text=guest).first.click()
    page.locator('[data-cr-objhead]').first.wait_for(timeout=10000)
    page.get_by_role('tab', name='Snapshots').click()
    panel = page.locator('[data-incus-snapshots]')
    panel.wait_for(timeout=8000)
    return page, panel


def _writes(app, method, tail):
    return [(p, q, b) for m, p, q, b in app.server.writes if m == method and p.endswith(tail)]


def test_runtime_corporate_redesigned_the_list_and_its_three_writes(open_app):
    app = open_app(layout='corporate-redesigned')
    page, panel = _cr_snapshots(app)
    assert _wait(page, lambda: panel.get_attribute('data-incus-read-state') == 'ok')
    names = [r.get_attribute('data-incus-snap') for r in panel.locator('[data-incus-snap]').all()]
    assert names == ['snap1', 'snap0'], names           # newest first
    assert panel.locator('[data-incus-snap="snap1"] [data-incus-snap-ram]').count() == 1
    assert panel.locator('[data-incus-snap="snap0"] [data-incus-snap-ram]').count() == 0
    assert panel.locator('[data-incus-snap="snap0"] [data-incus-snap-expiry]').inner_text().strip() in say('never') | {'Never'}
    assert panel.locator('[data-incus-snap="snap1"] [data-incus-snap-expiry]').inner_text().strip() not in ('Never', 'never', '-')
    assert 'before the update' in panel.locator('[data-incus-snap="snap0"]').inner_text()

    # a new one: without a name the route names it from the time, stateful for the running guest
    panel.locator('[data-incus-snap-new]').click()
    panel.locator('[data-incus-snap-desc]').fill('before the upgrade')
    panel.locator('[data-incus-snap-stateful]').check()
    panel.locator('[data-incus-snap-take]').click()
    assert _wait(page, lambda: _writes(app, 'POST', BASE)), app.server.writes
    assert _writes(app, 'POST', BASE)[0][2] == {'description': 'before the upgrade', 'vmstate': 1}

    panel.locator('[data-incus-snap-new]').click()
    panel.locator('[data-incus-snap-name]').fill('bad name/')
    assert panel.locator('[data-incus-snap-bad-name]').count() == 1 and panel.locator('[data-incus-snap-take]').is_disabled()
    panel.locator('[data-incus-snap-name]').fill('pre-upgrade')
    panel.locator('[data-incus-snap-take]').click()
    assert _wait(page, lambda: len(_writes(app, 'POST', BASE)) == 2)
    assert _writes(app, 'POST', BASE)[1][2] == {'snapname': 'pre-upgrade', 'description': '', 'vmstate': 0}

    panel.locator('[data-incus-snap-restore="snap0"]').click()
    assert _wait(page, lambda: _writes(app, 'POST', '/snapshots/snap0/rollback'))
    panel.locator('[data-incus-snap-delete="snap1"]').click()
    assert _wait(page, lambda: _writes(app, 'DELETE', '/snapshots/snap1'))
    # nothing of the Proxmox VE tab: no efficient snapshots, no compare, no capability probe of its own
    assert not [c for c in app.server.calls if 'efficient-snapshots' in c[1] or 'snapshot-diff' in c[1] or 'compare' in c[1]]
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_stopped_guest_takes_no_stateful_snapshot(open_app):
    app = open_app(layout='corporate-redesigned')
    page, panel = _cr_snapshots(app, 'alp1')
    panel.locator('[data-incus-snap-new]').click()
    assert panel.locator('[data-incus-snap-stateful]').count() == 0
    panel.locator('[data-incus-snap-take]').click()
    assert _wait(page, lambda: _writes(app, 'POST', '/vms/incus-1/lxc/103/snapshots'))
    assert _writes(app, 'POST', '/vms/incus-1/lxc/103/snapshots')[0][2] == {'description': '', 'vmstate': 0}


def test_runtime_a_refused_snapshot_says_what_incus_said(open_app):
    why = 'Stateful snapshot requires migration.stateful to be set to true'
    app = open_app(layout='corporate-redesigned', answers={('POST', r'/snapshots$'): (400, {'error': why})})
    page, panel = _cr_snapshots(app)
    panel.locator('[data-incus-snap-new]').click()
    panel.locator('[data-incus-snap-stateful]').check()
    panel.locator('[data-incus-snap-take]').click()
    page.get_by_text(why).first.wait_for(timeout=5000)
    # the form stays open with what was set
    assert panel.locator('[data-incus-snap-form]').count() == 1 and panel.locator('[data-incus-snap-stateful]').is_checked()


def test_runtime_a_list_that_was_not_read_is_said_with_a_retry(open_app):
    answers = [(503, {'error': 'Incus did not answer in time'})]
    app = open_app(layout='corporate-redesigned', reads={'snapshots': lambda: answers[0] if answers else None})
    page, panel = _cr_snapshots(app)
    err = panel.locator('[data-incus-read-error]')
    err.wait_for(timeout=5000)
    assert 'Incus did not answer in time' in err.inner_text()
    assert panel.locator('[data-incus-snap-none]').count() == 0 and panel.locator('[data-incus-snap]').count() == 0
    answers.clear()
    err.locator('button').click()
    assert _wait(page, lambda: panel.locator('[data-incus-snap]').count() == 2)
    assert panel.locator('[data-incus-read-error]').count() == 0


def test_runtime_none_is_said_only_for_a_list_that_was_read_empty(open_app):
    app = open_app(layout='corporate-redesigned', reads={'snapshots': (200, [])})
    page, panel = _cr_snapshots(app)
    panel.locator('[data-incus-snap-none]').wait_for(timeout=5000)
    assert panel.locator('[data-incus-read-error]').count() == 0


def test_runtime_modern_the_snapshots_tab_of_the_configuration(open_app):
    app = open_app(layout='modern')
    page = _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('vm1', exact=True)).first.locator('button[title="Configuration"]').first.click()
    modal = page.locator('[data-incus-config="102"]')
    modal.wait_for(timeout=8000)
    modal.locator('[data-incus-cfg-tab="snapshots"]').click()
    panel = modal.locator('[data-incus-snapshots]')
    assert _wait(page, lambda: panel.locator('[data-incus-snap]').count() == 2)
    panel.locator('[data-incus-snap-restore="snap1"]').click()
    assert _wait(page, lambda: _writes(app, 'POST', '/vms/incus-2/qemu/102/snapshots/snap1/rollback'))
    assert not app.errors, app.errors


def test_runtime_the_tree_menu_takes_a_snapshot_of_an_incus_guest(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.wait_for_timeout(300)
    page.locator('.corp-tree-child', has_text='web1').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.corp-ctx-item', has_text='Snapshot').first.click()
    dlg = page.locator('.corp-vm-modal').last
    dlg.wait_for(timeout=5000)
    dlg.locator('.corp-vm-modal-footer button.corp-vm-btn-create').click()
    assert _wait(page, lambda: _writes(app, 'POST', '/snapshots'))
    path, _q, body = _writes(app, 'POST', '/snapshots')[0]
    assert path in ('/vms/incus-1/lxc/100/snapshots', '/vms/incus-2/lxc/101/snapshots'), path
    assert body['snapname'].startswith('snap_') and 'snap_size_gb' not in body, body


def test_runtime_a_snapshot_that_ends_after_the_guest_changed_reads_nothing_of_the_old_one(open_app):
    """The guest view keeps its Snapshots tab when another guest is picked: a write of the first one
    that ends then reads nothing again, so its rows never come under the second one."""
    import json
    import re
    app = open_app(layout='corporate-redesigned')
    app.server.snaps[103] = [{'name': 'alp-only', 'description': '', 'snaptime': 1766500000, 'vmstate': 0, 'expires_at': None}]
    page, panel = _cr_snapshots(app)
    assert _wait(page, lambda: panel.get_attribute('data-incus-read-state') == 'ok')
    held = []
    page.route(re.compile(r'.*/vms/incus-1/lxc/100/snapshots$'), lambda route: held.append(route) if route.request.method == 'POST'
               else route.fallback())
    panel.locator('[data-incus-snap-new]').click()
    panel.locator('[data-incus-snap-take]').click()
    assert _wait(page, lambda: held)
    page.locator('.corp-tree-child', has_text='alp1').first.click()
    other = page.locator('[data-incus-snapshots="103"]')
    other.wait_for(timeout=8000)
    assert _wait(page, lambda: [r.get_attribute('data-incus-snap') for r in other.locator('[data-incus-snap]').all()] == ['alp-only'])
    reads = app.server.calls.count(('GET', '/api/clusters/i1' + BASE))
    held[0].fulfill(status=200, body=json.dumps({'message': 'Snapshot started', 'task': None}), headers={'Content-Type': 'application/json'})
    page.wait_for_timeout(3200)        # past the second read a write asks for
    assert app.server.calls.count(('GET', '/api/clusters/i1' + BASE)) == reads
    assert [r.get_attribute('data-incus-snap') for r in other.locator('[data-incus-snap]').all()] == ['alp-only']
    assert not app.errors, app.errors


def test_runtime_a_proxmox_guest_keeps_its_snapshot_tab(open_app):
    """Counterproof: the Proxmox VE guest asks its two snapshot lists and draws no Incus panel."""
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('.corp-tree-child', has_text='web01').first.click()
    page.locator('[data-cr-objhead]').first.wait_for(timeout=10000)
    page.get_by_role('tab', name='Snapshots').click()
    assert _wait(page, lambda: any('efficient-snapshots' in c[1] for c in app.server.calls)), app.server.calls[-10:]
    assert page.locator('[data-incus-snapshots]').count() == 0
