"""Delete, clone and the task progress of an Incus guest in the web UI (#542, phase 2, S8).

Delete asks as for Proxmox VE (the VM ID typed), but Incus deletes a stopped guest only: for a running
one the dialog says so and cannot be sent, and the purge options of Proxmox VE are not there. A clone
is a copy under a new name (IncusCloneModal): the member and the pool of the copy may be picked, and
no VM ID goes out, PegaProx hands one out once Incus made the copy. A running Incus operation shows
the progress Incus reports for it in the task bar. With the Proxmox VE guest as the counterproof.

The built bundle in headless Chromium against the fake of tests/_incus_ui2.py. LW Dec 2026
"""
import json
import re

from _incus_ui2 import open_app, say  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import NOW, _modern_cluster, _refused, _wait


def _list(app):
    page = _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text('web1', exact=True).first.wait_for(timeout=8000)
    return page


def _row(page, name):
    return page.locator('tr', has=page.get_by_text(name, exact=True)).first


def test_runtime_a_running_incus_guest_is_not_deleted_and_a_stopped_one_is(open_app):
    app = open_app(layout='modern')
    page = _list(app)
    _row(page, 'web1').locator('button[title="Delete"]').first.click()
    page.locator('[data-incus-delete-running]').wait_for(timeout=5000)
    dlg = page.locator('[data-incus-delete-running]').locator('xpath=ancestor::div[contains(@class,"max-w-md")]')
    assert dlg.locator('input[type="checkbox"]').count() == 0          # no purge, no unreferenced disks
    assert dlg.locator('[data-incus-delete-note]').count() == 1
    dlg.locator('input[type="text"]').fill('100')
    assert dlg.get_by_role('button', name='Delete permanently').is_disabled()
    dlg.get_by_role('button', name='Cancel').click()

    _row(page, 'alp1').locator('button[title="Delete"]').first.click()
    note = page.locator('[data-incus-delete-note]')
    note.wait_for(timeout=5000)
    assert page.locator('[data-incus-delete-running]').count() == 0
    dlg = note.locator('xpath=ancestor::div[contains(@class,"max-w-md")]')
    dlg.locator('input[type="text"]').fill('103')
    dlg.get_by_role('button', name='Delete permanently').click()
    assert _wait(page, lambda: [w for w in app.server.writes if w[0] == 'DELETE']), app.server.writes
    method, path, _q, _body = [w for w in app.server.writes if w[0] == 'DELETE'][0]
    assert path == '/vms/incus-1/lxc/103'
    assert not app.errors, app.errors


def test_runtime_a_clone_is_a_copy_under_a_new_name_without_a_vm_id(open_app):
    app = open_app(layout='modern')
    page = _list(app)
    _row(page, 'web1').locator('button[title="Clone"]').first.click()
    dlg = page.locator('[data-incus-clone="100"]')
    dlg.wait_for(timeout=5000)
    assert dlg.locator('[data-incus-clone-name]').input_value() == 'web1-copy'
    dlg.locator('[data-incus-clone-name]').fill('web 1')
    assert dlg.locator('[data-incus-clone-bad-name]').count() == 1 and dlg.locator('[data-incus-clone-go]').is_disabled()
    dlg.locator('[data-incus-clone-name]').fill('web2')
    members = dlg.locator('[data-incus-clone-target] option').all_inner_texts()
    assert members[1:] == ['incus-2', 'incus-3'], members
    dlg.locator('[data-incus-clone-target]').select_option('incus-2')
    assert _wait(page, lambda: ('GET', '/api/clusters/i1/nodes/incus-2/storage') in app.server.calls)
    _wait(page, lambda: 'fast' in dlg.locator('[data-incus-clone-pool] option').all_inner_texts())
    dlg.locator('[data-incus-clone-pool]').select_option('fast')
    dlg.locator('[data-incus-clone-go]').click()
    assert _wait(page, lambda: [w for w in app.server.writes if w[1].endswith('/clone')]), app.server.writes
    _m, path, _q, body = [w for w in app.server.writes if w[1].endswith('/clone')][0]
    assert path == '/vms/incus-1/lxc/100/clone'
    assert body.get('newid') is None, body
    assert {k: body[k] for k in ('name', 'full', 'target_node', 'target_storage')} == \
        {'name': 'web2', 'full': True, 'target_node': 'incus-2', 'target_storage': 'fast'}, body
    assert _wait(page, lambda: page.locator('[data-incus-clone]').count() == 0)    # it closes on success
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_proxmox_guest_keeps_its_clone_and_delete_dialogs(open_app):
    """Counterproof: the PVE guest gets the classic dialogs, with the purge option and a VM ID."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text('web01', exact=True).first.wait_for(timeout=8000)
    _row(page, 'web01').locator('button[title="Delete"]').first.click()
    page.get_by_text('Delete permanently').first.wait_for(timeout=5000)
    assert page.locator('[data-incus-delete-note]').count() == 0
    assert page.locator('.max-w-md input[type="checkbox"]').count() >= 1
    page.get_by_role('button', name='Cancel').first.click()
    _row(page, 'web01').locator('button[title="Clone"]').first.click()
    # the classic dialog opens, with the VM ID the copy gets, and draws without an error
    [vmid_label] = say('newVmId')
    classic = page.locator('div', has=page.get_by_text(vmid_label, exact=True)).locator('input[type="number"]').first
    classic.wait_for(timeout=5000)
    assert classic.is_visible()
    assert page.locator('[data-incus-clone]').count() == 0
    assert not app.errors, app.errors



def test_runtime_a_bulk_snapshot_of_incus_guests_takes_an_incus_name(open_app):
    """The bulk bar weighs a snapshot name by the rule of the cluster: Incus takes a dot and a leading
    digit (core/incus_client.py NAME_RE), Proxmox VE neither."""
    app = open_app(layout='modern')
    page = _list(app)
    for vmid in ('100', '103'):
        page.locator('table tbody tr', has=page.locator('td', has_text=re.compile(rf'^{vmid}$'))).locator('input[type="checkbox"]').first.check()
    page.locator('button[data-bulk="snapshot"]').first.click()
    modal = page.locator('[data-testid="guest-bulk-modal"]')
    modal.wait_for(timeout=3000)
    name = modal.locator('[data-testid="guest-bulk-snapname"]')
    run = modal.locator('[data-testid="guest-bulk-run"]')
    for good in ('release.1', '2026-12-24'):
        name.fill(good)
        assert run.is_enabled(), good
    name.fill('bad name')
    assert run.is_disabled()
    name.fill('release.1')
    run.click()
    snaps = lambda: [w for w in app.server.writes if w[0] == 'POST' and w[1].endswith('/snapshots')]  # noqa: E731
    assert _wait(page, lambda: len(snaps()) == 2), app.server.writes
    assert {w[3]['snapname'] for w in snaps()} == {'release.1'}
    assert not app.errors, app.errors


def _cr_list(app, cluster='Lab'):
    page = app.page
    page.locator('.corp-tree-item', has_text=cluster).first.click()
    page.locator('button', has_text='Resources').first.click()
    page.get_by_text('web1' if cluster == 'Lab' else 'web01', exact=True).first.wait_for(timeout=8000)
    return page


def test_runtime_the_corporate_rows_offer_clone_and_delete_of_an_incus_guest(open_app):
    """The row tools of the Corporate table: clone and delete where the cluster offers them, an Incus
    one too; since phase 3a migrate as well, in the Incus mode of the migrate dialog (whose move check
    the phase 2 fake refuses: it is a route of phase 3a)."""
    app = open_app(layout='corporate-redesigned')
    page = _cr_list(app)
    row = _row(page, 'web1')
    row.locator('button[title="Migrate"]').first.click()
    page.locator('[data-incus-migrate="100"]').wait_for(timeout=5000)
    page.get_by_role('button', name='Cancel').first.click()
    row.locator('button[title="Clone"]').first.click()
    page.locator('[data-incus-clone="100"]').wait_for(timeout=5000)
    page.get_by_role('button', name='Cancel').first.click()
    _row(page, 'alp1').locator('button[title="Delete"]').first.click()
    page.locator('[data-incus-delete-note]').first.wait_for(timeout=5000)
    left = [r for r in _refused(app) if not r[1].endswith('/migrate-check')]
    assert not left, left
    assert not app.errors, app.errors


def test_runtime_a_clone_of_a_guest_of_another_cluster_goes_to_its_members(open_app):
    """A guest of a cluster other than the one selected (its sidebar menu): the members its copy may go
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
    menu.locator('.corp-ctx-item', has_text='Clone').first.click()
    dlg = page.locator('[data-incus-clone="100"]')
    dlg.wait_for(timeout=5000)
    assert _wait(page, lambda: dlg.locator('[data-incus-clone-target] option').all_inner_texts()[1:] == ['incus-2', 'incus-3']), \
        dlg.locator('[data-incus-clone-target] option').all_inner_texts()
    assert ('GET', '/api/clusters/i1/nodes-status') in app.server.calls
    assert not app.errors, app.errors


RUNNING = [{'upid': '1f0c7a52-2b8e-4c41-9b7d-3c1f5d2e9a10', 'type': 'vzcreate', 'status': 'running', 'exitstatus': None,
            'starttime': NOW - 20, 'endtime': None, 'user': 'pegaprox', 'id': '', 'node': 'incus-1',
            'progress': 'Unpack: 42% (55.2MB/s)', 'source': 'pegaprox'},
           {'upid': '0c6cf0f6-1d8f-4a51-9d02-5e1c2b9c1a10', 'type': 'vzstart', 'status': 'stopped', 'exitstatus': 'OK',
            'starttime': NOW - 600, 'endtime': NOW - 598, 'user': 'admin', 'id': '100', 'node': 'incus-1',
            'progress': 'done before', 'source': 'pegaprox'}]


def test_runtime_the_task_bar_shows_the_progress_of_a_running_incus_operation(open_app):
    app = open_app(layout='modern', reads={'tasks': (200, RUNNING)})
    page = _modern_cluster(app)
    bar = page.locator('.pp-taskbar')
    # a task just started opens the bar by itself (#738); a click would close it again
    page.wait_for_timeout(1500)
    if bar.locator('tbody tr').count() == 0:
        bar.get_by_text('Tasks', exact=True).first.click()
    prog = bar.locator('[data-task-progress]')
    assert _wait(page, lambda: prog.count() == 1), bar.inner_text()[:800]
    assert prog.inner_text().strip() == 'Unpack: 42% (55.2MB/s)'
    # an ended task shows no progress
    assert 'done before' not in bar.inner_text()
    assert not app.errors, app.errors
