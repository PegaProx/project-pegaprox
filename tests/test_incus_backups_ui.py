"""The backups of an Incus guest in the web UI (#542, phase 3a, A6).

The Backups tab of the guest page (Corporate Redesigned) and of the configuration dialog (Modern,
Cloud) draw the same panel (IncusBackupsPanel, vm_modals.js): the rows of GET .../backups (name,
made, expiry or Never, guest only or with its snapshots, optimized), newest first. A new one goes
by POST .../backups/create with its expiry in seconds (seven days unless picked), instance_only and
optimized, and a name only when one is typed; DELETE .../backups/<name> takes one away. A list that
was not read is said with a retry and never as no backups. The panel says that Incus does not move
a guest with backups. An admin downloads a backup from the export route and imports a backup file
as a new guest on a member (the raw file, with its length, to POST .../incus/backups/upload); an
account that is no admin sees neither. The Proxmox VE guest keeps its own backups tab
(counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui3a.py. LW Dec 2026
"""
import os

from _incus_ui3a import BACKUPS, open_app, say3a, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait

GUEST = '/vms/incus-1/lxc/100/backups'


def _cr_backups(app, guest='web1'):
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text=guest).first.click()
    page.locator('[data-cr-objhead]').first.wait_for(timeout=10000)
    page.get_by_role('tab', name='Backups').click()
    panel = page.locator('[data-incus-backups]')
    panel.wait_for(timeout=8000)
    return page, panel


def _names(panel):
    return [r.get_attribute('data-incus-backup') for r in panel.locator('[data-incus-backup]').all()]


def test_runtime_corporate_redesigned_the_list_a_new_one_and_a_delete(open_app):
    app = open_app(layout='corporate-redesigned')
    page, panel = _cr_backups(app)
    assert _wait(page, lambda: panel.get_attribute('data-incus-read-state') == 'ok')
    assert _names(panel) == ['nightly', 'backup0'], _names(panel)        # newest first
    nightly = panel.locator('[data-incus-backup="nightly"]')
    assert nightly.locator('[data-incus-backup-optimized-row]').count() == 1
    assert nightly.locator('[data-incus-backup-expiry]').inner_text().strip() == say3a('never')
    assert say3a('incusBackupGuestOnly') in nightly.inner_text()
    assert say3a('incusBackupWithSnaps') in panel.locator('[data-incus-backup="backup0"]').inner_text()
    assert panel.locator('[data-incus-backup="backup0"] [data-incus-backup-expiry]').inner_text().strip() not in ('-', say3a('never'))
    assert panel.locator('[data-incus-backup-moves]').count() == 1

    # a new one: seven days unless picked, no name sent when none is typed
    panel.locator('[data-incus-backup-new]').click()
    panel.locator('[data-incus-backup-take]').click()
    assert _wait(page, lambda: writes(app, 'POST', GUEST + '/create'))
    assert writes(app, 'POST', GUEST + '/create')[0][2] == {'expires_in': 7 * 86400, 'instance_only': False, 'optimized': False}
    panel.locator('[data-incus-backup-new]').click()
    panel.locator('[data-incus-backup-name]').fill('bad name/')
    assert panel.locator('[data-incus-backup-bad-name]').count() == 1 and panel.locator('[data-incus-backup-take]').is_disabled()
    panel.locator('[data-incus-backup-name]').fill('pre-upgrade')
    panel.locator('[data-incus-backup-days]').select_option('30')
    panel.locator('[data-incus-backup-instance-only]').check()
    panel.locator('[data-incus-backup-optimized]').check()
    panel.locator('[data-incus-backup-take]').click()
    assert _wait(page, lambda: len(writes(app, 'POST', GUEST + '/create')) == 2)
    assert writes(app, 'POST', GUEST + '/create')[1][2] == {'expires_in': 30 * 86400, 'instance_only': True, 'optimized': True,
                                                            'name': 'pre-upgrade'}
    panel.locator('[data-incus-backup-delete="backup0"]').click()
    assert _wait(page, lambda: writes(app, 'DELETE', GUEST + '/backup0'))
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_the_admin_downloads_a_backup_from_the_export_route(open_app):
    app = open_app(layout='corporate-redesigned')
    page, panel = _cr_backups(app)
    link = panel.locator('[data-incus-backup-export="backup0"]')
    link.wait_for(timeout=5000)
    assert link.get_attribute('href').endswith('/api/clusters/i1/incus/vms/100/backups/backup0/export')
    assert link.get_attribute('download') is not None


def test_runtime_an_account_that_is_no_admin_has_no_export_or_import(open_app):
    app = open_app(layout='corporate-redesigned', admin=False, permissions=['vm.backup', 'backup.create', 'backup.delete'])
    page, panel = _cr_backups(app)
    assert _wait(page, lambda: panel.locator('[data-incus-backup]').count() == 2)
    assert panel.locator('[data-incus-backup-export]').count() == 0
    assert panel.locator('[data-incus-backup-import-open]').count() == 0


def test_runtime_a_list_that_was_not_read_is_said_with_a_retry(open_app):
    answers = [(503, {'error': 'Incus did not answer in time'})]
    app = open_app(layout='corporate-redesigned', reads={'backups': lambda: answers[0] if answers else None})
    page, panel = _cr_backups(app)
    err = panel.locator('[data-incus-read-error]')
    err.wait_for(timeout=5000)
    assert 'Incus did not answer in time' in err.inner_text()
    assert panel.locator('[data-incus-backup-none]').count() == 0 and panel.locator('[data-incus-backup]').count() == 0
    answers.clear()
    err.locator('button').click()
    assert _wait(page, lambda: panel.locator('[data-incus-backup]').count() == 2)
    assert panel.locator('[data-incus-read-error]').count() == 0


def test_runtime_none_is_said_only_for_a_list_that_was_read_empty(open_app):
    app = open_app(layout='corporate-redesigned', reads={'backups': (200, [])})
    page, panel = _cr_backups(app)
    panel.locator('[data-incus-backup-none]').wait_for(timeout=5000)
    assert panel.locator('[data-incus-read-error]').count() == 0


def test_runtime_the_import_sends_the_file_as_it_is_to_the_member(open_app, tmp_path):
    app = open_app(layout='corporate-redesigned')
    page, panel = _cr_backups(app)
    panel.locator('[data-incus-backup-import-open]').click()
    dlg = page.locator('[data-incus-backup-import]')
    dlg.wait_for(timeout=5000)
    assert dlg.locator('[data-incus-import-go]').is_disabled()
    tar = tmp_path / 'web1.tar.gz'
    tar.write_bytes(b'INCUS-FAKE-BACKUP 1\n' + os.urandom(64 * 1024))
    dlg.locator('[data-incus-import-file]').set_input_files(str(tar))
    # the name of the new guest is needed: taken from the file name until one is typed
    assert dlg.locator('[data-incus-import-name]').input_value() == 'web1'
    dlg.locator('[data-incus-import-name]').fill('')
    assert dlg.locator('[data-incus-import-go]').is_disabled()
    dlg.locator('[data-incus-import-name]').fill('web1-back')
    # what the page hands the request: Chromium passes an intercepted File body on without its bytes
    page.evaluate("""() => { const send = XMLHttpRequest.prototype.send; window.__sent = [];
        XMLHttpRequest.prototype.send = function (b) {
            window.__sent.push({ file: b instanceof File, form: b instanceof FormData, size: b && b.size });
            return send.call(this, b); }; }""")
    dlg.locator('[data-incus-import-go]').click()
    dlg.locator('[data-incus-import-done]').wait_for(timeout=8000)
    assert len(app.server.uploads) == 1, app.server.uploads
    up = app.server.uploads[0]
    # the query of the route (api/incus_backups_api.py): the name, the member as node, storage only when picked
    assert up['node'] == 'incus-1' and up['name'] == 'web1-back' and 'storage' not in up, up
    assert up['_type'] == 'application/octet-stream', up
    # the file as it is, no form around it: the browser sends it with its length (the route wants one)
    assert page.evaluate('() => window.__sent') == [{'file': True, 'form': False, 'size': tar.stat().st_size}]
    assert not app.errors, app.errors


def test_runtime_a_refused_import_says_why(open_app, tmp_path):
    why = 'The backup is larger than the 32 GB an import takes'
    app = open_app(layout='corporate-redesigned', answers={('POST', r'/incus/backups/upload$'): (413, {'error': why})})
    page, panel = _cr_backups(app)
    panel.locator('[data-incus-backup-import-open]').click()
    dlg = page.locator('[data-incus-backup-import]')
    tar = tmp_path / 'big.tar.gz'
    tar.write_bytes(b'x' * 1024)
    dlg.locator('[data-incus-import-file]').set_input_files(str(tar))
    dlg.locator('[data-incus-import-go]').click()
    err = dlg.locator('[data-incus-import-error]')
    err.wait_for(timeout=8000)
    assert why in err.inner_text()


def _import_dialog(app):
    page, panel = _cr_backups(app)
    panel.locator('[data-incus-backup-import-open]').click()
    dlg = page.locator('[data-incus-backup-import]')
    dlg.wait_for(timeout=5000)
    return page, dlg


def test_runtime_the_import_goes_to_any_online_member_not_only_the_guests(open_app, tmp_path):
    """The tab of web1 (on incus-1) opens the dialog: its members are the online ones of the
    cluster (GET .../nodes), the guest's own first, and the one picked is where the file goes.
    The note says what an import takes at most."""
    app = open_app(layout='corporate-redesigned')
    page, dlg = _import_dialog(app)
    pick = dlg.locator('[data-incus-import-member]')
    assert _wait(page, lambda: pick.locator('option').count() == 2)
    assert [o.get_attribute('value') for o in pick.locator('option').all()] == ['incus-1', 'incus-2']
    assert pick.input_value() == 'incus-1'
    assert dlg.locator('[data-incus-import-cap]').count() == 1
    pick.select_option('incus-2')
    tar = tmp_path / 'web1.tar.gz'
    tar.write_bytes(b'INCUS-FAKE-BACKUP 1\n' + os.urandom(1024))
    dlg.locator('[data-incus-import-file]').set_input_files(str(tar))
    dlg.locator('[data-incus-import-name]').fill('web1-back')
    dlg.locator('[data-incus-import-go]').click()
    dlg.locator('[data-incus-import-done]').wait_for(timeout=8000)
    assert [(u['node'], u['name']) for u in app.server.uploads] == [('incus-2', 'web1-back')], app.server.uploads
    assert not app.errors, app.errors


def test_runtime_a_file_larger_than_any_import_is_not_sent(open_app, tmp_path):
    """Past the 100 GB an import takes at all it is not sent; past the 32 GB of the default it is
    said before it goes (the server may allow more)."""
    app = open_app(layout='corporate-redesigned')
    page, dlg = _import_dialog(app)
    tar = tmp_path / 'huge.tar.gz'
    tar.write_bytes(b'INCUS-FAKE-BACKUP 1\n')
    # a file of that size is no test fixture: the File says it is
    page.evaluate("() => Object.defineProperty(File.prototype, 'size', { configurable: true, get() { return window.__size; } })")
    page.evaluate('() => { window.__size = 101 * 1073741824; }')
    dlg.locator('[data-incus-import-file]').set_input_files(str(tar))
    dlg.locator('[data-incus-import-too-large]').wait_for(timeout=5000)
    assert dlg.locator('[data-incus-import-go]').is_disabled()
    page.evaluate('() => { window.__size = 40 * 1073741824; }')
    dlg.locator('[data-incus-import-file]').set_input_files([])
    dlg.locator('[data-incus-import-file]').set_input_files(str(tar))
    dlg.locator('[data-incus-import-over-default]').wait_for(timeout=5000)
    assert dlg.locator('[data-incus-import-too-large]').count() == 0
    assert not dlg.locator('[data-incus-import-go]').is_disabled()
    assert app.server.uploads == []


def test_runtime_the_export_downloads_and_a_refusal_says_why(open_app):
    """The download goes through a hidden frame: the tarball lands in the downloads as it comes,
    and a refusal of the route (four exports at once, say) is said with its reason, not as a
    download that failed without one."""
    why = '4 exports run on this PegaProx already, try again when one is done'
    app = open_app(layout='corporate-redesigned')
    page, panel = _cr_backups(app)
    link = panel.locator('[data-incus-backup-export="backup0"]')
    link.wait_for(timeout=5000)
    with page.expect_download(timeout=8000) as got:
        link.click()
    assert got.value.suggested_filename == 'incus-100-web1-backup0.tar.gz'
    app.server.answers[('GET', r'/export$')] = (429, {'error': why, 'code': 'INCUS_EXPORTS_BUSY'})
    link.click()
    page.get_by_text(why).first.wait_for(timeout=8000)
    assert not app.errors, app.errors


def test_runtime_the_pools_page_imports_a_backup_for_a_cluster_with_no_guest(open_app, tmp_path):
    """An import is the cluster's: the pools page (Modern and Corporate Redesigned) opens the same
    dialog for an admin, the members read by the dialog itself; a user who is no admin gets no
    button there."""
    from test_incus_storage_network_ui import _dc_section
    for layout in ('modern', 'corporate-redesigned'):
        app = open_app(layout=layout, guests=[])
        page = _dc_section(app, layout, 'incus-pools')
        page.locator('[data-incus-pools]').first.wait_for(timeout=8000)
        page.locator('[data-incus-pools] [data-incus-backup-import-open]').first.click()
        dlg = page.locator('[data-incus-backup-import]')
        dlg.wait_for(timeout=5000)
        pick = dlg.locator('[data-incus-import-member]')
        assert _wait(page, lambda: pick.locator('option').count() == 2), layout
        assert pick.input_value() == 'incus-1', layout
        assert not app.errors, (layout, app.errors)
    app = open_app(layout='modern', guests=[], admin=False, permissions=['cluster.view', 'node.view', 'storage.view'])
    page = _dc_section(app, 'modern', 'incus-pools')
    page.locator('[data-incus-pools]').first.wait_for(timeout=8000)
    assert page.locator('[data-incus-pools] [data-incus-backup-import-open]').count() == 0


def test_runtime_modern_the_backups_tab_of_the_configuration(open_app):
    app = open_app(layout='modern')
    page = _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('vm1', exact=True)).first.locator('button[title="Configuration"]').first.click()
    modal = page.locator('[data-incus-config="102"]')
    modal.wait_for(timeout=8000)
    modal.locator('[data-incus-cfg-tab="backups"]').click()
    panel = modal.locator('[data-incus-backups]')
    assert _wait(page, lambda: panel.locator('[data-incus-backup]').count() == 2)
    panel.locator('[data-incus-backup-delete="nightly"]').click()
    assert _wait(page, lambda: writes(app, 'DELETE', '/vms/incus-2/qemu/102/backups/nightly'))
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_cloud_the_backups_tab_of_the_configuration(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Containers').first.click()
    page.get_by_text('web1', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('alp1', exact=True)).first.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.cloud-menu-item', has_text='Edit').first.click()
    modal = page.locator('[data-incus-config="103"]')
    modal.wait_for(timeout=8000)
    modal.locator('[data-incus-cfg-tab="backups"]').click()
    panel = modal.locator('[data-incus-backups]')
    assert _wait(page, lambda: panel.locator('[data-incus-backup]').count() == 2)
    panel.locator('[data-incus-backup-new]').click()
    panel.locator('[data-incus-backup-days]').select_option('3')
    panel.locator('[data-incus-backup-take]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/vms/incus-1/lxc/103/backups/create'))
    assert writes(app, 'POST', '/backups/create')[0][2]['expires_in'] == 3 * 86400
    assert not _refused(app), _refused(app)


def test_runtime_a_proxmox_guest_keeps_its_backups_tab(open_app):
    """Counterproof: the Proxmox VE guest's configuration has its own backups tab, no Incus panel."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text('web01', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('web01', exact=True)).first.locator('button[title="Configuration"]').first.click()
    page.wait_for_timeout(800)
    assert page.locator('[data-incus-config]').count() == 0
    page.get_by_text('Backups').first.click()
    assert _wait(page, lambda: any(c[1] == '/api/clusters/c1/vms/pve1/qemu/100/backups' for c in app.server.calls))
    assert page.locator('[data-incus-backups]').count() == 0


def test_runtime_a_backup_that_ends_after_the_guest_changed_reads_nothing_of_the_old_one(open_app):
    """The guest view keeps its Backups tab when another guest is picked: a write of the first one
    that ends then reads nothing again, so its rows never come under the second one (whose delete
    would then go to a namesake of theirs)."""
    import json
    import re
    app = open_app(layout='corporate-redesigned')
    app.server.backups[103] = [dict(BACKUPS[0], name='alp-only', volid='alp-only')]
    page, panel = _cr_backups(app)
    assert _wait(page, lambda: panel.get_attribute('data-incus-read-state') == 'ok')
    held = []
    page.route(re.compile(r'.*/vms/incus-1/lxc/100/backups/create$'), lambda route: held.append(route))
    panel.locator('[data-incus-backup-new]').click()
    panel.locator('[data-incus-backup-take]').click()
    assert _wait(page, lambda: held)
    page.locator('.corp-tree-child', has_text='alp1').first.click()
    other = page.locator('[data-incus-backups="103"]')
    other.wait_for(timeout=8000)
    assert _wait(page, lambda: _names(other) == ['alp-only']), _names(other)
    reads = app.server.calls.count(('GET', '/api/clusters/i1' + GUEST))
    held[0].fulfill(status=200, body=json.dumps({'success': True, 'task': None}), headers={'Content-Type': 'application/json'})
    # its toast comes in the step that would have asked the old guest again: from then on, past its second read
    assert _wait(page, lambda: page.get_by_text(say3a('incusBackupStarted')).count() > 0, timeout=10)
    page.wait_for_timeout(2700)
    assert app.server.calls.count(('GET', '/api/clusters/i1' + GUEST)) == reads
    assert _names(other) == ['alp-only'] and not other.locator('[data-incus-backup-take]').count()
    assert not app.errors, app.errors


def test_runtime_a_delete_is_said_once_its_task_ended_and_how(open_app):
    """Incus answers a delete with its task: "Backup deleted" is said once that ended OK, and a
    delete that failed in Incus says its failure instead."""
    import json
    import re
    upid = 'b7c3a1d0-6f2e-4c8a-9e51-0d3f2a6b9c11'
    app = open_app(layout='corporate-redesigned',
                   answers={('DELETE', r'/backups/backup0$'): (200, {'message': 'Delete started', 'task': upid})})
    page, panel = _cr_backups(app)
    assert _wait(page, lambda: panel.get_attribute('data-incus-read-state') == 'ok')
    status = {'status': 'running', 'exitstatus': None}
    page.route(re.compile(r'.*/tasks/[^/]+/status$'), lambda route: route.fulfill(
        status=200, body=json.dumps(status), headers={'Content-Type': 'application/json'}))
    panel.locator('[data-incus-backup-delete="backup0"]').click()
    assert _wait(page, lambda: writes(app, 'DELETE', GUEST + '/backup0'))
    page.wait_for_timeout(2000)
    assert page.get_by_text(say3a('incusBackupDeleted')).count() == 0
    status.update(status='stopped', exitstatus='backup0 is in use')
    assert _wait(page, lambda: page.get_by_text('backup0 is in use').count() > 0, timeout=8)
    assert say3a('deleteFailed') in page.get_by_text('backup0 is in use').first.inner_text()
    assert page.get_by_text(say3a('incusBackupDeleted')).count() == 0
    assert not app.errors, app.errors


def test_runtime_a_delete_whose_task_may_not_be_read_says_so_at_once(open_app):
    """A role that deletes backups (vm.backup, backup.delete) need not read the nodes, and the task
    status wants node.view: its refusal is not asked again for minutes. The panel says the outcome
    was not read, reads the list and takes the next delete. LW Dec 2026"""
    import re
    upid = 'c4d2e1f0-7a3b-4d9c-8e62-1f4a3b7c0d22'
    app = open_app(layout='corporate-redesigned',
                   answers={('DELETE', r'/backups/backup0$'): (200, {'message': 'Delete started', 'task': upid})})
    page, panel = _cr_backups(app)
    assert _wait(page, lambda: panel.get_attribute('data-incus-read-state') == 'ok')
    asked = []

    def refuse(route):
        asked.append(route.request.url)
        route.fulfill(status=403, body='{"error": "Permission denied"}', headers={'Content-Type': 'application/json'})
    page.route(re.compile(r'.*/tasks/[^/]+/status$'), refuse)
    reads = len([c for c in app.server.calls if c[0] == 'GET' and c[1].endswith(GUEST)])
    panel.locator('[data-incus-backup-delete="backup0"]').click()
    assert _wait(page, lambda: page.get_by_text(say3a('incusBackupDeleteUnseen')).count() > 0, timeout=5)
    page.wait_for_timeout(2000)
    assert len(asked) == 1, asked
    assert len([c for c in app.server.calls if c[0] == 'GET' and c[1].endswith(GUEST)]) > reads
    assert not panel.locator('[data-incus-backup-delete]').first.is_disabled()
    assert page.get_by_text(say3a('incusBackupDeleted')).count() == 0
    assert not app.errors, app.errors
