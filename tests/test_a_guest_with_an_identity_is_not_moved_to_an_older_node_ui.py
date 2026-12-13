"""The migrate dialog says when Proxmox VE refuses the move for the guest identity, at runtime;
a start whose task failed reaches the live view and the audit log with words of its own.

GET .../migrate-check names in refused_targets each node a guest with the guest identity of
Proxmox VE 9.2.33 and newer cannot move to, live or offline (test_a_guest_with_an_identity_moves_
to_an_older_node_neither_live_nor_offline.py). The dialog shows it for the target picked, in
red, whichever mode is picked, and sends no such move. Drives the built bundle (web/index.html)
in headless Chromium against the fake server of tests/test_ha_ui.py; skips where Playwright is
not installed.

The server side of a refused start is in test_a_start_the_vm_start_guard_refuses_is_said_
refused_not_started.py; here what the bundle does with it.
MK Dec 2026
"""
from test_ha_ui import _read, browser  # noqa: F401 (browser is a fixture)
from test_lists_ui import G, _check, _migrate, open_app  # noqa: F401 (open_app is a fixture)

REFUSED = {'pve2': {'version': '9.2.25', 'reason': 'It carries the guest identity of Proxmox VE 9.2.33 and newer, '
                                                   'and pve2 runs 9.2.25: Proxmox VE refuses to move it there, live '
                                                   'and offline alike - upgrade pve2 first'}}


def _button(modal):
    return modal.get_by_role('button', name='Migrate', exact=True)


def test_runtime_a_refused_target_is_named_and_no_move_goes_there(open_app):
    app = open_app(check=dict(_check(), snapshot_count=0, snapshots=[], refused_targets=REFUSED))
    modal = _migrate(app)
    target = modal.locator('select').first
    app.page.wait_for_timeout(300)
    assert modal.locator('[data-mig-identity]').count() == 0
    target.select_option('pve2')
    box = modal.locator('[data-mig-identity]')
    box.wait_for(timeout=5000)
    assert box.inner_text().strip() == (
        'Proxmox VE refuses this move, live and offline alike: the guest carries the guest identity of Proxmox VE '
        '9.2.33 and newer, and pve2 runs 9.2.25. Upgrade pve2 first.')
    assert not _button(modal).is_enabled()
    # offline as well
    modal.get_by_text('Live Migration', exact=False).first.click()
    assert box.is_visible() and not _button(modal).is_enabled()
    # a node of 9.2.33 or newer takes it
    target.select_option('pve3')
    app.page.wait_for_timeout(200)
    assert modal.locator('[data-mig-identity]').count() == 0 and _button(modal).is_enabled()
    target.select_option('pve2')
    _button(modal).click(force=True)
    app.page.wait_for_timeout(300)
    assert not [c for c in app.server.calls if c[0] == 'POST' and c[1].endswith('/migrate')]
    assert app.server.calls.count(('GET', f'{G}/qemu/100/migrate-check')) == 1
    assert not app.errors, app.errors


def test_runtime_in_german(open_app):
    app = open_app(language='de', check=dict(_check(), snapshot_count=0, snapshots=[], refused_targets=REFUSED))
    page = app.page
    page.get_by_text('Testi').first.click()
    page.locator('button', has_text='Ressourcen').first.click()
    page.get_by_text('web01').first.wait_for(timeout=8000)
    page.locator('button[title="Migrieren"]').first.click()
    modal = page.locator('div.fixed', has=page.get_by_text('Ziel-Node', exact=False)).last
    modal.wait_for(timeout=5000)
    modal.locator('select').first.select_option('pve2')
    box = modal.locator('[data-mig-identity]')
    box.wait_for(timeout=5000)
    assert box.inner_text().strip().startswith('Proxmox VE verweigert diesen Umzug, live wie offline')
    assert 'auf pve2 läuft 9.2.25. Zuerst pve2 aktualisieren.' in box.inner_text()
    assert not app.errors, app.errors


def test_an_old_answer_without_the_field_refuses_nothing(open_app):
    # an instance before this answers without refused_targets: nothing is shown, nothing kept back
    app = open_app(check=dict(_check(), snapshot_count=0, snapshots=[]))
    modal = _migrate(app)
    modal.locator('select').first.select_option('pve2')
    app.page.wait_for_timeout(300)
    assert modal.locator('[data-mig-identity]').count() == 0 and _button(modal).is_enabled()
    assert not app.errors, app.errors


def test_a_failed_start_is_told_to_everyone_who_sees_the_guest_and_labelled_in_the_audit_log():
    dash = _read('web', 'src', 'dashboard.js')
    at = dash.index("const startEnd = { start_refused: 'vmStartRefused', start_failed: 'vmStartFailed' }[action.action];")
    part = dash[at:at + 900]
    assert "addToast(`${what} - ${t(startEnd)}${err}`, 'error');" in part
    # whoever asked for it hears of it too: the toast for other users' actions comes after it
    assert part.index('addToast(`${what}') < part.index('} else if (action.user && action.user !== currentUser) {')
    modal = _read('web', 'src', 'settings_modal.js')
    for action, key in (('vm.start_requested', 'vmStartRequested'), ('vm.start_refused', 'vmStartRefused'),
                        ('vm.start_failed', 'vmStartFailed')):
        assert f"'{action}': t('{key}')," in modal, action
    text = _read('web', 'src', 'translations.js')
    for key in ('vmStartRequested', 'vmStartRefused', 'vmStartFailed', 'migIdentityRefused'):
        assert text.count(f'                {key}: ') == 10, key
