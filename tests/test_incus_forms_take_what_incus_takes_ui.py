"""The forms of an Incus guest take what Incus takes (#542, phase 2).

A config key is kept as it is typed and trimmed only where it is weighed and sent: a snapshot
schedule is a cron line with spaces (0 2 * * *), and a field that trimmed every keystroke made
it 02***. A guest name may start with a digit (validate.IsHostname: 1web, 9lives), only a name
of digits alone is refused, in the clone dialog as in the rename: the wizard and the server took
1web while the clone of it could not be sent under its default name.

The built bundle in headless Chromium against the fake of tests/_incus_ui2.py. LW Dec 2026
"""
from _incus_ui2 import open_app  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _refused, _wait
from test_incus_config_devices_ui import _key, _open, _tab, _writes
from test_incus_guest_tools_phase2_ui import _list, _row


def test_runtime_a_cron_schedule_is_typed_with_its_spaces(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'web1')
    _tab(modal, 'snapshots')
    sched = _key(modal, 'snapshots.schedule').locator('input')
    sched.wait_for(timeout=5000)
    sched.fill('')
    sched.press_sequentially('0 2 * * *', delay=15)
    assert sched.input_value() == '0 2 * * *'
    expiry = _key(modal, 'snapshots.expiry').locator('input')
    expiry.press_sequentially(' 2w ', delay=15)
    assert expiry.input_value() == ' 2w '
    modal.locator('[data-incus-cfg-save]').click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config')), app.server.writes
    # sent trimmed, as the server weighs it
    assert _writes(app, 'PUT', '/config')[0][3] == {'snapshots.schedule': '0 2 * * *', 'snapshots.expiry': '2w'}
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_clone_may_be_named_with_a_leading_digit(open_app):
    app = open_app(layout='modern')
    page = _list(app)
    _row(page, 'web1').locator('button[title="Clone"]').first.click()
    dlg = page.locator('[data-incus-clone="100"]')
    dlg.wait_for(timeout=5000)
    name = dlg.locator('[data-incus-clone-name]')
    name.fill('1web-copy')
    assert dlg.locator('[data-incus-clone-bad-name]').count() == 0 and not dlg.locator('[data-incus-clone-go]').is_disabled()
    name.fill('1234')
    assert dlg.locator('[data-incus-clone-bad-name]').count() == 1 and dlg.locator('[data-incus-clone-go]').is_disabled()
    name.fill('-web')
    assert dlg.locator('[data-incus-clone-go]').is_disabled()
    name.fill('9lives')
    dlg.locator('[data-incus-clone-go]').click()
    assert _wait(page, lambda: [w for w in app.server.writes if w[1].endswith('/clone')]), app.server.writes
    assert [w for w in app.server.writes if w[1].endswith('/clone')][0][3]['name'] == '9lives'
    assert not app.errors, app.errors


def test_runtime_a_rename_takes_a_leading_digit_and_no_name_of_digits(open_app):
    app = open_app(layout='modern')
    page, modal = _open(app, 'alp1')
    box = modal.locator('[data-incus-new-name]')
    box.wait_for(timeout=5000)
    go = modal.locator('[data-incus-rename-go]')
    box.fill('99')
    assert go.is_disabled()
    box.fill('9lives')
    assert not go.is_disabled()
    go.click()
    assert _wait(page, lambda: _writes(app, 'PUT', '/config'))
    assert _writes(app, 'PUT', '/config')[0][3] == {'name': '9lives'}
    assert not app.errors, app.errors
