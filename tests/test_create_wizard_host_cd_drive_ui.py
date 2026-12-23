"""The create wizard offers the node's own CD/DVD drive to administrators only.

The server refuses cd_mode 'cdrom' to a caller who does not act as admin (see
test_create_vm_host_cd_drive_is_for_admins.py), so the OS step does not offer it to anyone
else: they see an ISO and No media. Runs the built bundle in headless Chromium and skips where
Playwright is not installed.
"""
from _cr_create_rig import DIALOG, browser, cr_app, open_cr, to_step  # noqa: F401

PERMS = ['cluster.view', 'vm.view', 'vm.create', 'storage.view']


def _choices(page):
    to_step(page, 'os')
    seg = page.locator(f'{DIALOG} [data-cr-cw-field="cd_mode"] [data-cr-cw-choice]')
    seg.first.wait_for(timeout=8000)
    return [seg.nth(i).get_attribute('data-cr-cw-choice') for i in range(seg.count())]


def test_runtime_someone_who_may_create_but_is_no_admin_gets_iso_and_no_media(cr_app):
    app = cr_app(admin=False, permissions=PERMS)
    page = open_cr(app)
    assert _choices(page) == ['iso', 'none']
    assert not app.errors, app.errors


def test_runtime_an_admin_also_gets_the_nodes_drive(cr_app):
    app = cr_app()
    page = open_cr(app)
    assert _choices(page) == ['iso', 'cdrom', 'none']
    assert not app.errors, app.errors
