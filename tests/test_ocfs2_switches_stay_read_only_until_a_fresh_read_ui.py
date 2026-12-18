"""The OCFS2 switches of Settings > Server (settings_modal.js Ocfs2SwitchesSection) are edited only on a
snapshot read after the last write.

A save that went through but whose read after it failed leaves the switches read-only with the error
and Retry, rather than editable over the snapshot before the save (turning one back would then look
like no change). A refused save reads the switches again before another edit, and the ones turned
here and not taken stay turned for another Save, over what the read says now. While a read is out the
switches cannot be turned, and only the newest read counts.

The runtime tests drive the built bundle in headless Chromium against the fake server of the
Federation tab tests and skip where Playwright is not installed. MK Dec 2026
"""
from test_ha_ui import browser  # noqa: F401
from test_ocfs2_switches_in_the_server_settings_ui import READ, SWITCHES, _posts, _server_tab

GET = ('GET', '/api/settings/server')


def _inputs(block):
    return {k: block.locator(f'[data-ocfs2-switch-input="{k}"]') for k in SWITCHES}


def test_runtime_a_save_whose_read_after_failed_leaves_the_switches_read_only(browser):  # noqa: F811
    app, page = _server_tab(browser)
    try:
        block = page.locator('[data-ocfs2-switches]')
        block.wait_for(timeout=5000)
        box = _inputs(block)
        box['ocfs2_fast_clone'].check()
        # the save is taken, the read after it fails
        app.server.extra[GET] = (500, {'error': 'settings could not be read'})
        block.locator('[data-ocfs2-switches-save]').click()
        block.locator('[data-ocfs2-switches-error]').wait_for(timeout=5000)
        assert _posts(app) == [{'ocfs2_fast_clone': True}]
        assert all(b.is_disabled() for b in box.values())
        assert block.locator('[data-ocfs2-switches-save]').is_disabled()
        # Retry reads what holds: editable again on that
        app.server.extra[GET] = (200, dict(READ, ocfs2_fast_clone=True))
        block.locator('[data-ocfs2-switches-retry]').click()
        page.wait_for_function('() => !document.querySelector("[data-ocfs2-switches-error]")', timeout=5000)
        assert not box['ocfs2_fast_clone'].is_disabled() and box['ocfs2_fast_clone'].is_checked()
        assert block.locator('[data-ocfs2-switches-save]').is_disabled()
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_a_refused_save_reads_again_and_keeps_only_what_was_turned_here(browser):  # noqa: F811
    refusal = (409, {'error': 'refused for the test'})
    app, page = _server_tab(browser, read=(200, dict(READ, ocfs2_enabled=False)), save=refusal)
    try:
        block = page.locator('[data-ocfs2-switches]')
        block.wait_for(timeout=5000)
        box = _inputs(block)
        box['ocfs2_enabled'].check()
        # another admin turns grow on meanwhile
        app.server.extra[GET] = (200, dict(READ, ocfs2_enabled=False, ocfs2_online_grow=True))
        reads = len([c for c in app.server.calls if c == GET])
        block.locator('[data-ocfs2-switches-save]').click()
        block.locator('[data-ocfs2-switches-refused]').wait_for(timeout=5000)
        page.wait_for_function('() => !document.querySelector("[data-ocfs2-switch-input]").disabled', timeout=5000)
        assert len([c for c in app.server.calls if c == GET]) == reads + 1
        # grow as it holds now, the main switch as turned here: a second Save sends that one only
        assert box['ocfs2_online_grow'].is_checked() and box['ocfs2_enabled'].is_checked()
        app.server.extra[('POST', '/api/settings/server')] = (200, {'success': True, 'restart_required': False})
        block.locator('[data-ocfs2-switches-save]').click()
        page.wait_for_timeout(800)
        assert _posts(app) == [{'ocfs2_enabled': True}, {'ocfs2_enabled': True}]
        assert not app.errors, app.errors
    finally:
        app.ctx.close()
