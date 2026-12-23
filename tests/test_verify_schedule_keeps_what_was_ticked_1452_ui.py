"""The Auto Backup Verification dialog keeps what was ticked while the view behind it renders (#1452).

Opened from the PBS view in Modern, the dialog got a new onClose with every render of the dashboard
and read the stored policy again each time, which put "off" back over the box a moment after it was
ticked: the run could not be switched on there. It reads the policy once per opening now.

Drives the built bundle in headless Chromium with the fake server of tests/test_ha_ui.py.
Skips where Playwright is not installed.
"""
import time

from test_ha_ui import CLUSTER, PBS, VM, _App, _FakeServer, _wait_for_call, browser  # noqa: F401

POLICY = {'enabled': False, 'weekly_count': 5, 'day': 'sun', 'hour': 4, 'scope': 'latest_per_vm', 'max_age_days': 30,
          'max_backup_gb': 32, 'confirmed_at': None}
STATUS = {'policy': POLICY, 'next_run': None, 'running': False, 'timezone': 'Europe/Vienna', 'last_run': None}
READ = ('GET', '/api/pbs/verify-schedule')
SERVERS = ('GET', '/api/pbs')


def _dialog(browser):  # noqa: F811
    app = _App(browser, _FakeServer(role='active', layout='modern', clusters=[CLUSTER], resources=[VM],
                                    extra={('GET', '/api/pbs'): (200, [PBS]), READ: (200, dict(POLICY)),
                                           ('GET', '/api/pbs/verify-schedule/status'): (200, STATUS),
                                           ('PUT', '/api/pbs/verify-schedule'): (200, dict(POLICY, enabled=True))}),
               clock=True)
    page = app.page
    page.get_by_text('backup01').first.wait_for(timeout=8000)
    page.get_by_text('backup01').first.click()
    page.locator('button', has_text='Auto Verify').first.click()
    box = page.locator('[data-rtest-enabled]')
    box.wait_for(timeout=5000)
    return app, page, box


def _reads(app):
    return sum(1 for c in app.server.calls if c == READ)


def test_runtime_the_tick_stays_while_the_dashboard_renders_and_is_saved(browser):  # noqa: F811
    app, page, box = _dialog(browser)
    try:
        assert _wait_for_call(app, READ) and not box.is_checked()
        box.check()
        # the dashboard renders anew while the dialog is open: here its 60 s read of the PBS list (on a
        # real installation its live updates, every few seconds). Each render used to read the policy
        # again and untick the box
        lists = sum(1 for c in app.server.calls if c == SERVERS)
        page.clock.run_for(65_000)
        deadline = time.time() + 3
        while time.time() < deadline and sum(1 for c in app.server.calls if c == SERVERS) == lists:
            page.wait_for_timeout(100)
        assert sum(1 for c in app.server.calls if c == SERVERS) > lists, 'the dashboard did not read its PBS list again'
        page.wait_for_timeout(1000)
        assert box.is_checked(), 'the box was unticked behind the user'
        assert _reads(app) == 1, 'the policy was read again while the dialog was open'
        page.locator('[data-rtest-max-gb]').fill('64')
        page.wait_for_timeout(500)
        assert box.is_checked() and page.locator('[data-rtest-max-gb]').input_value() == '64'
        assert not app.errors, app.errors
    finally:
        app.ctx.close()
