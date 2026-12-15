"""The virtual IP card when answers and edits cross (#625).

- A form closed and opened again while a Save is out shows the fields of before and keeps
  the snapshot of before: its own Save is refused as stale and never puts the old address
  back over the one the first Save made.
- A tick stands for the warnings it was given for: a new Check that warns with the same code
  about another member asks for the tick again.
- A status poll that failed and comes back after a newer status says no error over it.
- With both families each address says its own state.

Driven in headless Chromium against the fake group server of tests/test_ha_vip_ui.py; they
skip where Playwright is not installed.
"""
import json
import time

from test_ha_vip_ui import (  # noqa: F401  (browser is a fixture)
    B, C, PASSWORD, VIP, _App, _fam, _finding, _member, _open_ha, _row, _SlowSaveServer, _vip, _VipServer,
    _wait_for_toast, browser)

VIP6 = '2001:db8::100'


def _wait(page, cond, seconds=3):
    deadline = time.time() + seconds
    while not cond() and time.time() < deadline:
        page.wait_for_timeout(50)
    return cond()


def test_runtime_a_form_opened_again_while_a_save_is_out_keeps_its_own_snapshot(browser):
    server = _SlowSaveServer(role='active', members=[_member('b')], vip=_vip(rows=[_row('b')]))
    app = _App(browser, server)
    try:
        page = app.page
        card = _open_ha(app, 'active').locator('[data-ha-vip]')
        card.locator('[data-ha-vip-edit]').click()
        form = card.locator('[data-ha-vip-form]')
        page.fill('#pgha-vip-v4', '192.0.2.101')
        page.fill('#pgha-vip-password', PASSWORD)
        server.hold_save = True
        form.locator('[data-ha-vip-save]').click()
        assert _wait(page, lambda: server.saves), 'the save did not go out'
        # closed and opened again before the status says anything new: the fields of before
        form.get_by_role('button', name='Cancel').click()
        form.wait_for(state='detached', timeout=3000)
        card.locator('[data-ha-vip-edit]').click()
        form.wait_for(timeout=3000)
        assert page.input_value('#pgha-vip-v4') == VIP
        page.fill('#pgha-vip-every', '30')
        server.let_go()
        assert _wait_for_toast(page, 'Virtual IP saved')
        assert server.vip['config']['v4'] == '192.0.2.101'
        page.fill('#pgha-vip-password', PASSWORD)
        form.locator('[data-ha-vip-save]').click()
        refused = card.locator('[data-ha-vip-refused]')
        assert _wait(page, lambda: refused.count() > 0), 'the stale draft was not refused'
        assert refused.get_attribute('data-ha-vip-refused') == 'HA_VIP_CHANGED'
        assert 'open the form again' in refused.inner_text()
        # the address the first save made stands
        assert server.vip['config']['v4'] == '192.0.2.101'
        assert server.bodies['/api/ha/vip'][-1]['seen']['config']['v4'] == VIP
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_a_warning_about_another_member_asks_for_its_tick_again(browser):
    about_c = _finding('VIP_NOT_EVERYWHERE', 'warn', 'https://pegaprox-c.example:5000 cannot hold it', C)
    server = _VipServer(role='active', members=[_member('b'), _member('c')], vip=_vip(config=False, holder=None),
                        vip_findings=[about_c])
    app = _App(browser, server)
    try:
        page = app.page
        card = _open_ha(app, 'active').locator('[data-ha-vip]')
        card.locator('[data-ha-vip-edit]').click()
        form = card.locator('[data-ha-vip-form]')
        page.fill('#pgha-vip-v4', VIP)
        page.fill('#pgha-vip-password', PASSWORD)
        form.locator('[data-ha-vip-check]').click()
        tick = form.locator('[data-ha-vip-accept-code="VIP_NOT_EVERYWHERE"]')
        tick.wait_for(timeout=3000)
        tick.check()
        save = form.locator('[data-ha-vip-save]')
        assert save.is_enabled()
        # the same check again, nothing edited: the same warning keeps its tick
        form.locator('[data-ha-vip-check]').click()
        page.wait_for_timeout(500)
        assert tick.is_checked() and save.is_enabled()
        # now about b: a new warning under the same code
        server.vip_findings = [_finding('VIP_NOT_EVERYWHERE', 'warn', 'https://pegaprox-b.example:5000 cannot hold it', B)]
        form.locator('[data-ha-vip-check]').click()
        assert _wait(page, lambda: 'pegaprox-b' in card.inner_text())
        assert not tick.is_checked() and save.is_disabled()
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_an_older_failed_poll_says_no_error_over_a_newer_status(browser):
    server = _VipServer(role='active', members=[_member('b')], vip=_vip(rows=[_row('b')]))
    app = _App(browser, server, clock=True)
    try:
        page = app.page
        card = _open_ha(app, 'active').locator('[data-ha-vip]')
        card.wait_for(timeout=5000)
        server.hold_status = True
        page.clock.run_for(10500)
        assert _wait(page, lambda: server.held), 'the poll did not go out'
        server.hold_status = False
        card.locator('[data-ha-vip-edit]').click()
        page.fill('#pgha-vip-v4', '192.0.2.101')
        page.fill('#pgha-vip-password', PASSWORD)
        card.locator('[data-ha-vip-save]').click()
        assert _wait_for_toast(page, 'Virtual IP saved')
        page.locator('[data-ha-vip="probing"]').wait_for(timeout=3000)
        # the poll from before the save fails now
        held, server.held = server.held, []
        for route, _data in held:
            route.fulfill(status=500, body=json.dumps({'error': 'the poll failed'}),
                          headers={'Content-Type': 'application/json'})
        page.wait_for_timeout(800)
        assert 'the poll failed' not in page.inner_text('body')
        assert card.get_attribute('data-ha-vip') == 'probing'
    finally:
        app.ctx.close()


def test_runtime_with_both_families_each_address_says_its_state(browser):
    vip = _vip(rows=[_row('b')])
    vip['config']['v6'] = VIP6
    vip['families'] = {'v4': _fam('held'), 'v6': dict(_fam('in_use'), addr=VIP6)}
    vip['state'] = 'in_use'
    app = _App(browser, _VipServer(role='active', members=[_member('b')], vip=vip))
    try:
        card = _open_ha(app, 'active').locator('[data-ha-vip]')
        card.wait_for(timeout=5000)
        assert card.get_attribute('data-ha-vip') == 'in_use'
        v4, v6 = card.locator('[data-ha-vip-family="v4"]'), card.locator('[data-ha-vip-family="v6"]')
        assert v4.get_attribute('data-ha-vip-family-state') == 'held' and VIP in v4.inner_text()
        assert v6.get_attribute('data-ha-vip-family-state') == 'in_use' and VIP6 in v6.inner_text()
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_one_family_keeps_the_plain_address_row(browser):
    app = _App(browser, _VipServer(role='active', members=[_member('b')], vip=_vip(rows=[_row('b')])))
    try:
        card = _open_ha(app, 'active').locator('[data-ha-vip]')
        card.wait_for(timeout=5000)
        assert card.locator('[data-ha-vip-addresses]').inner_text() == VIP
        assert card.locator('[data-ha-vip-family]').count() == 0
    finally:
        app.ctx.close()
