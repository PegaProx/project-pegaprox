"""The power buttons of an Incus instance (#542, phase 1), in Modern and in Corporate Redesigned.

They call the power route every guest has, POST /api/clusters/<id>/vms/<node>/<type>/<vmid>/<action>,
with the node, type and vmid of the guest list row: start, shutdown, reboot, suspend (Incus freezes),
resume (a frozen instance), reset (a VM) and the forced stop with {force: true}. A frozen instance is
resumed, not started; a refusal of the server comes back as its message and the row keeps its state.
A standby shows no power button. The fake server is the one of test_incus_cluster_views_ui.py: the
Incus cluster behind the route gate. LW Dec 2026
"""
import pytest

from test_ha_ui import TOASTS_JS, _App, browser  # noqa: F401
from test_incus_cluster_views_ui import ALP1, COLD, VM1, WEB1, _cr_guest, _IncusServer, _modern_guest, _refused, _wait


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(confirm=True, **kw):
        app = _App(browser, _IncusServer(**kw))
        app.dialogs = []

        def on_dialog(d):
            app.dialogs.append(d.message)
            d.accept() if confirm else d.dismiss()
        app.page.on('dialog', on_dialog)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _url(g, action):
    return f"/api/clusters/i1/vms/{g['node']}/{g['type']}/{g['vmid']}/{action}"


def _sent(app, g, action):
    _wait(app.page, lambda: any(p == _url(g, action) for _m, p, _b in app.server.powered))
    return [(m, b) for m, p, b in app.server.powered if p == _url(g, action)]


def _cr_menu(page):
    page.locator('[data-cr-objhead] button', has_text='Actions').first.click()
    menu = page.locator('.corp-dropdown').first
    menu.wait_for(timeout=3000)
    return menu


# (guest, action, where the button sits: the panel / header itself or the Actions menu of Corporate Redesigned)
CASES = [(ALP1, 'start', 'button'), (VM1, 'shutdown', 'button'), (VM1, 'reboot', 'button'), (VM1, 'suspend', 'button'),
         (COLD, 'resume', 'button'), (VM1, 'reset', 'menu'), (WEB1, 'stop', 'menu')]


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
@pytest.mark.parametrize('guest, action, where', CASES, ids=[f'{g["name"]}-{a}' for g, a, _w in CASES])
def test_runtime_a_power_button_calls_the_power_route_of_the_guest(open_app, layout, guest, action, where):
    app = open_app(layout=layout)
    page = app.page
    if layout == 'modern':
        panel = _modern_guest(app, guest['name'])
        button = panel.locator(f'[data-incus-power="{action}"]')
    else:
        _cr_guest(app, guest['name'])
        page.locator('[data-cr-vm-incus]').wait_for(timeout=8000)
        scope = _cr_menu(page) if where == 'menu' else page.locator('[data-cr-objhead]').first
        button = scope.locator(f'[data-incus-power="{action}"]')
    button.first.wait_for(timeout=5000)
    assert button.count() == 1
    button.first.click()
    sent = _sent(app, guest, action)
    assert len(sent) == 1, app.server.powered
    method, body = sent[0]
    assert method == 'POST'
    # the forced stop says so, every other action sends no body of its own
    assert body == ({'force': True} if action == 'stop' else {}), body
    # the confirmations of the disruptive ones (#147) were asked
    if action in ('shutdown', 'reboot', 'reset', 'suspend', 'stop'):
        assert app.dialogs, action
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_dismissed_confirmation_sends_nothing(open_app):
    app = open_app(layout='modern', confirm=False)
    panel = _modern_guest(app, 'vm1')
    panel.locator('[data-incus-power="shutdown"]').click()
    app.page.wait_for_timeout(600)
    assert app.dialogs and not app.server.powered
    assert not app.errors, app.errors


def test_runtime_a_refusal_comes_back_as_its_message_and_the_state_stays(open_app):
    refusal = (400, {'error': 'The instance is already frozen'})
    app = open_app(layout='modern', power=refusal)
    page = app.page
    panel = _modern_guest(app, 'vm1')
    panel.locator('[data-incus-power="suspend"]').click()
    assert _sent(app, VM1, 'suspend')
    assert _wait(page, lambda: any('The instance is already frozen' in x for x in page.evaluate(TOASTS_JS)))
    # the optimistic state is taken back: the running guest offers its buttons again
    assert _wait(page, lambda: panel.locator('[data-incus-power="suspend"]').count() == 1)
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_which_buttons_each_state_has(open_app, layout):
    """running: shutdown, reboot, suspend; stopped: start; frozen: resume, never start."""
    app = open_app(layout=layout)
    page = app.page
    want = [(VM1, ['shutdown', 'reboot', 'suspend']), (ALP1, ['start']), (COLD, ['resume'])]
    for i, (g, actions) in enumerate(want):
        if layout == 'modern':
            if i == 0:
                _modern_guest(app, g['name'])
            else:
                page.get_by_text(g['name'], exact=True).first.click()
            panel = page.locator(f'[data-vm-detail-panel="i1:{g["vmid"]}"]')
            panel.wait_for(timeout=5000)
            got = panel.locator('.grid [data-incus-power]')
        else:
            if i == 0:
                _cr_guest(app, g['name'])
            else:
                page.locator('.corp-tree-child', has_text=g['name']).first.click()
            _wait(page, lambda: g['name'] in page.locator('[data-cr-objhead]').first.inner_text())
            page.locator('[data-cr-vm-incus]').wait_for(timeout=8000)
            got = page.locator('[data-cr-objhead]').first.locator('[data-incus-power]')
        assert _wait(page, lambda: [x.get_attribute('data-incus-power') for x in got.all()] == actions), \
            (g['name'], [x.get_attribute('data-incus-power') for x in got.all()])
    assert not app.server.powered
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_standby_shows_no_power_button(open_app, layout):
    app = open_app(layout=layout, role='standby')
    page = app.page
    if layout == 'modern':
        panel = _modern_guest(app, 'vm1')
        panel.locator('[data-incus-guest-facts]').wait_for(timeout=5000)
        assert panel.locator('[data-incus-power]').count() == 0
    else:
        _cr_guest(app, 'vm1')
        page.locator('[data-cr-vm-incus]').wait_for(timeout=8000)
        assert page.locator('[data-cr-objhead] [data-incus-power]').count() == 0
    assert not app.server.powered
    assert not app.errors, app.errors
