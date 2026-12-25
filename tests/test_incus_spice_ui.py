"""The graphical console of an Incus VM in the web UI (#542, phase 3b, B5).

The console window of an Incus guest (IncusConsoleModal, node_modals.js) has a Graphical mode for a
VM where the gate serves the SPICE routes, and the SPICE button of a VM (the guest list, the Cloud
actions) opens the window on it. The mode (IncusSpiceScreen, spice_console.js) asks the server for a
session (POST .../incus/vms/<vmid>/spice-session, {force: true} only to take over), loads the glue
of the server (static/js/pegaprox-spice.js, around spice-html5 vendored under static/js/spice) once
a console opens, and hands it the socket of the channels: .../incus/spice/<session>/ws on this
origin, which holds the session id of PegaProx and nothing of Incus. An answer without a session opens no socket. The server's word on
the main channel (its close code and reason: 4409 for a console another client holds, an idle
session, a right taken away) is shown; only an administrator is offered to take a held console
over. Ctrl+Alt+Del goes to the guest; closing the window, or a graphical console of another VM
opened in the same page, ends the session (spice-html5 draws into canvases named by the document,
so two sessions of one page would draw into each other's). A container has no graphical mode, and
a Proxmox VE VM keeps its virt-viewer file (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui3b.py: a stub of the glue that
opens the main channel as spice-html5 does, and one run with the glue and the vendored spice-html5
themselves against a socket that closes during the link. LW Dec 2026
"""
import os
import re

import pytest

from _incus_ui3a import say3a
from _incus_ui3b import CID, SID, SPICE_PATH, open_app, seen, spice, writes  # noqa: F401
from test_ha_ui import BASE, browser  # noqa: F401
from test_incus_cluster_views_ui import GUESTS, _guest, _modern_cluster, _refused, _wait

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URI = f'ws://pegaprox.test/api/clusters/{CID}/incus/spice/{SID}/ws'
SESSION = '/incus/vms/102/spice-session'
BUSY = 'This console is already connected. Force is required to take it over.'


class Sockets:
    """The SPICE channels the page opens, played here. The mock takes the sockets of documents loaded
    after it, so the page loads once more."""

    def __init__(self, app):
        self.sockets = []
        app.page.route_web_socket(re.compile(r'.*/incus/spice/.*'), self._on)
        app.page.reload(wait_until='load')
        app.wait_for_app()

    def _on(self, ws):
        rec = {'url': ws.url, 'ws': ws, 'got': []}
        self.sockets.append(rec)
        ws.on_message(lambda m: rec['got'].append(m))


def _list(app, guest='vm1'):
    page = app.page
    _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text(guest, exact=True).first.wait_for(timeout=8000)
    return page


def _row(page, guest):
    return page.locator('tr', has=page.get_by_text(guest, exact=True)).first


def _screen(page, vmid=102):
    scr = page.locator(f'[data-incus-spice="{vmid}"]')
    scr.wait_for(timeout=8000)
    return scr


def _state(page, vmid=102):
    return page.locator(f'[data-incus-spice="{vmid}"]').get_attribute('data-incus-spice-state')


def test_runtime_modern_the_spice_button_opens_the_graphical_console_of_the_vm(open_app):
    app = open_app(layout='modern')
    socks = Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    win = page.locator('[data-incus-console="102"]')
    win.wait_for(timeout=8000)
    assert win.locator('[data-incus-mode="vga"]').get_attribute('aria-pressed') == 'true'
    scr = _screen(page)
    assert _wait(page, lambda: _state(page) == 'connected'), (app.server.calls[-6:], spice(app))
    # one session, asked without force; the client loaded from the vendored path, once
    assert writes(app, 'POST', SESSION) == [(f'/incus/vms/102/spice-session', {}, {})]
    assert app.server.static.count(SPICE_PATH) == 1
    rec = spice(app)
    # the socket of the channels: this origin, the session id of PegaProx, nothing of Incus
    assert [m['uri'] for m in rec['made']] == [URI]
    assert rec['made'][0]['has_screen'] and rec['made'][0]['path'] == f'/api/clusters/{CID}/incus/spice/{SID}/ws'
    assert [s['url'] for s in socks.sockets] == [URI]
    assert 'secret' not in URI and '8443' not in URI
    scr.locator('[data-incus-spice-cad]').click()
    assert _wait(page, lambda: spice(app)['cad'] == 1)
    # the window shuts the session
    win.locator(f'button[title="{say3a("close")}"]').first.click()
    assert _wait(page, lambda: spice(app)['stopped'] == 1)
    assert page.locator('[data-incus-console="102"]').count() == 0
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_the_window_goes_from_text_to_graphical_and_back(open_app):
    app = open_app(layout='modern')
    Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("openConsole")}"]').first.click()
    win = page.locator('[data-incus-console="102"]')
    win.wait_for(timeout=8000)
    assert win.locator('[data-incus-mode="console"]').get_attribute('aria-pressed') == 'true'
    assert not writes(app, 'POST', SESSION)
    win.locator('[data-incus-mode="vga"]').click()
    assert _wait(page, lambda: _state(page) == 'connected')
    assert say3a('incusSpiceNote') in win.locator('[data-incus-console-note="vga"]').inner_text()
    win.locator('[data-incus-mode="console"]').click()
    assert _wait(page, lambda: spice(app)['stopped'] == 1)
    assert page.locator('[data-incus-spice]').count() == 0


def test_runtime_the_spice_button_turns_an_open_text_console_to_the_graphical_one(open_app):
    """The window of the VM is open on its text console, and the SPICE button of the VM is
    clicked: the window turns to the graphical console. It only came forward, on the text."""
    app = open_app(layout='modern')
    Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("openConsole")}"]').first.click()
    win = page.locator('[data-incus-console="102"]')
    win.wait_for(timeout=8000)
    assert win.locator('[data-incus-mode="console"]').get_attribute('aria-pressed') == 'true'
    # the row button under the open window, as a click on it reaches the page
    _row(page, 'vm1').locator(f'button[title="{say3a("spiceConsole")}"]').first.dispatch_event('click')
    assert _wait(page, lambda: win.locator('[data-incus-mode="vga"]').get_attribute('aria-pressed') == 'true')
    assert _wait(page, lambda: _state(page) == 'connected')
    assert page.locator('[data-incus-console]').count() == 1
    assert len(writes(app, 'POST', SESSION)) == 1
    assert not app.errors, app.errors


def test_runtime_modern_the_detail_of_an_incus_vm_offers_its_graphical_console(open_app):
    """The detail panel of an Incus VM has the SPICE button where the gate serves it, named for
    the graphical console in the page and not for a virt-viewer file."""
    app = open_app(layout='modern')
    Sockets(app)
    page = app.page
    _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.locator(f'button[title="{say3a("compactView")}"]').first.click()
    page.get_by_text('vm1', exact=True).first.click()
    panel = page.locator('[data-vm-detail-panel]').first
    panel.wait_for(timeout=8000)
    btn = panel.locator(f'button[title="{say3a("incusSpiceTitle")}"]').first
    btn.wait_for(timeout=5000)
    assert panel.locator(f'button[title="{say3a("spiceConsoleHint")}"]').count() == 0
    btn.click()
    win = page.locator('[data-incus-console="102"]')
    win.wait_for(timeout=8000)
    assert win.locator('[data-incus-mode="vga"]').get_attribute('aria-pressed') == 'true'
    assert _wait(page, lambda: _state(page) == 'connected')
    assert not app.errors, app.errors


def test_runtime_modern_the_detail_of_a_proxmox_vm_keeps_its_virt_viewer_button(open_app):
    """Counterproof: the detail panel of the PVE VM of the same page names its virt-viewer file."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.locator(f'button[title="{say3a("compactView")}"]').first.click()
    page.get_by_text('web01', exact=True).first.click()
    panel = page.locator('[data-vm-detail-panel]').first
    panel.wait_for(timeout=8000)
    panel.locator(f'button[title="{say3a("spiceConsoleHint")}"]').first.wait_for(timeout=5000)
    assert panel.locator(f'button[title="{say3a("incusSpiceTitle")}"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_cloud_the_detail_of_an_incus_vm_names_its_graphical_console(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    Sockets(app)
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text='Virtual Machines').first.click()
    page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
    page.get_by_text('vm1', exact=True).first.click()
    btn = page.locator('.cloud-detail-actions button', has_text=say3a('spiceConsole')).first
    btn.wait_for(timeout=8000)
    assert btn.get_attribute('title') == say3a('incusSpiceTitle')
    btn.click()
    win = page.locator('[data-incus-console="102"]')
    win.wait_for(timeout=8000)
    assert win.locator('[data-incus-mode="vga"]').get_attribute('aria-pressed') == 'true'
    assert not app.errors, app.errors


def test_runtime_a_held_console_is_taken_over_by_an_admin(open_app):
    app = open_app(layout='modern')
    socks = Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    _screen(page)
    assert _wait(page, lambda: len(socks.sockets) == 1)
    # the server closes the main channel: another client holds the console
    socks.sockets[0]['ws'].close(code=4409, reason=BUSY)
    assert _wait(page, lambda: _state(page) == 'error')
    assert BUSY in page.locator('[data-incus-spice-why="error"]').inner_text()
    win = page.locator('[data-incus-console="102"]')
    win.locator('[data-incus-console-force]').click()
    assert _wait(page, lambda: len(writes(app, 'POST', SESSION)) == 2)
    assert writes(app, 'POST', SESSION)[1][2] == {'force': True}
    assert _wait(page, lambda: _state(page) == 'connected')


def test_runtime_an_account_that_is_no_admin_is_not_offered_the_take_over(open_app):
    answers = {('POST', SESSION): (409, {'error': BUSY, 'code': 'INCUS_CONSOLE_IN_USE'})}
    app = open_app(layout='modern', admin=False, answers=answers)
    Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("openConsole")}"]').first.click()
    win = page.locator('[data-incus-console="102"]')
    win.wait_for(timeout=8000)
    win.locator('[data-incus-mode="vga"]').click()
    assert _wait(page, lambda: _state(page) == 'error')
    assert BUSY in page.locator('[data-incus-spice-why="error"]').inner_text()
    assert win.locator('[data-incus-console-force]').count() == 0
    assert win.locator('[data-incus-console-again]').count() == 1
    assert not spice(app) or not spice(app)['made'], 'a socket opened on a refused session'


def test_runtime_an_answer_without_a_session_opens_no_socket(open_app):
    """Only the session id of PegaProx goes into the URL: an answer that names none (a URL of Incus
    with its secret, say) opens nothing."""
    leak = {'success': True, 'url': 'wss://10.0.0.62:8443/1.0/operations/7c1/websocket?secret=' + 'ab' * 32}
    app = open_app(layout='modern', answers={('POST', SESSION): (200, leak)})
    socks = Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    _screen(page)
    assert _wait(page, lambda: _state(page) == 'error')
    page.wait_for_timeout(300)
    assert not socks.sockets and SPICE_PATH not in app.server.static
    assert 'secret' not in page.locator('[data-incus-console="102"]').inner_text()


def test_runtime_the_socket_is_the_one_of_this_session_on_this_origin(open_app):
    """A path in the answer that is not the socket of this cluster and session is not followed: the page
    opens the one of the session on its own origin."""
    odd = {'success': True, 'session': SID, 'path': f'//elsewhere.example/api/clusters/{CID}/incus/spice/{SID}/ws'}
    app = open_app(layout='modern', answers={('POST', SESSION): (200, odd)})
    socks = Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    _screen(page)
    assert _wait(page, lambda: _state(page) == 'connected')
    assert [s['url'] for s in socks.sockets] == [URI]


def test_runtime_a_session_the_server_ends_is_said(open_app):
    app = open_app(layout='modern')
    socks = Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    _screen(page)
    assert _wait(page, lambda: _state(page) == 'connected')
    socks.sockets[0]['ws'].close(code=4408, reason='The console was idle for 1800 s')
    assert _wait(page, lambda: _state(page) == 'ended')
    assert 'idle for 1800 s' in page.locator('[data-incus-spice-why="ended"]').inner_text()
    page.locator('[data-incus-console-again]').click()
    assert _wait(page, lambda: len(writes(app, 'POST', SESSION)) == 2)
    assert writes(app, 'POST', SESSION)[1][2] == {}


def test_runtime_a_graphical_console_of_another_vm_ends_the_first(open_app):
    vm2 = _guest(105, 'vm2', 'qemu', 'incus-1', 'running')
    app = open_app(layout='modern', guests=GUESTS + [vm2])
    Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    assert _wait(page, lambda: page.locator('[data-incus-spice="102"]').count() == 1 and _state(page) == 'connected')
    # the first window steps aside as another tab of the console bar would
    page.locator('[data-incus-console="102"]').evaluate('e => { e.style.display = "none"; }')
    _row(page, 'vm2').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    assert _wait(page, lambda: page.locator('[data-incus-spice="105"]').count() == 1 and _state(page, 105) == 'connected')
    assert _state(page, 102) == 'ended'
    assert say3a('incusSpiceOtherOpened') in page.locator('[data-incus-spice="102"] [data-incus-spice-why]').inner_text()
    assert spice(app)['stopped'] == 1


def test_runtime_a_container_has_no_graphical_console(open_app):
    app = open_app(layout='modern')
    page = _list(app, guest='web1')
    _row(page, 'web1').locator(f'button[title="{say3a("openConsole")}"]').first.click()
    win = page.locator('[data-incus-console="100"]')
    win.wait_for(timeout=8000)
    assert win.locator('[data-incus-mode="vga"]').count() == 0
    assert _row(page, 'web1').locator(f'button[title="{say3a("spiceConsole")}"]').count() == 0


def test_runtime_corporate_redesigned_the_console_of_the_tree_has_the_graphical_mode(open_app):
    app = open_app(layout='corporate-redesigned')
    Sockets(app)
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.wait_for_timeout(300)
    page.locator('.corp-tree-child', has_text='vm1').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.corp-ctx-item', has_text='Console').first.click()
    win = page.locator('[data-incus-console="102"]')
    win.wait_for(timeout=8000)
    assert win.get_attribute('class').startswith('corp-vm-modal-overlay')
    win.locator('[data-incus-mode="vga"]').click()
    assert _wait(page, lambda: _state(page) == 'connected')
    assert [m['uri'] for m in spice(app)['made']] == [URI]
    assert not app.errors, app.errors


def test_runtime_cloud_the_spice_entry_of_a_vm_opens_its_graphical_console(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    Sockets(app)
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text='Virtual Machines').first.click()
    page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('vm1', exact=True)).first.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.cloud-menu-item', has_text=say3a('spiceConsole')).first.click()
    win = page.locator('[data-incus-console="102"]')
    win.wait_for(timeout=8000)
    assert win.locator('[data-incus-mode="vga"]').get_attribute('aria-pressed') == 'true'
    assert _wait(page, lambda: _state(page) == 'connected')
    assert not _refused(app), _refused(app)


def test_runtime_a_proxmox_vm_keeps_its_virt_viewer_file(open_app):
    """Counterproof: the SPICE button of the PVE VM of the same page asks .../spice for its file and
    opens no session and no window."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text('web01', exact=True).first.wait_for(timeout=8000)
    _row(page, 'web01').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    assert _wait(page, lambda: any(p == '/api/clusters/c1/vms/pve1/qemu/100/spice' for _m, p in app.server.calls))
    page.wait_for_timeout(300)
    assert not [c for c in app.server.calls if 'spice-session' in c[1]]
    assert page.locator('[data-incus-console], [data-incus-spice]').count() == 0


def _vendored():
    for part in (('static', 'js', 'pegaprox-spice.js'), ('static', 'js', 'spice', 'src', 'main.js')):
        assert os.path.isfile(os.path.join(ROOT, *part)), f'{os.path.join(*part)} is not there (B4)'


def test_runtime_the_vendored_spice_html5_opens_the_main_channel_on_the_session_socket(open_app):
    """The real glue and client: they load with their modules, open the main channel on the socket of the
    session, and a channel the server closes during the link is said with its reason, not left loading."""
    _vendored()
    app = open_app(layout='modern', real_spice=True)
    socks = Sockets(app)
    page = _list(app)
    _row(page, 'vm1').locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    _screen(page)
    assert _wait(page, lambda: len(socks.sockets) == 1, timeout=10), app.server.static
    assert socks.sockets[0]['url'] == URI
    assert SPICE_PATH in app.server.static and '/static/js/spice/src/spiceconn.js' in app.server.static
    # spice-html5 sends its link message first
    assert _wait(page, lambda: socks.sockets[0]['got'], timeout=10)
    socks.sockets[0]['ws'].close(code=1008, reason='Permission denied')
    assert _wait(page, lambda: _state(page) == 'error')
    assert 'Permission denied' in page.locator('[data-incus-spice-why="error"]').inner_text()


def test_the_screen_loads_the_glue_of_the_server():
    src = open(os.path.join(ROOT, 'web', 'src', 'spice_console.js'), encoding='utf-8').read()
    assert f"const INCUS_SPICE_GLUE = '{SPICE_PATH}';" in src
    _vendored()
    build = open(os.path.join(ROOT, 'web', 'Dev', 'build.sh'), encoding='utf-8').read()
    assert '    spice_console.js\n    node_modals.js\n' in build
    bundle = open(os.path.join(ROOT, 'web', 'index.html'), encoding='utf-8').read()
    assert 'function IncusSpiceScreen(' in bundle and 'import(INCUS_SPICE_GLUE)' in bundle


@pytest.mark.parametrize('name', ['spice_console.js', 'node_modals.js'])
def test_no_dash_and_no_secret_in_the_page_code(name):
    src = open(os.path.join(ROOT, 'web', 'src', name), encoding='utf-8').read()
    block = src if name == 'spice_console.js' else src[src.index('function IncusConsoleModal('):src.index('function useIncusMemberRead(')]
    assert chr(0x2014) not in block and chr(0x2013) not in block
    assert 'secret' not in block.lower().replace('no secret', '').replace('never a secret', '')


# -- LW Dec 2026 - one screen per mounted console, a start that another console overtook, the client torn down ----

LAYOUTS = ['modern', 'corporate-redesigned', 'cloud']
VM2 = _guest(105, 'vm2', 'qemu', 'incus-1', 'running')


def _app(open_app, layout, **kw):
    if layout == 'cloud':
        from test_incus_cluster_views_ui import INCUS, VM
        kw.setdefault('clusters', [INCUS])
        kw.setdefault('resources', [VM])
    kw.setdefault('guests', GUESTS + [VM2])
    app = open_app(layout=layout, **kw)
    socks = Sockets(app)
    page = app.page
    if layout == 'modern':
        _list(app)
    elif layout == 'corporate-redesigned':
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('.corp-tree-child', has_text='vm1').first.wait_for(timeout=8000)
    else:
        page.locator('.cloud-shell').first.wait_for(timeout=10000)
        page.locator('.cloud-nav-item', has_text='Virtual Machines').first.click()
        page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
    return app, socks, page


def _open_vga(page, layout, guest, vmid):
    """The graphical console of the guest as each layout opens it: the SPICE button of the row in Modern, the
    console of the tree and its Graphical mode in Corporate Redesigned, the SPICE entry of the row in Cloud."""
    if layout == 'modern':
        _row(page, guest).locator(f'button[title="{say3a("spiceConsole")}"]').first.click()
    elif layout == 'corporate-redesigned':
        page.locator('.corp-tree-child', has_text=guest).first.click(button='right')
        menu = page.locator('.corp-context-menu').first
        menu.wait_for(timeout=3000)
        menu.locator('.corp-ctx-item', has_text='Console').first.click()
        win = page.locator(f'[data-incus-console="{vmid}"]')
        win.wait_for(timeout=8000)
        win.locator('[data-incus-mode="vga"]').click()
    else:
        page.locator('tr', has=page.get_by_text(guest, exact=True)).first.locator('button[title="Actions"]').first.click()
        menu = page.locator('.cloud-menu').first
        menu.wait_for(timeout=3000)
        menu.locator('.cloud-menu-item', has_text=say3a('spiceConsole')).first.click()
    return _screen(page, vmid)


def _aside(page, vmid):
    # the window steps aside as another tab of the console bar would: it stays mounted
    page.locator(f'[data-incus-console="{vmid}"]').evaluate('e => { e.style.display = "none"; }')


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_screen_is_the_one_of_this_console_where_another_has_its_vmid(open_app, layout):
    """A console of VM 102 of another cluster that stepped aside stays mounted with its screen: spice-html5
    finds the screen by document.getElementById, and it must find the one of this console."""
    app, _socks, page = _app(open_app, layout)
    page.evaluate("""() => {
        const d = document.createElement('div');
        d.setAttribute('data-decoy-screen', '');
        d.innerHTML = '<div id="incus-spice-102"></div>';
        document.body.prepend(d);
    }""")
    scr = _open_vga(page, layout, 'vm1', 102)
    assert _wait(page, lambda: _state(page) == 'connected'), spice(app)
    made = spice(app)['made']
    assert len(made) == 1 and made[0]['has_screen'] and not made[0]['decoy'], made
    sid = scr.locator('[data-incus-spice-screen]').get_attribute('id')
    assert page.evaluate('(id) => document.querySelectorAll(`[id="${id}"]`).length', sid) == 1
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_console_still_starting_when_another_opened_opens_nothing(open_app, layout):
    """The session of vm1 is still being asked for when vm2's console opens: vm1 is ended then, and the
    answer that comes after it opens no client (two clients would draw into each other's surfaces)."""
    app, _socks, page = _app(open_app, layout)
    app.server.park('POST', r'/incus/vms/102/spice-session$')
    _open_vga(page, layout, 'vm1', 102)
    assert _wait(page, lambda: len(app.server.parked) == 1)
    assert _state(page, 102) == 'loading'
    _aside(page, 102)
    _open_vga(page, layout, 'vm2', 105)
    assert _wait(page, lambda: _state(page, 105) == 'connected'), spice(app)
    assert _state(page, 102) == 'ended'
    # the answer of vm1 comes now; once the page has read it, a setTimeout lets every step after it run
    with page.expect_request_finished(lambda r: r.url.endswith('/incus/vms/102/spice-session')):
        app.server.let_go()
    page.evaluate('() => new Promise(r => setTimeout(() => setTimeout(r, 0), 0))')
    made = spice(app)['made']
    assert [m['path'] for m in made] == [f'/api/clusters/{CID}/incus/spice/{SID}/ws'], made
    assert _state(page, 102) == 'ended' and _state(page, 105) == 'connected'
    assert spice(app)['opened'] == 1
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_session_the_server_closes_tears_the_client_down(open_app, layout):
    """The relay closes the main channel: the client is stopped as well (spice-html5 does not stop itself, its
    surfaces and the mouseup listener of the document would stay)."""
    app, socks, page = _app(open_app, layout)
    _open_vga(page, layout, 'vm1', 102)
    assert _wait(page, lambda: _state(page) == 'connected')
    assert spice(app)['stopped'] == 0
    socks.sockets[0]['ws'].close(code=4408, reason='The console was idle for 1800 s')
    assert _wait(page, lambda: _state(page) == 'ended')
    assert _wait(page, lambda: spice(app)['stopped'] == 1), spice(app)
