"""The console of an Incus guest in the web UI (#542, phase 2, S8).

An Incus guest opens its own console window (IncusConsoleModal, node_modals.js): the text console
of a container, the serial console of a VM, and a Shell that runs su -l inside the guest. No
ticket: the terminal socket goes to .../termwebsocket with ?mode=console or ?mode=exec and a short
lived token, never with the ticket, host or port the termproxy of Proxmox VE needs, and nothing
asks /termproxy or /vncproxy. Shell is offered only where GET .../guest-permissions?vmid= names
vm.exec on the guest (D3: an admin, or an explicit ACL row); without it there is no Shell to pick.
Only an admin takes over a console another client holds. In Modern, Corporate Redesigned and
Cloud, with the Proxmox VE guest of the same page as the counterproof.

The built bundle in headless Chromium against the fake of tests/_incus_ui2.py; the terminal socket
is played by Playwright's WebSocket routing. LW Dec 2026
"""
import pytest

from _incus_ui2 import Term, open_app, say  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait


def _modern_list(app, guest='vm1'):
    page = _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text(guest, exact=True).first.wait_for(timeout=8000)
    return page


def _row(page, name):
    return page.locator('tr', has=page.get_by_text(name, exact=True)).first


def _open_console(app, guest='vm1'):
    page = _modern_list(app, guest)
    _row(page, guest).locator('button[title="Console"], button[title="Open Console"]').first.click()
    modal = page.locator(f'[data-incus-console]')
    modal.wait_for(timeout=8000)
    return page, modal


def _term_text(page):
    return page.evaluate('() => Array.from(document.querySelectorAll(".xterm-rows")).map(r => r.innerText).join("\\n")')


@pytest.mark.parametrize('guest, node, kind', [('vm1', 'incus-2', 'qemu'), ('web1', 'incus-1', 'lxc')])
def test_runtime_modern_the_console_goes_to_the_socket_without_a_ticket(open_app, guest, node, kind):
    app = open_app(layout='modern')
    term = Term(app)
    page, modal = _open_console(app, guest)
    assert _wait(page, lambda: len(term.sockets) == 1), term.sockets
    url = term.sockets[0]['url']
    vmid = {'vm1': 102, 'web1': 100}[guest]
    assert f'/api/clusters/i1/vms/{node}/{kind}/{vmid}/termwebsocket?' in url, url
    q = term.query()
    assert q['mode'] == 'console' and q['token'] == 'wstok' and int(q['cols']) > 0 and int(q['rows']) > 0, q
    for gone in ('ticket', 'host', 'port', 'user', 'force', 'session'):
        assert gone not in q, (gone, q)
    assert not [c for c in app.server.calls if c[1].endswith(('/termproxy', '/vncproxy', '/spiceproxy'))], app.server.calls
    # what the guest writes is shown, what is typed goes to the socket, a resize as its JSON
    assert _wait(page, lambda: 'incus-guest login:' in _term_text(page)), _term_text(page)
    assert modal.locator('[data-incus-term="console"][data-incus-term-state="connected"]').count() == 1
    page.locator('.xterm-helper-textarea').first.focus()
    page.keyboard.type('root')
    typed = lambda: ''.join(str(m) for m in term.sockets[0]['sent'] if not str(m).startswith('{'))
    assert _wait(page, lambda: typed() == 'root'), term.sockets[0]['sent']
    assert any('"type":"resize"' in str(m) for m in term.sockets[0]['sent']), term.sockets[0]['sent']
    # a VM's console is its serial one, and the window says so
    assert (modal.locator('[data-incus-console-note="console"]').count() == 1) == (kind == 'qemu')
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


@pytest.mark.parametrize('exec_ok', [False, True])
def test_runtime_shell_is_there_only_with_vm_exec_on_the_guest(open_app, exec_ok):
    app = open_app(layout='modern', exec_ok=exec_ok)
    term = Term(app)
    page, modal = _open_console(app, 'web1')
    assert _wait(page, lambda: len(term.sockets) == 1)
    # the guest's own answer was asked, with its type
    assert _wait(page, lambda: any('guest-permissions?vmid=100&type=lxc' in u for u in app.server.urls)), app.server.urls
    page.wait_for_timeout(300)
    modes = modal.locator('[data-incus-console-modes] [data-incus-mode]')
    assert [m.get_attribute('data-incus-mode') for m in modes.all()] == (['console', 'exec'] if exec_ok else ['console'])
    if not exec_ok:
        assert len(term.sockets) == 1 and term.query()['mode'] == 'console'
        return
    modal.locator('[data-incus-mode="exec"]').click()
    assert _wait(page, lambda: len(term.sockets) == 2), term.sockets
    assert term.query(1)['mode'] == 'exec' and 'ticket' not in term.query(1)
    assert modal.locator('[data-incus-console-note="exec"]').count() == 1
    assert modal.locator('[data-incus-mode="exec"]').get_attribute('aria-pressed') == 'true'
    assert not app.errors, app.errors


def test_runtime_a_guest_permissions_answer_that_does_not_come_offers_no_shell(open_app):
    """Fail closed: no answer is no vm.exec, the console still opens."""
    app = open_app(layout='modern', exec_ok=True, reads={'guest-permissions': (503, {'error': 'not read'})})
    term = Term(app)
    page, modal = _open_console(app, 'web1')
    assert _wait(page, lambda: len(term.sockets) == 1)
    page.wait_for_timeout(500)
    assert modal.locator('[data-incus-mode="exec"]').count() == 0
    assert modal.locator('[data-incus-mode="console"]').count() == 1


HELD = '{"status":"error","message":"This console is already connected. Force is required to take it over."}'


@pytest.mark.parametrize('admin', [True, False])
def test_runtime_only_an_admin_takes_over_a_held_console(open_app, admin):
    app = open_app(layout='modern', admin=admin, permissions=[] if admin else ['vm.view', 'vm.console'])
    term = Term(app, first=(HELD,))
    page, modal = _open_console(app, 'web1')
    assert _wait(page, lambda: len(term.sockets) == 1)
    assert _wait(page, lambda: 'already connected' in _term_text(page)), _term_text(page)
    term.sockets[0]['ws'].close(code=1008, reason='already connected')
    assert _wait(page, lambda: modal.locator('[data-incus-console-again]').count() == 1), modal.inner_text()
    take = modal.locator('[data-incus-console-force]')
    assert take.count() == (1 if admin else 0)
    if admin:
        assert take.inner_text().strip() in say('incusConsoleTakeOver')
        term.first = ('{"status":"connected"}',)
        take.click()
        assert _wait(page, lambda: len(term.sockets) == 2)
        assert term.query(1)['force'] == '1' and term.query(1)['mode'] == 'console'
    else:
        modal.locator('[data-incus-console-again]').click()
        assert _wait(page, lambda: len(term.sockets) == 2)
        assert 'force' not in term.query(1)


def test_runtime_corporate_redesigned_console_from_the_guest_header(open_app):
    app = open_app(layout='corporate-redesigned', exec_ok=True)
    term = Term(app)
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='web1').first.click()
    head = page.locator('[data-cr-objhead]').first
    head.wait_for(timeout=10000)
    head.locator('[data-incus-tool="console"]').first.click()
    modal = page.locator('[data-incus-console]')
    modal.wait_for(timeout=8000)
    assert _wait(page, lambda: len(term.sockets) == 1)
    assert term.query()['mode'] == 'console'
    assert _wait(page, lambda: modal.locator('[data-incus-mode="exec"]').count() == 1)
    assert not app.errors, app.errors


def test_runtime_the_tree_menu_opens_the_console_of_an_incus_guest(open_app):
    app = open_app(layout='corporate-redesigned')
    term = Term(app)
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.wait_for_timeout(300)
    page.locator('.corp-tree-child', has_text='vm1').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.corp-ctx-item', has_text='Console').first.click()
    page.locator('[data-incus-console]').wait_for(timeout=8000)
    assert _wait(page, lambda: len(term.sockets) == 1)
    assert '/vms/incus-2/qemu/102/termwebsocket' in term.sockets[0]['url']
    assert not app.errors, app.errors


def test_runtime_cloud_console_of_an_incus_guest(open_app):
    from test_incus_cluster_views_ui import INCUS
    from test_ha_ui import VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    term = Term(app)
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Virtual Machines').first.click()
    page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
    page.locator('tr', has=page.get_by_text('vm1', exact=True)).first.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.cloud-menu-item', has_text='Console').first.click()
    page.locator('[data-incus-console]').wait_for(timeout=8000)
    assert _wait(page, lambda: len(term.sockets) == 1)
    assert term.query()['mode'] == 'console'
    assert not app.errors, app.errors


def test_runtime_a_proxmox_guest_keeps_its_console(open_app):
    """Counterproof: the Proxmox VE guest of the same page opens the VNC console, not the Incus one."""
    app = open_app(layout='modern')
    term = Term(app)
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="List View"]').first.click()
    page.get_by_text('web01', exact=True).first.wait_for(timeout=8000)
    _row(page, 'web01').locator('button[title="Console"], button[title="Open Console"]').first.click()
    page.wait_for_timeout(1500)
    assert page.locator('[data-incus-console]').count() == 0
    assert not term.sockets


def test_runtime_a_standby_links_the_console_of_an_incus_guest_on_the_active(open_app):
    """A standby that serves no consoles opens none itself: an Incus guest gets the link to its console
    on the active instance, as a Proxmox VE guest does, and no socket is opened here."""
    app = open_app(layout='modern', role='standby')
    page = _modern_list(app, 'vm1')
    row = _row(page, 'vm1')
    assert _wait(page, lambda: row.locator('[data-ha-on-active]').count() == 1), row.inner_html()[:600]
    assert row.locator('button[title="Console"], button[title="Open Console"]').count() == 0
    # a stopped guest has no console to link to
    assert _row(page, 'alp1').locator('[data-ha-on-active]').count() == 0
    assert not app.errors, app.errors
