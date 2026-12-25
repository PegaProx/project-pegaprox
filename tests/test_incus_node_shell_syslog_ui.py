"""The shell and the journal of an Incus member in the web UI (#542, phase 3a, A6).

The member dialog (Modern) and the member page (Corporate Redesigned) have a Shell and a Syslog tab
for an Incus member. The shell is the node shell of Proxmox VE: a socket to
.../nodes/<member>/shellws with a WS token and the login the operator types, nothing of the guest
console. The journal reads GET .../nodes/<member>/syslog?limit=500 and shows its lines; a read that
did not come (SSH switched off, the member does not answer) is said with its reason and a retry and
shows no lines. A Proxmox VE node keeps its syslog in its System tab (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui3a.py. LW Dec 2026
"""
import re

from _incus_ui3a import SYSLOG, open_app, say3a, seen  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait


def _node_modal(app, node='incus-1'):
    page = _modern_cluster(app)
    names = list(app.server.status_map)
    page.locator('button[title="Node Configuration"]').nth(names.index(node)).click()
    page.locator('[data-node-kind]').first.wait_for(timeout=8000)
    head = page.locator('[data-node-kind]').first
    return page, head.locator('xpath=ancestor::div[contains(@class,"max-w-6xl")]')


class _Shell:
    """The shell socket of the page, played here: the URL it opened and what it sent."""

    def __init__(self, app):
        self.sockets = []
        app.page.route_web_socket(re.compile(r'.*/shellws.*'), self._on)
        app.page.reload(wait_until='load')
        app.wait_for_app()

    def _on(self, ws):
        rec = {'url': ws.url, 'sent': []}
        self.sockets.append(rec)
        ws.on_message(lambda m: rec['sent'].append(m))
        ws.send('{"status":"need_credentials","node":"incus-1","ip":"10.0.0.61"}')


def test_runtime_modern_the_journal_of_a_member(open_app):
    app = open_app(layout='modern')
    page, modal = _node_modal(app)
    tabs = [x.strip() for x in modal.locator('button').all_inner_texts()]
    assert 'Shell' in tabs and 'Syslog' in tabs, tabs
    modal.get_by_role('button', name='Syslog', exact=True).click()
    box = modal.locator('[data-incus-member-syslog="incus-1"]')
    box.wait_for(timeout=5000)
    assert _wait(page, lambda: box.locator('[data-incus-syslog-lines]').count() == 1)
    assert box.locator('[data-incus-syslog-lines]').get_attribute('data-incus-syslog-lines') == str(len(SYSLOG))
    # as the member gave them, the newest line first
    lines = box.locator('[data-incus-syslog-lines]').inner_text().split('\n')
    assert lines == SYSLOG, lines
    assert seen(app, 'GET', '/nodes/incus-1/syslog') == [('/nodes/incus-1/syslog', {'limit': '500'})]
    # none of the reads of the System tab of Proxmox VE
    assert not [c for c in app.server.calls if c[1].startswith('/api/clusters/i1/nodes/')
                and c[1].endswith(('/dns', '/hosts', '/time', '/certificates'))]
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_journal_that_was_not_read_is_said_with_a_retry(open_app):
    answers = [(502, {'error': 'SSH to incus-1 failed: the host key changed'})]
    app = open_app(layout='modern', reads={'syslog': lambda: answers[0] if answers else None})
    page, modal = _node_modal(app)
    modal.get_by_role('button', name='Syslog', exact=True).click()
    box = modal.locator('[data-incus-member-syslog="incus-1"]')
    err = box.locator('[data-incus-read-error]')
    err.wait_for(timeout=5000)
    assert 'the host key changed' in err.inner_text()
    assert box.locator('[data-incus-syslog-lines]').count() == 0 and box.locator('[data-incus-syslog-empty]').count() == 0
    answers.clear()
    err.locator('button').click()
    assert _wait(page, lambda: box.locator('[data-incus-syslog-lines]').count() == 1)


def test_runtime_an_empty_journal_is_said_only_when_it_was_read(open_app):
    app = open_app(layout='modern', syslog=[])
    page, modal = _node_modal(app)
    modal.get_by_role('button', name='Syslog', exact=True).click()
    modal.locator('[data-incus-syslog-empty]').wait_for(timeout=5000)
    assert modal.locator('[data-incus-read-error]').count() == 0


def test_runtime_modern_the_shell_of_a_member_is_the_node_shell(open_app):
    app = open_app(layout='modern')
    shell = _Shell(app)
    page, modal = _node_modal(app)
    modal.get_by_role('button', name='Shell', exact=True).click()
    assert _wait(page, lambda: shell.sockets, timeout=8.0), app.server.calls[-10:]
    url = shell.sockets[0]['url']
    assert '/api/clusters/i1/nodes/incus-1/shellws?token=' in url, url
    # the login form for what the operator types
    page.locator('input[type="password"]').first.wait_for(timeout=5000)
    assert not [c for c in app.server.calls if 'termproxy' in c[1] or 'vncproxy' in c[1]]
    assert not _refused(app), _refused(app)


def test_runtime_corporate_redesigned_the_member_page_has_syslog_and_shell(open_app):
    app = open_app(layout='corporate-redesigned')
    shell = _Shell(app)
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='incus-2').first.click()
    page.locator('[data-cr-objhead]').first.wait_for(timeout=10000)
    tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
    assert 'incus-syslog' in tabs and 'shell' in tabs, tabs
    page.locator('[data-cr-tab="incus-syslog"]').click()
    box = page.locator('[data-incus-member-syslog="incus-2"]')
    box.wait_for(timeout=5000)
    assert _wait(page, lambda: box.locator('[data-incus-syslog-lines]').count() == 1)
    page.locator('[data-cr-tab="shell"]').click()
    assert _wait(page, lambda: shell.sockets, timeout=8.0)
    assert '/api/clusters/i1/nodes/incus-2/shellws?token=' in shell.sockets[0]['url']
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_proxmox_node_keeps_its_system_tab(open_app):
    """Counterproof: the PVE node's dialog has its System tab and no Incus journal."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.wait_for_timeout(300)
    page.locator('button[title="Node Configuration"]').first.click()
    head = page.locator('[data-node-kind]').first
    head.wait_for(timeout=8000)
    modal = head.locator('xpath=ancestor::div[contains(@class,"max-w-6xl")]')
    tabs = [x.strip() for x in modal.locator('button').all_inner_texts()]
    assert 'System' in tabs and 'Syslog' not in tabs, tabs
    modal.get_by_role('button', name='System', exact=True).click()
    assert _wait(page, lambda: any(c[1] == '/api/clusters/c1/nodes/pve1/syslog' for c in app.server.calls))
    assert page.locator('[data-incus-member-syslog]').count() == 0
