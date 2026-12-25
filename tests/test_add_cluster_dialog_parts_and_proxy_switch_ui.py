"""The Add / Re-configure Cluster dialog in four parts, and the reverse proxy switch of a Proxmox VE cluster.

- The dialog shows the type, the connection (host, port, certificate check), the login (password, API
  token, SSH user and key) and an advanced part (everything else). Modern draws it in its own look,
  Corporate Redesigned in the kit of the redesign (CrAddClusterDialog); both are one state in
  AddClusterModal (web/src/create_modals.js), so a field, a check or a request is the same in both. The
  ESXi type of Corporate Redesigned still hands over to its own connection dialog.
- The Cloud shell mounts no add dialog, before and after: it shows what it showed.
- via_proxy (a cluster reached through a reverse proxy) is a switch in the advanced part of a Proxmox VE
  cluster, off by default and shown to administrators only. Its hint says it is not recommended, and
  whenever it is on a warning says so and that it counts as insecure; with the certificate check off a
  second one warns that TLS ends at the proxy. Re-configure shows and keeps its value, for an account that may not switch
  it as well, and tells that account it is on and why it has no switch. An XCP-ng or Incus body never
  carries it. The type bar of the redesign is a row of toggle buttons, as in Modern.
- The server's PROXY_NEEDS_ADMIN and PROXY_PVE_ONLY show as a sentence, never as the code, and the
  warning PROXY_TLS_UNVERIFIED of an add or re-configure answer as a toast that stays.
- A cluster without the switch is sent as before, with via_proxy false.

Source checks read web/src; the runtime tests drive the built bundle in headless Chromium against the
fake server of tests/test_ha_ui.py and skip without Playwright. PEGAPROX_UI_SHOTS=<dir> keeps a
screenshot of each state. LW Dec 2026
"""
import os
import re
import time

import pytest

from test_ha_ui import CLUSTER, _blocks, _classes, _read, browser, open_app  # noqa: F401 (fixtures)

SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
MARKER = '// LW Dec 2026 (#806) - which copy counts after a failover, the way back, the guest views'
NEW_KEYS = ('clusterPartConnection', 'clusterPartLogin', 'clusterPortHint', 'clusterViaProxy', 'clusterViaProxyHint',
            'clusterViaProxyTlsOpen', 'clusterViaProxyFlag', 'clusterProxyNeedsAdmin', 'clusterProxyPveOnly',
            'clusterProxyTlsUnverified', 'clusterViaProxyUnsafe')
TLS_OPEN = 'The certificate check is off: TLS ends at the proxy'
# the owner's word on the switch: shown whenever it is on, whatever the certificate check says
UNSAFE = ('Not recommended: a reverse proxy in front of Proxmox VE counts as insecure. Use it only when the cluster '
          'cannot be reached directly.')
HINT_NOT_RECOMMENDED = 'Not recommended where the cluster can be reached directly.'
TLS_SAVED = 'Saved with the reverse proxy and without the certificate check'
NEEDS_ADMIN = 'Only an administrator can switch the reverse proxy setting of a cluster on or off.'
PVE_ONLY = 'Only a Proxmox VE cluster can be reached through a reverse proxy.'
LAYOUTS = ['modern', 'corporate-redesigned']
# what the add of a Proxmox VE cluster sent before the switch, for the fields typed below
BEFORE = {'name': 'Lab Two', 'host': '10.0.9.1', 'api_port': 8006, 'node_ui_suffix': '', 'user': 'root@pam',
          'pass': 'cluster-pw', 'ssl_verification': False, 'migration_threshold': 20, 'migration_tolerance': 10,
          'check_interval': 300, 'auto_migrate': False, 'balance_containers': False, 'balance_local_disks': False,
          'dry_run': False, 'ssh_user': '', 'ssh_key': '', 'ssh_key_remove': False, 'ssh_disabled': False,
          'ha_enabled': False, 'proxlb_tags_enabled': False, 'proxlb_pins_auto_migrate': False,
          'proxlb_pins_strict': False, 'predictive_balancing': False, 'predictive_threshold': 75,
          'balance_cpu_weight': 1.0, 'balance_mem_weight': 1.0, 'balance_io_weight': 0.0, 'cpu_baseline': None}
EXPORT = {'name': 'Testi', 'host': 'pve.example.com', 'user': 'root@pam', 'ssl_verification': False, 'api_port': 443,
          'migration_threshold': 20, 'migration_tolerance': 10, 'check_interval': 300, 'auto_migrate': False,
          'balance_containers': False, 'balance_local_disks': False, 'dry_run': False, 'cluster_type': 'proxmox',
          'vnc_tunnel': False, 'ssh_disabled': False, 'ssh_user': '', 'has_ssh_key': False}
NODE_CREDS = {'cluster_id': 'c1', 'ssh_user': 'root', 'ssh_key': False, 'ssh_disabled': False, 'token_auth': False,
              'cluster_password': True, 'max_length': 256, 'nodes': []}
ADD = ('POST', '/api/clusters')
RECONF = ('POST', '/api/clusters/c1/reconfigure')


# -- source ------------------------------------------------------------------------------------

def _modals():
    return _read('web', 'src', 'create_modals.js')


def _added():
    """What this change wrote of the dialog: the parts of Modern and the dialog of the redesign"""
    src = _modals()
    return src[src.index('        // LW Dec 2026 - a part of the add dialog in Modern'):src.index('        // User Profile Modal')]


def test_the_cloud_shell_mounts_no_add_dialog():
    dash = _read('web', 'src', 'dashboard.js')
    cloud = dash[dash.index('            if (isCloud) {'):dash.index('            // LW Oct 2026 - the header controls as values')]
    assert '<CloudShell' in cloud
    assert 'AddClusterModal' not in cloud and 'setShowAddModal' not in cloud
    assert dash.count('<AddClusterModal') == 1
    assert 'AddClusterModal' not in _read('web', 'src', 'cloud.js')


def test_the_new_words_are_in_english_and_german_once_ahead_of_the_marker_and_the_old_port_hint_is_gone():
    code = _modals() + _read('web', 'src', 'dashboard.js')
    used = set(re.findall(r"t\('(cluster(?:Part|Port|ViaProxy|Proxy)[A-Za-z]*)'\)", code))
    # the refusals go through their table of keys (CLUSTER_PROXY_REFUSALS)
    used |= set(re.findall(r": '(clusterProxy[A-Za-z]+)'", code))
    assert used == set(NEW_KEYS), used ^ set(NEW_KEYS)
    blocks = _blocks()
    for lang in ('en', 'de'):
        block = blocks[lang]
        mark = block.index(MARKER)
        for key in NEW_KEYS:
            found = [m.start() for m in re.finditer(rf'^                {key}: ', block, re.M)]
            assert len(found) == 1 and found[0] < mark, (lang, key, found)
            line = block[found[0]:block.index('\n', found[0])]
            assert chr(0x2014) not in line and chr(0x2013) not in line, (lang, key)
    assert blocks['de'].count("clusterViaProxy: 'Über einen Reverse Proxy erreichbar',") == 1
    # it said "no reverse-proxy support", which the switch contradicts
    for lang, block in blocks.items():
        assert 'apiPortHint:' not in block, lang
    assert not any("apiPortHint" in _read('web', 'src', n) for n in os.listdir(os.path.join(os.path.dirname(__file__), '..', 'web', 'src')))


def test_the_form_carries_the_switch_and_re_configure_fills_it():
    src = _modals()
    factory = src[src.index('const emptyProxmoxConfig = () => ({'):src.index('const emptyXcpConfig')]
    assert 'via_proxy: false,' in factory
    for empty in ('const emptyXcpConfig', 'const emptyPbsConfig', 'const emptyVmwareConfig', 'const emptyIncusConfig'):
        body = src[src.index(empty):src.index('});', src.index(empty))]
        assert 'via_proxy' not in body, empty
    assert 'cpu_baseline: rc.cpu_baseline || null, via_proxy: rc.via_proxy === true }));' in src
    assert 'if (rc.via_proxy === true) setShowAdvanced(true);' in src
    # the switch is the admins', in both faces; anyone else is told it is on, with the warning
    assert src.count('{isAdmin && (') == 1 and src.count('{f.isAdmin && (') == 1
    assert src.count('{!isAdmin && config.via_proxy && (') == 1 and src.count('{!f.isAdmin && c.via_proxy && (') == 1
    modern = src[src.index('{!isAdmin && config.via_proxy && ('):]
    modern = modern[:modern.index('                                )}')]
    assert "{t('clusterViaProxyHint')} {t('clusterProxyNeedsAdmin')}" in modern and '{proxyTlsNote}' in modern
    assert src.count('{proxyTlsNote}') == 2 and src.count('{tlsNote}') == 2
    assert src.count('{proxyUnsafeNote}') == 2 and src.count('{unsafeNote}') == 2
    assert '{proxyUnsafeNote}' in modern
    dash = _read('web', 'src', 'dashboard.js')
    assert dash.count('clusterProxyUnverified(data)') == 2 and dash.count('clusterProxyRefusal(t, ') == 2


def test_the_classes_are_in_the_css_and_the_redesign_uses_its_own():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    src = _modals()
    modern = src[src.index('        function AddClusterModal('):src.index('        // LW Dec 2026 - the add dialog of Corporate Redesigned')]
    missing = sorted(n for n in _classes(modern) if n not in have)
    assert not missing, missing
    cr = src[src.index('        // LW Dec 2026 - the add dialog of Corporate Redesigned'):src.index('        // User Profile Modal')]
    names = _classes(cr)
    assert len(names) > 30
    for name in names:
        # the icons of the kit take their size as w-N h-N; the layer is a modal-backdrop for the phone drawer
        assert name.startswith('cr-') or re.fullmatch(r'[wh]-\d(\.\d)?', name) or name == 'modal-backdrop', name
        assert name in have, name
    html = _read('web', 'index.html.original')
    for rule in re.findall(r'^ +(body\S+ \.cr-ac-[^{]+)\{', html, re.M):
        assert 'data-corp-variant="redesigned"' in rule, rule


def test_no_dash_no_vendor_name_and_the_bundle_was_rebuilt():
    vendor = ''.join(map(chr, (86, 77, 119, 97, 114, 101)))
    for text in (_added(), _read('web', 'index.html.original')[_read('web', 'index.html.original').index('the add cluster dialog: the type'):][:6000]):
        assert chr(0x2014) not in text and chr(0x2013) not in text
        assert vendor not in text
    bundle = _read('web', 'index.html')
    for needle in ('function CrAddClusterDialog(', 'function AddClusterPart(', 'data-via-proxy-tls', 'PROXY_TLS_UNVERIFIED',
                   'data-via-proxy-unsafe', "clusterViaProxyUnsafe:'Not recommended: a reverse proxy",
                   "clusterViaProxy:'Reached through a reverse proxy'"):
        assert needle in bundle, needle


# -- runtime -----------------------------------------------------------------------------------

def _wait(page, cond, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        page.wait_for_timeout(100)
    return False


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.wait_for_timeout(400)    # the switches move for 0.3 s
        page.screenshot(path=os.path.join(SHOTS, f'add-cluster-{name}.png'))


def _cr(layout):
    return layout.startswith('corporate')


def _dialog(page, layout):
    return page.locator('[data-cr-add-cluster]' if _cr(layout) else '[data-add-cluster]')


def _app(open_app, layout, size=(1440, 900), **kw):
    kw.setdefault('clusters', [CLUSTER])
    app = open_app(role='standalone', layout=layout, **kw)
    app.page.set_viewport_size({'width': size[0], 'height': size[1]})
    app.page.wait_for_timeout(300)
    return app


def _open_add(app, layout):
    page = app.page
    if _cr(layout):
        page.locator('button[title="Add Cluster"]').first.click()
    else:
        page.locator('button', has_text='Add Cluster').first.click()
        page.get_by_role('button', name=re.compile(r'^Proxmox VE')).first.click()
    _dialog(page, layout).wait_for(timeout=5000)
    return page


def _open_reconfigure(app, layout):
    page = app.page
    if _cr(layout):
        page.locator('.corp-tree-item', has_text='Testi').first.click(button='right')
        menu = page.locator('.corp-context-menu').first
        menu.wait_for(timeout=3000)
        menu.get_by_text('Re-configure Cluster').click()
    else:
        page.locator('button[title="Re-configure Cluster"]').first.click()
    page.get_by_placeholder('Your Password').fill('correct horse')
    page.get_by_placeholder('Your Password').press('Enter')
    _dialog(page, layout).wait_for(timeout=5000)
    return page


def _reconf_extra(**export):
    return {('POST', '/api/auth/verify-password'): (200, {'success': True}),
            ('GET', '/api/clusters/c1/config/export'): (200, dict(EXPORT, **export)),
            ('GET', '/api/clusters/c1/node-credentials'): (200, NODE_CREDS),
            RECONF: (200, {'success': True})}


def _fill(page):
    page.get_by_placeholder('Production Cluster').fill('Lab Two')
    page.get_by_placeholder('proxmox.example.com').fill('10.0.9.1')
    page.get_by_placeholder('root@pam or user@pam!tokenid').fill('root@pam')
    page.locator('input[type="password"][placeholder="Password"]').fill('cluster-pw')


def _submit(page):
    page.locator('form button[type="submit"]').last.click()


def _proxy(page, layout):
    """The switch, whatever draws it: a button with aria-checked, or the kit's checkbox"""
    return page.locator('input[data-via-proxy]' if _cr(layout) else 'button[data-via-proxy]')


def _proxy_on(page, layout):
    sw = _proxy(page, layout)
    if _cr(layout):
        return sw.is_checked()
    # what it says and what it shows: the Modern switch is drawn on by its class
    on = sw.get_attribute('aria-checked') == 'true'
    assert on == ('active' in (sw.get_attribute('class') or '').split()), sw.get_attribute('class')
    return on


def _flip_proxy(page, layout):
    if _cr(layout):
        page.locator('[data-cr-ew-switch="add-via-proxy"] label').click()
    else:
        _proxy(page, layout).click()


def _flip_verify(page, layout):
    if _cr(layout):
        page.locator('[data-cr-ew-switch="add-verify"] label').click()
    else:
        page.locator('[data-add-part="connection"] .toggle-switch').click()


def _warning_style(loc, layout):
    """The warning callout of the dialog (yellow in Modern, cr-callout-warning in the redesign), not its info one"""
    cls = (loc.get_attribute('class') or '').split()
    return 'cr-callout-warning' in cls if _cr(layout) else 'bg-yellow-500/10' in cls


def _part(page, layout, part):
    if _cr(layout) and part != 'advanced':
        return page.locator(f'[data-cr-vc-sec="add-{part}"]')
    return page.locator(f'[data-add-part="{part}"]')


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_every_type_has_its_parts(open_app, layout):
    app = _app(open_app, layout)
    page = _open_add(app, layout)
    for kind, advanced in (('proxmox', True), ('xcpng', True), ('pbs', True), ('incus', False)):
        page.locator(f'[data-add-tab="{kind}"]').first.click()
        for part in ('connection', 'login'):
            assert _part(page, layout, part).count() == 1, (kind, part)
        assert _part(page, layout, 'advanced').count() == int(advanced), kind
        _shot(page, f'{layout}-{kind}')
    page.locator('[data-add-tab="proxmox"]').first.click()
    # the PVE parts hold what they say: host, port and the check; user and password; the rest folded
    conn = _part(page, layout, 'connection').inner_text()
    login = _part(page, layout, 'login')
    assert 'Host' in conn and 'Port' in conn and 'SSL' not in login.inner_text()
    assert login.locator('[data-pve-role-toggle]').count() == 1 and login.locator('input[type="password"]').count() == 1
    assert page.locator('[data-via-proxy]').count() == 0 and page.get_by_placeholder('example.local').count() == 0
    page.locator('[data-add-advanced]').click()
    assert page.get_by_placeholder('example.local').count() == 1
    if _cr(layout):
        # the redesign hands an ESXi host to its own connection dialog
        page.locator('[data-add-tab="vmware"]').click()
        page.locator('[data-cr-upd-dialog="esxi-connect"]').wait_for(timeout=5000)
        assert page.locator('[data-cr-add-cluster]').count() == 0
    else:
        page.locator('[data-add-tab="vmware"]').click()
        assert page.get_by_placeholder('esxi.example.com').count() == 1
        assert _part(page, layout, 'advanced').count() == 1
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_an_admin_gets_the_switch_off_and_its_warning_with_the_check_off(open_app, layout):
    app = _app(open_app, layout, extra={ADD: (201, {'id': 'c2', 'message': 'Cluster added successfully',
                                                     'warnings': ['PROXY_TLS_UNVERIFIED']})})
    page = _open_add(app, layout)
    _fill(page)
    page.locator('[data-add-advanced]').click()
    _proxy(page, layout).wait_for(state='attached', timeout=3000)
    assert not _proxy_on(page, layout)
    assert page.locator('[data-via-proxy-tls]').count() == 0 and page.locator('[data-via-proxy-unsafe]').count() == 0
    block = page.locator('[data-via-proxy-block]').inner_text()
    assert 'Reached through a reverse proxy' in block and 'keeps the host name and talks to this address only' in block
    # read before it is switched on
    assert HINT_NOT_RECOMMENDED in block
    _flip_proxy(page, layout)
    assert _proxy_on(page, layout)
    unsafe = page.locator('[data-via-proxy-block] [data-via-proxy-unsafe]')
    assert _wait(page, lambda: unsafe.count() == 1), 'switched on, it says it is not recommended'
    assert unsafe.inner_text().strip() == UNSAFE
    warn = page.locator('[data-via-proxy-tls]')
    warn.wait_for(timeout=3000)
    assert TLS_OPEN in warn.inner_text()
    # the warning style of the dialog, and the TLS one below it
    assert _warning_style(unsafe, layout) and _warning_style(warn, layout)
    assert unsafe.bounding_box()['y'] < warn.bounding_box()['y']
    assert 'Reverse proxy' in page.locator('[data-add-advanced-flag]' if _cr(layout) else '[data-add-advanced]').inner_text()
    _shot(page, f'{layout}-proxy-on-check-off')
    # the check on: TLS is verified up to the proxy, no TLS warning; not recommended all the same
    _flip_verify(page, layout)
    assert _wait(page, lambda: page.locator('[data-via-proxy-tls]').count() == 0)
    assert page.locator('[data-via-proxy-unsafe]').count() == 1
    _flip_verify(page, layout)
    warn.wait_for(timeout=3000)
    # off again: both go
    _flip_proxy(page, layout)
    assert _wait(page, lambda: page.locator('[data-via-proxy-unsafe], [data-via-proxy-tls]').count() == 0)
    _flip_proxy(page, layout)
    assert _wait(page, lambda: unsafe.count() == 1)
    _submit(page)
    assert _wait(page, lambda: '/api/clusters' in app.server.bodies)
    body = app.server.bodies['/api/clusters'][-1]
    assert body == dict(BEFORE, via_proxy=True), body
    # the answer warns once more, in a toast that stays
    app.see(TLS_SAVED)
    assert 'PROXY_TLS_UNVERIFIED' not in page.locator('body').inner_text()
    page.wait_for_timeout(5600)
    assert page.get_by_text(TLS_SAVED).count() == 1
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_cluster_without_the_switch_is_sent_as_before(open_app, layout):
    app = _app(open_app, layout, extra={ADD: (201, {'id': 'c2', 'message': 'Cluster added successfully'})})
    page = _open_add(app, layout)
    _fill(page)
    _submit(page)
    assert _wait(page, lambda: '/api/clusters' in app.server.bodies)
    assert app.server.bodies['/api/clusters'][-1] == dict(BEFORE, via_proxy=False)
    page.wait_for_timeout(400)
    assert page.get_by_text(TLS_SAVED).count() == 0
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_xcp_ng_never_sends_the_switch(open_app, layout):
    app = _app(open_app, layout, extra={ADD: (201, {'id': 'x2', 'message': 'Cluster added successfully'})})
    page = _open_add(app, layout)
    page.locator('[data-add-tab="xcpng"]').first.click()
    page.get_by_placeholder('XCP-ng Pool 1').fill('Pool')
    page.get_by_placeholder('xcpng-master.example.com').fill('10.0.8.1')
    page.locator('input[type="password"][placeholder="Password"]').fill('xcp-pw')
    page.locator('[data-add-advanced]').click()
    assert page.locator('[data-via-proxy]').count() == 0
    _submit(page)
    assert _wait(page, lambda: '/api/clusters' in app.server.bodies)
    body = app.server.bodies['/api/clusters'][-1]
    assert body['cluster_type'] == 'xcpng' and 'via_proxy' not in body, body
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_no_switch_for_an_account_that_is_no_admin(open_app, layout):
    app = _app(open_app, layout, clusters=[], admin=False, permissions=['cluster.view', 'cluster.add'],
               extra={ADD: (201, {'id': 'c2', 'message': 'Cluster added successfully'})})
    page = app.page
    page.get_by_text('Add First Cluster').first.click()
    _dialog(page, layout).wait_for(timeout=5000)
    _fill(page)
    page.locator('[data-add-advanced]').click()
    page.get_by_placeholder('example.local').wait_for(timeout=3000)
    assert page.locator('[data-via-proxy]').count() == 0 and page.locator('[data-via-proxy-block]').count() == 0
    assert page.locator('[data-via-proxy-state]').count() == 0
    _shot(page, f'{layout}-no-admin')
    _submit(page)
    assert _wait(page, lambda: '/api/clusters' in app.server.bodies)
    assert app.server.bodies['/api/clusters'][-1]['via_proxy'] is False
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
@pytest.mark.parametrize('stored', [True, False])
def test_runtime_re_configure_shows_and_keeps_the_switch(open_app, layout, stored):
    app = _app(open_app, layout, extra=_reconf_extra(via_proxy=stored))
    page = _open_reconfigure(app, layout)
    if stored:
        # opened by itself, so a switch that is on cannot hide in a closed part
        _proxy(page, layout).wait_for(state='attached', timeout=3000)
    else:
        assert page.locator('[data-via-proxy]').count() == 0
        page.locator('[data-add-advanced]').click()
    assert _proxy_on(page, layout) is stored
    assert (page.locator('[data-via-proxy-tls]').count() == 1) is stored
    assert (page.locator('[data-via-proxy-unsafe]').count() == 1) is stored
    _shot(page, f'{layout}-reconfigure-{stored}')
    page.locator('input[type="password"][placeholder="Password"]').fill('cluster-pw')
    _submit(page)
    assert _wait(page, lambda: '/api/clusters/c1/reconfigure' in app.server.bodies)
    body = app.server.bodies['/api/clusters/c1/reconfigure'][-1]
    assert body['via_proxy'] is stored and body['host'] == 'pve.example.com' and body['api_port'] == 443
    assert not app.errors, app.errors


def test_runtime_re_configure_by_an_account_that_is_no_admin_keeps_the_switch_and_says_why(open_app):
    """No switch, but what the chip on the advanced part means: the cluster is behind a proxy and
    only an administrator changes that. With the certificate check off it warns as for an admin,
    this account may edit the host and the check. (Modern offers no re-configure to such an
    account; the same block is checked in the source above.)"""
    layout = 'corporate-redesigned'
    app = _app(open_app, layout, admin=False, permissions=['cluster.view', 'cluster.config'],
               extra=_reconf_extra(via_proxy=True))
    page = _open_reconfigure(app, layout)
    state = page.locator('[data-via-proxy-state]')
    state.wait_for(timeout=3000)
    assert page.locator('[data-via-proxy]').count() == 0 and page.locator('[data-via-proxy-block]').count() == 0
    text = state.inner_text()
    assert 'keeps the host name and talks to this address only' in text and NEEDS_ADMIN in text, text
    assert 'Reverse proxy' in page.locator('[data-add-advanced-flag]').inner_text()
    unsafe = state.locator('[data-via-proxy-unsafe]')
    assert unsafe.count() == 1, 'the state block says it is not recommended as well'
    assert unsafe.inner_text().strip() == UNSAFE and _warning_style(unsafe, layout)
    assert TLS_OPEN in state.locator('[data-via-proxy-tls]').inner_text()
    _shot(page, f'{layout}-reconfigure-no-admin')
    _flip_verify(page, layout)
    assert _wait(page, lambda: page.locator('[data-via-proxy-tls]').count() == 0)
    assert state.count() == 1 and unsafe.count() == 1
    _flip_verify(page, layout)
    page.locator('[data-via-proxy-tls]').wait_for(timeout=3000)
    page.locator('input[type="password"][placeholder="Password"]').fill('cluster-pw')
    _submit(page)
    assert _wait(page, lambda: '/api/clusters/c1/reconfigure' in app.server.bodies)
    assert app.server.bodies['/api/clusters/c1/reconfigure'][-1]['via_proxy'] is True
    assert not app.errors, app.errors


def test_runtime_the_type_bar_of_the_redesign_is_a_row_of_toggle_buttons(open_app):
    """As in Modern: one button per type with aria-pressed. A radio group promises arrow keys
    it did not have, and kept every type a stop of the Tab key all the same."""
    layout = 'corporate-redesigned'
    app = _app(open_app, layout)
    page = _open_add(app, layout)
    bar = page.locator('.cr-ac-types')
    assert bar.get_attribute('role') == 'group' and bar.get_attribute('aria-label') == 'Cluster Type'
    assert page.locator('[data-cr-add-cluster] [role="radio"], [data-cr-add-cluster] [role="radiogroup"]').count() == 0

    def pressed():
        return {b.get_attribute('data-add-tab'): b.get_attribute('aria-pressed')
                for b in bar.locator('button').all()}
    assert pressed() == {'proxmox': 'true', 'xcpng': 'false', 'pbs': 'false', 'vmware': 'false', 'incus': 'false'}
    bar.locator('[data-add-tab="pbs"]').focus()
    page.keyboard.press('Enter')
    assert _wait(page, lambda: pressed()['pbs'] == 'true')
    assert [k for k, v in pressed().items() if v == 'true'] == ['pbs']
    assert not app.errors, app.errors


_IN_SIGHT = """() => {
    const a = document.activeElement, b = document.querySelector('[data-cr-add-cluster] .cr-sb-dbody');
    if (!b || !a || !b.contains(a)) return null;
    // a switch of the kit hides its input: what shows is its label
    const r = (a.closest('label') || a).getBoundingClientRect(), o = b.getBoundingClientRect();
    return {what: a.getAttribute('placeholder') || a.getAttribute('data-add-tab') || a.tagName,
            above: o.top - r.top, below: r.bottom - o.bottom};
}"""


def test_runtime_tab_brings_the_field_it_lands_on_into_sight(open_app):
    """The redesign keeps Tab in the dialog (crKeepTab), which focuses without scrolling, and the
    body of the dialog scrolls on its own: in a short window Tab went on into fields below the
    fold, and one typed where one could not see. Each field Tab lands on is in the body's view."""
    layout = 'corporate-redesigned'
    app = _app(open_app, layout, size=(1280, 600))
    page = _open_add(app, layout)
    page.locator('[data-add-advanced]').click()
    body = page.locator('[data-cr-add-cluster] .cr-sb-dbody')
    assert body.evaluate('b => b.scrollHeight > b.clientHeight + 200'), 'the body has to scroll for this'
    page.get_by_placeholder('Production Cluster').focus()
    landed = []
    for _ in range(80):
        page.keyboard.press('Tab')
        page.wait_for_timeout(30)
        at = page.evaluate(_IN_SIGHT)
        if at is not None:
            landed.append(at)
            assert at['above'] <= 1 and at['below'] <= 1, at
    assert len(landed) > 20 and body.evaluate('b => b.scrollTop') > 0
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
@pytest.mark.parametrize('answer, text', [
    ({'error': 'PROXY_NEEDS_ADMIN', 'error_code': 'PROXY_NEEDS_ADMIN'}, NEEDS_ADMIN),
    ({'error': 'via_proxy is for Proxmox VE clusters only', 'code': 'PROXY_PVE_ONLY'}, PVE_ONLY),
])
def test_runtime_a_refusal_of_the_switch_is_a_sentence_not_a_code(open_app, layout, answer, text):
    app = _app(open_app, layout, extra={ADD: (400, answer)})
    page = _open_add(app, layout)
    _fill(page)
    _submit(page)
    box = page.locator('[data-add-error]' if _cr(layout) else '.bg-red-500\\/10.border-red-500\\/30').first
    box.wait_for(timeout=5000)
    assert box.inner_text().strip() == text
    assert not re.search(r'PROXY_[A-Z_]+', page.locator('body').inner_text())
    # still open with what was typed
    assert page.get_by_placeholder('proxmox.example.com').input_value() == '10.0.9.1'
    _shot(page, f'{layout}-refused')
    assert not app.errors, app.errors


def test_runtime_re_configure_refused_by_the_switch_says_so(open_app):
    extra = _reconf_extra(via_proxy=False)
    extra[RECONF] = (403, {'error': 'PROXY_NEEDS_ADMIN', 'error_code': 'PROXY_NEEDS_ADMIN'})
    app = _app(open_app, 'corporate-redesigned', extra=extra)
    page = _open_reconfigure(app, 'corporate-redesigned')
    page.locator('input[type="password"][placeholder="Password"]').fill('cluster-pw')
    _submit(page)
    box = page.locator('[data-add-error]')
    box.wait_for(timeout=5000)
    assert box.inner_text().strip() == NEEDS_ADMIN
    assert not app.errors, app.errors


def test_runtime_it_speaks_german(open_app):
    app = _app(open_app, 'corporate-redesigned', language='de')
    page = app.page
    page.locator('button[title="Cluster hinzufügen"]').first.click()
    page.locator('[data-cr-add-cluster]').wait_for(timeout=5000)
    text = page.locator('[data-cr-add-cluster]').inner_text()
    assert 'Verbindung'.upper() in text.upper() and 'Anmeldung'.upper() in text.upper()
    page.locator('[data-add-advanced]').click()
    page.locator('[data-cr-ew-switch="add-via-proxy"] label').click()
    assert 'TLS endet am Proxy' in page.locator('[data-via-proxy-tls]').inner_text()
    assert page.locator('[data-via-proxy-unsafe]').count() == 1
    assert page.locator('[data-via-proxy-unsafe]').inner_text().strip() == (
        'Nicht empfohlen: Ein Reverse Proxy vor Proxmox VE gilt als unsicher. Nur verwenden, wenn der Cluster nicht '
        'direkt erreichbar ist.')
    assert 'Über einen Reverse Proxy erreichbar' in page.locator('[data-via-proxy-block]').inner_text()
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout, size', [('corporate-redesigned', (412, 860)), ('modern', (412, 860))])
def test_runtime_it_fits_a_phone(open_app, layout, size):
    app = _app(open_app, layout, size=size)
    page = app.page
    if _cr(layout):
        page.locator('.pp-drawer-toggle').first.click()
        page.wait_for_timeout(400)
    _open_add(app, layout)
    page.wait_for_timeout(300)
    dialog = page.locator('form').filter(has=page.locator('[data-pve-role-toggle]')).first
    box = dialog.bounding_box()
    assert box['x'] >= 0 and box['x'] + box['width'] <= size[0] + 1, box
    assert page.evaluate('() => document.documentElement.scrollWidth') <= size[0] + 1
    # the buttons stay in sight while the parts scroll
    submit = page.locator('form button[type="submit"]').last
    sb = submit.bounding_box()
    assert sb['y'] + sb['height'] <= size[1], sb
    page.locator('[data-add-advanced]').click()
    page.locator('[data-add-advanced]').scroll_into_view_if_needed()
    assert submit.bounding_box()['y'] == sb['y']
    _shot(page, f'{layout}-phone')
    assert not app.errors, app.errors


def test_runtime_cloud_shows_no_add_dialog_as_before(open_app):
    app = open_app(role='standalone', layout='cloud', clusters=[CLUSTER])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=8000)
    page.wait_for_timeout(500)
    assert page.get_by_text('Add Cluster', exact=True).count() == 0
    assert page.locator('[data-add-cluster], [data-cr-add-cluster], [data-add-tab]').count() == 0
    assert not app.errors, app.errors
