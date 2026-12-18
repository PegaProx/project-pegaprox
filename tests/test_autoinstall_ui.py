"""Where Automated Installations lives in the three layouts.

The feature moved out of the Settings modal into a global view of its own: a sidebar
entry next to World Map (Modern and Corporate), and an item under INFRASTRUCTURE in
Cloud. A global view in dashboard.js is a boolean flag, and every sibling has to clear
it by hand. Miss one handler and two entries are lit at once, or the page you clicked
away from keeps rendering. That is exactly how All Clusters stayed highlighted next to
World Map and EVPN before, so these read the source and hold the wiring together.

Visibility runs off the server-computed `autoinstall_access`, not can('autoinstall.view'):
the routes also turn away tenant- and cluster-confined callers, and can() cannot see that.
LW
"""
import json
import os
import re
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASH = os.path.join(ROOT, 'web', 'src', 'dashboard.js')
CLOUD = os.path.join(ROOT, 'web', 'src', 'cloud.js')
VM_MODALS = os.path.join(ROOT, 'web', 'src', 'vm_modals.js')

# Guests: All Guests, the guest table of every cluster
FLAGS = ['Topology', 'Worldmap', 'XHM', 'MultiSdn', 'Guests', 'EsxiRuns', 'AutoInstall']


def _read(path):
    with open(path, encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def dash():
    return _read(DASH)


@pytest.fixture(scope='module')
def cloud():
    return _read(CLOUD)


@pytest.fixture(scope='module')
def sidebar(dash):
    """The global block of the tree sidebar, from the zero-cluster card to the groups."""
    start = dash.index('{allClusters.length === 0 ? (')
    end = dash.index('{/* Grouped Clusters */}', start)
    return dash[start:end]


@pytest.fixture(scope='module')
def tools(dash):
    """Corporate lists the global views in a Tools section of its own, at the top of the sidebar."""
    start = dash.index('{isCorporate && allClusters.length > 0 && (() => {')
    return dash[start:dash.index('})()}', start)]


def _sidebar_handlers(src):
    # the global entries all use a one-line arrow handler
    return re.findall(r'onClick=\{\(\) => \{ ([^}]*setSidebar[^}]*) \}\}', src)


# -- dashboard.js --------------------------------------------------------------

def test_the_gate_is_the_server_flag_not_a_permission_check(dash):
    assert 'const canAutoInstall = !!user?.autoinstall_access;' in dash
    assert "can('autoinstall.view')" not in dash
    assert "can('autoinstall.manage')" not in dash


def test_the_flag_has_state_and_an_intent(dash):
    assert 'const [sidebarAutoInstall, setSidebarAutoInstall] = useState(false);' in dash
    assert 'const [autoInstallIntent, setAutoInstallIntent] = useState(null);' in dash


def test_picking_a_cluster_clears_every_global_view(dash):
    m = re.search(r'useEffect\(\(\) => \{ if \(selectedCluster \|\| selectedPBS \|\| selectedVMware '
                  r'\|\| selectedGroup\) \{([^}]*)\} \}', dash)
    assert m, 'the reset effect moved'
    for flag in FLAGS:
        assert f'setSidebar{flag}(false)' in m.group(1), f'{flag} survives a cluster pick'


def test_every_sibling_entry_clears_the_others(dash, sidebar, tools):
    # All Clusters has its handler inline; Topology, World Map, XHM and EVPN have a named
    # one, shared by the Modern rows and the corporate Tools section. The new entry goes
    # through openAutoInstall
    named = dict(re.findall(r'const open(Topology|Worldmap|Xhm|MultiSdn|Guests) = \(\) => \{ ([^}]*) \};', dash))
    assert sorted(named) == ['Guests', 'MultiSdn', 'Topology', 'Worldmap', 'Xhm'], sorted(named)
    for fn in ('openWorldmap', 'openXhm', 'openMultiSdn', 'openGuests'):
        assert f'onClick={{{fn}}}' in sidebar, fn
    for fn in ('openTopology', 'openWorldmap', 'openXhm', 'openMultiSdn', 'openGuests'):
        assert f'onClick: {fn},' in tools, fn
    handlers = _sidebar_handlers(sidebar) + list(named.values())
    assert len(handlers) >= 5, handlers

    for body in handlers:
        opened = re.findall(r'setSidebar(\w+)\(true\)', body)
        for flag in FLAGS:
            if flag in opened:
                continue
            assert f'setSidebar{flag}(false)' in body, f'{flag} stays on after: {body}'
        # a global view never sits on top of a selection
        for sel in ('setSelectedCluster(null)', 'setSelectedPBS(null)',
                    'setSelectedVMware(null)', 'setSelectedGroup(null)'):
            assert sel in body, f'{sel} missing in: {body}'


def test_open_auto_install_clears_the_rest_and_hands_over_the_intent(dash):
    start = dash.index('const openAutoInstall = (intent = null) => {')
    body = dash[start:dash.index('};', start)]

    assert 'setSidebarAutoInstall(true)' in body
    for flag in FLAGS[:-1]:
        assert f'setSidebar{flag}(false)' in body
    for sel in ('setSelectedCluster(null)', 'setSelectedPBS(null)',
                'setSelectedVMware(null)', 'setSelectedGroup(null)'):
        assert sel in body
    assert 'setAutoInstallIntent(intent)' in body


def test_the_phone_drawer_closes_on_a_global_view(dash):
    start = dash.index('useEffect(() => { setMobileSidebarOpen(false); }, [')
    deps = dash[start:dash.index(']);', start)]
    for flag in FLAGS:
        assert f'sidebar{flag},' in deps or f'sidebar{flag}\n' in deps, f'sidebar{flag} not a dep'


def test_all_clusters_is_not_lit_next_to_another_global_view(dash, sidebar):
    m = re.search(r'const onGlobalView = ([^;]+);', dash)
    assert m, 'onGlobalView is gone'
    assert sorted(re.findall(r'sidebar(\w+)', m.group(1))) == sorted(FLAGS)

    start = sidebar.index('{/* MK: overview button')
    all_clusters = sidebar[start:sidebar.index('</button>', start)]
    # three Modern spots, the Corporate style and both hover handlers
    assert all_clusters.count('onGlobalView') == 6
    assert '!sidebarXHM' not in all_clusters
    assert 'sidebarTopology || sidebarXHM' not in all_clusters


def test_the_entry_sits_right_after_world_map(sidebar, tools):
    world = sidebar.index('Worldmap sidebar entry')
    # the empty-sidebar card further up uses the same gate, so look after World Map;
    # a standby installs nothing and shows neither (#625)
    entry = sidebar.index('{canAutoInstall && !haStandby && (', world)
    xhm = sidebar.index('XHM sidebar')
    assert world < entry < xhm

    button = sidebar[entry:sidebar.index('</button>', entry)]
    assert 'onClick={() => openAutoInstall()}' in button
    assert "t('autoInstall')" in button and "t('autoInstallHint')" in button
    # corporate: the same place in its Tools section, the same gate and handler
    assert re.findall(r"\{ id: '(\w+)', show: ", tools) == ['guests', 'topology', 'worldmap', 'autoinstall', 'xhm', 'mcevpn']
    assert "{ id: 'autoinstall', show: canAutoInstall && !haStandby," in tools
    assert 'onClick: () => openAutoInstall(),' in tools


def test_the_zero_cluster_card_is_the_way_in_before_any_cluster_exists(sidebar):
    """The sidebar entry only renders once a cluster exists. Before that the empty
    card is the only way in - for a view-only account too, or it could not watch the
    first hosts install. A manager lands in the wizard, as the label promises."""
    # up to the cluster list; the card has a ternary of its own now (#625: a standby
    # says why the list is empty instead)
    card = sidebar[:sidebar.index("<div className={isCorporate ? 'space-y-0' : 'space-y-3'}>")]
    assert '{canAutoInstall && !haStandby && (' in card
    assert "openAutoInstall(user?.autoinstall_access === 'manage' ? { wizard: true } : null)" in card
    assert "t('autoInstallFirstHost')" in card and "t('autoInstall')" in card


def test_the_page_mounts_the_panel_as_agreed(dash):
    branch_at = dash.index(') : sidebarAutoInstall ? (')
    overview_at = dash.index('<AllClustersOverview')
    assert branch_at < overview_at, 'the page branch must come before the landing fallback'

    page = dash[branch_at:overview_at]
    assert '<AutoInstallPanel' in page
    for prop in ('t={t}', 'addToast={addToast}', 'getAuthHeaders={getAuthHeaders}',
                 'clusters={clusters}', 'heading={!isCorporate}',
                 'intent={autoInstallIntent}',
                 'onIntentConsumed={() => setAutoInstallIntent(null)}'):
        assert prop in page, prop
    assert 'corp-content-header' in page


def test_the_landing_cta_is_passed_for_managers_only(dash):
    start = dash.index('<AllClustersOverview')
    mount = dash[start:dash.index('/>', dash.index('onAutoInstall=', start))]
    assert ("onAutoInstall={user?.autoinstall_access === 'manage' ? "
            "() => openAutoInstall({ wizard: true }) : undefined}") in mount


# -- vm_modals.js --------------------------------------------------------------

def test_the_landing_empty_states_render_the_cta_only_when_given():
    src = _read(VM_MODALS)
    start = src.index('function AllClustersOverview(')
    sig = src[start:src.index('{', src.index(')', start))]
    assert 'onAutoInstall' in sig

    body = src[start:src.index('function GroupSettingsModal(', start)]
    # Corporate and Modern each have one empty state
    assert body.count('{onAutoInstall && !haStandby && (') == 2   # not on a standby (#625)
    assert body.count('onClick={onAutoInstall}') == 2
    assert body.count("t('autoInstallFirstHost')") == 2


# -- cloud.js ------------------------------------------------------------------

def test_the_cloud_nav_item_is_gated_and_sits_after_hosts(cloud):
    item = ("...(canAutoInstall ? [{ id: 'autoinstall', label: t('cloudNavAutoInstall'), "
            "icon: 'Disc' }] : []),")
    assert item in cloud
    hosts = cloud.index("{ id: 'nodes', label: t('hosts'), icon: 'Cpu' },")
    assert cloud.index(item) > hosts
    assert cloud[hosts:cloud.index(item)].count('{ id:') == 1, 'something slipped in between'
    assert 'function CloudSideNav({ active, onSelect, isAdmin, canAutoInstall,' in cloud


def test_the_cloud_shell_reads_the_flag_off_the_current_user(cloud):
    # not on a standby (#625), like the sidebar entry of the other two layouts. Not on one
    # that forwards either: the answer URL the page shows would be the standby's own
    assert 'const canAutoInstall = !!(currentUser && currentUser.autoinstall_access) && !haStandby;' in cloud
    shell = cloud[cloud.index('function CloudShell('):]
    # haReadOnly is read there as well, for the blueprints (#1220)
    assert shell.index('const { ha, haStandby, haConsolesElsewhere, haReadOnly } = useAuth();') < shell.index('const canAutoInstall =')
    assert 'canAutoInstall={canAutoInstall}' in cloud


def test_every_layout_keeps_the_entry_off_every_standby(dash):
    """A forwarding standby shows the actions again (haReadOnly is false there), but the
    automated installs are served from the instance the page runs on, so every gate asks
    haStandby, the one that holds for every standby."""
    for gate in ('{canAutoInstall && !haReadOnly && (', '{onAutoInstall && !haReadOnly && ('):
        assert gate not in dash, gate
        assert gate not in _read(VM_MODALS), gate
    assert dash.count('{canAutoInstall && !haStandby && (') == 2
    # the corporate Tools section and the folded rail of Corporate Redesigned, each behind the gate
    entries = dash.count("{ id: 'autoinstall',")
    assert entries == dash.count("{ id: 'autoinstall', show: canAutoInstall && !haStandby,") == 2
    assert ("const { user, sessionId, logout, getAuthHeaders, isAdmin, passwordExpiry, updatePreferences, "
            "ha, haReadOnly, haStandby, haConsolesElsewhere, haServing, refreshHa } = useAuth();") in dash


def test_the_cloud_page_hands_the_panel_the_raw_t(cloud):
    """T returns undefined on a key echo, and the panel calls .replace() on its strings."""
    start = cloud.index("case 'autoinstall':")
    case = cloud[start:cloud.index('break;', start)]
    assert '<AutoInstallPanel t={t}' in case
    assert 't={T}' not in case.split('<AutoInstallPanel', 1)[1].split('/>', 1)[0]
    assert 'canAutoInstall' in case, 'the page must not render past the gate'
    assert 'cloud-mounted' in case


# --- the panel and wizard in settings_modal.js ------------------------------------

@pytest.fixture(scope='module')
def modal():
    return _read('web/src/settings_modal.js')


def _js_regex(src, name):
    m = re.search(r'const ' + name + r' = /\^(.*?)\$/;', src)
    assert m, name
    return m.group(1)


@pytest.mark.parametrize('js_name,py_name', [
    ('AUTOINSTALL_GLOB_RE', '_GLOB_RE'),
    ('AUTOINSTALL_DISK_NAME_RE', '_DISK_NAME_RE'),
])
def test_the_wizard_checks_are_the_server_regexes(modal, js_name, py_name):
    """A stricter client refused /dev/nvme*, which the server takes. The two sides
    have to be the same pattern, so compare the patterns, not samples."""
    import pegaprox.api.auto_install as ai
    js = _js_regex(modal, js_name).replace('\\/', '/')
    assert js == getattr(ai, py_name).pattern, (js, getattr(ai, py_name).pattern)


@pytest.mark.parametrize('value,ok', [
    ('/dev/nvme*', True), ('/dev/sd?', True), ('WDC+*', True), ('enp1s0*', True),
    ('has space', False), ('quote"', False), ('', False),
])
def test_what_the_wizard_accepts_the_server_accepts(value, ok):
    import pegaprox.api.auto_install as ai
    assert bool(ai._GLOB_RE.fullmatch(value)) is ok


def test_the_timezone_check_matches_the_server(modal):
    import pegaprox.api.auto_install as ai
    m = re.search(r"const aiTimezoneOk = \(v\) => /\^(.*?)\$/", modal)
    assert m
    assert m.group(1).replace('\\/', '/') == ai._TZ_RE.pattern
    assert "!v.startsWith('Etc/')" in modal


def test_no_form_element_wraps_a_root_password(modal):
    """A submitted form that then clears or disappears is what makes a browser offer
    to save the node's root password as the PegaProx login."""
    start = modal.index('function AutoInstallPanel(')
    end = modal.index('// PegaProx - Settings Modal')
    block = modal[start:end]
    # comments explain why there is no form and say "<form>" doing so
    code = '\n'.join(l for l in block.splitlines() if not l.lstrip().startswith('//'))
    assert '<form' not in code, 'the auto-install panel or wizard renders a <form>'
    for field in ('id="aiw-pw"', 'id="aiw-pw2"', 'value={hashPw}', 'value={hashPw2}'):
        i = block.index(field)
        line = block[block.rindex('<input', 0, i):block.index('/>', i)]
        assert 'autoComplete="new-password"' in line and 'data-lpignore="true"' in line, field


def test_open_in_editor_needs_an_answer_to_open(modal):
    """With field errors /compose answers 200 and answer ''; opening the editor then
    showed the blank template and dropped everything typed so far."""
    n = modal.count('disabled={!compose || !compose.answer || stale || busy}')
    assert n == 2, n
    assert '{compose && compose.answer && (' in modal


# --- a bond and a VLAN tag for the management port (PVE 9.3-1) ---------------------

BOND_KEYS = ['autoInstallMgmtPort', 'autoInstallPortSingle', 'autoInstallPortSingleHint', 'autoInstallPortSingleDhcpHint',
             'autoInstallPortBond', 'autoInstallPortBondHint', 'autoInstallBondMode', 'autoInstallBondLacpHint',
             'autoInstallBondHash', 'autoInstallBondPrimary', 'autoInstallBondAlbWarn', 'autoInstallBondPorts',
             'autoInstallBondMacsHint', 'autoInstallBondNameHint', 'autoInstallVlanHint', 'autoInstallVlanDhcpHint',
             'autoInstallBondVlanIso', 'autoInstallErrBondTwo', 'autoInstallErrBondDup', 'autoInstallErrVlan']
LANGS = ['de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru']


def _js_list(src, name):
    m = re.search(r'const ' + name + r' = (\[[^\]]*\]);', src)
    assert m, name
    return json.loads(m.group(1).replace("'", '"'))


def _wizard_src(modal):
    start = modal.index('function AutoInstallWizard(')
    return modal[start:modal.index('// PegaProx - Settings Modal', start)]


def test_the_wizard_bond_lists_are_the_server_lists(modal):
    import pegaprox.api.auto_install as ai
    assert _js_list(modal, 'AUTOINSTALL_BOND_MODES') == list(ai._BOND_MODES)
    assert _js_list(modal, 'AUTOINSTALL_BOND_HASHED') == list(ai._BOND_HASHED_MODES)
    assert _js_list(modal, 'AUTOINSTALL_BOND_HASH_POLICIES') == list(ai._BOND_HASH_POLICIES)
    assert _js_list(modal, 'AUTOINSTALL_BOND_GUEST_UNSAFE') == list(ai._BOND_GUEST_UNSAFE)
    m = re.search(r'const AUTOINSTALL_VLAN_MIN = (\d+), AUTOINSTALL_VLAN_MAX = (\d+);', modal)
    assert m and (int(m.group(1)), int(m.group(2))) == (ai._VLAN_MIN, ai._VLAN_MAX)


def test_the_wizard_sends_only_what_compose_takes(modal):
    import pegaprox.api.auto_install as ai
    src = _wizard_src(modal)
    body = src[src.index('const buildFields = (d) => {'):src.index('const validateStep')]
    assert 'const bond = { mode: d.bond_mode };' in body
    sent = set(re.findall(r'\bbond\.(\w+) = ', body)) | {'mode'}
    assert sent == set(ai._BOND_SHAPE), sent
    assert 'network.vlan = { vid: Number(vlanOf(d)) }' in body
    assert set(re.findall(r'\bnetwork\.(\w+) = ', body)) == {'bond', 'filter', 'vlan'}
    # a tag never goes with DHCP: the installer refuses [network.vlan] there
    assert "const vlanOf = (d) => d.net_mode === 'static' ?" in src


def test_every_bond_field_error_of_compose_has_a_place_in_the_wizard(modal):
    """A field error compose sends back has to lead somewhere, or Fix does nothing."""
    import inspect
    import pegaprox.api.auto_install as ai
    keys = set(re.findall(r"(?:errs\[|one_filter\()'(network\.(?:bond|vlan)[\w.]*)'", inspect.getsource(ai.build_answer)))
    assert len(keys) == 6, keys
    src = _wizard_src(modal)
    targets = src[src.index('const fieldTarget = (key) => ({'):src.index('})[key] || null;')]
    for key in keys:
        assert f"'{key}': [3, " in targets, key


def test_the_installer_version_is_said_where_a_bond_or_tag_is_picked(modal):
    src = _wizard_src(modal)
    net = src[src.index('case 3: {'):src.index('case 4: {')]
    assert "{bondVlan(draft) && (" in net and "{t('autoInstallBondVlanIso')}" in net
    review = src[src.index('const renderReview = () => {'):src.index('const renderResult = () => (')]
    assert "{bondVlan(draft) ? t('autoInstallBondVlanIso') : t('autoInstallIsoMin')}" in review
    assert "const bondVlan = (d) => d.port_mode === 'bond' || !!vlanOf(d);" in src


@pytest.mark.parametrize('lang', LANGS)
def test_the_bond_texts_are_in_every_language_ahead_of_the_banners(lang, modal):
    src = _read(os.path.join(ROOT, 'web', 'src', 'translations.js'))
    starts = sorted((m.start(), m.group(1)) for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M))
    assert [l for _, l in starts] == LANGS
    i = [l for _, l in starts].index(lang)
    block = src[starts[i][0]:starts[i + 1][0] if i + 1 < len(starts) else len(src)]
    banner = block.index('// LW Oct 2026 (#625) - the banners of a group that fails over automatically')
    en_start = [p for p, l in starts if l == 'en'][0]
    en = src[en_start:starts[[l for _, l in starts].index('en') + 1][0]]
    for key in BOND_KEYS:
        assert f"t('{key}')" in modal, f'{key} is not used'
        found = re.findall(r"^ {16}%s: '((?:[^'\\]|\\.)*)',$" % key, block, re.M)
        assert len(found) == 1, (lang, key)
        assert block.index(f'                {key}: ') < banner, (lang, key)
        assert '\u2014' not in found[0], (lang, key)
        en_value = re.search(r"^ {16}%s: '((?:[^'\\]|\\.)*)',$" % key, en, re.M).group(1)
        assert re.findall(r'\{\w+\}', found[0]) == re.findall(r'\{\w+\}', en_value), (lang, key)
        if lang != 'en' and key not in ('autoInstallPortBond',):
            assert found[0] != en_value, f'{key} is not translated to {lang}'
    assert '9.3-1' in re.search(r"^ {16}autoInstallBondVlanIso: '(.*)',$", block, re.M).group(1), lang


def test_the_new_code_has_no_em_dash_and_every_class_ships(modal):
    src = _wizard_src(modal)
    net = src[src.index('case 3: {'):src.index('case 4: {')]
    assert '\u2014' not in net
    css = _read(os.path.join(ROOT, 'static', 'css', 'tailwind.min.css')) + _read(os.path.join(ROOT, 'web', 'index.html.original'))
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    used = set()
    for cls in re.findall(r'className="([^"]+)"', net):
        used.update(cls.split())
    assert used and not (used - have), sorted(used - have)


def test_the_bundle_carries_the_bond_fields():
    bundle = _read(os.path.join(ROOT, 'web', 'index.html'))
    for needle in ('aiw-bond-mode', 'aiw-bond-macs', 'aiw-vlan', 'autoInstallBondVlanIso', 'AUTOINSTALL_BOND_MODES'):
        assert needle in bundle, f'web/index.html was not rebuilt ({needle})'


def test_mac_spellings_become_what_the_server_takes(modal):
    """Run the shipped aiMacList: dashes, no separators and upper case all come out as
    the lower-case colon form, which is what compose and the installer take."""
    import shutil
    import subprocess
    import pegaprox.api.auto_install as ai
    node = shutil.which('node')
    if not node:
        pytest.skip('node is needed to run the shipped helper')
    m = re.search(r'(        const aiMacList = \(txt\) => .*?\n        \}\);)', modal, re.S)
    assert m
    script = m.group(1) + """
        const out = aiMacList('E4-3D-1A-FA-37-9A, e43d1afa379b\\n e4:3d:1a:fa:37:9c ;eno1');
        process.stdout.write(JSON.stringify(out));
    """
    out = json.loads(subprocess.run([node, '-e', script], capture_output=True, text=True, timeout=30, check=True).stdout)
    assert out == ['e4:3d:1a:fa:37:9a', 'e4:3d:1a:fa:37:9b', 'e4:3d:1a:fa:37:9c', 'eno1']
    assert all(ai._MAC_RE.fullmatch(x) for x in out[:3]) and not ai._MAC_RE.fullmatch(out[3])
    js_mac = re.search(r'const AUTOINSTALL_MAC_RE = /\^(.*?)\$/;', modal).group(1)
    assert re.fullmatch(js_mac, out[0]) and not re.fullmatch(js_mac, 'E4:3D:1A:FA:37:9A')


# runtime: the wizard in headless Chromium, against the fake server of test_ha_ui.
# Skips where Playwright or its Chromium is missing.

from test_ha_ui import _App, _FakeServer, browser  # noqa: E402,F401 (browser is a fixture)

AI_READS = {
    ('GET', '/api/auto-install/profiles'): (200, {'profiles': [], 'can_manage': True}),
    ('GET', '/api/auto-install/runs'): (200, []),
    ('POST', '/api/auto-install/compose'): (200, {'answer': '[global]\n', 'valid': True, 'errors': [],
                                                   'warnings': [], 'field_errors': {}}),
}
ISO_NOTE = 'A bond or VLAN tag needs a Proxmox VE ISO 9.3-1 or newer.'
# the wiki example "Management Bond With a VLAN Tag"
WIKI_BOND_VLAN = ('[network]\nsource = "from-answer"\ncidr = "10.10.10.10/24"\ndns = "10.10.10.1"\n'
                  'gateway = "10.10.10.1"\n\n[network.bond]\nmembers = ["e4:3d:1a:fa:37:9a", "e4:3d:1a:fa:37:9b"]\n'
                  'mode = "802.3ad"\nhash-policy = "layer3+4"\n\n[network.vlan]\nvid = 10\n\n')


@pytest.fixture
def wizard(browser):
    apps = []

    def _open(layout):
        server = _FakeServer(role='standalone', layout=layout, clusters=[], autoinstall='manage', extra=AI_READS)
        app = _App(browser, server)
        apps.append(app)
        page = app.page
        page.get_by_text('No Proxmox VE yet? Install it automatically').first.click()
        dlg = page.locator('[role="dialog"][aria-labelledby="aiw-title"]')
        dlg.locator('#aiw-name').wait_for(timeout=10000)
        return app, dlg
    yield _open
    for app in apps:
        app.ctx.close()


def _next(dlg):
    dlg.get_by_role('button', name='Next', exact=True).click()


def _to_network(dlg):
    from pegaprox.utils.sha512_crypt import sha512_crypt
    dlg.locator('#aiw-name').fill('rack-a')
    _next(dlg)
    dlg.locator('#aiw-country').select_option('de')
    dlg.locator('#aiw-fqdn').fill('pve01.example.com')
    dlg.locator('#aiw-mail').fill('root@example.com')
    _next(dlg)
    dlg.locator('button[aria-pressed]', has_text='Paste an existing hash').click()
    dlg.locator('#aiw-hash').fill(sha512_crypt('S3cr3t-Pa55-9f2c', 'rackseven0123456'))
    _next(dlg)
    dlg.locator('button[aria-pressed]', has_text='Two or more ports as bond0').wait_for(timeout=5000)


def _to_review(app, dlg, disk=True):
    """Disks and on to the summary; returns the fields the wizard composed from."""
    before = len(app.server.bodies.get('/api/auto-install/compose', []))
    _next(dlg)
    if disk:
        dlg.locator('#aiw-disk').fill('sda')
        dlg.locator('#aiw-disk').press('Enter')
    _next(dlg)
    deadline = time.time() + 10
    while len(app.server.bodies.get('/api/auto-install/compose', [])) == before and time.time() < deadline:
        app.page.wait_for_timeout(100)
    sent = app.server.bodies.get('/api/auto-install/compose', [])
    assert len(sent) == before + 1, 'the summary did not compose'
    return sent[-1]['fields']


def _network_text(fields):
    import pegaprox.api.auto_install as ai
    text, errs = ai.build_answer(fields)
    assert errs == {}, errs
    return text[text.index('[network]'):text.index('[disk-setup]')]


def _edit_network(dlg):
    # the summary lists one row per step, each with its Edit button; Network is the fourth
    dlg.locator('dl button').nth(3).click()
    dlg.locator('button[aria-pressed]', has_text='Two or more ports as bond0').wait_for(timeout=5000)


@pytest.mark.parametrize('layout', ['corporate-redesigned', 'modern'])
def test_runtime_a_static_bond_with_a_vlan_tag(wizard, layout):
    app, dlg = wizard(layout)
    page = app.page
    _to_network(dlg)
    dlg.locator('button[aria-pressed]', has_text='Static').click()
    dlg.locator('#aiw-cidr').fill('10.10.10.10/24')
    dlg.locator('#aiw-gw').fill('10.10.10.1')
    dlg.locator('#aiw-dns').fill('10.10.10.1')

    # one port and no tag first: what the wizard sent before bonds existed, unchanged
    assert dlg.get_by_text(ISO_NOTE).count() == 0
    dlg.locator('#aiw-mac').fill('E4:3D:1A:FA:37:9A')
    fields = _to_review(app, dlg)
    assert fields['network'] == {'source': 'from-answer', 'cidr': '10.10.10.10/24', 'gateway': '10.10.10.1',
                                 'dns': '10.10.10.1', 'filter': {'ID_NET_NAME_MAC': '*e43d1afa379a'}}
    assert dlg.get_by_text('Needs a Proxmox VE ISO 8.4 or newer.').count() == 1
    assert dlg.get_by_text(ISO_NOTE).count() == 0

    # now a bond of two ports with LACP and VLAN 10
    _edit_network(dlg)
    dlg.locator('button[aria-pressed]', has_text='Two or more ports as bond0').click()
    assert dlg.locator('#aiw-mac').count() == 0, 'bond0 is the port, the NIC picker goes away'
    dlg.get_by_text(ISO_NOTE).wait_for(timeout=3000)
    dlg.locator('#aiw-bond-mode').select_option('802.3ad')
    dlg.get_by_text('The switch ports need LACP configured.').wait_for(timeout=3000)
    dlg.locator('#aiw-bond-hash').select_option('layer3+4')
    assert dlg.locator('#aiw-bond-primary').count() == 0, 'a preferred port is for active-backup only'

    # what the installer would refuse stops at Next, at its field
    dlg.locator('#aiw-bond-macs').fill('E4-3D-1A-FA-37-9A')
    dlg.locator('#aiw-vlan').fill('1')
    _next(dlg)
    dlg.get_by_text('At least two ports').wait_for(timeout=3000)
    dlg.get_by_text('A number from 2 to 4094').wait_for(timeout=3000)
    assert dlg.locator('#aiw-bond-macs').get_attribute('aria-invalid') == 'true'
    dlg.locator('#aiw-bond-macs').fill('E4-3D-1A-FA-37-9A\ne4:3d:1a:fa:37:9a')
    _next(dlg)
    dlg.get_by_text('Listed twice: e4:3d:1a:fa:37:9a').wait_for(timeout=3000)
    dlg.locator('#aiw-bond-macs').fill('E4-3D-1A-FA-37-9A\neno1')
    _next(dlg)
    dlg.get_by_text('eno1: 12 hex digits, such as 3c:ec:ef:12:34:56').wait_for(timeout=3000)
    assert len(app.server.bodies.get('/api/auto-install/compose', [])) == 1, 'nothing composed past an error'

    dlg.locator('#aiw-bond-macs').fill('E4-3D-1A-FA-37-9A\ne43d1afa379b')
    dlg.locator('#aiw-vlan').fill('10')
    fields = _to_review(app, dlg, disk=False)
    assert fields['network'] == {'source': 'from-answer', 'cidr': '10.10.10.10/24', 'gateway': '10.10.10.1',
                                 'dns': '10.10.10.1',
                                 'bond': {'mode': '802.3ad', 'members': ['e4:3d:1a:fa:37:9a', 'e4:3d:1a:fa:37:9b'],
                                          'hash_policy': 'layer3+4'},
                                 'vlan': {'vid': 10}}
    # and the server writes exactly the wiki's example from it
    assert _network_text(fields) == WIKI_BOND_VLAN
    dlg.get_by_text(ISO_NOTE).wait_for(timeout=3000)
    assert dlg.get_by_text('Needs a Proxmox VE ISO 8.4 or newer.').count() == 0
    row = dlg.locator('dl > div').nth(3).inner_text()
    assert 'Bond 802.3ad: e4:3d:1a:fa:37:9a, e4:3d:1a:fa:37:9b' in row and 'VLAN 10' in row, row
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['corporate-redesigned', 'modern'])
def test_runtime_a_dhcp_bond_has_no_tag_field(wizard, layout):
    app, dlg = wizard(layout)
    _to_network(dlg)
    dlg.locator('button[aria-pressed]', has_text='Two or more ports as bond0').click()
    # DHCP: no tag in the answer, the host keeps the one the installer booted with
    assert dlg.locator('#aiw-vlan').count() == 0
    dlg.get_by_text('VLAN tag: with DHCP the installed host keeps the tag').wait_for(timeout=3000)
    dlg.get_by_text(ISO_NOTE).wait_for(timeout=3000)

    dlg.locator('#aiw-bond-mode').select_option('balance-alb')
    dlg.get_by_text('balance-tlb and balance-alb rewrite the source MAC').wait_for(timeout=3000)
    assert dlg.locator('#aiw-bond-hash').count() == 0
    dlg.locator('#aiw-bond-mode').select_option('active-backup')
    assert dlg.get_by_text('balance-tlb and balance-alb rewrite the source MAC').count() == 0

    dlg.locator('#aiw-bond-macs').fill('24:8a:07:1e:05:bc\n24:8a:07:1e:05:bd')
    primary = dlg.locator('#aiw-bond-primary')
    assert primary.locator('option').all_inner_texts() == ['-', '24:8a:07:1e:05:bc', '24:8a:07:1e:05:bd']
    primary.select_option('24:8a:07:1e:05:bc')
    fields = _to_review(app, dlg)
    assert fields['network'] == {'source': 'from-dhcp',
                                 'bond': {'mode': 'active-backup', 'members': ['24:8a:07:1e:05:bc', '24:8a:07:1e:05:bd'],
                                          'primary_interface': '24:8a:07:1e:05:bc'}}
    assert _network_text(fields) == (
        '[network]\nsource = "from-dhcp"\n\n[network.bond]\n'
        'members = ["24:8a:07:1e:05:bc", "24:8a:07:1e:05:bd"]\nmode = "active-backup"\n'
        'primary-interface = "24:8a:07:1e:05:bc"\n\n')

    # ports by a name pattern: no preferred port, it cannot be one of a list nobody typed
    _edit_network(dlg)
    dlg.locator('button[aria-pressed]', has_text='By interface name').click()
    assert dlg.locator('#aiw-bond-primary').count() == 0
    _next(dlg)
    dlg.get_by_text('Required').first.wait_for(timeout=3000)
    dlg.locator('#aiw-bond-name').fill('enp 65s0f*')
    _next(dlg)
    dlg.get_by_text('Only letters, digits and * ? _ . : + - / [ ] !').wait_for(timeout=3000)
    dlg.locator('#aiw-bond-name').fill('enp65s0f*')
    fields = _to_review(app, dlg, disk=False)
    assert fields['network'] == {'source': 'from-dhcp',
                                 'bond': {'mode': 'active-backup', 'filter': {'ID_NET_NAME': 'enp65s0f*'}}}
    assert not app.errors, app.errors
