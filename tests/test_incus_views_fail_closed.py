"""The views of an Incus cluster fail closed (#542): web/src/incus_admin.js INCUS_VIEWS and incusViewShown.

incusViewShown(cluster, view) said true for every view it did not know, so each view written for Proxmox VE reached
an Incus cluster until someone added a case for it, and its routes were refused there (400 NOT_ON_INCUS). Now a view
or a read beside a view is shown on an Incus cluster only while INCUS_VIEWS lists it and every flag it names is in
constants.js INCUS_FEATURES (whose routes tests/test_incus_ui_flags_match_the_gate.py holds against the gate). Any
other kind of cluster shows every view as before. The tabs of a cluster in Modern and Corporate Redesigned go the
same way: they hid a fixed list from an Incus cluster and offered any other tab. The helpers run under node with the
INCUS_FEATURES of the source. LW Dec 2026
"""
import json
import re

from test_incus_ui_flags_match_the_gate import _node, _read

# what an Incus cluster has: a view each, the tabs of a cluster, the sub tabs of Reports and Automation, the cluster
# pages of Cloud
LISTED = ['overview', 'resources', 'datacenter', 'datastore', 'plugins', 'settings', 'summary', 'cve', 'costs', 'topology',
          'compliance', 'drift', 'schedules', 'alerts', 'hardenCheck', 'vms', 'containers', 'nodes', 'tasks', 'timeline',
          'datastores', 'storage', 'networks', 'updates', 'ha', 'incusprofiles', 'incusprojects']
# what it has not: the views of Proxmox VE the layouts ask by name, and the reads beside them
NOT_ON_INCUS = ['insights', 'power', 'whatif', 'api-health', 'tags', 'affinity', 'scripts', 'snapshots', 'replication',
                'templates', 'apps', 'hardening', 'backupStatus', 'health', 'guestNotes', 'site-recovery']
# the tabs of a cluster that go by what they hold: Reports, Automation and Compliance by their sub tabs, the profiles
# and projects by incusAdminPages
TABS_BY_CONTENT = ['reports', 'automation', 'compliance', 'incus-admin']


def _src(name):
    return _read('web', 'src', name)


def _helpers():
    const = _src('constants.js')
    admin = _src('incus_admin.js')
    return (const[const.index('const clusterKind = '):const.index('const DRAG_FIELDS')]
            + admin[admin.index('const incusAdmOwn = '):admin.index('const incusAdmPick = ')]
            + admin[admin.index('        const INCUS_VIEWS = {'):admin.index('        // a device as the editor shows it')])


def _run(body, drop=()):
    code = _helpers() + f'\n{json.dumps(list(drop))}.forEach(k => {{ delete INCUS_FEATURES[k]; }});\n'
    return _node(code + 'process.stdout.write(JSON.stringify((() => {' + body + '})()));')


def test_every_flag_a_view_names_is_a_feature_with_its_routes():
    out = _run('return { views: INCUS_VIEWS, features: Object.keys(INCUS_FEATURES) };')
    named = {f for flags in out['views'].values() for f in flags}
    assert named <= set(out['features']), sorted(named - set(out['features']))
    assert sorted(out['views']) == sorted(LISTED), sorted(set(out['views']) ^ set(LISTED))


def test_an_incus_cluster_shows_what_is_listed_and_nothing_else():
    views = LISTED + NOT_ON_INCUS + ['aViewAddedForProxmoxLater', 'toString', '']
    out = _run(f'return {json.dumps(views)}.filter(v => incusViewShown({{cluster_type: "incus"}}, v));')
    assert out == LISTED, out


def test_any_other_kind_shows_every_view():
    views = LISTED + NOT_ON_INCUS + ['aViewAddedForProxmoxLater']
    kinds = '[{cluster_type: "proxmox"}, {}, {cluster_type: "xcpng"}, {cluster_type: "esxi"}, null]'
    out = _run(f'return {kinds}.map(c => {json.dumps(views)}.filter(v => !incusViewShown(c, v)));')
    assert out == [[]] * 5, out


def test_a_view_goes_with_its_flag():
    """Counterproof: a flag the gate stops serving takes its views with it, and only those."""
    out = _run('return ["alerts", "schedules", "datastores", "storage", "costs", "hardenCheck"].filter(v => incusViewShown({cluster_type: "incus"}, v));',
               drop=('alerts', 'storage', 'compliance'))
    assert out == ['schedules', 'costs'], out


def test_every_view_the_layouts_ask_is_decided():
    """A view asked by name is listed or known not to be on Incus: a new name is a decision, and until it is made
    the view is not offered there (fail closed)."""
    asked = set()
    for name in ('dashboard.js', 'cloud.js', 'cr_datacenter.js', 'cr_reports.js', 'cr_views.js', 'vm_modals.js', 'tables.js'):
        asked |= set(re.findall(r"incusViewShown\([^,()]+(?:\([^()]*\))?,\s*'([A-Za-z-]+)'\)", _src(name)))
    assert {'insights', 'whatif', 'backupStatus', 'health', 'replication', 'templates', 'guestNotes'} <= asked, asked
    # the reads of Automation go through sub(id), the same question
    dash = _src('dashboard.js')
    assert "const sub = (id) => incusViewShown(selectedCluster, id);" in dash
    asked |= set(re.findall(r"\bsub\('([A-Za-z-]+)'\)", dash))
    assert {'tags', 'alerts', 'affinity', 'scripts'} <= asked, asked
    assert asked <= set(LISTED) | set(NOT_ON_INCUS), sorted(asked - set(LISTED) - set(NOT_ON_INCUS))
    # the sub tabs of Reports and Automation go through it as a whole list
    assert ".filter(id => incusViewShown(selectedCluster, id));" in dash
    # Automation: the hardening tab of Corporate Redesigned is the read-only check of a member, that of Modern applies
    assert ".filter(id => incusViewShown(selectedCluster, id === 'hardening' && isCorpRedesigned ? 'hardenCheck' : id));" in dash


def test_the_cloud_pages_of_no_cluster_are_named_and_every_other_page_asks_the_list():
    cloud = _src('cloud.js')
    m = re.search(r"const CLOUD_GLOBAL_PAGES = \[([^\]]*)\];", cloud)
    assert m, 'CLOUD_GLOBAL_PAGES'
    glob = re.findall(r"'([a-z]+)'", m.group(1))
    assert glob == ['overview', 'clusters', 'autoinstall', 'pbs', 'alerts', 'siem', 'plugins', 'users', 'settings']
    nav = cloud[cloud.index('function CloudSideNav('):cloud.index('// ── top bar (masthead)')]
    pages = set(re.findall(r"\{ id: '([a-z]+)', label:", nav))
    assert {'insights', 'power', 'whatif', 'apihealth', 'changes', 'pbs'} <= pages, pages
    # a page of a cluster is listed in INCUS_VIEWS or is not offered on Incus. Four ids are both: alerts, the alert
    # channels of Cloud (of no cluster) and the alert rules of a cluster in Automation, and the overview, the plugins and
    # the settings, pages of no cluster in Cloud and tabs of a cluster in the other layouts; the page of no cluster wins
    assert set(glob) & set(LISTED) == {'alerts', 'overview', 'plugins', 'settings'}
    assert 'const cloudIncusPageShown = (c, page) => CLOUD_GLOBAL_PAGES.includes(page) || incusViewShown(c, page);' in cloud


def test_every_tab_of_a_cluster_is_decided_and_the_tab_bar_asks_the_list():
    """The tab bar of Modern and Corporate Redesigned: every tab of clusterTabList is listed, known not to be on
    Incus, or goes by what it holds, and the bar asks incusViewShown for any other (a tab added later, unlisted, is
    not offered on Incus). The reset of the open tab asks the same."""
    dash = _src('dashboard.js')
    block = dash[dash.index('const clusterTabList = (() => {'):dash.index('// NS #727')]
    tabs = set(re.findall(r"\{ id: '([a-z-]+)', labelKey:", block))
    assert {'overview', 'resources', 'datastore', 'automation', 'reports', 'compliance', 'site-recovery', 'settings',
            'incus-admin', 'updates'} <= tabs, tabs
    assert tabs <= set(LISTED) | set(NOT_ON_INCUS) | set(TABS_BY_CONTENT), sorted(tabs - set(LISTED) - set(NOT_ON_INCUS) - set(TABS_BY_CONTENT))
    assert 'if (!incusTabShown(tab.id)) return false;' in block
    shown = dash[dash.index('const incusTabShown = (id) => {'):dash.index('const incusTabHere = ')]
    assert 'return incusViewShown(selectedCluster, id);' in shown
    assert set(re.findall(r"id === '([a-z-]+)'", shown)) == set(TABS_BY_CONTENT), shown
    assert 'if (!incusTabHere ||' in dash
    # a tab named in the list is a tab nobody else decides: no fixed list of tabs an Incus cluster has not any more
    assert "&& !(tab.id === 'datastore' && incusCan(selectedCluster, 'storage'))" not in dash
