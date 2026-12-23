"""The view of another site's cluster where this site keeps its own data, and what crosses.

- The menu of another site's guest asks that site's guest permissions (an ACL row, a pool
  grant, a denial there), as the menu of a guest of this site does: the site-wide list alone
  hid what a grant on the guest allows. Favorites are this site's; another site's guests and
  nodes have no star.
- Schedules, scripts, templates, the timeline and change windows are kept and run at the site
  that leads a cluster: for another site's cluster those tabs say so and link there, where
  they showed an empty list, a failed load or a form whose rows never ran.
- The all-clusters overview says that its backup, storage, Ceph and update checks cover this
  site's clusters.
- An alert rule names the channels of the site that stores and fires it.
- A read the leading site refuses (its ESXi hosts, a node's BMC) shows its sentence, not an
  empty list or an empty form.
- The overview reads another site's guest lists every third round, not while hidden.

Runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py; they skip where Playwright is not installed.
LW Dec 2026
"""
import re

from test_federation_linked_ui import (  # noqa: F401 - fixtures by name
    IID, RID, SITE, _linked, _read, browser, open_app)
from test_ha_ui import CLUSTER, VM

GUEST_PERMS = f'/api/clusters/{RID}/guest-permissions'


def _cr(open_app, perms=('vm.view',), extra=None, **kw):
    routes = _linked([dict(SITE, perms=list(perms))])
    routes.update(extra or {})
    return open_app(role='standalone', layout='corporate-redesigned', clusters=[CLUSTER],
                    resources=[VM], extra=routes, **kw)


def _remote_guest_menu(app):
    page = app.page
    row = page.locator(f'[data-fed-cluster="{RID}"]')
    row.wait_for(timeout=8000)
    row.locator('button[aria-expanded]').first.click()
    guest = page.locator(f'[data-fed-site="{IID}"] .corp-tree-child[data-vmid="100"]').first
    guest.wait_for(timeout=8000)
    guest.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    page.wait_for_timeout(600)
    return [re.sub(r'\s+', ' ', b).strip() for b in menu.locator('button').all_inner_texts()]


def test_runtime_the_menu_of_another_sites_guest_follows_its_grant_there(open_app):
    app = _cr(open_app, perms=['vm.view'],
              extra={('GET', GUEST_PERMS): (200, {'all': [], 'guests': {'100': ['vm.snapshot', 'vm.clone']}})})
    entries = _remote_guest_menu(app)
    for entry in ('Snapshot', 'Clone'):
        assert any(e.startswith(entry) for e in entries), (entry, entries)
    assert ('GET', GUEST_PERMS) in app.server.calls
    # favorites are this site's: no star for another site's guest
    assert not any('favorites' in e.lower() for e in entries), entries
    assert not app.errors, app.errors


def test_runtime_a_denial_there_takes_an_entry_the_site_list_holds(open_app):
    app = _cr(open_app, perms=['vm.view', 'vm.snapshot', 'vm.clone'],
              extra={('GET', GUEST_PERMS): (200, {'all': ['vm.clone'], 'guests': {}})})
    entries = _remote_guest_menu(app)
    assert any(e.startswith('Clone') for e in entries), entries
    assert not any(e.startswith('Snapshot') for e in entries), entries
    assert not app.errors, app.errors


def _open_remote(app):
    page = app.page
    row = page.locator(f'[data-fed-cluster="{RID}"]')
    row.wait_for(timeout=8000)
    row.locator('button[data-fed-select]').click()
    page.wait_for_timeout(1200)
    return page


def test_runtime_schedules_and_the_timeline_of_another_sites_cluster_lead_there(open_app):
    app = _cr(open_app, perms=['vm.view', 'vm.start'])
    page = _open_remote(app)
    page.get_by_role('tab', name='Automation').first.click()
    note = page.locator('[data-fed-kept-there]')
    note.wait_for(timeout=5000)
    assert 'hamburg' in note.inner_text()
    assert note.locator('a').get_attribute('href') == 'https://b.example:5000/?cluster=pve-b'
    assert page.get_by_text('New Schedule').count() == 0
    page.get_by_role('tab', name='Timeline').first.click()
    page.locator('[data-fed-kept-there]').wait_for(timeout=5000)
    assert not any('/api/timeline' in u for u in app.server.urls)
    assert not any(u.endswith('/api/schedules') for u in app.server.urls if 'cluster' in u)
    assert not app.errors, app.errors


def test_runtime_this_sites_cluster_keeps_its_schedules(open_app):
    app = _cr(open_app, extra={('GET', '/api/clusters/c1/scripts'): (200, [])})
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.wait_for_timeout(1200)
    page.get_by_role('tab', name='Automation').first.click()
    page.wait_for_timeout(800)
    assert page.locator('[data-fed-kept-there]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_overview_says_its_checks_cover_this_site(open_app):
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER], resources=[VM],
                   extra=_linked([SITE]))
    page = app.page
    page.locator(f'[data-fed-cluster="{RID}"]').wait_for(timeout=8000)
    page.locator('button', has_text='All Clusters').filter(has_text='cluster(s)').first.click()
    scope = page.locator('[data-fed-overview-scope]')
    scope.wait_for(timeout=8000)
    assert "cover the clusters of this site" in scope.inner_text()
    assert not app.errors, app.errors


def test_runtime_without_other_sites_the_overview_says_nothing_of_them(open_app):
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER], resources=[VM],
                   extra=_linked([]))
    page = app.page
    page.locator('button', has_text='All Clusters').filter(has_text='cluster(s)').first.click()
    page.wait_for_timeout(1500)
    assert page.locator('[data-fed-overview-scope]').count() == 0
    assert not app.errors, app.errors


# --- the source ---------------------------------------------------------------------------------------

def test_the_alert_picker_asks_the_cluster_it_is_for():
    dash = _read('web', 'src', 'dashboard.js')
    assert "fetch('/api/alert-channels'" not in dash
    loader = dash[dash.index('const loadAlertChannels = async () => {'):]
    loader = loader[:loader.index('};')]
    assert '/clusters/${encodeURIComponent(cid)}/alert-channels' in loader
    assert dash.count('loadAlertChannels();') == 2


def test_a_refused_read_shows_the_sentence_of_the_leading_site():
    storage = _read('web', 'src', 'storage.js')
    assert "setEsxiRefused(body && body.code === 'FED_RELAY_RULE'" in storage
    assert "{esxiRefused || t('noEsxiHosts')" in storage
    nodes = _read('web', 'src', 'node_modals.js')
    assert "if (b && b.code === 'FED_RELAY_RULE') setBmc({ refused: String(b.error || '') });" in nodes
    assert '{rfConsent.enabled && !(bmc && bmc.refused) && (' in nodes


def test_the_overview_reads_another_sites_guests_every_third_round():
    # the status of that cluster is read every round (tests/test_federation_overview_status_current_ui.py)
    dash = _read('web', 'src', 'dashboard.js')
    assert 'const REMOTE_GUESTS_MS = 80000;' in dash
    read = dash[dash.index('const readOne = async (cluster) => {'):]
    read = read[:read.index('// get vms/cts for the top guests table + topology')]
    assert 'document.hidden || started - held.at < REMOTE_GUESTS_MS' in read
    assert "if (cluster.fed) remoteOverviewRef.current[cluster.id] = { at: started, guests };" in dash


def test_the_search_keeps_the_other_sites_matches_when_this_sites_fails():
    dash = _read('web', 'src', 'dashboard.js')
    search = dash[dash.index('const performGlobalSearch = async (query) => {'):]
    search = search[:search.index('setGlobalSearchLoading(false);')]
    assert search.count('remoteSearchMatches(query)') == 2


def test_the_new_keys_are_in_every_language():
    tr = _read('web', 'src', 'translations.js')
    for key in ('linkedKeptAtSite', 'linkedOverviewScope', 'fedDrRetired', 'fedSwitchStaysOn'):
        assert len(re.findall(rf'^ {{16}}{key}: ', tr, re.M)) == 10, key
    assert 'fedSwitchExperimental' not in tr and 'fedDrNote' not in tr
