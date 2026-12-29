"""What an Incus cluster offers of its guests and members outside their detail views (#542, phase 1):
the power actions and no more. The guest list of Resources (cards, list and its bulk bar), the node
cards, the right-click menus of the tree, the Cloud layout and the tabs of the cluster offer no
console, settings, tags, snapshot, migration, clone, delete, maintenance, update or reboot: each of
those asks a route the gate answers with 400 NOT_ON_INCUS. Each with the Proxmox VE cluster of the
same page as the counterproof that the selectors see what they are meant to.

The built bundle in headless Chromium against the fake server of test_incus_cluster_views_ui.py,
which keeps the list of the routes it refused. LW Dec 2026
"""
import re

import pytest

from test_ha_ui import _App, _read, browser  # noqa: F401
from test_incus_cluster_views_ui import _IncusServer, _modern_cluster, _refused, _wait


def _incus_flag(name):
    # LW Dec 2026 - phase 4b: the compliance tab and the re-pin of an Incus cluster come with their flags
    src = _read('web', 'src', 'constants.js')
    block = src[src.index('const INCUS_FEATURES = {'):src.index('const incusCan')]
    return re.search(r'^\s+%s:' % name, block, re.M) is not None

# what the guest rows offer beyond power, by the title of their buttons
TOOL_TITLES = {'Console', 'Open Console', 'SPICE Console', 'Configuration', 'Migrate', 'Cross-Cluster Migrate', 'Tags',
               'Clone', 'Delete', 'Open in Proxmox'}
# LW Dec 2026 (phase 2, S8) - of those an Incus guest has its console, configuration, clone and delete now
# (incusCan, web/src/constants.js), since phase 3a (A6) its move to another member; the rest stays Proxmox VE's
# LW Dec 2026 (phase 3b, B5) - and the SPICE button of a VM, which opens its graphical console in the page
INCUS_TITLES = {'Console', 'Open Console', 'Configuration', 'Clone', 'Delete', 'Migrate', 'SPICE Console'}


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, _IncusServer(**kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _titles(page, scope='[data-resource-table]'):
    return set(page.evaluate('(scope) => Array.from(document.querySelectorAll(scope + " button[title]"))'
                             '.filter(b => b.offsetParent).map(b => b.title)', scope))


def _modern_resources(app, cluster='Lab', guest='vm1'):
    page = app.page
    if cluster == 'Lab':
        _modern_cluster(app)
    else:
        page.get_by_text(cluster, exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.get_by_text(guest, exact=True).first.wait_for(timeout=8000)
    return page


@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_modern_the_guest_list_offers_the_power_actions_only(open_app, kind):
    app = open_app(layout='modern')
    page = _modern_resources(app, *(('Lab', 'vm1') if kind == 'incus' else ('Testi', 'web01')))
    for view in ('Grid View', 'List View'):
        page.locator(f'button[title="{view}"]').first.click()
        page.wait_for_timeout(400)
        titles = _titles(page)
        assert 'Shutdown' in titles and 'Reboot' in titles, (view, titles)
        if kind == 'incus':
            assert not titles & (TOOL_TITLES - INCUS_TITLES), (view, titles & TOOL_TITLES)
            want = {'Configuration', 'Migrate'} | ({'Clone', 'Delete'} if view == 'List View' else set())
            assert 'Start' in titles and want <= titles and titles & {'Console', 'Open Console'}, (view, titles)
        else:
            want = {'Configuration', 'Migrate'} | ({'Clone', 'Delete'} if view == 'List View' else set())
            assert want <= titles and titles & {'Console', 'Open Console'}, (view, titles)

    # the menu of a card: no migration, clone or delete, the forced power and the charts stay
    page.locator('button[title="Grid View"]').first.click()
    page.wait_for_timeout(300)
    name = 'vm1' if kind == 'incus' else 'web01'
    card = page.locator('div.bg-proxmox-card', has=page.get_by_text(name, exact=True)).last
    card.locator('button[title="More Actions"]').first.click()
    menu = card.locator('.absolute.right-0.bottom-full').first
    menu.wait_for(timeout=3000)
    items = [x.strip() for x in menu.locator('button').all_inner_texts()]
    assert 'Performance' in items and 'Force Stop' in items, items
    # phase 3a (A6): Migrate of an Incus guest is its move to another member, no move to another cluster
    assert ('Cross-Cluster Migrate' not in items and 'Migrate' in items) if kind == 'incus' else ({'Migrate', 'Clone', 'Delete'} <= set(items)), items
    assert {'Clone', 'Delete'} <= set(items), items
    page.keyboard.press('Escape')
    if kind == 'incus':
        assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_modern_the_bulk_bar_of_an_incus_cluster_powers_only(open_app, kind):
    app = open_app(layout='modern')
    page = _modern_resources(app, *(('Lab', 'vm1') if kind == 'incus' else ('Testi', 'web01')))
    page.locator('button[title="List View"]').first.click()
    page.locator('table tbody input[type="checkbox"]').first.check()
    bar = page.locator('[data-bulk]')
    bar.first.wait_for(timeout=3000)
    got = {b.get_attribute('data-bulk') for b in bar.all() if b.is_visible()}
    assert {'start', 'shutdown', 'reboot', 'stop'} <= got, got
    if kind == 'incus':
        # LW Dec 2026 (phase 2, S8) - a snapshot of each, no tags; phase 3a (A6) a bulk move (test_incus_migrate_ui.py)
        assert {'snapshot', 'migrate'} <= got and 'tags' not in got, got
    else:
        assert {'snapshot', 'tags', 'migrate'} <= got, got
    assert not app.errors, app.errors


@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_modern_a_node_card_has_no_maintenance_or_guests_menu(open_app, kind):
    app = open_app(layout='modern')
    page = app.page
    if kind == 'incus':
        _modern_cluster(app)
    else:
        page.get_by_text('Testi', exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.wait_for_timeout(400)
    titles = _titles(page, 'body')
    assert 'Node Configuration' in titles, titles
    if kind == 'incus':
        # LW Dec 2026 (phase 3a, A6) - its maintenance (test_incus_maintenance_ui.py), still no guests menu
        assert 'Enter Maintenance Mode' in titles and page.locator('[data-node-guests]').count() == 0, titles
        assert not _refused(app), _refused(app)
    else:
        assert 'Enter Maintenance Mode' in titles and page.locator('[data-node-guests]').count() >= 1, titles
    assert not app.errors, app.errors


# -- the right-click menus of the tree ------------------------------------------------------------

def _ctx(page, locator):
    locator.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    items = [x.strip() for x in menu.locator('.corp-ctx-item').all_inner_texts()]
    return menu, [x for x in items if x]


def _open_tree(page, cluster):
    page.locator('.corp-tree-item', has_text=cluster).first.click()
    page.wait_for_timeout(300)


def test_runtime_corporate_the_menus_of_an_incus_guest_member_and_cluster(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    _open_tree(page, 'Lab')
    menu, items = _ctx(page, page.locator('.corp-tree-child', has_text='vm1').first)
    # LW Dec 2026 (phase 2, S8) - and its console, settings, clone, snapshot and delete; no pools. Phase 3a (A6): Migrate
    assert items == ['Power', 'Console', 'Settings', 'Migrate', 'Clone', 'Snapshot', 'Add to favorites', 'Delete'], items
    menu.locator('.corp-ctx-item', has_text='Power').first.hover()
    sub = page.locator('.corp-context-menu').nth(1)
    sub.wait_for(timeout=3000)
    power = [x.strip() for x in sub.locator('.corp-ctx-item').all_inner_texts() if x.strip()]
    assert power == ['Start', 'Shutdown', 'Reboot', 'Force Reset', 'Force Stop'], power
    page.keyboard.press('Escape')
    page.mouse.click(5, 5)

    _menu, items = _ctx(page, page.locator('.corp-tree-child', has_text='incus-1').first)
    # LW Dec 2026 - phase 2: a member offers New VM and New Container (the Incus wizard); phase 3a (A6) its maintenance
    assert items == ['New VM', 'New Container', 'Enter Maintenance Mode', 'Add to favorites', 'Refresh'], items
    page.keyboard.press('Escape')
    page.mouse.click(5, 5)

    _menu, items = _ctx(page, page.locator('.corp-tree-item', has_text='Lab').first)
    # phase 3a (A6): the bulk move of its guests is there, the host keys of the SSH tools stay Proxmox VE's
    assert ('Re-pin SSH host keys' in items) == _incus_flag('repin') and 'Bulk Migration' in items, items
    # the connection check is the Incus one since phase 2 (GET .../incus/check)
    assert 'Check connection' in items and 'Re-configure Cluster' in items and 'Delete Cluster' in items, items
    page.keyboard.press('Escape')
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_corporate_a_paused_incus_guest_is_resumed_from_the_tree(open_app):
    """LW Dec 2026 - Incus starts only a stopped guest and answers a Start of a frozen one with 409:
    the power menu of a paused guest in the tree offers Resume there, and sends it."""
    app = open_app(layout='corporate-redesigned')
    page = app.page
    _open_tree(page, 'Lab')
    menu, items = _ctx(page, page.locator('.corp-tree-child', has_text='cold1').first)
    menu.locator('.corp-ctx-item', has_text='Power').first.hover()
    sub = page.locator('.corp-context-menu').nth(1)
    sub.wait_for(timeout=3000)
    power = [x.strip() for x in sub.locator('.corp-ctx-item').all_inner_texts() if x.strip()]
    assert power[0] == 'Resume' and 'Start' not in power, power
    sub.locator('.corp-ctx-item', has_text='Resume').first.click()
    assert _wait(page, lambda: app.server.powered), app.server.calls
    assert [p for _m, p, _b in app.server.powered] == ['/api/clusters/i1/vms/incus-1/lxc/104/resume']
    assert not app.errors, app.errors


def test_runtime_corporate_the_menus_of_a_proxmox_guest_and_node(open_app):
    """Counterproof: the PVE cluster of the same page keeps every entry."""
    app = open_app(layout='corporate-redesigned')
    page = app.page
    _open_tree(page, 'Testi')
    _menu, items = _ctx(page, page.locator('.corp-tree-child', has_text='web01').first)
    for kept in ('Power', 'Console', 'Settings', 'Migrate', 'Clone', 'Snapshot', 'Delete'):
        assert kept in items, (kept, items)
    page.keyboard.press('Escape')
    page.mouse.click(5, 5)
    _menu, items = _ctx(page, page.locator('.corp-tree-child', has_text='pve1').first)
    assert 'Enter Maintenance Mode' in items and 'All guests' in items, items
    page.keyboard.press('Escape')
    page.mouse.click(5, 5)
    _menu, items = _ctx(page, page.locator('.corp-tree-item', has_text='Testi').first)
    assert 'Re-pin SSH host keys' in items and 'Bulk Migration' in items, items
    assert not app.errors, app.errors


# -- the tabs of the cluster ---------------------------------------------------------------------

def _cr_cluster_tabs(page):
    return [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="cluster"] [data-cr-tab]').all()]


def test_runtime_corporate_the_tabs_and_settings_of_an_incus_cluster(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tab="settings"]').first.wait_for(timeout=8000)
    tabs = _cr_cluster_tabs(page)
    # LW Dec 2026 - phase 2: the datastores tab is back with the pools of the cluster (incusCan storage)
    for gone in ('site-recovery',) + (() if _incus_flag('compliance') or _incus_flag('drift') else ('compliance',)):
        assert gone not in tabs, (gone, tabs)
    for kept in ('overview', 'resources', 'datacenter', 'datastore', 'settings', 'updates'):
        assert kept in tabs, (kept, tabs)

    page.locator('[data-cr-tab="settings"]').first.click()
    note = page.locator('[data-incus-settings-na]')
    note.wait_for(timeout=5000)
    # LW Dec 2026 (phase 3a, A6) - the update manager is there now (test_incus_updates_ui.py)
    from _incus_ui3a import say3a
    # LW Dec 2026 (phase 3b, B5) - and the healing and the balancer (test_incus_ha_balancer_ui.py)
    assert note.inner_text().strip() == say3a('incusSettingsNaBal')
    body = page.locator('body').inner_text()
    assert 'Balancing Configuration' not in body and 'Auto Migrate' not in body

    # the datacenter: its summary and none of the Proxmox VE sections; since phase 2 its pools and networks
    page.locator('[data-cr-tab="datacenter"]').first.click()
    page.wait_for_timeout(800)
    sections = page.locator('.corp-subnav-item').evaluate_all('els => els.map(e => e.dataset.dcSection)')
    assert sections in ([], ['summary', 'incus-pools', 'incus-networks']), sections
    assert not [p for m, p in app.server.refused if m != 'GET'], app.server.refused
    assert not app.errors, app.errors


def test_runtime_corporate_the_tabs_of_a_proxmox_cluster(open_app):
    """Counterproof: the PVE cluster keeps its tabs, its balancer settings and its datacenter sections."""
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('[data-cr-tab="settings"]').first.wait_for(timeout=8000)
    tabs = _cr_cluster_tabs(page)
    assert 'datastore' in tabs, tabs
    page.locator('[data-cr-tab="settings"]').first.click()
    page.get_by_text('Balancing Configuration').first.wait_for(timeout=5000)
    assert page.locator('[data-incus-settings-na]').count() == 0
    page.locator('[data-cr-tab="datacenter"]').first.click()
    page.wait_for_timeout(800)
    sections = [x.strip() for x in page.locator('.corp-subnav-item').all_inner_texts() if x.strip()]
    assert 'Summary' in sections and len(sections) > 3, sections
    assert not app.errors, app.errors


def test_runtime_a_tab_an_incus_cluster_has_none_of_falls_back_to_the_overview(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    # LW Dec 2026 - compliance: the datastores tab an Incus cluster has since phase 2; site recovery since phase 4b,
    # which gives it the compliance tab with its flags
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('[data-cr-tab="site-recovery"]').first.wait_for(timeout=8000)
    page.locator('[data-cr-tab="site-recovery"]').first.click()
    page.wait_for_timeout(300)
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    assert _wait(page, lambda: page.locator('[data-cr-tab="overview"][aria-selected="true"]').count() == 1
                 or page.locator('[data-cr-tab="overview"].active').count() == 1), _cr_cluster_tabs(page)
    assert not app.errors, app.errors


# -- Cloud ----------------------------------------------------------------------------------------

@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_cloud_a_guest_and_a_host_of_an_incus_cluster(open_app, kind):
    from test_incus_cluster_views_ui import CLUSTER, INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS] if kind == 'incus' else [CLUSTER], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    nav = {x.strip() for x in page.locator('.cloud-nav-item').all_inner_texts()}
    # LW Dec 2026 - Monitoring (health, metric servers) and Scripts ask routes the gate refuses too
    pve_pages = {'Ceph', 'SDN', 'Firewall', 'Backups', 'Replication', 'Site Recovery', 'Monitoring', 'Scripts'}
    if kind == 'incus':
        assert not nav & pve_pages, nav & pve_pages
        assert {'Virtual Machines', 'Containers', 'Hosts', 'Tasks'} <= nav, nav
    else:
        assert pve_pages <= nav, nav
    page.get_by_text('Virtual Machines').first.click()
    name = 'vm1' if kind == 'incus' else 'web01'
    page.get_by_text(name, exact=True).first.wait_for(timeout=8000)
    row = page.locator('tr', has=page.get_by_text(name, exact=True)).first
    row.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    items = {x.strip() for x in menu.locator('.cloud-menu-item').all_inner_texts()}
    tools = {'Console', 'Edit', 'SPICE Console', 'Shell', 'Migrate', 'Clone', 'Delete', 'Snapshot'}
    assert {'Shutdown', 'Reboot', 'Metrics'} <= items, items
    if kind == 'incus':
        # LW Dec 2026 (phase 2, S8) - its console, settings, clone, snapshot and delete; no SPICE or PVE shell.
        # Phase 3a (A6): its move to another member
        # Phase 3b (B5): SPICE opens the graphical console of a VM in the page (test_incus_spice_ui.py)
        assert not items & {'Shell'}, items & tools
        assert {'Console', 'Edit', 'Clone', 'Delete', 'Migrate'} <= items, items
    else:
        assert {'Console', 'Edit', 'Migrate', 'Clone', 'Delete'} <= items, items
    page.keyboard.press('Escape')
    page.mouse.click(5, 5)

    page.get_by_text('Hosts', exact=True).first.click()
    page.locator('.cloud-node-card').first.wait_for(timeout=8000)
    page.locator('.cloud-node-card').first.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    items = [x.strip() for x in menu.locator('.cloud-menu-item').all_inner_texts() if x.strip()]
    if kind == 'incus':
        # LW Dec 2026 (phase 3a, A6) - its maintenance, no reboot or shutdown; its update only once it is
        # in maintenance (test_incus_maintenance_ui.py), the route refuses it otherwise
        assert items == ['Manage host', 'Maintenance mode'], items
        assert not _refused(app), _refused(app)
    else:
        assert 'Reboot Node' in items and 'Maintenance mode' in items, items
    assert not app.errors, app.errors


# --- found in the lab (23.12.): what the balancer and the forecast say of an Incus cluster -----

def test_runtime_corporate_redesigned_the_capacity_outlook_says_not_yet_and_asks_nothing(open_app):
    """The forecast route refuses an Incus cluster, and the card of the overview said
    loading for good, asking again every minute."""
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    card = page.locator('.corp-overview-card', has_text='Capacity Outlook').first
    card.wait_for(timeout=10000)
    assert _wait(page, lambda: 'not available for Incus yet' in card.inner_text()), card.inner_text()
    page.wait_for_timeout(500)
    assert not [p for m, p in app.server.refused if p.endswith('/insights/forecast')], app.server.refused


def test_runtime_modern_the_balancer_badges_are_not_on_an_incus_cluster(open_app):
    """Dry and Auto are the balancer's: shown for the Proxmox VE cluster, not for Incus."""
    from test_ha_ui import CLUSTER
    from test_incus_cluster_views_ui import INCUS
    app = open_app(layout='modern', clusters=[dict(CLUSTER, dry_run=True, auto_migrate=True),
                                              dict(INCUS, dry_run=True, auto_migrate=True)])
    page = app.page
    page.get_by_text('Lab', exact=True).first.wait_for(timeout=8000)
    badges = page.evaluate('''() => Array.from(document.querySelectorAll('span'))
        .filter(s => ['Dry', 'Auto'].includes(s.textContent.trim()) && s.offsetParent)
        .map(s => { let c = s; while (c && !/Testi|Lab/.test(c.textContent.replace(/Dry|Auto/g, ''))) c = c.parentElement;
                    return [s.textContent.trim(), /Lab/.test(c ? c.textContent : '') && !/Testi/.test(c ? c.textContent : '') ? 'Lab' : 'Testi']; })''')
    assert sorted(badges) == [['Auto', 'Testi'], ['Dry', 'Testi']], badges


def test_runtime_a_certificate_the_delete_left_on_incus_is_said(open_app):
    """Incus 7.0 refuses a restricted certificate removing itself: the delete answers which one
    stays, and the admin reads it with the command, not only the log of the server."""
    left = {'message': 'Cluster deleted successfully',
            'incus_trust_left': {'cert_name': 'pegaprox-tenant', 'fingerprint': '5c2d9bbec374'}}
    app = open_app(layout='modern', extra={('DELETE', '/api/clusters/i1'): (200, left)})
    page = app.page
    page.get_by_text('Lab', exact=True).first.wait_for(timeout=8000)
    clicked = page.evaluate('''() => {
        const b = Array.from(document.querySelectorAll('button[title="Delete"]')).find(x => {
            let c = x; while (c && !/Lab/.test(c.textContent)) c = c.parentElement;
            return c && !/Testi/.test(c.textContent);
        });
        if (b) b.click();
        return !!b;
    }''')
    assert clicked
    want = ("PegaProx's certificate pegaprox-tenant may be left in the trust store of the Incus cluster: removing "
            "it did not work (a restricted certificate cannot remove itself, and a cluster that is not reached "
            "removes nothing). Check on a member and remove it there: incus config trust remove 5c2d9bbec374")
    assert _wait(page, lambda: page.get_by_text(want).count() > 0, timeout=8.0), page.inner_text('body')[:2000]
