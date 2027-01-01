"""The parity views of dashboard.js and cloud.js on an Incus cluster follow the gate (#542, phase 4b).

On an Incus cluster each view that reads a route of the 4b gate is there while its flag is (INCUS_FEATURES):
Reports > Summary (reportSummary), CVE Scanner (cveScan), Costs (costs) and Topology (topology); the Compliance tab
with its check (compliance) and its drift (drift), no change plans; the re-pin of the SSH host keys in the cluster
menu (repin); and in Cloud the pages Topology, Costs, CVE Scanner, Compliance and Config Drift. Without a flag the
view is not offered and its route is not asked. The views of Reports outside phase 4b (Insights, Power & Carbon,
What-if, API Health) are not offered on an Incus cluster at all, whose gate refuses their routes, and without any of
the four sub tabs above there is no Reports tab (incus_admin.js INCUS_VIEWS). The CVE scan of an Incus member without
debsecan says "not checked", never clean, and offers no install (PegaProx installs nothing on an Incus member). A
Proxmox VE cluster keeps every view (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui4b_admin.py. LW Dec 2026
"""
import copy

import pytest

from _incus_ui3a import say3a
from _incus_ui4b_admin import CVE, PARITY, asked, open_app, writes  # noqa: F401
from test_ha_ui import CLUSTER, VM, browser  # noqa: F401
from test_incus_cluster_views_ui import INCUS, _modern_cluster, _wait

ALL_SUBS = ['summary', 'cve', 'insights', 'costs', 'power', 'topology', 'whatif', 'api-health']
GATED_SUBS = ['summary', 'cve', 'costs', 'topology']


def _reports(app, layout, name='Lab'):
    page = app.page
    if layout == 'modern':
        _modern_cluster(app, name) if name == 'Lab' else page.get_by_text(name, exact=True).first.click()
        page.locator('button', has_text='Reports').first.click()
    else:
        page.locator('.corp-tree-item', has_text=name).first.click()
        page.locator('[data-cr-tab="reports"]').first.click()
    page.locator('[data-report-sub]').first.wait_for(timeout=8000)
    return page


def _subs(page):
    return page.locator('[data-report-sub]').evaluate_all('bs => bs.map(b => b.getAttribute("data-report-sub"))')


def _modern_tabs(page):
    return [x.strip() for x in page.locator('button').all_inner_texts() if x.strip()]


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_reports_of_an_incus_cluster_follow_the_flags(open_app, layout):
    kind = 'modern' if layout == 'modern' else 'cr'
    app = open_app(layout=layout)
    page = _reports(app, kind)
    # LW Dec 2026 - only the sub tabs of its gate: no Insights, Power & Carbon, What-if or API Health
    assert _subs(page) == GATED_SUBS, _subs(page)
    page.locator('[data-report-sub="costs"]').click()
    assert _wait(page, lambda: asked(app, 'GET', '/costs/summary'))
    page.locator('[data-report-sub="topology"]').click()
    assert _wait(page, lambda: asked(app, 'GET', '/topology'))
    for part in ('/insights/', '/power/', '/whatif/', '/api-latency'):
        assert not asked(app, 'GET', part), part
    assert not app.errors, app.errors

    # without the four flags no sub tab is left, and no Reports tab
    bare = open_app(layout=layout, drop=PARITY)
    page = bare.page
    if kind == 'modern':
        _modern_cluster(bare)
        assert 'Reports' not in _modern_tabs(page)
    else:
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('[data-cr-tab="settings"]').first.wait_for(timeout=8000)
        assert page.locator('[data-cr-tab="reports"]').count() == 0
    page.wait_for_timeout(500)
    for part in ('/reports/summary', '/costs/', '/topology', '/reports/cve-scan', '/insights/', '/power/', '/whatif/',
                 '/api-latency'):
        assert not [c for c in bare.server.calls if c[1].startswith('/api/clusters/i1/') and part in c[1]], part
    assert not bare.errors, bare.errors


def test_runtime_a_proxmox_cluster_keeps_every_report(open_app):
    """Counterproof: the PVE cluster of the same page, flags of Incus off or on, has every sub tab and reads its summary."""
    for drop in ((), PARITY):
        app = open_app(layout='modern', drop=drop)
        page = _reports(app, 'modern', name='Testi')
        assert _subs(page) == ALL_SUBS, _subs(page)
        assert _wait(page, lambda: ('GET', '/api/clusters/c1/reports/summary') in app.server.calls)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_the_compliance_tab_of_an_incus_cluster_has_its_check_and_its_drift(open_app, layout):
    app = open_app(layout=layout)
    page = app.page
    if layout == 'modern':
        _modern_cluster(app)
        page.locator('button', has_text=say3a('compliance')).first.click()
    else:
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('[data-cr-tab="compliance"]').first.click()
    page.locator('[data-compliance-sub]').first.wait_for(timeout=8000)
    subs = page.locator('[data-compliance-sub]').evaluate_all('bs => bs.map(b => b.getAttribute("data-compliance-sub"))')
    # no change plans on Incus
    assert subs == ['hardening', 'drift'], subs
    page.locator('[data-compliance-sub="drift"]').click()
    assert _wait(page, lambda: asked(app, 'GET', '/drift/status'))
    assert not [c for c in app.server.refused if '/drift/' in c[1]], app.server.refused

    bare = open_app(layout=layout, drop=PARITY)
    page = bare.page
    if layout == 'modern':
        _modern_cluster(bare)
        assert say3a('compliance') not in _modern_tabs(page)
    else:
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('[data-cr-tab="settings"]').first.wait_for(timeout=8000)
        assert page.locator('[data-cr-tab="compliance"]').count() == 0
    page.wait_for_timeout(300)
    assert not [c for c in bare.server.calls if '/api/clusters/i1/' in c[1] and ('/drift/' in c[1] or '/hardening' in c[1])]
    assert not app.errors and not bare.errors, (app.errors, bare.errors)


def test_runtime_the_compliance_tab_of_a_proxmox_cluster_is_as_before(open_app):
    """Counterproof: hardening, drift and the change plans."""
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('[data-cr-tab="compliance"]').first.click()
    page.locator('[data-compliance-sub]').first.wait_for(timeout=8000)
    subs = page.locator('[data-compliance-sub]').evaluate_all('bs => bs.map(b => b.getAttribute("data-compliance-sub"))')
    assert subs == ['hardening', 'drift', 'changes'], subs


def test_runtime_the_re_pin_follows_the_flag_and_a_proxmox_cluster_keeps_it(open_app):
    def items(app, name):
        page = app.page
        page.locator('.corp-tree-item', has_text=name).first.click(button='right')
        menu = page.locator('.corp-context-menu').first
        menu.wait_for(timeout=3000)
        return menu, [x.strip() for x in menu.locator('.corp-ctx-item').all_inner_texts() if x.strip()]

    app = open_app(layout='corporate-redesigned')
    menu, got = items(app, 'Lab')
    assert say3a('repinHostKeys') in got, got
    menu.locator('.corp-ctx-item', has_text=say3a('repinHostKeys')).first.click()
    assert _wait(app.page, lambda: writes(app, 'POST', '/ssh/repin-host-keys'))
    app.page.keyboard.press('Escape')
    app.page.mouse.click(5, 5)
    _menu, got = items(app, 'Testi')
    assert say3a('repinHostKeys') in got, got

    bare = open_app(layout='corporate-redesigned', drop=('repin',))
    _menu, got = items(bare, 'Lab')
    assert say3a('repinHostKeys') not in got, got
    bare.page.keyboard.press('Escape')
    bare.page.mouse.click(5, 5)
    _menu, got = items(bare, 'Testi')
    assert say3a('repinHostKeys') in got, got


def _cve_without_debsecan():
    scan = copy.deepcopy(CVE)
    for n in scan['nodes']:
        if 'error' not in n:
            n.update(debsecan_available=False, cves=[], cve_count=0, cve_total=0)
    scan['summary'].update(debsecan_available=False, total_cves=0)
    return scan


def test_runtime_modern_a_member_without_debsecan_is_not_checked_and_nothing_is_installed(open_app):
    app = open_app(layout='modern', answers={('POST', r'^/reports/cve-scan$'): (200, _cve_without_debsecan())})
    page = _reports(app, 'modern')
    page.locator('[data-report-sub="cve"]').click()
    page.locator('button', has_text=say3a('scanAllNodes')).first.click()
    page.locator('[data-incus-cve-unchecked="all"]').wait_for(timeout=8000)
    assert page.locator('[data-incus-cve-unchecked="incus-1"]').count() == 1
    assert page.locator('[data-incus-cve-unchecked="incus-2"]').count() == 1
    # the offline member says its error, not "not checked"
    assert page.locator('[data-incus-cve-unchecked="incus-3"]').count() == 0
    assert page.locator('button', has_text=say3a('installDebsecan')).count() == 0
    assert not asked(app, 'POST', '/install-debsecan')
    assert not app.errors, app.errors


def test_runtime_modern_a_proxmox_node_without_debsecan_keeps_the_install(open_app):
    """Counterproof: the PVE CVE scan offers the install of debsecan and says no member "not checked"."""
    scan = _cve_without_debsecan()
    for n in scan['nodes']:
        n['node'] = n['node'].replace('incus-', 'pve')
    app = open_app(layout='modern', extra={('POST', '/api/clusters/c1/reports/cve-scan'): (200, scan)})
    page = _reports(app, 'modern', name='Testi')
    page.locator('[data-report-sub="cve"]').click()
    page.locator('button', has_text=say3a('scanAllNodes')).first.click()
    page.locator('button', has_text=say3a('installDebsecan')).first.wait_for(timeout=8000)
    assert page.locator('[data-incus-cve-unchecked]').count() == 0
    assert not app.errors, app.errors


CLOUD_PAGES = {'topologyView': 'topology', 'cloudNavCosts': 'costs', 'cveScanner': 'cve', 'compliance': 'compliance',
               'cloudNavConfigDrift': 'drift'}


def _cloud_nav(app):
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    return {x.strip() for x in page.locator('.cloud-nav-item').all_inner_texts() if x.strip()}


@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_cloud_the_pages_of_the_gate_follow_the_flags(open_app, kind):
    clusters = [INCUS] if kind == 'incus' else [CLUSTER]
    pages = {say3a(k) for k in CLOUD_PAGES}
    app = open_app(layout='cloud', clusters=clusters, resources=[VM])
    nav = _cloud_nav(app)
    assert pages <= nav, pages - nav
    # the profiles and projects are an Incus cluster's
    mine = {say3a('incusPrfTitle'), say3a('incusPjaTitle')}
    assert (mine <= nav) == (kind == 'incus') and (not mine & nav) == (kind == 'proxmox'), nav

    bare = open_app(layout='cloud', clusters=clusters, resources=[VM], drop=PARITY + ('profiles', 'projectAdmin'))
    nav = _cloud_nav(bare)
    if kind == 'incus':
        assert not pages & nav, pages & nav
        assert not mine & nav, nav
    else:
        assert pages <= nav, pages - nav
    assert not app.errors and not bare.errors, (app.errors, bare.errors)


def test_runtime_cloud_the_cve_page_says_a_member_without_debsecan_is_not_checked(open_app):
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    _cloud_nav(app)
    page.locator('.cloud-nav-item', has_text=say3a('cveScanner')).first.click()
    page.locator('.cloud-btn-primary').first.click()
    page.locator('[data-incus-cve-unchecked="incus-2"]').wait_for(timeout=8000)
    assert page.locator('[data-incus-cve-unchecked="incus-1"]').count() == 0
    assert 'CVE-2026-2001' in page.locator('.cloud-body').first.inner_text()
    assert not app.errors, app.errors
