"""Corporate Redesigned: an Incus cluster offers only the views whose routes its gate serves (#542).

As in Modern (tests/test_incus_views_offered_follow_the_gate_modern_ui.py): Reports keeps the summary, the CVE scan,
the costs and the topology, Automation the scheduled actions and the alerts, and here the hardening tab, which is the
read-only check of a member in Corporate Redesigned (its one route is served). Besides, the overview read the health
score (/health, refused) and showed "Quorum OK" guessed from the members while the Datacenter said the quorum is not
applicable: both say not applicable now, no score is asked, and the health card of the overview gives no score of
its own (the load of the members alone made it "Excellent"). Its Resources offered "Deploy VM from blueprint",
which deploys to Proxmox VE only, and the Notes column of its guests (guest-notes, refused). The tabs of the cluster
go by the list too: the update manager is there while its flag is, as each of the others.

The built bundle in headless Chromium on the fake of tests/_incus_gate_ui.py. The test opens every tab of the
cluster, every sub tab of Reports and Automation, a member and a guest with their tabs. The Proxmox VE cluster of the
same page keeps every sub tab, the blueprint deploy and its health score (counterproof). LW Dec 2026
"""
from _incus_gate_ui import (AUTOMATION_SUBS, CID, CR_INCUS_AUTOMATION_SUBS, INCUS_REPORT_SUBS, PVE, REPORT_SUBS,  # noqa: F401
                            _gate_clean, _notes, _settle, _side_reads, _subs, open_gate, url_adapter)
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _cr_guest, _cr_node

RESOURCES = '[data-cr-tabs="cluster"] [data-cr-tab="resources"]'
# the tabs of the Incus cluster of the fake, its flags all there
INCUS_TABS = ['overview', 'resources', 'datacenter', 'datastore', 'incus-admin', 'automation', 'reports', 'timeline',
              'compliance', 'plugins', 'updates', 'settings']


def _cluster(app, name):
    page = app.page
    page.locator('.corp-tree-item', has_text=name).first.click()
    page.locator('[data-cr-tabs="cluster"] [data-cr-tab="settings"]').first.wait_for(timeout=10000)
    _settle(page)
    return page


def _walk(page, which, skip=()):
    """Every tab of a strip (cluster, node, guest) and the sub tabs of Reports and Automation"""
    tabs = page.locator(f'[data-cr-tabs="{which}"] [data-cr-tab]').evaluate_all('ts => ts.map(t => t.getAttribute("data-cr-tab"))')
    seen = {}
    for tab in tabs:
        if tab in skip:
            continue
        page.locator(f'[data-cr-tabs="{which}"] [data-cr-tab="{tab}"]').first.click()
        _settle(page)
        if tab == 'reports':
            seen['reports'] = _subs(page, 'data-report-sub')
        elif tab == 'automation':
            seen['automation'] = _subs(page, 'data-automation-sub')
    return tabs, seen


def test_runtime_corporate_redesigned_an_incus_cluster_asks_only_what_its_gate_serves(open_gate):
    app = open_gate(layout='corporate-redesigned')
    page = _cluster(app, 'Lab')
    tabs, seen = _walk(page, 'cluster')
    assert tabs == INCUS_TABS, tabs
    assert seen['reports'] == INCUS_REPORT_SUBS, seen
    assert seen['automation'] == CR_INCUS_AUTOMATION_SUBS, seen
    # no blueprint deploy on its resources
    page.locator(RESOURCES).first.click()
    _settle(page)
    assert page.locator('[data-cr-bp-nav]').count() == 0
    # and no Notes column, whatever the account picked; notes: asks nothing
    notes = _notes(page, RESOURCES)
    assert 'notes' not in notes['columns'] and 'cpu' in notes['columns'], notes
    assert notes['cells'] == 0 and notes['line'] == 'Notes are read for Proxmox VE guests only', notes
    # a member with its tabs (not the shell, a socket of its own) and a guest with its tabs
    page = _cr_node(app)
    node_tabs, _ = _walk(page, 'node', skip=('shell',))
    assert len(node_tabs) >= 6, node_tabs
    page = _cr_guest(app, 'vm1')
    _walk(page, 'guest')
    _gate_clean(app)
    assert not _side_reads(app), _side_reads(app)


def test_runtime_corporate_redesigned_the_overview_and_the_datacenter_of_an_incus_cluster_agree(open_gate):
    app = open_gate(layout='corporate-redesigned')
    page = _cluster(app, 'Lab')
    page.locator('[data-cr-tabs="cluster"] [data-cr-tab="overview"]').first.click()
    bar = page.locator('.corp-services-bar').first
    bar.wait_for(timeout=8000)
    assert 'Not applicable' in bar.inner_text() and 'Quorum OK' not in bar.inner_text(), bar.inner_text()
    assert page.locator('.cr-main').first.get_by_text('health', exact=True).count() == 0
    # and the health card of the overview gives no score of its own, as the Datacenter
    card = page.locator('[data-cluster-health]').first
    card.wait_for(timeout=8000)
    assert 'Health score of the server: not available on Incus' in card.inner_text(), card.inner_text()
    assert not [w for w in ('Excellent', 'Good', 'Warning', 'Critical') if w in card.inner_text()], card.inner_text()
    page.locator('[data-cr-tabs="cluster"] [data-cr-tab="datacenter"]').first.click()
    score = page.locator('[data-cr-dc-line="score"]')
    score.wait_for(timeout=8000)
    assert score.inner_text().strip() == 'Health score of the server: not available on Incus'
    assert 'Not applicable' in page.locator('[data-cr-dc-cell="quorum"]').first.inner_text()
    assert not [p for p in app.server.paths(CID) if p.endswith('/health')]
    _gate_clean(app)


def test_runtime_corporate_redesigned_a_proxmox_cluster_keeps_its_sub_tabs_health_and_blueprints(open_gate):
    """Counterproof: the Proxmox VE cluster has every sub tab, the blueprint deploy and the Notes column, and reads its
    health score, tags, affinity rules, scripts and the backup status and the notes of its guests."""
    app = open_gate(layout='corporate-redesigned')
    page = _cluster(app, 'Testi')
    tabs, seen = _walk(page, 'cluster')
    assert 'site-recovery' in tabs, tabs
    assert seen['reports'] == REPORT_SUBS, seen
    assert seen['automation'] == AUTOMATION_SUBS, seen
    page.locator(RESOURCES).first.click()
    page.locator('[data-cr-bp-nav="resources"]').first.wait_for(timeout=8000)
    notes = _notes(page, RESOURCES)
    assert 'notes' in notes['columns'] and notes['cells'] > 0, notes
    paths = app.server.paths(PVE)
    for tail in ('/health', '/tags', '/affinity-rules', '/scripts', '/vms-backup-status', '/guest-notes'):
        assert any(p.endswith(tail) for p in paths), (tail, sorted(set(paths)))
    assert any('/guest-notes?q=' in u for u in app.server.urls), 'notes: search'
    assert any('/guest-notes?vmids=' in u for u in app.server.urls), 'notes of the page'


def test_runtime_corporate_redesigned_a_tab_of_an_incus_cluster_goes_with_its_flag(open_gate):
    """A tab of the cluster is offered on Incus only while incus_admin.js lists it with its flags: the update manager
    without the flag of its routes is not offered, the other tabs stay (it was offered whatever the flags said)."""
    app = open_gate(layout='corporate-redesigned', drop=('updates',))
    page = _cluster(app, 'Lab')
    tabs = page.locator('[data-cr-tabs="cluster"] [data-cr-tab]').evaluate_all('ts => ts.map(t => t.getAttribute("data-cr-tab"))')
    assert tabs == [t for t in INCUS_TABS if t != 'updates'], tabs
    assert not app.errors, app.errors
