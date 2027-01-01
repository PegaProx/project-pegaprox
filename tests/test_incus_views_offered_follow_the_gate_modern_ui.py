"""Modern: an Incus cluster offers only the views whose routes its gate serves (#542).

The server answers every route of an Incus cluster outside pegaprox/core/incus_routes.py INCUS_ENDPOINTS with 400
NOT_ON_INCUS. Reports offered Insights, Power & Carbon, What-if and API Health on an Incus cluster, Automation its
tags, affinity rules, scripts, snapshot schedules, replication, blueprints, app containers and the hardening of a
node, and the guest list read the backup status of the guests and, with the Notes column picked or notes: searched,
their notes: each of them refused. An Incus cluster has the tabs and views web/src/incus_admin.js lists (INCUS_VIEWS)
and no other, and a read it does not list is not sent; its guest list has no Notes column, and notes: says the notes
are read for Proxmox VE guests only, as for an XCP-ng pool.

The built bundle in headless Chromium on the fake of tests/_incus_gate_ui.py, which fails a request whose endpoint
the gate refuses whatever the fake would answer. The test opens every tab of the cluster, every sub tab of Reports
and Automation, the dialog of a member with its tabs and a guest of each type. The Proxmox VE cluster of the same
page keeps every sub tab and its reads (counterproof). LW Dec 2026
"""
from _incus_gate_ui import (AUTOMATION_SUBS, CID, INCUS_AUTOMATION_SUBS, INCUS_REPORT_SUBS, PVE, REPORT_SUBS, SIDE_READS,  # noqa: F401
                            _attrs, _gate_clean, _notes, _settle, _side_reads, _subs, open_gate, url_adapter)
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _modern_guest, _node_modal

MEMBER_TABS = ('Performance', 'Storage', 'Network', 'System', 'Syslog', 'Hardware', 'Tasks', 'Timeline')
# the tabs of the Incus cluster of the fake, its flags all there
INCUS_TABS = ['overview', 'resources', 'datacenter', 'datastore', 'incus-admin', 'automation', 'reports', 'timeline',
              'compliance', 'plugins', 'settings']
RESOURCES = '[data-cluster-tab="resources"]'


def _reload(app):
    before = len(app.errors)
    app.page.reload(wait_until='load')
    app.wait_for_app()
    # a read the reload cut off says so on the console
    app.errors[before:] = [e for e in app.errors[before:] if 'Failed to fetch' not in e]


def _walk(app, name):
    """Every tab of the cluster and every sub tab of Reports and Automation: (tabs, {tab: sub tabs})"""
    page = app.page
    if name == 'Lab':
        _modern_cluster(app)
    else:
        page.get_by_text(name, exact=True).first.click()
    page.locator('[data-cluster-tab]').first.wait_for(timeout=8000)
    _settle(page)
    tabs = _attrs(page, 'data-cluster-tab')
    seen = {}
    for tab in tabs:
        page.locator(f'[data-cluster-tab="{tab}"]').first.click()
        _settle(page)
        if tab == 'reports':
            seen['reports'] = _subs(page, 'data-report-sub')
        elif tab == 'automation':
            seen['automation'] = _subs(page, 'data-automation-sub')
    page.locator('[data-cluster-tab="overview"]').first.click()
    _settle(page, 300)
    return tabs, seen


def test_runtime_modern_an_incus_cluster_asks_only_what_its_gate_serves(open_gate):
    app = open_gate(layout='modern')
    page = app.page
    tabs, seen = _walk(app, 'Lab')
    assert tabs == INCUS_TABS, tabs
    assert seen['reports'] == INCUS_REPORT_SUBS, seen
    assert seen['automation'] == INCUS_AUTOMATION_SUBS, seen
    # the guest list without the Notes column the account picked, and notes: asks nothing
    notes = _notes(page, RESOURCES)
    assert 'notes' not in notes['columns'] and 'cpu' in notes['columns'], notes
    assert notes['cells'] == 0 and notes['line'] == 'Notes are read for Proxmox VE guests only', notes
    page.locator('[data-cluster-tab="overview"]').first.click()
    _settle(page, 300)
    # the dialog of a member, each of its tabs but the shell (a socket of its own)
    _node_modal(app)
    modal = page.locator('div.max-w-6xl:has([data-node-kind])').first
    names = [x.strip() for x in modal.locator('button').all_inner_texts() if x.strip()]
    opened = [n for n in MEMBER_TABS if n in names]
    assert len(opened) >= 6, names
    for name in opened:
        modal.get_by_role('button', name=name, exact=True).first.click()
        _settle(page)
    # a guest of each type, on the page loaded again (the dialog does not close on Escape)
    for guest in ('vm1', 'alp1'):
        _reload(app)
        _modern_guest(app, guest)
        _settle(page)
    _gate_clean(app)
    # and the reads beside the views are not sent at all
    assert not _side_reads(app), _side_reads(app)


def test_runtime_modern_a_proxmox_cluster_of_the_same_page_keeps_every_sub_tab_and_its_reads(open_gate):
    """Counterproof: the Proxmox VE cluster offers every sub tab, and reads tags, affinity rules, scripts, the backup
    status and the notes of its guests, the forecast and the API latency as before."""
    app = open_gate(layout='modern')
    tabs, seen = _walk(app, 'Testi')
    assert 'site-recovery' in tabs, tabs
    assert seen['reports'] == REPORT_SUBS, seen
    assert seen['automation'] == AUTOMATION_SUBS, seen
    # its guest list has the Notes column and reads the notes of the page and the notes: search
    notes = _notes(app.page, RESOURCES)
    assert 'notes' in notes['columns'] and notes['cells'] > 0, notes
    assert any('/guest-notes?q=' in u for u in app.server.urls) and any('/guest-notes?vmids=' in u for u in app.server.urls)
    paths = app.server.paths(PVE)
    for tail in SIDE_READS:
        if tail == '/health':
            continue
        assert any(p.endswith(tail) for p in paths), (tail, sorted(set(paths)))
    # and the views of the Proxmox VE cluster that read every cluster (the replication overview) leave the Incus one out
    assert not app.server.refused_by_gate, app.server.refused_by_gate
