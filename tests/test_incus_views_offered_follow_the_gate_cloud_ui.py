"""Cloud: an Incus cluster offers only the pages whose routes its gate serves (#542).

Cloud hid a fixed list of pages from an Incus cluster and offered every other one, so Insights, Power & Carbon and
API Health reached it and were refused (400 NOT_ON_INCUS). A page of the selected cluster is offered on an Incus
cluster only where web/src/incus_admin.js lists it (INCUS_VIEWS); the pages of no cluster (CLOUD_GLOBAL_PAGES of
cloud.js) stay. The Backup Servers page lists every PBS server added to PegaProx (/api/pbs), of no cluster: it stays.
The change plans of the cluster go, as the Compliance tab of Modern and Corporate Redesigned has offered none on an
Incus cluster since phase 4b (tests/test_incus_admin_views_ui.py); Cloud kept the page there until now.

The built bundle in headless Chromium on the fake of tests/_incus_gate_ui.py: every page of the nav is opened, and a
guest. With the Proxmox VE cluster selected every page is there and read (counterproof). LW Dec 2026
"""
from _incus_gate_ui import (CLOUD_HIDDEN, CLOUD_KEPT, PVE, _gate_clean, _settle, _side_reads, open_gate,  # noqa: F401
                            url_adapter)
from test_ha_ui import CLUSTER, browser  # noqa: F401
from test_incus_cluster_views_ui import INCUS


def _pages(app):
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    _settle(page)
    return page, page.locator('[data-cloud-nav]').evaluate_all('bs => bs.map(b => b.getAttribute("data-cloud-nav"))')


def test_runtime_cloud_an_incus_cluster_asks_only_what_its_gate_serves(open_gate):
    app = open_gate(layout='cloud', clusters=[INCUS])
    page, pages = _pages(app)
    assert not set(CLOUD_HIDDEN) & set(pages), sorted(set(CLOUD_HIDDEN) & set(pages))
    assert set(CLOUD_KEPT) <= set(pages), sorted(set(CLOUD_KEPT) - set(pages))
    for p in pages:
        # Settings and Users open the settings of PegaProx, no page of the cluster
        if p in ('settings', 'users'):
            continue
        page.locator(f'[data-cloud-nav="{p}"]').first.click()
        _settle(page)
    page.locator('[data-cloud-nav="vms"]').first.click()
    page.get_by_text('vm1', exact=True).first.click()
    _settle(page, 1200)
    _gate_clean(app)
    assert not _side_reads(app), _side_reads(app)


def test_runtime_cloud_a_proxmox_cluster_keeps_its_pages(open_gate):
    """Counterproof: with the Proxmox VE cluster selected the pages an Incus cluster does not have are there and read,
    and the pages of Incus are not."""
    app = open_gate(layout='cloud', clusters=[CLUSTER])
    page, pages = _pages(app)
    missing = [p for p in CLOUD_HIDDEN + CLOUD_KEPT if p not in pages and p not in ('incusprofiles', 'incusprojects')]
    assert not missing, missing
    assert 'incusprofiles' not in pages and 'incusprojects' not in pages
    for p in ('insights', 'power', 'apihealth', 'scripts'):
        page.locator(f'[data-cloud-nav="{p}"]').first.click()
        _settle(page)
    paths = app.server.paths(PVE)
    for tail in ('/insights/forecast', '/power/summary', '/api-latency', '/scripts'):
        assert any(p.endswith(tail) for p in paths), (tail, sorted(set(paths)))
