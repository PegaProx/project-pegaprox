"""The CVE scan of a Proxmox VE cluster in the web UI where the server could not read a node, in Modern,
Corporate Redesigned and Cloud.

- A node whose debsecan is installed and did not answer (debsecan_available false with cve_error, as
  manager.scan_node_packages answers it) shows the reason of the server and counts as not checked: never
  "debsecan is not installed on this node", never "No known vulnerabilities". Where every node is such a one, no
  install of debsecan is offered: it is there.
- A node whose apt-get -s failed is a row with an error and a code, and says that error.
- A node without debsecan shows what it showed before, the install included (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui4b_admin.py. LW Dec 2026
"""
from _incus_ui4b import cve_summary, say4b
from _incus_ui4b_admin import open_app  # noqa: F401
from test_ha_ui import CLUSTER, browser  # noqa: F401
from test_incus_admin_views_ui import _reports
from test_incus_cluster_views_ui import _wait
from test_incus_parity_ui import _cr_reports, _rows

SCAN = '/api/clusters/c1/reports/cve-scan'
TRACKER = ('debsecan did not answer (exit code 1): the Debian security tracker could not be read from {node}, '
           'or debsecan failed; its CVEs are not known')
APT = ("apt-get -s dist-upgrade on pve3 ended with exit code 100 (E: dpkg was interrupted, you must manually run "
       "'dpkg --configure -a' to correct the problem.): its pending updates are not known")
UNREAD = {'debsecan_available': False, 'suite': '', 'cve_mode': '', 'cve_total': 0, 'cves': [], 'cve_count': 0}


def _node(name, **kw):
    row = {'node': name, 'timestamp': '2026-12-29T09:59:00+00:00', 'os': 'Debian GNU/Linux 13 (trixie)',
           'kernel': '6.17.2-1-pve', 'pve_version': 'pve-manager/9.1.1/42db4a6cf33dac83 (running kernel: 6.17.2-1-pve)',
           'reboot_required': False, 'debsecan_available': True, 'debsecan_installed': True, 'suite': 'trixie',
           'cve_mode': 'fixed', 'cve_total': 1, 'cve_truncated': False,
           'cves': [{'cve': 'CVE-2026-2001', 'package': 'openssl', 'urgency': 'high', 'status': 'fixed, remotely exploitable',
                     'fixed': True, 'remote': True, 'obsolete': False, 'first_seen': '2026-12-20T08:00:00', 'fix_type': 'apt'}],
           'packages': [], 'cve_count': 1, 'security_count': 0, 'total_count': 0}
    row.update(kw)
    return row


def _unread(name):
    return _node(name, cve_error=TRACKER.format(node=name), **UNREAD)


def _scan(rows):
    return {'cluster_id': 'c1', 'cluster_name': 'Testi', 'scanned_at': '2026-12-29T10:00:00+00:00', 'nodes': rows,
            'summary': cve_summary(rows)}


# pve1 read with a CVE, pve2 whose debsecan did not reach the tracker, pve3 whose apt-get -s failed
MIXED = _scan([_node('pve1'), _unread('pve2'), {'node': 'pve3', 'code': 'CVE_SCAN_APT_FAILED', 'error': APT}])
ALL_UNREAD = _scan([_unread('pve1'), _unread('pve2')])
NO_DEBSECAN = _scan([_node('pve1', debsecan_installed=False, **UNREAD), _node('pve2', debsecan_installed=False, **UNREAD)])


def _no_errors(app):
    errors = [e for e in app.errors if '[Scripts] Failed to load' not in e]
    assert not errors, errors


# --- Modern -----------------------------------------------------------------------------------------------------------

def _modern(open_app, scan):  # noqa: F811
    app = open_app(layout='modern', extra={('POST', SCAN): (200, scan)})
    page = _reports(app, 'modern', name='Testi')
    page.locator('[data-report-sub="cve"]').click()
    page.locator('button', has_text=say4b('scanAllNodes')).first.click()
    page.locator('#cve-report-content').wait_for(timeout=8000)
    return app, page


def _said(page, sel):
    assert _wait(page, lambda: page.locator(sel).count() == 1, 5.0), f'no {sel}'
    return page.locator(sel).inner_text().strip()


def test_runtime_modern_a_node_not_read_says_why_and_a_failed_plan_its_error(open_app):  # noqa: F811
    app, page = _modern(open_app, MIXED)
    assert _said(page, '[data-incus-cve-unchecked="pve2"]') == TRACKER.format(node='pve2')
    assert page.locator('[data-incus-cve-unchecked="pve1"]').count() == 0
    assert page.locator('[data-cve-node-error="pve3"]').inner_text().strip() == APT
    _no_errors(app)


def test_runtime_modern_where_no_node_answered_no_install_is_offered(open_app):  # noqa: F811
    app, page = _modern(open_app, ALL_UNREAD)
    for node in ('pve1', 'pve2'):
        assert _said(page, f'[data-incus-cve-unchecked="{node}"]') == TRACKER.format(node=node)
    assert page.locator('button', has_text=say4b('installDebsecan')).count() == 0
    assert say4b('debsecanNotInstalled') not in page.locator('#cve-report-content').inner_text()
    _no_errors(app)


def test_runtime_modern_without_debsecan_the_install_stays(open_app):  # noqa: F811
    """Counterproof: nodes without debsecan offer its install and no row says "not checked"."""
    app, page = _modern(open_app, NO_DEBSECAN)
    page.locator('button', has_text=say4b('installDebsecan')).first.wait_for(timeout=5000)
    assert page.locator('[data-incus-cve-unchecked]').count() == 0
    _no_errors(app)


# --- Corporate Redesigned ---------------------------------------------------------------------------------------------

def _corporate(open_app, scan):  # noqa: F811
    app = open_app(layout='corporate-redesigned', extra={('POST', SCAN): (200, scan)})
    page = _cr_reports(app, 'Testi', 'CVE Scanner')
    page.locator('[data-cr-cve-scan]').click()
    page.locator('[data-cr-table="cve-nodes"]').wait_for(timeout=10000)
    return app, page


def _detail(page, node):
    page.locator(f'tr:has([data-cr-cve-row="{node}"]) [data-cr-cve-state]').click()
    det = page.locator(f'[data-cr-cve-detail="{node}"]')
    det.wait_for(timeout=5000)
    return det


def test_runtime_corporate_a_node_not_read_is_not_checked_and_says_why(open_app):  # noqa: F811
    app, page = _corporate(open_app, MIXED)
    rows = {r['node']: r for r in _rows(page, 'cve-nodes', ['node', 'state', 'cves'])}
    assert rows['pve2']['state'] == say4b('incusCveNoneTitle') and rows['pve2']['cves'] == 'not reported', rows
    assert rows['pve1']['cves'] == '1' and rows['pve3']['state'] == 'Scan failed', rows
    # pve2 has debsecan: no note of nodes that answered without it
    assert page.locator('[data-cr-rp-note="cve-partial"]').count() == 0
    det = _detail(page, 'pve2')
    assert det.locator('[data-cr-cve-nodebsecan="pve2"]').inner_text().strip() == TRACKER.format(node='pve2')
    assert say4b('crCveNodeNoDebsecan') not in det.inner_text()
    assert say4b('incusCveNotRead') in det.locator('[data-cr-nc-k="suite"]').inner_text()
    assert say4b('crCveNoDebsecanShort') not in det.inner_text()
    assert APT in _detail(page, 'pve3').inner_text()
    _no_errors(app)


def test_runtime_corporate_where_no_node_answered_no_install_is_offered(open_app):  # noqa: F811
    app, page = _corporate(open_app, ALL_UNREAD)
    assert page.locator('[data-cr-cve-install]').count() == 0
    assert page.locator('[data-cr-nc-sec="cve-debsecan"]').count() == 0
    tile = page.locator('[data-cr-cve] [data-cr-rp-stat="cves"]').inner_text()
    assert 'not reported' in tile and say4b('incusCveNotRead') in tile and say4b('crCveNoDebsecanShort') not in tile, tile
    assert page.locator('[data-cr-cve-state="unchecked"]').count() == 2
    assert page.locator('[data-cr-cve-state="clean"]').count() == 0
    _no_errors(app)


def test_runtime_corporate_without_debsecan_the_node_reads_as_before(open_app):  # noqa: F811
    """Counterproof: a node without debsecan keeps the install and its own words, and is no "not checked" row."""
    app, page = _corporate(open_app, NO_DEBSECAN)
    page.locator('[data-cr-cve-install]').wait_for(timeout=5000)
    assert page.locator('[data-cr-cve-state="unchecked"]').count() == 0
    tile = page.locator('[data-cr-cve] [data-cr-rp-stat="cves"]').inner_text()
    assert say4b('crCveNoDebsecanShort') in tile, tile
    assert _detail(page, 'pve1').locator('[data-cr-cve-nodebsecan="pve1"]').inner_text().strip() == say4b('crCveNodeNoDebsecan')
    _no_errors(app)


# --- Cloud ------------------------------------------------------------------------------------------------------------

def test_runtime_cloud_a_node_not_read_says_why_and_a_failed_plan_its_error(open_app):  # noqa: F811
    app = open_app(layout='cloud', clusters=[CLUSTER], extra={('POST', SCAN): (200, MIXED)})
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text=say4b('cveScanner')).first.click()
    page.locator('.cloud-btn-primary').first.click()
    page.locator('.cloud-kpi-grid').first.wait_for(timeout=8000)
    assert _said(page, '[data-incus-cve-unchecked="pve2"]') == TRACKER.format(node='pve2')
    assert page.locator('[data-cve-node-error="pve3"]').inner_text().strip() == APT
    body = page.locator('.cloud-body').first.inner_text()
    assert 'CVE-2026-2001' in body and 'No known vulnerabilities' not in body, body
    _no_errors(app)
