"""Four answers of the phase 4b server in the views of an Incus cluster (#542), each as the server means it.

- A member whose debsecan is installed and did not answer has debsecan_installed true and its own cve_error
  (core/incus_hardening.py): Modern, Corporate Redesigned and Cloud say that error, and "debsecan is not installed"
  only for a member without it (counterproof).
- In the CVE table of Corporate Redesigned a member without a debsecan answer is "CVEs not checked", never "Up to
  date", as the server counts it (not in nodes_ok); a Proxmox VE node keeps its states (counterproof).
- The hardware of a member: the ports the server left out of the port lists of its network cards (cut.nic_ports) are
  said apart from the cards it left out (cut.nics), in both layouts; a member without either says neither.
- The compliance report (PDF) of an Incus cluster names the set its members ran (incus-debian-cis), not the profile
  of Proxmox VE picked on the page; the report of a Proxmox VE cluster keeps its profile (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui4b.py (PEGAPROX_INCUS_UI_BUNDLE serves
another build: the one before this change fails them). LW Dec 2026
"""
import copy

import pytest

from _incus_ui4b import CVE_ERROR, cve, cve_summary, hardware, open_app, say4b, seen  # noqa: F401
from test_compliance_compensations_728_ui import _FAKE_PDF, _pdf_tables
from test_ha_ui import VM, browser  # noqa: F401
from test_incus_certificates_left_codes_and_cve_counts_ui import _modern_cve
from test_incus_cluster_views_ui import INCUS, _wait
from test_incus_parity_ui import (PVE_CMP, _cr_cluster, _cr_compliance, _cr_reports, _hw_lists, _modern_compliance,
                                  _modern_member, _modern_tab, _no_errors, _rows)

SCAN = r'/reports/cve-scan$'


def _scan():
    """incus-1 without debsecan, incus-2 with a debsecan that did not reach the Debian security tracker, neither with a
    pending package (so the views say why they list nothing), incus-3 without SSH."""
    res = cve(debsecan=(False, False), tracker_down=True)
    for row in res['nodes'][:2]:
        row.update(packages=[], security_count=0, total_count=0)
    res['nodes'][0]['debsecan_installed'] = False
    res['summary'] = cve_summary(res['nodes'])
    return res


# --- why the CVEs of a member were not checked ------------------------------------------------------------------------

def test_runtime_cloud_says_what_debsecan_said_and_not_installed_only_where_it_is_not(open_app):
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM], answers={('POST', SCAN): (200, _scan())})
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text=say4b('cveScanner')).first.click()
    page.locator('.cloud-btn-primary').first.click()
    failed = page.locator('[data-incus-cve-unchecked="incus-2"]')
    failed.wait_for(timeout=8000)
    assert failed.inner_text().strip() == CVE_ERROR
    assert page.locator('[data-incus-cve-unchecked="incus-1"]').inner_text().strip() == say4b('incusCveUnchecked')
    _no_errors(app)


def test_runtime_modern_says_what_debsecan_said_and_not_installed_only_where_it_is_not(open_app):
    app = open_app(layout='modern', answers={('POST', SCAN): (200, _scan())})
    page = _modern_cve(app)
    failed = page.locator('[data-incus-cve-unchecked="incus-2"]')
    failed.wait_for(timeout=8000)
    assert failed.inner_text().strip() == CVE_ERROR
    assert page.locator('[data-incus-cve-unchecked="incus-1"]').inner_text().strip() == say4b('incusCveUnchecked')
    # the server's counts: nothing clean, two not checked, one failed
    assert page.locator('[data-incus-cve-counts]').inner_text().strip() == (
        f"{say4b('incusCveCountFindings').replace('{n}', '0')}, {say4b('incusCveCountUnchecked').replace('{n}', '2')}")
    _no_errors(app)


def test_runtime_corporate_says_the_same_and_has_unchecked_members_never_up_to_date(open_app):
    app = open_app(layout='corporate-redesigned', answers={('POST', SCAN): (200, _scan())})
    page = _cr_reports(app, 'Lab', 'CVE Scanner')
    page.locator('[data-cr-cve-scan]').click()
    page.locator('[data-cr-table="cve-nodes"]').wait_for(timeout=10000)
    states = dict(page.evaluate('''() => Array.from(document.querySelectorAll('[data-cr-table="cve-nodes"] tbody tr.cr-row'))
        .map(tr => [tr.querySelector('[data-cr-cve-row]').dataset.crCveRow, tr.querySelector('[data-cr-cve-state]').dataset.crCveState])'''))
    assert states == {'incus-1': 'unchecked', 'incus-2': 'unchecked', 'incus-3': 'failed'}, states
    rows = {r['node']: r for r in _rows(page, 'cve-nodes', ['node', 'state'])}
    assert rows['incus-1']['state'] == rows['incus-2']['state'] == say4b('incusCveNoneTitle'), rows
    assert say4b('upToDate') not in page.locator('[data-cr-table="cve-nodes"]').inner_text()
    # worst first: the failed member, then those not checked
    assert [r['node'] for r in _rows(page, 'cve-nodes', ['node'])][0] == 'incus-3'
    assert '0/2' in page.locator('[data-cr-rp-stat="clean"]').inner_text()
    # the CVE cell of each says why as its title
    tips = dict(page.evaluate('''() => Array.from(document.querySelectorAll('[data-cr-table="cve-nodes"] tbody tr.cr-row'))
        .map(tr => [tr.querySelector('[data-cr-cve-row]').dataset.crCveRow, (tr.querySelector('span.cr-muted[title]') || {}).title || ''])'''))
    assert tips['incus-2'] == CVE_ERROR and tips['incus-1'] == say4b('incusCveNodeNoDebsecan'), tips
    for node, words in (('incus-2', CVE_ERROR), ('incus-1', say4b('incusCveNodeNoDebsecan'))):
        page.locator(f'tr:has([data-cr-cve-row="{node}"]) [data-cr-cve-state]').click()
        det = page.locator(f'[data-cr-cve-detail="{node}"]')
        det.wait_for(timeout=5000)
        assert det.locator(f'[data-cr-cve-nodebsecan="{node}"]').inner_text().strip() == words
    _no_errors(app)


def test_runtime_the_model_keeps_the_states_of_a_proxmox_node(open_app):
    """Counterproof in the model itself: without the Incus flag a node without debsecan and with nothing pending is
    up to date; one whose debsecan did not answer (cve_error, which the Proxmox VE scan sends too) is not checked.
    With the flag, both are not checked."""
    app = open_app(layout='corporate-redesigned')
    page = app.page
    res = _scan()
    states = page.evaluate('''(res) => [false, true].map(incus => window.PegaProxModules.cveModel(res, null, incus)
        .rows.map(r => r.state))''', res)
    assert states == [['clean', 'unchecked', 'failed'], ['unchecked', 'unchecked', 'failed']], states
    _no_errors(app)


# --- the ports of the network cards the server left out ---------------------------------------------------------------

def _hardware(app, layout):
    if layout == 'modern':
        page = _modern_member(app)
        box = _modern_tab(page, 'Hardware').locator('[data-incus-member-hardware="incus-1"]')
    else:
        page = app.page
        _cr_cluster(page, 'Lab')
        page.locator('.corp-tree-child', has_text='incus-1').first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        page.locator('[data-cr-tab="incus-hardware"]').click()
        box = page.locator('[data-incus-member-hardware="incus-1"]')
    box.wait_for(timeout=8000)
    assert _wait(page, lambda: box.get_attribute('data-incus-read-state') == 'ok')
    return page, box


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_ports_left_out_of_the_cards_are_said_apart_from_the_cards_left_out(open_app, layout):
    hw = dict(hardware('incus-1'), cut={'pci': 12, 'nics': 2, 'nic_ports': 5})
    app = open_app(layout=layout, hw={'incus-1': (200, hw)})
    page, box = _hardware(app, layout)
    nics = box.locator('[data-incus-hw-list="nics"]')
    assert nics.locator('[data-incus-hw-cut="2"]').inner_text().strip() == say4b('incusHwCut').replace('{n}', '2')
    ports = nics.locator('[data-incus-hw-ports-cut="5"]')
    assert ports.count() == 1
    assert ports.inner_text().strip() == say4b('incusHwPortsCut').replace('{n}', '5')
    # only the list of the cards says it
    assert box.locator('[data-incus-hw-ports-cut]').count() == 1
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_member_whose_port_lists_are_whole_says_nothing_of_ports(open_app, layout):
    """Counterproof: the fake member's cut names the PCI list only."""
    app = open_app(layout=layout)
    page, box = _hardware(app, layout)
    assert _hw_lists(box)['nics'] == 1
    assert box.locator('[data-incus-hw-ports-cut]').count() == 0
    assert box.locator('[data-incus-hw-list="nics"] [data-incus-hw-cut]').count() == 0
    _no_errors(app)


# --- the set the compliance report names ------------------------------------------------------------------------------

MAPPING = {'family_labels': {'SYS': 'Systems'}, 'remediation': {}, 'severity': {}, 'recommended_timeline': {},
           'priority_level': {}, 'framework_meta': {}, 'posture_levels': [], 'glossary': {}, 'methodology': {},
           'mappings': {'bsi': {'core_dumps': [{'ref': 'SYS.1.3.A10', 'family': 'SYS', 'title': 'Core dumps'}],
                                'apparmor': [{'ref': 'SYS.1.3.A9', 'family': 'SYS', 'title': 'AppArmor'}],
                                'ssh_perms': [{'ref': 'SYS.1.3.A2', 'family': 'SYS', 'title': 'SSH'}]}}}
READS = {('GET', '/api/compliance/mapping'): (200, MAPPING)}


def _profiles_named(page):
    """The 'Hardening profile' rows of the tables of the report"""
    key = say4b('hardeningProfile')
    return [row[1] for _t, _h, body in _pdf_tables(page) for row in body if row and row[0] == key]


def _report(page, button):
    page.evaluate(_FAKE_PDF)
    button.click()
    page.wait_for_function('() => (window.__pdf || []).some(x => x.saved)', timeout=20000)
    return _profiles_named(page)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_the_report_of_an_incus_cluster_names_the_set_its_members_ran(open_app, layout):
    app = open_app(layout=layout, extra=dict(READS))
    page = app.page
    if layout == 'modern':
        _modern_compliance(app)
        page.locator('[data-cmp-incus="check"]').wait_for(timeout=10000)
        button = page.locator('div.bg-proxmox-card', has_text='BSI IT-Grundschutz').last.locator(
            'button', has_text=say4b('downloadReport'))
    else:
        page, cmp = _cr_compliance(app, 'Lab')
        cmp.locator('[data-cr-cmp-incus="check"]').wait_for(timeout=8000)
        button = page.locator('[data-cr-fw="bsi"] [data-cr-fw-report]')
    assert _wait(page, lambda: len(seen(app, 'GET', '/hardening')) >= 2 and not button.is_disabled(), 15)
    named = _report(page, button)
    assert named and set(named) == {say4b('incusCisSet')}, named
    _no_errors(app)


def test_runtime_the_report_of_a_proxmox_cluster_names_its_profile(open_app):
    """Counterproof: the Proxmox VE cluster of the same page, with the profile picked there."""
    app = open_app(layout='corporate-redesigned', extra={**READS, **copy.deepcopy(PVE_CMP)})
    page, cmp = _cr_compliance(app, 'Testi')
    button = page.locator('[data-cr-fw="bsi"] [data-cr-fw-report]')
    assert _wait(page, lambda: not button.is_disabled(), 15)
    named = _report(page, button)
    assert named and set(named) == {'CIS-L1'}, named
    _no_errors(app)
