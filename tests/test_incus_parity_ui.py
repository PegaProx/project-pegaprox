"""The parity views of an Incus cluster in the web UI (#542, phase 4b), each against a Proxmox VE
counterproof of the same page.

What Incus has is drawn with the shapes the 4b routes answer; what it does not have is said in words,
never with a control of Proxmox VE and never with an empty table that reads as "nothing found" when
nothing was read:
- Automation > hardening checks a member against its own control set (incus-debian-cis), read only: no
  profile of the PVE set is sent, there is nothing to apply or roll back, a control the check could not
  read is "not checked" with the reason, an SSH failure says why and draws no rows;
- Compliance counts the members' controls by the same set, says the compensating controls are not there;
- Drift has the five Incus kinds, an instance finding leads to the guest of its own project (two
  projects can each have a web1), and there is no policy check yet;
- the report summary says a member reports no root file system instead of a table of dashes;
- the CVE scan names the Incus version, offers no debsecan install and says a member without it was
  not checked;
- the network map shows networks per member and OVN networks, managed and NAT, no bonds, ports or VLANs;
- the diagram of the topology offers no affinity rules;
- the Hardware tab of a member reads GET .../incus/members/<member>/hardware on demand (Modern and
  Corporate Redesigned), says an empty list is none and a cut one how many it left out, and a member that
  is offline as such;
- the alert strip names a warning Incus reported.
Where the gate does not serve the member check or the hardware (its flag is off), the view says so or offers
no tab, and asks none of its routes; the tabs of the other views are gated in dashboard.js.

The built bundle in headless Chromium against the fake of tests/_incus_ui4b.py, which serves it with the
parity flags on or off whatever web/src/constants.js holds yet. The source tests: the keys are in English
and German once, the classes are in the static
Tailwind build, the icons are those of icons.js, the house rules hold, and the bundle was rebuilt.
LW Dec 2026
"""
import copy
import re

import pytest

from _incus_ui4b import (ACTIVE, CID, CVE_ERROR, HARDENING, PARITY_FLAGS, alert_row, cve, open_app,  # noqa: F401
                         say3a, seen, summary)
from test_ha_ui import _blocks, _classes, _read, browser  # noqa: F401
from test_incus_cluster_views_ui import _refused, _wait

DASHES = (chr(0x2014), chr(0x2013))
VENDOR_WORDS = ('VM' + 'ware', 'v' + 'Center')
C1 = '/api/clusters/c1'
I1 = f'/api/clusters/{CID}'
# the components and helpers of the member views, by the file they are in
PARTS = {
    'node_modals.js': ('useIncusHardware', 'incusHwModel', 'incusHwParts', 'incusHwError', 'IncusMemberHardware'),
    'cr_node.js': ('CrNodeIncusHardware',),
}
# the lines 4b added to components that were there, by a marker each holds
LINES = {
    'cr_harden.js': ("const incusCheck = incus && incusCan(selectedCluster, 'compliance');", 'data-cr-hd-state="incus-check"',
                     "crTOr(t, `incusCis_${id}`", "t('incusHardenTitle')", "t('incusHardenDesc')", "t('incusCisSet')",
                     "t('incusHardenFoot')", "t('incusHardenReadOnly')", 'CR_HD_INCUS_SSH = ', "t('incusHardenNotRead')"),
    'cr_compliance.js': ("const incus = clusterKind(selectedCluster) === 'incus';", "t('incusCmpNote')", "t('incusCmpNoComp')",
                         "crTOr(t, `incusCis_${id}`", "t('incusCisSet')"),
    'cr_drift.js': ("const incus = clusterKind(cluster) === 'incus';", "crTOr(t, `incusDriftKind_${k}`",
                    "t(incus ? 'incusDriftNoPolicy'", "t('incusDriftObjectNote')", 'CR_DRIFT_INCUS_KINDS = '),
    'cr_reports.js': ("const incus = clusterKind(cluster) === 'incus';", "{t('incusNoRootFs')}"),
    'cr_modules.js': ("t('incusCveNoDebsecan')", "'incusCveNodeNoDebsecan'", "t('incusCveNoneTitle')", "'incusCvePartial'",
                      "'incusCveNotRead'", "'incusNetIntro'", "t('incusNetNetworks')",
                      "t(incus ? 'incusNetOvn'", "label={t('incusNetOvn')}", "label: t('incusNetManaged')",
                      "label: t('incusVersion'), width: 112"),
    'cr_topology.js': ("t('incusTopoNoAffinity')", 'const incus = !multi && (incusCluster === true'),
    'cr_alerts.js': ("t('incusAlWarning')", "t('incusAlBasis')"),
    'node_modals.js': ("incusCan({ cluster_type: clusterType }, 'hardware')", "incusCan({ cluster_type: crKind }, 'hardware')",
                       'const incusHwAt = '),
}
# the ids of the recommended control set and the drift kinds, whose names the views take from keys built of them
CIS_IDS = ('ssh_root_login', 'ssh_password_auth', 'core_dumps', 'fs_modules', 'sysctl_hardening', 'apparmor', 'auditd_service',
           'unattended_upgrades', 'time_sync', 'incus_dir_perms', 'incus_admin_group', 'incus_api_listen', 'firewall_active')
DRIFT_KINDS = ('incus_instance', 'incus_profile', 'incus_project', 'incus_network', 'incus_storage_pool')


def _src(name):
    return _read('web', 'src', name)


def _function(src, name):
    for head in (f'        function {name}(', f'        async function {name}('):
        if head in src:
            start = src.index(head)
            return src[start:src.index('\n        }\n', start) + 10]
    raise AssertionError(f'no function {name}')


def _parts():
    out = {f'{name}:{fn}': _function(_src(name), fn) for name, fns in PARTS.items() for fn in fns}
    for name, markers in LINES.items():
        src = _src(name)
        for marker in markers:
            assert src.count(marker) >= 1, (name, marker)
            at = src.index(marker)
            out[f'{name}:{marker}'] = src[src.rindex('\n', 0, at) + 1:src.index('\n', at)]
    return out


def _keys():
    keys = set()
    for block in _parts().values():
        keys |= set(re.findall(r"'(incus[A-Z][A-Za-z0-9_]*)'", block))
    keys |= {f'incusCis_{i}' for i in CIS_IDS} | {f'incusDriftKind_{k}' for k in DRIFT_KINDS}
    return keys


# -- source --------------------------------------------------------------------------------------

def test_the_flags_the_member_views_ask_are_the_check_and_the_hardware():
    """The member check and the hardware tab ask their flags in these views; the tabs of the others are gated
    where dashboard.js mounts them (incusViewShown)."""
    asked = set()
    for name in ('cr_harden.js', 'cr_compliance.js', 'cr_drift.js', 'cr_reports.js', 'cr_modules.js', 'node_modals.js', 'cr_node.js'):
        asked |= set(re.findall(r"incusCan\([^;]*?'(" + '|'.join(PARITY_FLAGS) + r")'\)", _src(name)))
    assert asked == {'compliance', 'hardware'}, sorted(asked)


def test_every_key_is_in_english_and_german_once():
    keys = _keys()
    assert len(keys) > 60, sorted(keys)
    blocks = _blocks()
    for lang in ('en', 'de'):
        lines = blocks[lang].split('\n')
        missing = []
        for key in sorted(keys):
            found = [i for i, ln in enumerate(lines) if ln.startswith(f'                {key}: ')]
            if len(found) != 1:
                missing.append(key)
                continue
            assert found[0] < len(lines) - 100, (lang, key)
        assert not missing, (lang, missing)
    texts = {lang: dict(re.findall(r"^ {16}(\w+): '((?:[^'\\]|\\.)*)',", blocks[lang], re.M)) for lang in ('en', 'de')}
    for key in keys:
        en, de = texts['en'].get(key), texts['de'].get(key)
        assert en and de, key
        assert sorted(re.findall(r'\{\w+\}', en)) == sorted(re.findall(r'\{\w+\}', de)), key


def test_every_class_is_in_the_static_tailwind_build():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = set()
    for block in _parts().values():
        names |= _classes(block)
    missing = sorted(n for n in names if n not in have)
    assert not missing, f'not in static/css/tailwind.min.css: {missing}'


def test_every_icon_is_one_of_icons_js():
    icons = set(re.findall(r'^ {12}([A-Z][A-Za-z0-9]*): ', _src('icons.js'), re.M))
    used = set()
    for block in _parts().values():
        used |= set(re.findall(r'Icons\.([A-Z][A-Za-z0-9]*)', block))
    drift = _src('cr_drift.js')
    table = drift[drift.index('const CR_DRIFT_ICON = {'):drift.index('const CR_DRIFT_INCUS_KINDS')]
    used |= set(re.findall(r"incus_[a-z_]+: '([A-Z][A-Za-z0-9]*)'", table))
    assert used and used <= icons, sorted(used - icons)


def test_the_new_code_keeps_the_house_rules():
    for where, block in _parts().items():
        assert DASHES[0] not in block and DASHES[1] not in block, where
        assert not any(w in block for w in VENDOR_WORDS), where
    for name in LINES:
        for line in _src(name).split('\n'):
            if 'phase 4b' in line or 'incusCan' in line or 'Incus' in line or 'incus' in line:
                assert DASHES[0] not in line and DASHES[1] not in line, (name, line)


def test_the_bundle_was_rebuilt():
    html = _read('web', 'index.html')
    for needle in ('function IncusMemberHardware(', 'function CrNodeIncusHardware(', 'function incusHwParts(', 'CR_DRIFT_INCUS_KINDS',
                   'CR_HD_INCUS_SSH', 'incusHardenReadOnly', 'incusTopoNoAffinity', 'incusAlWarning', 'incusCveNoDebsecan',
                   'incusCmpNoComp', 'incusDriftNoPolicy', 'incusNetNetworks'):
        assert needle in html, needle


# -- runtime helpers -----------------------------------------------------------------------------

def _cr_cluster(page, name):
    page.locator('.corp-tree-item', has_text=name).first.click()
    page.wait_for_timeout(300)


def _cr_harden(app, name='Lab'):
    page = app.page
    _cr_cluster(page, name)
    page.locator('[data-cr-tab="automation"]').click()
    page.wait_for_timeout(300)
    # LW Dec 2026 - "Harden PVE Node" on Proxmox VE, the check of the members on Incus (incusHardenTab)
    page.locator('[data-automation-sub="hardening"]').first.click()
    hd = page.locator('[data-cr-harden]')
    hd.wait_for(timeout=8000)
    return page, hd


def _cr_reports(app, name, tab):
    page = app.page
    _cr_cluster(page, name)
    page.locator('[data-cr-tab="reports"]').click()
    if tab:
        page.locator('.corp-tab-strip button', has_text=tab).first.click()
    return page


def _cols(page, table):
    return page.evaluate('(t) => Array.from(document.querySelectorAll(`[data-cr-table="${t}"] thead th[data-cr-col]`))'
                         '.map(th => th.dataset.crCol)', table)


def _calls(app, method, part):
    return [p for m, p in app.server.calls if m == method and part in p]


def _no_errors(app):
    # the scripts list of the Automation tab logs its refusal (dashboard.js), not a view of this test
    errors = [e for e in app.errors if '[Scripts] Failed to load' not in e]
    assert not errors, errors


def _say(key):
    return say3a(key)


def _named(key, fallback):
    """What a view shows for a name it takes from a key with a fallback (crTOr): the text once merged, else the fallback."""
    text = say3a(key)
    return fallback if text == key else text


PVE_HARDENING = {'node': 'pve1', 'verbose': True, 'profile': 'cis-l1', 'requested_profile': 'cis-l1',
                 'controls': {'ssh_perms': {'status': True, 'evidence': 'ok', 'command': 'stat /etc/ssh/sshd_config'},
                              'core_dumps': {'status': False, 'evidence': '', 'command': 'ulimit -c'}},
                 'summary': {'total': 2, 'passed': 1, 'failed': 1, 'not_checked': 0, 'checked': 2}}


# -- hardening ------------------------------------------------------------------------------------

def test_runtime_the_check_of_an_incus_member_is_read_only_with_its_own_control_set(open_app):
    app = open_app(layout='corporate-redesigned')
    page, hd = _cr_harden(app)
    hd.locator('[data-cr-hd-state="incus-check"]').wait_for(timeout=5000)
    assert _say('incusHardenReadOnly') in hd.locator('[data-cr-hd-state="incus-check"]').inner_text()
    # the set of the member stands in for the profiles of Proxmox VE; none of their controls is offered
    assert hd.locator('[data-cr-hd-set="incus-debian-cis"]').count() == 1
    assert hd.locator('[data-cr-hd-profile], [data-hp-manage], [data-hp-save-selection]').count() == 0
    hd.locator('[data-cr-hd-node]').select_option('incus-1')
    btn = hd.locator('[data-cr-hd-check-btn]')
    assert not btn.is_disabled()
    btn.click()
    hd.locator('[data-cr-hd-report]').wait_for(timeout=8000)
    asked = seen(app, 'GET', '/nodes/incus-1/hardening')
    assert len(asked) == 1 and asked[0][1].get('verbose') == 'true' and 'profile' not in asked[0][1], asked
    # the controls the answer names, by the names of their keys; a control that was not read is not checked
    states = dict(hd.locator('[data-cr-hd-check]').evaluate_all(
        'xs => xs.map(x => [x.getAttribute("data-cr-hd-check"), x.getAttribute("data-cr-hd-state")])'))
    assert states == {'ssh_root_login': 'passed', 'ssh_password_auth': 'failed', 'core_dumps': 'passed', 'apparmor': 'passed',
                      'firewall_active': 'unchecked', 'incus_api_listen': 'passed'}, states
    assert _named('incusCis_firewall_active', 'firewall_active') in hd.inner_text()
    assert _cols(page, 'hd-controls') == ['ref', 'title', 'check'], _cols(page, 'hd-controls')
    assert hd.locator('[data-cr-hd-modes], [data-cr-hd-pick], [data-cr-hd-go]').count() == 0
    # its detail: what was read and how, why it was not read; nothing declared to apply
    page.locator('tr:has([data-cr-hd-check="firewall_active"])').first.click()
    det = page.locator('[data-cr-hd-detail="firewall_active"]')
    det.wait_for(timeout=5000)
    assert det.get_attribute('data-cr-hd-detail-kind') == 'incus'
    assert HARDENING['firewall_active'][3] in det.locator('[data-cr-hd-why]').inner_text()
    assert det.locator('[data-cr-hd-command]').inner_text() == 'nft list ruleset'
    assert det.locator('[data-cr-hd-declared-list], [data-cr-hd-detail-out]').count() == 0
    # nothing is ever written to the member
    assert not [w for w in app.server.writes if 'hardening' in w[1]]
    assert not _calls(app, 'POST', '/hardening')
    _no_errors(app)


def test_runtime_a_member_the_check_does_not_reach_says_why_and_draws_no_rows(open_app):
    # a 409 is SSH only by its code (a 502 is taken for SSH by its status already)
    refused = (409, {'error': 'No SSH key is stored for the members of Lab', 'code': 'INCUS_NO_SSH_KEY'})
    app = open_app(layout='corporate-redesigned', answers={('GET', r'/nodes/incus-2/hardening$'): refused})
    page, hd = _cr_harden(app)
    hd.locator('[data-cr-hd-node]').select_option('incus-2')
    hd.locator('[data-cr-hd-check-btn]').click()
    err = hd.locator('[data-cr-hd-error="ssh"]')
    err.wait_for(timeout=8000)
    assert refused[1]['error'] in err.inner_text()
    assert hd.locator('[data-cr-hd-report]').count() == 0 and hd.locator('[data-cr-hd-check]').count() == 0
    _no_errors(app)


def test_runtime_a_profile_picked_for_a_proxmox_node_does_not_go_to_a_member(open_app):
    """The profile of the tab stays picked across a cluster switch; a member has its own set and gets none of it
    (a custom profile of PVE controls is refused on Incus)."""
    app = open_app(layout='corporate-redesigned')
    page, hd = _cr_harden(app, 'Testi')
    hd.locator('[data-cr-hd-profile]').select_option('bsi')
    _cr_cluster(page, 'Lab')
    hd = page.locator('[data-cr-harden]')
    hd.locator('[data-cr-hd-set="incus-debian-cis"]').wait_for(timeout=8000)
    hd.locator('[data-cr-hd-node]').select_option('incus-1')
    hd.locator('[data-cr-hd-check-btn]').click()
    hd.locator('[data-cr-hd-report]').wait_for(timeout=8000)
    asked = seen(app, 'GET', '/nodes/incus-1/hardening')
    assert asked and all('profile' not in q for _p, q in asked), asked
    _no_errors(app)


def test_runtime_without_the_flag_the_member_check_is_not_offered(open_app):
    """LW Dec 2026 - without the flag of the check its sub tab is not there at all (incus_admin.js INCUS_VIEWS,
    hardenCheck), and nothing of it is asked."""
    app = open_app(layout='corporate-redesigned', flags=False)
    page = app.page
    _cr_cluster(page, 'Lab')
    page.locator('[data-cr-tab="automation"]').click()
    page.locator('[data-automation-sub]').first.wait_for(timeout=8000)
    subs = page.locator('[data-automation-sub]').evaluate_all('bs => bs.map(b => b.getAttribute("data-automation-sub"))')
    assert 'hardening' not in subs and 'alerts' in subs, subs
    assert page.locator('[data-cr-harden]').count() == 0
    page.wait_for_timeout(300)
    assert not seen(app, 'GET', '/hardening')
    _no_errors(app)


def test_runtime_a_proxmox_node_keeps_its_profiles_and_its_apply(open_app):
    """Counterproof: the Proxmox VE node of the same page has the profiles, the modes and the picks."""
    app = open_app(layout='corporate-redesigned', extra={('GET', f'{C1}/nodes/pve1/hardening'): (200, PVE_HARDENING)})
    page, hd = _cr_harden(app, 'Testi')
    assert hd.locator('[data-cr-hd-profile]').count() == 1 and hd.locator('[data-cr-hd-set]').count() == 0
    assert hd.locator('[data-cr-hd-state="incus-check"], [data-cr-hd-state="incus"]').count() == 0
    hd.locator('[data-cr-hd-node]').select_option('pve1')
    hd.locator('[data-cr-hd-check-btn]').click()
    hd.locator('[data-cr-hd-report]').wait_for(timeout=8000)
    assert hd.locator('[data-cr-hd-modes]').count() == 1
    assert 'pick' in _cols(page, 'hd-controls') and 'flags' in _cols(page, 'hd-controls')
    page.locator('tr:has([data-cr-hd-check="ssh_perms"])').first.click()
    det = page.locator('[data-cr-hd-detail="ssh_perms"]')
    det.wait_for(timeout=5000)
    assert det.get_attribute('data-cr-hd-detail-kind') is None and det.locator('[data-cr-hd-declared-list]').count() == 1
    assert not seen(app, 'GET', '/hardening')
    _no_errors(app)


# -- compliance -----------------------------------------------------------------------------------

def _cr_compliance(app, name):
    page = app.page
    _cr_cluster(page, name)
    page.locator('[data-cr-tab="compliance"]').click()
    cmp = page.locator('[data-cr-compliance]')
    cmp.wait_for(timeout=15000)
    return page, cmp


def test_runtime_compliance_of_an_incus_cluster_counts_its_own_set_and_has_no_compensation(open_app):
    app = open_app(layout='corporate-redesigned')
    page, cmp = _cr_compliance(app, 'Lab')
    cmp.locator('[data-cr-cmp-incus="check"]').wait_for(timeout=8000)
    assert cmp.locator('[data-cr-cmp-set="incus-debian-cis"]').count() == 1 and cmp.locator('[data-cr-cmp-profile]').count() == 0
    assert _wait(page, lambda: page.locator('[data-cr-table="cmp-nodes"] tr.cr-row').count() == 3, 15)
    # the two members that answered, the offline one apart and unavailable; none sent a profile of PVE
    for p, q in seen(app, 'GET', '/hardening'):
        assert q.get('profile') in (None, 'cis-l1'), (p, q)
    states = dict(page.evaluate('''() => Array.from(document.querySelectorAll('[data-cr-table="cmp-controls"] tbody tr.cr-row'))
        .map(tr => [tr.querySelectorAll('td')[2].innerText.trim(), tr.querySelector('[data-cr-cmp-state]').dataset.crCmpState])'''))
    assert states['firewall_active'] == 'unchecked' and states['ssh_password_auth'] == 'failed', states
    assert _named('incusCis_ssh_password_auth', 'ssh_password_auth') in cmp.inner_text()
    # the compensating controls are Proxmox VE's: no mark offered and no "could not be read"
    assert cmp.locator('[data-cr-cmp-comp-mark], [data-cr-cmp-comp-unread], [data-cr-cmp-comps]').count() == 0
    assert _say('incusCmpNoComp') in cmp.locator('[data-cr-cmp-incus="check"]').inner_text()
    _no_errors(app)


def test_runtime_compliance_of_a_proxmox_cluster_keeps_its_profiles(open_app):
    """Counterproof: the Proxmox VE cluster of the same page picks a profile and reads its marks."""
    nodes = [{'node': 'pve1', 'type': 'node', 'status': 'online'}]
    app = open_app(layout='corporate-redesigned', extra={
        ('GET', f'{C1}/nodes'): (200, nodes),
        ('GET', f'{C1}/nodes/pve1/hardening'): (200, dict(PVE_HARDENING, verbose=False,
                                                          controls={'ssh_perms': True, 'core_dumps': False})),
        ('GET', f'{C1}/compliance/compensations'): (200, {'cluster_id': 'c1', 'today': '2026-12-26', 'can_manage': True,
                                                          'compensations': {}})})
    page, cmp = _cr_compliance(app, 'Testi')
    assert _wait(page, lambda: page.locator('[data-cr-table="cmp-nodes"] tr.cr-row').count() == 1, 15)
    assert cmp.locator('[data-cr-cmp-profile]').count() == 1 and cmp.locator('[data-cr-cmp-set]').count() == 0
    assert cmp.locator('[data-cr-cmp-incus]').count() == 0
    assert _wait(page, lambda: cmp.locator('[data-cr-cmp-comp-mark]').count() >= 1)
    _no_errors(app)


def _modern_compliance(app, name='Lab'):
    from test_incus_cluster_views_ui import _modern_cluster
    page = app.page
    if name == 'Lab':
        _modern_cluster(app, name)
    else:
        page.get_by_text(name, exact=True).first.click()
        page.wait_for_timeout(300)
    page.locator('button', has_text=say3a('compliance')).first.click()
    return page


def _cloud_compliance(app):
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text=say3a('compliance')).first.click()
    return page


CUSTOM = {('GET', '/api/hardening/profiles'): (200, {'custom': [{'id': 3, 'name': 'Mine', 'description': '',
                                                                 'controls': ['ssh_perms']}]})}
PVE_CMP = {('GET', f'{C1}/nodes'): (200, [{'node': 'pve1', 'type': 'node', 'status': 'online'}]),
           ('GET', f'{C1}/nodes/pve1/hardening'): (200, dict(PVE_HARDENING, verbose=False,
                                                             controls={'ssh_perms': True, 'core_dumps': False})),
           ('GET', f'{C1}/compliance/compensations'): (200, {'cluster_id': 'c1', 'today': '2026-12-26', 'can_manage': True,
                                                             'compensations': {}})}


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_modern_and_cloud_compliance_of_an_incus_cluster_has_its_set_and_reads_no_marks(open_app, layout):
    """The page outside Corporate Redesigned: the member set named instead of the profiles of Proxmox VE, no
    profile sent, no compensating controls asked (their route is not on Incus) and none said to be unread."""
    from test_ha_ui import VM
    from test_incus_cluster_views_ui import INCUS
    if layout == 'modern':
        app = open_app(layout='modern')
        page = _modern_compliance(app)
    else:
        app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
        page = _cloud_compliance(app)
    page.locator('[data-cmp-incus="check"]').wait_for(timeout=10000)
    assert page.locator('[data-cmp-set="incus-debian-cis"]').count() == 1
    assert page.locator('select:has(option[value="cis-l1"])').count() == 0
    assert _wait(page, lambda: len(seen(app, 'GET', '/hardening')) >= 2, 15)
    page.wait_for_timeout(500)
    assert all('profile' not in q for _p, q in seen(app, 'GET', '/hardening')), seen(app, 'GET', '/hardening')
    assert not [c for c in app.server.calls if c[1].startswith(f'{I1}/compliance/')], app.server.calls
    assert page.locator('[data-cmp-comp-unread], [data-cmp-comp-retry]').count() == 0
    assert _say('incusCmpNoComp') in page.locator('[data-cmp-incus="check"]').inner_text()
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_custom_profile_picked_for_proxmox_does_not_go_to_the_members_of_incus(open_app, layout):
    """The profile stays picked across a cluster switch, and the Incus page hides the pick: the members get no
    profile at all (a custom one of Proxmox VE controls is refused on Incus, every member would read unavailable)."""
    app = open_app(layout=layout, extra={**CUSTOM, **PVE_CMP})
    page = app.page
    if layout == 'modern':
        _modern_compliance(app, 'Testi')
        pick = page.locator('select:has(option[value="cis-l1"])').first
    else:
        _cr_compliance(app, 'Testi')
        pick = page.locator('[data-cr-cmp-profile]').first
    pick.wait_for(timeout=10000)
    assert _wait(page, lambda: pick.locator('option[value="custom:3"]').count() == 1, 10)
    pick.select_option('custom:3')
    page.wait_for_timeout(500)
    assert pick.input_value() == 'custom:3'
    if layout == 'modern':
        page.locator('text="Lab" >> visible=true').first.click()
        page.locator('[data-cmp-incus="check"]').wait_for(timeout=10000)
    else:
        _cr_cluster(page, 'Lab')
        page.locator('[data-cr-cmp-incus="check"]').wait_for(timeout=10000)
    assert _wait(page, lambda: len(seen(app, 'GET', '/hardening')) >= 2, 15)
    page.wait_for_timeout(500)
    asked = seen(app, 'GET', '/hardening')
    assert asked and all('profile' not in q for _p, q in asked), asked
    _no_errors(app)


def test_runtime_modern_compliance_of_a_proxmox_cluster_keeps_its_profiles_and_marks(open_app):
    """Counterproof: the Proxmox VE cluster of the Modern page picks a profile, sends it and reads its marks."""
    app = open_app(layout='modern', extra={**CUSTOM, **PVE_CMP})
    page = _modern_compliance(app, 'Testi')
    pick = page.locator('select:has(option[value="cis-l1"])').first
    pick.wait_for(timeout=10000)
    assert page.locator('[data-cmp-incus], [data-cmp-set]').count() == 0
    assert _wait(page, lambda: ('GET', f'{C1}/compliance/compensations') in app.server.calls, 10)
    assert _wait(page, lambda: ('GET', f'{C1}/nodes/pve1/hardening') in app.server.calls, 10)
    _no_errors(app)


# -- drift ----------------------------------------------------------------------------------------

def _cr_drift(app, name):
    page = app.page
    _cr_cluster(page, name)
    page.locator('[data-cr-tab="compliance"]').click()
    page.locator('[data-compliance-sub="drift"]').click()
    drift = page.locator('[data-cr-drift]')
    drift.wait_for(timeout=15000)
    return page, drift


def test_runtime_drift_of_an_incus_cluster_has_its_kinds_and_leads_to_the_guest_of_its_project(open_app):
    app = open_app(layout='corporate-redesigned')
    page, drift = _cr_drift(app, 'Lab')
    page.locator('[data-cr-drift-loaded]').wait_for(timeout=10000)
    kinds = drift.locator('[data-cr-drift-kind]').evaluate_all('xs => xs.map(x => x.getAttribute("data-cr-drift-kind"))')
    assert kinds == ['incus_instance', 'incus_profile', 'incus_project', 'incus_network', 'incus_storage_pool'], kinds
    assert drift.locator('[data-cr-drift-kind="incus_network"]').get_attribute('data-cr-drift-read') == 'partial'
    assert _named('incusDriftKind_incus_storage_pool', 'incus_storage_pool') in drift.locator('[data-cr-drift-kind="incus_storage_pool"]').inner_text()
    opts = drift.locator('[data-cr-drift-filter="kind"] option').evaluate_all('os => os.map(o => o.value).filter(Boolean)')
    assert opts == kinds, opts
    # no policy check on Incus yet, said as such
    assert drift.locator('[data-cr-drift-nochecks="incus"]').count() == 1
    # the finding of tenant-a/web1 leads to web1 of tenant-a (101), not the web1 of default (100)
    res = page.locator('[data-cr-drift-row="41"]').locator('xpath=ancestor::tr').locator('[data-cr-drift-go="guest"]')
    assert res.inner_text().strip() == 'web1 (tenant-a)'
    res.click()
    head = page.locator('[data-cr-objhead]').first
    head.wait_for(timeout=10000)
    assert '101' in head.inner_text(), head.inner_text()
    _no_errors(app)


def test_runtime_a_redacted_value_of_an_incus_finding_stays_hidden(open_app):
    app = open_app(layout='corporate-redesigned')
    page, drift = _cr_drift(app, 'Lab')
    page.locator('[data-cr-drift-loaded]').wait_for(timeout=10000)
    page.locator('[data-cr-drift-row="41"]').click()
    panel = page.locator('[data-cr-sidepanel="drift"]').first
    panel.wait_for(timeout=5000)
    text = page.locator('body').inner_text()
    assert 'redacted:0123' not in text and 'fedcba98' not in text
    assert 'limits.cpu' in text
    _no_errors(app)


def test_runtime_drift_of_a_proxmox_cluster_keeps_its_kinds(open_app):
    """Counterproof: the Proxmox VE cluster of the same page has its eight kinds and its policy checks."""
    from test_corp_redesigned_guard_ui import DRIFT_READS
    app = open_app(layout='corporate-redesigned', extra=dict(DRIFT_READS))
    page, drift = _cr_drift(app, 'Testi')
    page.locator('[data-cr-drift-loaded]').wait_for(timeout=10000)
    kinds = drift.locator('[data-cr-drift-kind]').evaluate_all('xs => xs.map(x => x.getAttribute("data-cr-drift-kind"))')
    assert kinds == ['vm_config', 'storage', 'network', 'cluster_options', 'firewall', 'ha_rules', 'backup_jobs', 'access'], kinds
    assert drift.locator('[data-cr-drift-check]').count() == 4 and drift.locator('[data-cr-drift-nochecks]').count() == 0
    _no_errors(app)


def _modern_drift(app):
    page = _modern_compliance(app)
    page.locator('[data-compliance-sub="drift"]').click()
    page.locator('[data-drift-filter="kind"]').wait_for(timeout=15000)
    return page


def test_runtime_modern_drift_of_an_incus_cluster_has_its_kinds_and_says_when_all_matched(open_app):
    """Outside Corporate Redesigned: the kind filter has the five Incus kinds by their names, and a scan that
    compared every one of them with nothing open says the cluster matches its baseline."""
    from _incus_ui4b import DRIFT_STATUS
    status = dict(DRIFT_STATUS, open_total=0, by_kind={}, kinds={k: 'checked' for k in DRIFT_KINDS})
    app = open_app(layout='modern', answers={('GET', r'^/drift/status$'): (200, status),
                                             ('GET', r'^/drift/events$'): (200, {'events': []})})
    page = _modern_drift(app)
    sel = page.locator('[data-drift-filter="kind"]')
    assert _wait(page, lambda: sel.locator('option').count() == 6, 10)
    opts = sel.locator('option').evaluate_all('os => os.map(o => o.value).filter(Boolean)')
    assert opts == list(DRIFT_KINDS), opts
    names = sel.locator('option').evaluate_all('os => os.map(o => o.textContent)')
    assert _named('incusDriftKind_incus_storage_pool', 'incus_storage_pool') in names, names
    empty = page.locator('[data-drift-empty]')
    empty.wait_for(timeout=10000)
    assert empty.inner_text().strip() == _say('driftNoOpen'), empty.inner_text()
    _no_errors(app)


def test_runtime_modern_drift_of_a_proxmox_cluster_keeps_its_eight_kinds(open_app):
    """Counterproof: the Proxmox VE cluster of the Modern page."""
    from test_corp_redesigned_guard_ui import DRIFT_READS
    app = open_app(layout='modern', extra=dict(DRIFT_READS))
    page = _modern_compliance(app, 'Testi')
    page.locator('[data-compliance-sub="drift"]').click()
    sel = page.locator('[data-drift-filter="kind"]')
    sel.wait_for(timeout=15000)
    opts = sel.locator('option').evaluate_all('os => os.map(o => o.value).filter(Boolean)')
    assert opts == ['vm_config', 'storage', 'network', 'cluster_options', 'firewall', 'ha_rules', 'backup_jobs', 'access'], opts
    _no_errors(app)


# -- the report summary ---------------------------------------------------------------------------

def test_runtime_the_summary_of_an_incus_cluster_says_its_members_report_no_root_fs(open_app):
    app = open_app(layout='corporate-redesigned')
    page = _cr_reports(app, 'Lab', None)
    rp = page.locator('[data-cr-rp]').first
    _wait(page, lambda: rp.get_attribute('data-cr-rp') == 'ok', 10)
    assert rp.get_attribute('data-cr-rp') == 'ok'
    note = page.locator('[data-cr-rp-note="incus-rootfs"]')
    note.wait_for(timeout=5000)
    assert 'Incus reports no root file system of a member' in note.inner_text()
    assert page.locator('[data-cr-table="rp-rootfs"]').count() == 0
    assert len(seen(app, 'GET', '/reports/summary')) >= 1
    _no_errors(app)


def test_runtime_the_summary_of_a_proxmox_cluster_keeps_its_root_fs_table(open_app):
    """Counterproof: the Proxmox VE cluster of the same page lists the root file system of its nodes."""
    app = open_app(layout='corporate-redesigned', extra={('GET', f'{C1}/reports/summary'): (200, summary('c1'))})
    page = _cr_reports(app, 'Testi', None)
    page.locator('[data-cr-table="rp-rootfs"]').wait_for(timeout=10000)
    assert page.locator('[data-cr-rp-note="incus-rootfs"], [data-cr-rp-note="incus-na"]').count() == 0
    _no_errors(app)


# -- the CVE scan ---------------------------------------------------------------------------------

def _rows(page, table, cols):
    return page.evaluate('''([table, cols]) => Array.from(document.querySelectorAll(`[data-cr-table="${table}"] tbody tr.cr-row`))
        .map(tr => { const tds = Array.from(tr.children); const heads = Array.from(tr.closest('table').querySelectorAll('thead th'));
                     return Object.fromEntries(cols.map(c => { const i = heads.findIndex(h => h.dataset.crCol === c);
                         return [c, i < 0 ? null : tds[i].innerText.replace(/\\s+/g, ' ').trim()]; })); })''', [table, cols])


def test_runtime_the_cve_scan_of_incus_members_names_the_incus_version_and_installs_nothing(open_app):
    app = open_app(layout='corporate-redesigned')
    page = _cr_reports(app, 'Lab', 'CVE Scanner')
    root = page.locator('[data-cr-cve]').first
    root.wait_for(timeout=8000)
    page.locator('[data-cr-cve-scan]').click()
    _wait(page, lambda: root.get_attribute('data-cr-cve') == 'ok', 10)
    assert 'incus' in _cols(page, 'cve-nodes') and 'pve' not in _cols(page, 'cve-nodes')
    rows = {r['node']: r for r in _rows(page, 'cve-nodes', ['node', 'state', 'cves', 'incus'])}
    assert rows['incus-1']['cves'] == '1' and rows['incus-1']['incus'] == '7.0.2'
    # a member without debsecan: not checked, never 0 CVEs; one without SSH failed
    assert rows['incus-2']['cves'] == 'not reported' and rows['incus-3']['state'] == 'Scan failed', rows
    assert _say('incusCvePartial').split('}')[-1].strip() in page.locator('[data-cr-rp-note="cve-partial"]').inner_text()
    page.locator('tr:has([data-cr-cve-row="incus-2"]) [data-cr-cve-state]').click()
    det = page.locator('[data-cr-cve-detail="incus-2"]')
    det.wait_for(timeout=5000)
    assert _say('incusCveNodeNoDebsecan') in det.locator('[data-cr-cve-nodebsecan="incus-2"]').inner_text()
    assert det.locator('[data-cr-nc-k="incus"]').count() == 1 and det.locator('[data-cr-nc-k="pve"]').count() == 0
    assert page.locator('[data-cr-cve-install]').count() == 0
    assert len([w for w in app.server.writes if w[1] == '/reports/cve-scan']) == 1
    _no_errors(app)


def test_runtime_a_member_whose_debsecan_did_not_reach_the_tracker_is_not_checked(open_app):
    """debsecan installed but without an answer (a member without internet): no CVE figure, and the member's own
    reason, not "not installed"."""
    app = open_app(layout='corporate-redesigned', answers={('POST', r'/reports/cve-scan$'): (200, cve(tracker_down=True))})
    page = _cr_reports(app, 'Lab', 'CVE Scanner')
    page.locator('[data-cr-cve-scan]').click()
    page.locator('[data-cr-table="cve-nodes"]').wait_for(timeout=10000)
    rows = {r['node']: r for r in _rows(page, 'cve-nodes', ['node', 'cves'])}
    assert rows['incus-2']['cves'] == 'not reported', rows
    page.locator('tr:has([data-cr-cve-row="incus-2"]) [data-cr-cve-state]').click()
    det = page.locator('[data-cr-cve-detail="incus-2"]')
    det.wait_for(timeout=5000)
    assert det.locator('[data-cr-cve-nodebsecan="incus-2"]').inner_text().strip() == CVE_ERROR
    assert _say('incusCveNodeNoDebsecan') not in det.inner_text()
    assert _say('incusCveNotRead') in det.locator('[data-cr-nc-k="suite"]').inner_text()
    _no_errors(app)


def test_runtime_members_without_debsecan_are_not_checked_and_no_install_is_offered(open_app):
    app = open_app(layout='corporate-redesigned', answers={('POST', r'/reports/cve-scan$'): (200, cve(debsecan=(False, False)))})
    page = _cr_reports(app, 'Lab', 'CVE Scanner')
    page.locator('[data-cr-cve-scan]').click()
    sec = page.locator('[data-cr-cve-incus-debsecan]')
    sec.wait_for(timeout=10000)
    assert _say('incusCveNoDebsecan') in sec.inner_text() and _say('incusCveNoneTitle') in sec.inner_text()
    # the tile has no CVE figure: not checked
    tile = page.locator('[data-cr-cve] [data-cr-rp-stat="cves"]').inner_text()
    assert 'not reported' in tile and _say('incusCveNotRead') in tile, tile
    assert page.locator('[data-cr-cve-install]').count() == 0
    assert not _calls(app, 'POST', 'install-debsecan')
    _no_errors(app)


def test_runtime_the_cve_scan_of_a_proxmox_cluster_keeps_its_install(open_app):
    """Counterproof: a Proxmox VE node without debsecan offers its install, and the PVE column stays."""
    from test_corp_redesigned_guard_ui import REP_CVE
    res = copy.deepcopy(REP_CVE)
    res['summary']['debsecan_available'] = False
    res['nodes'][0].update(debsecan_available=False, cves=[], cve_count=0, suite='', cve_mode='')
    app = open_app(layout='corporate-redesigned', extra={('POST', f'{C1}/reports/cve-scan'): (200, res)})
    page = _cr_reports(app, 'Testi', 'CVE Scanner')
    page.locator('[data-cr-cve-scan]').click()
    page.locator('[data-cr-cve-install]').wait_for(timeout=10000)
    assert 'pve' in _cols(page, 'cve-nodes') and 'incus' not in _cols(page, 'cve-nodes')
    assert page.locator('[data-cr-cve-incus-debsecan]').count() == 0
    _no_errors(app)


# -- the network map and the topology -------------------------------------------------------------

def _stats(page, scope):
    return page.evaluate('''(scope) => Array.from(document.querySelectorAll(`${scope} [data-cr-rp-stat]`)).map(s => s.dataset.crRpStat)''', scope)


def test_runtime_the_network_map_of_incus_has_networks_per_member_and_ovn(open_app):
    app = open_app(layout='corporate-redesigned')
    page = _cr_reports(app, 'Lab', 'Network Topology')
    root = page.locator('[data-cr-net]').first
    _wait(page, lambda: root.get_attribute('data-cr-net') == 'ok', 10)
    assert root.get_attribute('data-cr-net') == 'ok'
    st = _stats(page, '[data-cr-net]')
    assert 'networks' in st and 'ovn' in st and 'bonds' not in st and 'vnets' not in st, st
    cols = _cols(page, 'net-ifaces')
    assert 'managed' in cols and 'nat' in cols and 'vlan' not in cols and 'ports' not in cols, cols
    assert page.locator('[data-cr-net-chip="br:incus-1:macv0"] .cr-md-chip-kind').text_content() == 'macvlan'
    assert page.locator('[data-cr-net-chip="sdn:ovn1"] .cr-md-chip-kind').text_content() == 'OVN'
    page.locator('[data-cr-net-chip="br:incus-1:incusbr0"]').click()
    det = page.locator('[data-cr-net-detail="br:incus-1:incusbr0"]')
    det.wait_for(timeout=5000)
    assert det.locator('[data-cr-nc-k="managed"] dd').inner_text().strip() == 'Yes'
    assert det.locator('[data-cr-nc-k="nat"] dd').inner_text().strip() == 'Yes'
    assert det.locator('[data-cr-nc-k="ports"], [data-cr-nc-k="vlan"]').count() == 0
    assert 'web1' in det.inner_text()
    _no_errors(app)


def test_runtime_the_network_map_of_a_proxmox_cluster_keeps_bonds_and_vlans(open_app):
    """Counterproof: the Proxmox VE graph of the same page."""
    from test_corp_redesigned_guard_ui import REP_TOPOLOGY
    app = open_app(layout='corporate-redesigned', extra={('GET', f'{C1}/topology'): (200, REP_TOPOLOGY)})
    page = _cr_reports(app, 'Testi', 'Network Topology')
    root = page.locator('[data-cr-net]').first
    _wait(page, lambda: root.get_attribute('data-cr-net') == 'ok', 10)
    st = _stats(page, '[data-cr-net]')
    assert 'bonds' in st and 'vnets' in st and 'ovn' not in st, st
    assert 'vlan' in _cols(page, 'net-ifaces') and 'managed' not in _cols(page, 'net-ifaces')
    _no_errors(app)


def _cr_topology(app, name):
    page = app.page
    _cr_cluster(page, name)
    page.locator('[data-cr-tab="resources"]').click()
    page.locator('.corp-tab-strip button', has_text='Topology').first.click()
    page.locator('[data-cr-topo-show="qemu"]').first.wait_for(timeout=10000)
    return page


@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_the_topology_offers_affinity_rules_only_where_they_are(open_app, kind):
    """The affinity rules are the Proxmox VE balancer's: an Incus cluster has none and the chip is not
    offered there (counterproof: the Proxmox VE cluster keeps it)."""
    app = open_app(layout='corporate-redesigned')
    page = _cr_topology(app, 'Lab' if kind == 'incus' else 'Testi')
    page.wait_for_timeout(300)
    chip = page.locator('[data-cr-topo-show="affinity"]').count()
    note = page.locator('[data-cr-topo-incus-affinity]').count()
    assert (chip, note) == ((0, 1) if kind == 'incus' else (1, 0)), (chip, note)
    if kind == 'incus':
        assert not _calls(app, 'GET', f'{I1}/affinity-rules')
    _no_errors(app)


@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_modern_the_topology_offers_affinity_rules_only_where_they_are(open_app, kind):
    """The Modern diagram (Resources > Topology): no affinity chip on Incus, and no "rules unread" for rules it has
    none of; counterproof: the Proxmox VE cluster keeps the chip."""
    from test_incus_cluster_views_ui import _modern_cluster
    app = open_app(layout='modern')
    page = app.page
    if kind == 'incus':
        _modern_cluster(app)
    else:
        page.get_by_text('Testi', exact=True).first.click()
    page.locator('button', has_text='Resources').first.click()
    page.locator('button:not([data-corp-tool])', has_text=re.compile(r'^\s*Topology\s*$')).first.click()
    page.locator('button', has_text=re.compile(r'^[○●] Legend$')).first.wait_for(timeout=10000)
    page.wait_for_timeout(300)
    chip = page.locator('button', has_text=re.compile(r'^[○●] Affinity$')).count()
    note = page.locator('[data-topo-incus-affinity]').count()
    assert (chip, note) == ((0, 1) if kind == 'incus' else (1, 0)), (chip, note)
    if kind == 'incus':
        assert _say('incusTopoNoAffinity') in page.locator('[data-topo-incus-affinity]').inner_text()
        assert not _calls(app, 'GET', f'{I1}/affinity-rules') and page.locator('[data-affinity-unread]').count() == 0
    _no_errors(app)


# -- the hardware of a member ---------------------------------------------------------------------

def _modern_member(app, node='incus-1'):
    from test_incus_node_tabs_ui import _node_modal
    return _node_modal(app, node)


def _modern_tab(page, label):
    from test_incus_node_tabs_ui import _modal_tab
    return _modal_tab(page, label)


def _hw_lists(scope):
    return dict(scope.locator('[data-incus-hw-list]').evaluate_all(
        'xs => xs.map(x => [x.getAttribute("data-incus-hw-list"), Number(x.getAttribute("data-incus-hw-n"))])'))


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_the_hardware_of_a_member_is_read_on_demand_with_its_lists(open_app, layout):
    app = open_app(layout=layout)
    if layout == 'modern':
        page = _modern_member(app)
        box = _modern_tab(page, 'Hardware').locator('[data-incus-member-hardware="incus-1"]')
    else:
        page = app.page
        _cr_cluster(page, 'Lab')
        page.locator('.corp-tree-child', has_text='incus-1').first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
        assert 'incus-hardware' in tabs and 'hardware' not in tabs, tabs
        page.locator('[data-cr-tab="incus-hardware"]').click()
        box = page.locator('[data-incus-member-hardware="incus-1"]')
    box.wait_for(timeout=8000)
    assert _wait(page, lambda: box.get_attribute('data-incus-read-state') == 'ok')
    assert _hw_lists(box) == {'sockets': 1, 'gpus': 0, 'nics': 1, 'disks': 2, 'usb': 0, 'pci': 1}
    assert 'x86_64' in box.locator('[data-incus-hw-facts]').inner_text()
    assert 'EDK II' in box.locator('[data-incus-hw-facts]').inner_text()
    # a list Incus gave empty says none; one the server cut short how many it left out
    assert box.locator('[data-incus-hw-list="gpus"] [data-incus-hw-none]').count() == 1
    assert box.locator('[data-incus-hw-list="pci"] [data-incus-hw-cut="12"]').count() == 1
    assert '10000 Mbit/s' in box.locator('[data-incus-hw-list="nics"]').inner_text()
    assert box.locator('[data-incus-hw-row="sda"]').count() == 1
    # one read when the tab opens, another on Refresh; no BMC or sensor read of the node routes
    assert len(seen(app, 'GET', '/incus/members/incus-1/hardware')) == 1
    box.locator('[data-incus-hw-refresh]').click()
    assert _wait(page, lambda: len(seen(app, 'GET', '/incus/members/incus-1/hardware')) == 2)
    assert not _calls(app, 'GET', f'{I1}/nodes/incus-1/hardware') and not _calls(app, 'GET', '/hardware-monitoring')
    assert not _refused(app), _refused(app)
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_an_offline_member_says_so_and_draws_no_list(open_app, layout):
    # Incus answers 503 for a member it has offline (resolve.go ResolveTarget), which the route passes on
    offline = (503, {'error': 'Cluster member "incus-2" is offline', 'code': 'INCUS_MEMBER_OFFLINE'})
    app = open_app(layout=layout, hw={'incus-2': offline})
    if layout == 'modern':
        page = _modern_member(app, 'incus-2')
        box = _modern_tab(page, 'Hardware').locator('[data-incus-member-hardware="incus-2"]')
    else:
        page = app.page
        _cr_cluster(page, 'Lab')
        page.locator('.corp-tree-child', has_text='incus-2').first.click()
        page.locator('[data-cr-tab="incus-hardware"]').first.click()
        box = page.locator('[data-incus-member-hardware="incus-2"]')
    err = box.locator('[data-incus-read-error="INCUS_MEMBER_OFFLINE"]')
    err.wait_for(timeout=8000)
    assert offline[1]['error'] in err.inner_text()
    assert _say('incusHwOffline') in err.inner_text()
    assert box.locator('[data-incus-hw-list], [data-incus-hw-facts]').count() == 0
    _no_errors(app)


def test_runtime_an_answer_that_is_no_inventory_is_no_empty_member(open_app):
    app = open_app(layout='modern', hw={'incus-1': (200, {'success': True, 'member': 'incus-1'})})
    page = _modern_member(app)
    box = _modern_tab(page, 'Hardware').locator('[data-incus-member-hardware="incus-1"]')
    box.locator('[data-incus-read-error]').wait_for(timeout=8000)
    assert box.locator('[data-incus-hw-list], [data-incus-hw-none]').count() == 0
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_without_the_flag_a_member_has_no_hardware_tab(open_app, layout):
    app = open_app(layout=layout, flags=False)
    if layout == 'modern':
        page = _modern_member(app)
        labels = page.evaluate('() => Array.from(document.querySelectorAll("button")).map(b => (b.innerText || "").trim())')
        assert 'Hardware' not in labels, labels
    else:
        page = app.page
        _cr_cluster(page, 'Lab')
        page.locator('.corp-tree-child', has_text='incus-1').first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
        assert 'incus-hardware' not in tabs and 'hardware' not in tabs, tabs
    assert not seen(app, 'GET', '/hardware')
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_proxmox_node_keeps_its_own_hardware_tab(open_app, layout):
    """Counterproof: the Proxmox VE node of the same page has its hardware tab (sensors, BMC) and no
    Incus inventory is asked for it."""
    app = open_app(layout=layout)
    page = app.page
    if layout == 'modern':
        page.get_by_text('Testi', exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
        page.locator('button[title="Node Configuration"]').first.click()
        page.locator('[data-node-kind]').first.wait_for(timeout=8000)
        page.wait_for_timeout(300)
        labels = page.evaluate('() => Array.from(document.querySelectorAll("button")).map(b => (b.innerText || "").trim())')
        assert 'Hardware' in labels, labels
    else:
        _cr_cluster(page, 'Testi')
        page.locator('.corp-tree-child', has_text='pve1').first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
        assert 'hardware' in tabs and 'incus-hardware' not in tabs, tabs
    assert page.locator('[data-incus-member-hardware]').count() == 0
    assert not _calls(app, 'GET', '/incus/members/')
    _no_errors(app)


# -- the alert strip ------------------------------------------------------------------------------

@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_the_alert_strip_names_a_warning_incus_reported(open_app, kind):
    """A warning Incus keeps itself (metric incus_warning) is named as Incus' and says PegaProx acknowledges
    nothing in Incus; a threshold alert of a Proxmox VE node is drawn as before (counterproof)."""
    pve = [alert_row(9, 'cpu', 'CPU above 90% on pve1', target=('node', 'pve1'))]
    app = open_app(layout='corporate-redesigned', extra={('GET', f'{C1}/active-alerts'): (200, {'active_alerts': pve})})
    page = app.page
    _cr_cluster(page, 'Lab' if kind == 'incus' else 'Testi')
    rid = ACTIVE[0]['id'] if kind == 'incus' else 9
    page.locator('[data-cr-al-seg="incident"]').first.wait_for(timeout=10000)
    page.locator('[data-cr-al-details]').first.click()
    msg = page.locator(f'[data-cr-al-msg="{rid}"]')
    msg.wait_for(timeout=5000)
    marked = page.locator(f'[data-cr-al-incus="{rid}"]').count()
    line = msg.locator('xpath=ancestor::*[@data-cr-al-item][1]').inner_text()
    if kind == 'incus':
        assert marked == 1 and _say('incusAlWarning') in msg.inner_text()
        assert 'Offline cluster member: incus-3' in msg.inner_text()
        assert _say('incusAlBasis') in line, line
    else:
        assert marked == 0 and 'CPU above 90% on pve1' in msg.inner_text()
        assert _say('incusAlBasis') not in line
    _no_errors(app)
