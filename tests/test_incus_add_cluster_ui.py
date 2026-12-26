"""Adding an Incus cluster in the web UI, and what an Incus cluster does not show (#542, phase 1).

The Add Cluster dialog has an Incus (Tech Preview) tab: name, host, port 8443 and the trust token of
`incus config trust add`. No password and no SSL switch: PegaProx makes its own certificate and pins
the server's. The manual way, behind "Advanced: show PegaProx certificate", reads the server
certificate through POST /api/clusters/incus/probe, shows its fingerprint and the PEM PegaProx would
be trusted with, and sends the add only once the admin confirmed the fingerprint. A refusal comes
back as a hint in the admin's language, with the server's own text after it.

Elsewhere an Incus cluster gets a badge and none of what only Proxmox VE has: no connection check,
no QDevice read, no create entries. Since phase 4a it has a place in the Hypervisor Migration lists for an
admin, toward Proxmox VE and another Incus cluster only.

Source checks read web/src; the runtime tests drive the built bundle in headless Chromium against
the fake server of tests/test_ha_ui.py. LW Dec 2026
"""
import json
import re
import shutil
import subprocess
import time

import pytest

from test_ha_ui import CLUSTER, _blocks, _classes, _read, browser, open_app  # noqa: F401 (fixtures)

FP = 'fd200419b271f1dc2a5591b693cc5774b7f234e1ff8c6b78ad703b6888fe2b69'
CLIENT_PEM = '-----BEGIN CERTIFICATE-----\nMIIBpegaproxclient\n-----END CERTIFICATE-----\n'
TOKEN = 'eyJjbGllbnRfbmFtZSI6InBlZ2Fwcm94Iiwic2VjcmV0IjoidG9wc2VjcmV0In0='
INCUS = dict(CLUSTER, id='i1', name='Lab', display_name='Lab', host='10.0.0.61', cluster_type='incus')
ADDED = {'id': 'i2', 'message': 'Cluster added successfully', 'server_fingerprint': FP,
         'client_fingerprint': 'ab' * 32, 'cert_name': 'pegaprox', 'restricted': True, 'projects': ['tenant-a'],
         'server_version': '7.0.2', 'clustered': True, 'addresses': []}
PROBE = {'host': '10.0.0.61', 'port': 8443, 'fingerprint': FP, 'subject': 'root@incus-1',
         'not_after': '2036-12-20T10:00:00+00:00', 'client_certificate': CLIENT_PEM,
         'client_fingerprint': 'cd' * 32, 'enrol_id': 'enrol-one', 'expires_in': 1800, 'auth': 'untrusted'}
ADD = ('POST', '/api/clusters')
PROBE_ROUTE = ('POST', '/api/clusters/incus/probe')
KEYS_USED = re.compile(r"t\('((?:incus|addIncus|crDcIncus|crDcQuorumIncus|crDcCpuIncus)[A-Za-z]*)'\)")


# -- source ------------------------------------------------------------------------------------

def _src(name):
    return _read('web', 'src', name)


def _modal():
    src = _src('create_modals.js')
    start = src.index('function AddClusterModal(')
    return src[start:src.index('\n        }\n', src.index('const handleSubmit', start))]


def _incus_form():
    modal = _modal()
    return modal[modal.index('{/* ===== INCUS FORM'):modal.index('{/* ===== PBS FORM')]


def _panel():
    src = _src('create_modals.js')
    return src[src.index('function IncusManualPanel('):src.index('function AddClusterModal(')]


def _keys():
    keys = set()
    for name in ('create_modals.js', 'dashboard.js', 'cr_datacenter.js'):
        keys |= set(KEYS_USED.findall(_src(name)))
    keys |= set(re.findall(r"'(incusErr[A-Za-z]+)'", _src('create_modals.js')))
    keys |= set(re.findall(r"'(crDcQuorumIncusWhy)'", _src('cr_datacenter.js')))
    return keys


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def test_the_kind_helpers_hide_what_only_proxmox_has_from_any_other_kind():
    src = _src('constants.js')
    helpers = src[src.index('const clusterKind = '):src.index('const DRAG_FIELDS')]
    out = _node(helpers + r'''
const kinds = [undefined, null, {}, { cluster_type: 'proxmox' }, { cluster_type: 'xcpng' }, { cluster_type: 'esxi' },
               { cluster_type: 'incus' }, { cluster_type: 'somethingnew' }];
console.log(JSON.stringify(kinds.map(c => [clusterKind(c), isPveCluster(c), clusterCreatesGuests(c), clusterKindLabel(c)])));
''')
    # LW Dec 2026 - phase 2: an Incus cluster creates guests, in its own wizard (INCUS_FEATURES.create)
    assert out == [['', False, False, ''], ['', False, False, ''], ['proxmox', True, True, 'Proxmox'],
                   ['proxmox', True, True, 'Proxmox'], ['xcpng', False, True, 'XCP-ng'], ['esxi', False, True, 'ESXi'],
                   ['incus', False, True, 'Incus'], ['somethingnew', False, False, 'somethingnew']]


def test_the_proxmox_only_sites_ask_is_pve_cluster():
    dash = _src('dashboard.js')
    # the connection check: Proxmox VE, and since phase 2 an Incus cluster with its own check
    assert "{isAdmin && onCheckConnection && (isPveCluster(cluster) || incusCan(cluster, 'check')) && (" in dash
    assert ("...(!(isPveCluster(cluster) || incusCan(cluster, 'check')) ? [] : [\n"
            "                            { perm: 'cluster.config', label: t('connCheckTitle')") in dash
    assert "if (!c || !isPveCluster(c) || c.connected === false || !can('node.view')) return;" in dash
    assert dash.count("q={!isPveCluster(selectedCluster) ? null : qdeviceByCluster[selectedCluster.id]}") == 2
    # no QDevice, connection check or quorum site is written against XCP-ng alone any more
    for gone in ("cluster.cluster_type !== 'xcpng' && (", "c.cluster_type === 'xcpng' || c.connected === false",
                 "q={selectedCluster.cluster_type === 'xcpng' ? null"):
        assert gone not in dash, gone
    dc = _src('cr_datacenter.js')
    assert "if (!isPveCluster(c) || (cl && cl.standalone === true)) return null;" in dc
    assert "pveCluster = isPveCluster(selectedCluster);" in _src('cloud.js')
    assert "case 'incus': return 'Incus';" in _src('cloud.js')
    assert "{!isPveCluster(c) && <span className=\"text-yellow-500\" data-cluster-kind={clusterKind(c)}>{clusterKindLabel(c)}</span>}" in _src('settings_modal.js')


def test_xhm_has_an_incus_side_for_an_admin_only():
    # LW Dec 2026 - phase 4a: Proxmox VE and Incus both ways and Incus to Incus, an admin's (the runtime half is
    # tests/test_xhm_target_list_has_no_esxi_ui.py and tests/test_xhm_incus_ui.py)
    dash = _src('dashboard.js')
    kind = dash[dash.index('const xhmKind = (c) => {'):dash.index('const hasXhmPair = ')]
    assert "return k === 'proxmox' || k === 'xcpng' || k === 'esxi' || (k === 'incus' && isAdmin) ? k : null;" in kind
    # the pairs of before need an XCP-ng pool and a Proxmox VE cluster or an ESXi host, as they did
    assert ("const hasXhmPair = (clusters.some(c => xhmKind(c) === 'xcpng') && clusters.some(c => xhmKind(c) === 'proxmox' "
            "|| xhmKind(c) === 'esxi'))\n                || xhmIncusPair;") in dash
    assert ("const xhmIncusPair = clusters.some(c => xhmKind(c) === 'incus')\n"
            "                && clusters.filter(c => xhmKind(c) === 'proxmox' || xhmKind(c) === 'incus').length > 1;") in kind
    assert "const XHM_TARGET_KINDS = { proxmox: ['xcpng', 'incus'], xcpng: ['proxmox'], esxi: ['proxmox', 'xcpng'], incus: ['proxmox', 'incus'] };" in dash
    assert "{clusters.filter(c => c.connected && xhmKind(c) && (xhmKind(c) !== 'incus' || xhmHasTarget(c))).map(c => {" in dash
    assert "if (!tgtHv || !(XHM_TARGET_KINDS[srcHv] || []).includes(tgtHv)) return null;" in dash
    assert "getHvType" not in dash


def test_create_entries_go_for_an_incus_cluster():
    dash = _src('dashboard.js')
    assert dash.count('clusterCreatesGuests(') >= 5
    assert '...(clusterCreatesGuests(cluster) ? [' in dash
    assert '...(clusterCreatesGuests(allClusters.find(cl => cl.id === clusterId)) ? [' in dash
    assert 'if (selectedCluster && !clusterCreatesGuests(selectedCluster)) delete cloudActions.createVm;' in dash
    buttons = dash[dash.index('{/* Create VM/CT Buttons'):dash.index('quick CSV export of the current VM list')]
    gate = buttons.index('{clusterCreatesGuests(selectedCluster) && (<>')
    assert gate < buttons.index("setShowCreateVm('qemu')") < buttons.index("setShowCreateVm('lxc')") < buttons.index('</>)}')


def test_the_form_sends_a_token_or_the_confirmed_certificate_and_nothing_of_proxmox():
    modal = _modal()
    form = _incus_form()
    assert "else if (connectionType === 'incus') { if (incusBody) onSubmit(incusBody); }" in modal
    assert "{ id: 'incus', label: 'Incus (Tech Preview)', icon: Icons.Container," in modal
    assert "connectionType === 'incus' ? 'bg-purple-500 hover:bg-purple-600'" in modal
    assert "connectionType === 'incus' ? t('addIncusCluster')" in modal
    # the token is no password field the browser would offer to keep, and no spell checker reads it
    token = form[form.index('<textarea value={incusConfig.trust_token}'):]
    token = token[:token.index('/>')]
    assert 'autoComplete="off"' in token and 'spellCheck={false}' in token
    for word in ('ssl_verification', "type=\"password\"", 'pass:', '<Toggle'):
        assert word not in form, word
    body = _src('create_modals.js')
    body = body[body.index('function incusClusterBody('):body.index('// LW Dec 2026 (#542) - the manual way of adding')]
    assert "return { ...body, enrol_id: seen.enrol_id, server_fingerprint: seen.fingerprint };" in body
    assert "if (!seen || !cfg.confirmed) return null;" in body
    # the probe drops an answer for a host typed before, and on a close
    assert 'if (my !== incusProbeSeq.current) return;' in modal and modal.count('incusProbeSeq.current++') == 2


def test_every_key_is_in_english_and_german_once_and_before_the_pinned_end():
    keys = _keys()
    assert len(keys) >= 40, keys
    blocks = _blocks()
    for lang in ('en', 'de'):
        lines = blocks[lang].split('\n')
        for key in keys:
            found = [i for i, ln in enumerate(lines) if ln.startswith(f'                {key}: ')]
            assert len(found) == 1, (lang, key, found)
            assert found[0] < len(lines) - 100, (lang, key)
            assert '\u2014' not in lines[found[0]] and '\u2013' not in lines[found[0]], (lang, key)
    en = {k: re.search(r'^                %s: (.*),$' % k, blocks['en'], re.M).group(1) for k in keys}
    de = {k: re.search(r'^                %s: (.*),$' % k, blocks['de'], re.M).group(1) for k in keys}
    for key in keys:
        assert sorted(re.findall(r'\{\w+\}', en[key])) == sorted(re.findall(r'\{\w+\}', de[key])), key
    # the badge says the same in both, the sentences do not
    assert de['incusTokenHint'] != en['incusTokenHint'] and de['addIncusCluster'] != en['addIncusCluster']


def test_the_new_code_keeps_the_house_rules():
    for text in (_incus_form(), _panel()):
        assert '\u2014' not in text and '\u2013' not in text
    dash = _src('dashboard.js')
    for line in dash.split('\n'):
        if 'clusterCreatesGuests' in line or 'xhmKind' in line or 'isPveCluster' in line:
            assert '\u2014' not in line, line


def test_classes_are_in_the_css_and_the_bundle_was_rebuilt():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    dash = _src('dashboard.js')
    badges = [ln for ln in dash.split('\n') if 'data-incus-badge' in ln]
    assert len(badges) == 2
    names = _classes(_incus_form()) | _classes(_panel()) | _classes('\n'.join(badges))
    names |= {'bg-purple-500/20', 'text-purple-400', 'border-purple-500/40', 'bg-purple-500', 'hover:bg-purple-600',
              'bg-purple-500/10', 'flex-wrap'}
    missing = sorted(n for n in names if n not in have)
    assert not missing, missing
    bundle = _read('web', 'index.html')
    for needle in ('function IncusManualPanel(', '/clusters/incus/probe', 'incusClusterBody', 'data-incus-token',
                   'clusterCreatesGuests', 'xhmKind', "Incus (Tech Preview)", 'Add Incus Cluster', 'crDcIncusCluster'):
        assert needle in bundle, needle
    de = json.loads(_read('web', 'i18n', 'de.json'))
    assert de.get('addIncusCluster') == 'Incus-Cluster hinzufügen'


# -- runtime -----------------------------------------------------------------------------------

def _wait(page, cond, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        page.wait_for_timeout(100)
    return False


def _open_incus_tab(app):
    page = app.page
    page.locator('button', has_text='Add Cluster').first.click()
    page.get_by_role('button', name=re.compile(r'^Incus \(Tech Preview\)')).first.click()
    page.locator('[data-incus-host]').wait_for(timeout=5000)
    assert 'bg-purple-500/20' in page.locator('[data-add-tab="incus"]').get_attribute('class')
    return page


def _fill(page, name='Incus Lab', host='10.0.0.61'):
    page.locator('[data-incus-name]').fill(name)
    page.locator('[data-incus-host]').fill(host)


def _submit(page):
    return page.locator('form button[type="submit"]').last


def test_runtime_the_token_way_sends_the_token_and_says_what_incus_granted(open_app):
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER], extra={ADD: (201, ADDED)})
    page = _open_incus_tab(app)
    form = page.locator('form').inner_text()
    for needle in ('Trust token', 'incus config trust add pegaprox', 'Advanced: show PegaProx certificate',
                   'Tech Preview', 'PegaProx checks the server certificate against the token'):
        assert needle in form, needle
    # nothing of the Proxmox VE form: no password, no SSL switch
    assert page.locator('form input[type="password"]').count() == 0
    assert 'SSL' not in form
    assert page.locator('[data-incus-port]').input_value() == '8443'
    assert _submit(page).inner_text().strip() == 'Add Incus Cluster'
    _fill(page)
    page.locator('[data-incus-token]').fill('  ' + TOKEN + '\n')
    _submit(page).click()
    assert _wait(page, lambda: '/api/clusters' in app.server.bodies)
    body = app.server.bodies['/api/clusters'][-1]
    assert body == {'cluster_type': 'incus', 'name': 'Incus Lab', 'host': '10.0.0.61', 'api_port': 8443,
                    'trust_token': TOKEN}
    # the token goes out in that one body, never in a URL
    assert not any(TOKEN in u for u in app.server.urls)
    app.see('Incus limits the PegaProx certificate to the projects tenant-a')
    assert page.locator('[data-incus-host]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_token_is_required_on_the_token_way(open_app):
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER], extra={ADD: (201, ADDED)})
    page = _open_incus_tab(app)
    _fill(page)
    _submit(page).click()
    page.wait_for_timeout(400)
    assert '/api/clusters' not in app.server.bodies
    assert page.locator('[data-incus-token]').evaluate('t => t.validity.valueMissing') is True
    assert not app.errors, app.errors


def test_runtime_a_blank_token_is_refused_with_a_message(open_app):
    """LW Dec 2026 - blanks passed `required`, the trim dropped them and the submit did nothing at all:
    the field refuses them with a message of its own, the way the browser refuses an empty one."""
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER], extra={ADD: (201, ADDED)})
    page = _open_incus_tab(app)
    _fill(page)
    page.locator('[data-incus-token]').fill('   \n  ')
    _submit(page).click()
    page.wait_for_timeout(400)
    assert '/api/clusters' not in app.server.bodies
    token = page.locator('[data-incus-token]')
    assert token.evaluate('t => t.validity.customError') is True
    assert token.evaluate('t => t.validationMessage') == \
        'The token is nothing but blanks: paste the whole token that incus config trust add prints.'
    # a real token clears it and goes out
    token.fill(TOKEN)
    assert token.evaluate('t => t.validity.valid') is True
    _submit(page).click()
    assert _wait(page, lambda: '/api/clusters' in app.server.bodies)
    assert app.server.bodies['/api/clusters'][-1]['trust_token'] == TOKEN
    assert not app.errors, app.errors


@pytest.mark.parametrize('code, server, hint', [
    ('INCUS_TOKEN_REFUSED', 'The trust token was refused', 'Incus refused the token: it expired, was used already'),
    ('INCUS_FINGERPRINT_MISMATCH', 'The server certificate is not the one the token names',
     'The server presents another certificate than the one the token or your confirmation names'),
    ('INCUS_VERSION_TOO_OLD', 'Incus 5.21 is older than 6.0, which PegaProx needs', 'This Incus version is too old'),
    ('SOMETHING_ELSE', 'Incus said no', None),
])
def test_runtime_a_refusal_is_shown_with_its_hint_and_the_dialog_stays(open_app, code, server, hint):
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER],
                   extra={ADD: (400, {'error': server, 'code': code})})
    page = _open_incus_tab(app)
    _fill(page)
    page.locator('[data-incus-token]').fill(TOKEN)
    _submit(page).click()
    box = page.locator('.bg-red-500\\/10.border-red-500\\/30').first
    box.wait_for(timeout=5000)
    text = box.inner_text()
    assert server in text, text
    if hint:
        assert text.startswith(hint), text
    else:
        assert text == server
    # still open, with what was typed, and the token is not repeated to the page
    assert page.locator('[data-incus-host]').input_value() == '10.0.0.61'
    assert TOKEN not in page.locator('body').inner_text()
    assert not app.errors, app.errors


def test_runtime_the_manual_way_confirms_the_fingerprint_before_the_add(open_app):
    probe_again = dict(PROBE, auth='trusted', server_name='incus-1', server_version='7.0.2', clustered=True)
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER],
                   extra={ADD: (201, dict(ADDED, restricted=False, projects=[])), PROBE_ROUTE: (200, PROBE)})
    page = _open_incus_tab(app)
    _fill(page)
    page.locator('[data-incus-manual-toggle]').click()
    # the token field goes, the add waits for the confirmation
    assert page.locator('[data-incus-token]').count() == 0
    assert _submit(page).is_disabled()
    page.locator('[data-incus-probe]').click()
    page.locator('[data-incus-fingerprint]').wait_for(timeout=5000)
    assert app.server.bodies['/api/clusters/incus/probe'][-1] == {'host': '10.0.0.61', 'api_port': 8443}
    assert page.locator('[data-incus-fingerprint]').inner_text().strip() == FP
    assert page.locator('[data-incus-client-pem]').input_value() == CLIENT_PEM
    panel = page.locator('[data-incus-manual]').inner_text()
    for needle in ('incus config trust add-certificate pegaprox.crt', 'certificate_fingerprint', 'root@incus-1',
                   'does not trust this certificate yet'):
        assert needle in panel, needle
    assert page.locator('[data-incus-auth]').get_attribute('data-incus-auth') == 'untrusted'
    assert _submit(page).is_disabled()

    # trusted on a member now: checked again with the same PegaProx certificate
    app.server.extra[PROBE_ROUTE] = (200, probe_again)
    page.locator('[data-incus-probe]').click()
    assert _wait(page, lambda: page.locator('[data-incus-auth="trusted"]').count() == 1)
    assert app.server.bodies['/api/clusters/incus/probe'][-1] == {'host': '10.0.0.61', 'api_port': 8443,
                                                                  'enrol_id': 'enrol-one'}
    assert 'Incus trusts this certificate: incus-1, Incus 7.0.2.' in page.locator('[data-incus-auth]').inner_text()
    page.locator('[data-incus-confirm]').check()
    assert not _submit(page).is_disabled()
    _submit(page).click()
    assert _wait(page, lambda: '/api/clusters' in app.server.bodies)
    assert app.server.bodies['/api/clusters'][-1] == {'cluster_type': 'incus', 'name': 'Incus Lab', 'host': '10.0.0.61',
                                                       'api_port': 8443, 'enrol_id': 'enrol-one', 'server_fingerprint': FP}
    assert not app.errors, app.errors


def test_runtime_another_host_drops_what_the_probe_saw(open_app):
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER], extra={PROBE_ROUTE: (200, PROBE)})
    page = _open_incus_tab(app)
    _fill(page)
    page.locator('[data-incus-manual-toggle]').click()
    page.locator('[data-incus-probe]').click()
    page.locator('[data-incus-confirm]').wait_for(timeout=5000)
    page.locator('[data-incus-confirm]').check()
    assert not _submit(page).is_disabled()
    page.locator('[data-incus-host]').fill('10.0.0.62')
    assert page.locator('[data-incus-fingerprint]').count() == 0 and page.locator('[data-incus-confirm]').count() == 0
    assert _submit(page).is_disabled()
    # a probe of the new host keeps the PegaProx certificate the admin may have trusted already
    page.locator('[data-incus-probe]').click()
    page.locator('[data-incus-confirm]').wait_for(timeout=5000)
    assert app.server.bodies['/api/clusters/incus/probe'][-1]['host'] == '10.0.0.62'
    assert app.server.bodies['/api/clusters/incus/probe'][-1]['enrol_id'] == 'enrol-one'
    assert not page.locator('[data-incus-confirm]').is_checked()
    assert not app.errors, app.errors


def test_runtime_a_probe_that_fails_says_why(open_app):
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER],
                   extra={PROBE_ROUTE: (400, {'error': 'Could not connect to Incus at 10.0.0.61:8443: refused',
                                              'code': 'INCUS_UNREACHABLE'})})
    page = _open_incus_tab(app)
    page.locator('[data-incus-manual-toggle]').click()
    page.locator('[data-incus-probe]').click()
    assert page.locator('[data-incus-probe-error]').inner_text() == 'Enter the host first.'
    assert '/api/clusters/incus/probe' not in app.server.bodies
    _fill(page)
    page.locator('[data-incus-probe]').click()
    err = page.locator('[data-incus-probe-error]')
    assert _wait(page, lambda: 'refused' in err.inner_text())
    assert err.inner_text().startswith('Incus does not answer at this host and port.')
    assert page.locator('[data-incus-fingerprint]').count() == 0 and _submit(page).is_disabled()
    assert not app.errors, app.errors


def test_runtime_re_configure_keeps_the_certificate_unless_a_token_is_given(open_app):
    export = {'name': 'Lab', 'host': '10.0.0.61', 'user': 'pegaprox', 'cluster_type': 'incus', 'api_port': 8443,
              'incus': {'server_fingerprint': FP, 'client_fingerprint': 'ab' * 32, 'cert_name': 'pegaprox',
                        'restricted': False, 'projects': [], 'client_certificate': CLIENT_PEM}}
    app = open_app(role='standalone', layout='modern', clusters=[INCUS], extra={
        ('POST', '/api/auth/verify-password'): (200, {'success': True}),
        ('GET', '/api/clusters/i1/config/export'): (200, export),
        ('POST', '/api/clusters/i1/reconfigure'): (200, {'success': True, 're_enrolled': False}),
    })
    page = app.page
    page.locator('button[title="Re-configure Cluster"]').first.click()
    page.get_by_placeholder('Your Password').fill('correct horse')
    page.get_by_placeholder('Your Password').press('Enter')
    page.locator('[data-incus-pinned]').wait_for(timeout=5000)
    assert FP in page.locator('[data-incus-pinned]').inner_text()
    assert page.locator('[data-incus-name]').input_value() == 'Lab'
    assert page.locator('[data-incus-host]').input_value() == '10.0.0.61'
    # no manual way here, and the token may stay empty
    assert page.locator('[data-incus-manual-toggle]').count() == 0
    assert page.locator('[data-incus-token]').get_attribute('required') is None
    _submit(page).click()
    assert _wait(page, lambda: '/api/clusters/i1/reconfigure' in app.server.bodies)
    body = app.server.bodies['/api/clusters/i1/reconfigure'][-1]
    assert body['cluster_type'] == 'incus' and 'trust_token' not in body and body['host'] == '10.0.0.61'
    assert body['current_password'] == 'correct horse'
    assert not app.errors, app.errors


def test_runtime_it_speaks_german(open_app):
    app = open_app(role='standalone', layout='modern', language='de', clusters=[CLUSTER],
                   extra={ADD: (400, {'error': 'The trust token was refused', 'code': 'INCUS_TOKEN_REFUSED'})})
    page = app.page
    page.locator('button', has_text='Cluster hinzufügen').first.click()
    page.get_by_role('button', name=re.compile(r'^Incus \(Tech Preview\)')).first.click()
    page.locator('[data-incus-host]').wait_for(timeout=5000)
    form = page.locator('form').inner_text()
    assert 'Erweitert: PegaProx-Zertifikat anzeigen' in form and 'Trust-Token' in form
    assert _submit(page).inner_text().strip() == 'Incus-Cluster hinzufügen'
    _fill(page)
    page.locator('[data-incus-token]').fill(TOKEN)
    _submit(page).click()
    box = page.locator('.bg-red-500\\/10.border-red-500\\/30').first
    box.wait_for(timeout=5000)
    assert box.inner_text().startswith('Incus hat das Token abgelehnt')
    assert not app.errors, app.errors


def _visible_buttons(page):
    return page.evaluate('() => Array.from(document.querySelectorAll("button")).filter(b => b.offsetParent !== null)'
                         '.map(b => (b.innerText || "").trim())')


def test_runtime_an_incus_cluster_has_its_badge_and_no_proxmox_extras_in_modern(open_app):
    from test_ha_ui import VM
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER, INCUS], resources=[VM])
    page = app.page
    page.get_by_text('Lab').first.wait_for(timeout=5000)
    badge = page.locator('[data-incus-badge]')
    assert badge.count() == 1 and badge.inner_text() == 'Incus - Tech Preview'
    # the connection check is a button on both, the Incus one runs the check of its own (phase 2)
    assert page.locator('button[title="Check connection"]').count() == 2
    # LW Dec 2026 - phase 2: the Incus cluster has its create entries as well (its own wizard)
    for name, creates in (('Testi', True), ('Lab', True)):
        page.get_by_text(name).first.click()
        page.locator('button', has_text='Resources').first.click()
        page.get_by_text('web01').first.wait_for(timeout=5000)
        page.wait_for_timeout(300)
        labels = _visible_buttons(page)
        assert ('Create new VM' in labels and 'Create new Container' in labels) == creates, (name, labels)
    assert ('GET', '/api/clusters/i1/qdevice') not in app.server.calls
    assert ('GET', '/api/clusters/c1/qdevice') in app.server.calls
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_menu_and_badge(open_app):
    app = open_app(role='standalone', layout='corporate-redesigned', clusters=[CLUSTER, INCUS])
    page = app.page
    item = page.locator('.corp-tree-item', has_text='Lab').first
    item.wait_for(timeout=5000)
    assert item.locator('[data-incus-badge]').inner_text() == 'Incus - Tech Preview'
    item.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    text = menu.inner_text()
    # LW Dec 2026 - phase 2: New VM and New Container open the Incus wizard, and the check is the Incus one
    assert 'New VM' in text and 'New Container' in text and 'Check connection' in text, text
    assert 'Re-configure' in text
    page.keyboard.press('Escape')
    # the Proxmox VE cluster keeps them
    page.locator('.corp-tree-item', has_text='Testi').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    assert 'New VM' in menu.inner_text() and 'Check connection' in menu.inner_text()
    assert not app.errors, app.errors
