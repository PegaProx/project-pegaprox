"""The Source tab of the ESXi page and the one connection dialog of Corporate Redesigned (web/src/cr_esxi_source.js),
and where the ESXi area meets the rest of the redesign.

- the Source tab shows each list the host reports as a panel: hosts with their state, CPU and memory, datastores with
  what is used (a row opens to the guests stored on it, read when it opens), networks with their kind, clusters only
  where the host has any, and the recent ESXi events with the action in words; a list that could not be read is an
  error with the server's words and Retry in its panel, never an empty list
- DRS and HA of a cluster show as badges; switching them sits folded under "Change on the ESXi host" and only for an
  account that may manage clusters, and sends what the route takes
- one connection dialog adds and changes an ESXi host: the + of the sidebar, Connection on the page, Test connection
  in its menu and the ESXi tab of Add cluster all open it. It tests the typed login, or the stored one when nothing
  of the address changed; a new address needs the password again; a refusal stays in the dialog; a host just
  connected opens on its page. The password goes with the request that needs it and nowhere else
- the sidebar is flat (no tree of hosts and guests under the ESXi host), offers the first host to who may add one,
  and the cluster list leaves out the stand-in Hypervisor Migration makes of an ESXi host
- Hypervisor Migration with an ESXi host as the source points to the ESXi page; the ESXi import storage of a node
  leads to the ESXi host of PegaProx at its address, or offers to connect it with the address filled in

Source checks read web/src; the runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip without Playwright. MK Dec 2026
"""
import json
import os
import re

import pytest

from test_ha_ui import CLUSTER, VM, _FakeServer, _wait_for_call, browser  # noqa: F401
from test_corp_redesigned_guard_ui import _GuardApp
from test_esxi_page_corp_redesigned_ui import SERVER, open_host, reads

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
GiB = 1024 ** 3
LAYOUT = 'corporate-redesigned'
CHAIN = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'

HOSTS = [{'host': 'host-1', 'name': 'esx1.lab', 'connection_state': 'CONNECTED', 'power_state': 'POWEREDON',
          'cpu_cores': 16, 'memory_bytes': 128 * GiB}]
DATASTORES = [{'datastore': 'ds-1', 'name': 'datastore1', 'type': 'VMFS', 'capacity': 500 * GiB, 'free_space': 200 * GiB},
              {'datastore': 'ds-2', 'name': 'nvme-fast', 'type': 'VMFS', 'capacity': 2000 * GiB, 'free_space': 180 * GiB}]
DS_DETAIL = {'datastore': 'ds-1', 'name': 'datastore1', 'type': 'VMFS', 'capacity': 500 * GiB, 'free_space': 200 * GiB,
             'vms': [{'vm': 'vm-1', 'name': 'legacy01', 'power_state': 'POWERED_ON'},
                     {'vm': 'vm-2', 'name': 'win2025', 'power_state': 'POWERED_OFF'}],
             'hosts': [{'host': 'host-1', 'name': 'esx1.lab'}], 'multiple_host_access': False}
NETWORKS = [{'network': 'net-1', 'name': 'VM Network', 'type': 'vim.Network'},
            {'network': 'net-2', 'name': 'DMZ', 'type': 'DISTRIBUTED_PORTGROUP'}]
CLUSTERS = [{'cluster': 'domain-c8', 'name': 'Prod', 'num_hosts': 3, 'total_cpu': 86400, 'total_memory': 768 * GiB,
             'drs_enabled': True, 'drs_automation': 'FULLYAUTOMATED', 'ha_enabled': True},
            {'cluster': 'domain-c9', 'name': 'Lab', 'num_hosts': 1, 'total_cpu': 28800, 'total_memory': 256 * GiB,
             'drs_enabled': False, 'drs_automation': 'MANUAL', 'ha_enabled': False}]
EVENTS = [{'timestamp': '2026-12-16T12:45:02', 'user': 'admin', 'action': 'vmware.migration.started', 'details': 'legacy01'},
          {'timestamp': '2026-12-14T17:02:45', 'user': 'system', 'action': 'vmware.migration.failed', 'details': 'no space'},
          {'timestamp': '2026-12-14T08:00:00', 'user': 'admin', 'action': 'vmware.something.new', 'details': ''}]
SOURCE = {('GET', '/api/vmware/v1/hosts'): (200, HOSTS), ('GET', '/api/vmware/v1/datastores'): (200, DATASTORES),
          ('GET', '/api/vmware/v1/datastores/ds-1'): (200, DS_DETAIL),
          ('GET', '/api/vmware/v1/datastores/ds-2'): (502, {'error': 'ESXi did not answer: read timed out'}),
          ('GET', '/api/vmware/v1/networks'): (200, NETWORKS), ('GET', '/api/audit'): (200, EVENTS)}
SECRET = 'S3cret-only-for-the-dialog'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.group(1), m.start()) for m in re.finditer(r'^            ([a-z]{2}): \{', src, re.M)]
    ends = [pos for _, pos in starts[1:]] + [len(src)]
    return {lang: src[pos:end] for (lang, pos), end in zip(starts, ends)}


# --- source ------------------------------------------------------------------------------------

def test_every_word_of_the_tab_and_the_dialog_is_in_english_and_german_once_ahead_of_the_pinned_chain():
    src = _read('web', 'src', 'cr_esxi_source.js')
    keys = sorted(set(re.findall(r"\bt\('([A-Za-z0-9]+)'\)", src)) | set(re.findall(r"'(crEsxi[A-Za-z]+)'", src)))
    assert len(keys) > 60, keys
    blocks = _blocks()
    text = {}
    for lang in ('en', 'de'):
        block = blocks[lang]
        chain = block.index(CHAIN)
        for key in keys:
            found = list(re.finditer(rf"^\s*{key}: (['\"])((?:(?!\1)[^\\]|\\.)*)\1,?$", block, re.M))
            assert len(found) == 1, (lang, key, len(found))
            # the words of this change sit ahead of the pinned chain, the ones it reuses where they were
            if key.startswith('crEsxi'):
                assert found[0].start() < chain, (lang, key)
            assert chr(0x2014) not in found[0].group(2), (lang, key)
            text[(lang, key)] = found[0].group(2)
    for key in keys:
        marks = [set(re.findall(r'\{[a-z]+\}', text[(lang, key)])) for lang in ('en', 'de')]
        assert marks[0] == marks[1], (key, marks)


def test_the_tab_and_the_dialog_read_nothing_of_their_own():
    src = _read('web', 'src', 'cr_esxi_source.js')
    # every read and write is a handler of the dashboard; what is typed lives in the dialog's state
    for call in ('authFetch', 'fetch(', 'localStorage', 'sessionStorage', 'confirm(', 'prompt(', 'alert('):
        assert call not in src, call
    assert not re.search(r'\bconsole\.(log|info|warn|error|debug)\(', src)
    assert chr(0x2014) not in src
    assert not re.search(r"t\('[A-Za-z]+'\)\s*\|\|", src)
    # the events moved here from the Migrations tab; one definition of them in the bundle
    assert 'function CrEsxiEvents(' in src and 'function CrEsxiEvents(' not in _read('web', 'src', 'cr_esxi_runs.js')
    dash = _read('web', 'src', 'dashboard.js')
    # the dialog of the redesign and Modern's are one state, never both on screen
    assert '{showAddVMware && isCorpRedesigned && (' in dash and '{showAddVMware && !isCorpRedesigned && (' in dash
    # Modern's views of the Source tab stay Modern's
    for view in ("vmwareActiveTab === 'hosts' && (", "vmwareActiveTab === 'networks' && (", "vmwareActiveTab === 'clusters' && ("):
        assert '{!isCorpRedesigned && ' + view in dash, view
    # the test of a changed address carries the typed login, the stored one goes nowhere: the diagnose route reads it
    test = dash[dash.index('const testEsxiConnection = async (config, storedId) => {'):]
    test = test[:test.index('\n            };')]
    assert '/diagnose`)' in test and "JSON.stringify(config)" in test
    assert 'setVmwareForm' not in test and 'setVmwareTestResult' not in test


def test_the_markup_uses_classes_the_redesign_has():
    from test_ha_ui import _classes
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    missing = sorted(n for n in _classes(_read('web', 'src', 'cr_esxi_source.js')) if n not in have)
    assert not missing, missing


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('function CrEsxiSource(', 'function CrEsxiConnect(', 'data-esxi-conn-test', "crEsxiConnAddTitle:'Connect ESXi host'"):
        assert needle in bundle, needle
    de = json.loads(_read('web', 'i18n', 'de.json'))
    assert de['crEsxiConnAddTitle'] == 'ESXi-Host verbinden' and de['crEsxiImportMigrate'] == 'Mit PegaProx migrieren'
    # the mode names of Modern lost their English leftovers and the long dash
    assert de['transferModeSshfsBoot'] == 'Live Mirror, kürzeste Ausfallzeit'


# --- runtime -----------------------------------------------------------------------------------

@pytest.fixture
def esxi(browser):  # noqa: F811
    apps = []

    def _open(language='en', extra=None, theme='', clusters=None, **kw):
        kw.setdefault('role', 'standalone')
        ex = dict(SOURCE)
        ex.update(extra or {})
        server = _FakeServer(layout=LAYOUT, language=language, extra=reads(ex), clusters=list(clusters or [CLUSTER]),
                             resources=[VM], **kw)
        app = _GuardApp(browser, server, corp_theme=theme)
        app.dialogs = []
        app.page.on('dialog', lambda d: (app.dialogs.append(d.message), d.dismiss()))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _source(page):
    open_host(page)
    page.locator('[data-esxi-tab="source"]').click()
    page.locator('[data-esxi-source-tab]').wait_for(timeout=5000)


def _rows(page, table):
    return page.locator(f'[data-cr-table="{table}"] tbody tr.cr-row').evaluate_all(
        'rs => rs.map(r => Array.from(r.children).map(td => td.innerText.replace(/\\s+/g, " ").trim()))')


def _sent(app, path, n=1, page=None):
    for _ in range(50):
        if len(app.server.bodies.get(path, [])) >= n:
            break
        (page or app.page).wait_for_timeout(100)
    return app.server.bodies.get(path, [])


def test_runtime_the_source_tab_shows_each_list_as_a_panel(esxi):
    app = esxi()
    page = app.page
    _source(page)
    page.locator('[data-esxi-read="hosts"][data-esxi-read-state="ok"]').wait_for(timeout=5000)
    # a single host: its state, cores and memory, and the guests the page read are its own
    host = _rows(page, 'esxi-src-hosts')
    assert host == [['Connected', 'esx1.lab', '16 cores', '128.0 GB', '3']], host
    ds = {r[0]: r for r in _rows(page, 'esxi-src-ds')}
    assert ds['datastore1'][1:5] == ['VMFS', '60%', '200.0 GB', '500.0 GB'], ds
    # how many guests a datastore keeps comes with its own read
    assert ds['datastore1'][5] == '-'
    nets = {r[0]: r[1] for r in _rows(page, 'esxi-src-nets')}
    assert nets == {'VM Network': 'Standard port group', 'DMZ': 'Distributed port group'}, nets
    # a single ESXi host has no clusters: no panel for them
    assert page.locator('[data-esxi-read="clusters"]').count() == 0
    # the events: the action in words, the stored name in its title, a failure in the error colour
    events = page.locator('[data-esxi-events]')
    events.locator('[data-esxi-event="vmware.migration.started"]').wait_for(timeout=5000)
    assert events.locator('[data-esxi-event="vmware.migration.started"]').inner_text() == 'Migration started'
    assert events.locator('[data-esxi-event="vmware.migration.failed"]').get_attribute('class') == 'cr-esxi-why-bad'
    # an action the list does not know shows as it is stored
    assert events.locator('[data-esxi-event="vmware.something.new"]').inner_text() == 'vmware.something.new'
    # the Migrations tab no longer carries them
    page.locator('[data-esxi-tab="migrations"]').click()
    page.locator('[data-cr-table="esxi-runs"]').wait_for(timeout=5000)
    assert page.locator('[data-esxi-events]').count() == 0
    _shot(page, 'esxi-source.png')
    assert not app.errors, app.errors


def test_runtime_a_datastore_opens_to_the_guests_on_it(esxi):
    app = esxi()
    page = app.page
    _source(page)
    page.locator('[data-esxi-src-ds="ds-1"]').click()
    body = page.locator('[data-esxi-src-ds-body="ds-1"]')
    body.locator('[data-esxi-src-ds-guest="vm-2"]').wait_for(timeout=5000)
    assert page.locator('[data-esxi-src-ds="ds-1"]').get_attribute('aria-expanded') == 'true'
    assert 'Mounted on esx1.lab' in body.inner_text()
    assert ('GET', '/api/vmware/v1/datastores/ds-1') in app.server.calls
    assert _rows(page, 'esxi-src-ds')[0][5] == '2'
    # a datastore whose read failed says so and reads again on Retry; it is not a datastore without guests
    page.locator('[data-esxi-src-ds="ds-2"]').click()
    failed = page.locator('[data-esxi-src-ds-body="ds-2"] [data-cr-nc-state="error"]')
    failed.wait_for(timeout=5000)
    assert 'ESXi did not answer: read timed out' in failed.inner_text()
    assert page.locator('[data-esxi-src-ds-body="ds-2"] [data-esxi-src-ds-none]').count() == 0
    app.server.extra[('GET', '/api/vmware/v1/datastores/ds-2')] = (200, dict(DS_DETAIL, datastore='ds-2', name='nvme-fast', vms=[]))
    failed.locator('button', has_text='Retry').click()
    page.locator('[data-esxi-src-ds-body="ds-2"] [data-esxi-src-ds-none]').wait_for(timeout=5000)
    # Show guest opens the guest in its panel on the Guests tab
    body.locator('[data-esxi-src-ds-open="vm-2"]').click()
    page.locator('[data-cr-esxi-guest="vm-2"]').wait_for(timeout=5000)
    assert page.locator('[data-esxi-tab="guests"]').get_attribute('aria-selected') == 'true'
    assert not app.errors, app.errors


def test_runtime_a_failed_read_is_an_error_in_its_panel_never_an_empty_list(esxi):
    failing = {('GET', f'/api/vmware/v1/{k}'): (502, {'error': 'ESXi did not answer: read timed out'})
               for k in ('hosts', 'datastores', 'networks', 'clusters')}
    failing[('GET', '/api/audit')] = (500, {'error': 'database is locked'})
    app = esxi(extra=failing)
    page = app.page
    _source(page)
    for kind in ('hosts', 'datastores', 'networks', 'clusters'):
        box = page.locator(f'[data-esxi-read="{kind}"][data-esxi-read-state="error"]')
        box.wait_for(timeout=5000)
        assert box.locator('[data-esxi-read-message]').inner_text() == 'ESXi did not answer: read timed out', kind
    page.locator('[data-esxi-events="error"]').get_by_text('The events could not be read: database is locked').wait_for(timeout=5000)
    for empty in ('No hosts found', 'No datastores', 'No networks', 'No compute clusters found', 'No ESXi events in audit log'):
        assert page.get_by_text(empty).count() == 0, empty
    # Retry reads that one list again, and the panel shows it
    n = app.server.calls.count(('GET', '/api/vmware/v1/networks'))
    app.server.extra[('GET', '/api/vmware/v1/networks')] = (200, NETWORKS)
    page.locator('[data-esxi-read="networks"]').locator('button', has_text='Retry').click()
    page.locator('[data-esxi-read="networks"][data-esxi-read-state="ok"]').get_by_text('DMZ').wait_for(timeout=5000)
    assert app.server.calls.count(('GET', '/api/vmware/v1/networks')) == n + 1
    assert app.server.calls.count(('GET', '/api/vmware/v1/hosts')) == 1
    _shot(page, 'esxi-source-failed.png')
    assert not app.errors, app.errors


def test_runtime_drs_and_ha_show_as_badges_and_switch_folded_away(esxi):
    sw = {('GET', '/api/vmware/v1/clusters'): (200, CLUSTERS),
          ('POST', '/api/vmware/v1/clusters/domain-c8/drs'): (200, {'message': 'DRS disabled'}),
          ('POST', '/api/vmware/v1/clusters/domain-c9/drs'): (200, {'message': 'DRS enabled'}),
          ('POST', '/api/vmware/v1/clusters/domain-c9/ha'): (500, {'error': 'HA cannot be configured on Lab'})}
    app = esxi(extra=sw)
    page = app.page
    _source(page)
    page.locator('[data-esxi-read="clusters"][data-esxi-read-state="ok"]').wait_for(timeout=5000)
    rows = {r[0]: r for r in _rows(page, 'esxi-src-clusters')}
    assert rows['Prod'][1:] == ['3', '86.4 GHz', '768.0 GB', 'On Fully Automated', 'On'], rows
    assert rows['Lab'][4:] == ['Off', 'Off'], rows
    fold = page.locator('[data-esxi-cluster-change]')
    assert fold.get_attribute('data-esxi-cluster-change') == 'closed'
    assert page.locator('[data-esxi-drs]').count() == 0
    page.locator('[data-esxi-cluster-change-toggle]').click()
    # DRS off for Prod keeps its automation as the route spells it
    # a switch sends at once and shows what the cluster says after the next read
    page.locator('[data-esxi-drs="domain-c8"]').click(force=True)
    assert _sent(app, '/api/vmware/v1/clusters/domain-c8/drs')[-1] == {'enabled': False, 'automation': 'FULLY_AUTOMATED'}
    page.get_by_text('DRS is off').first.wait_for(timeout=3000)
    # DRS on for Lab starts fully automated; the automation of a cluster without DRS is not offered
    assert page.locator('[data-esxi-drs-mode="domain-c9"]').is_disabled()
    page.locator('[data-esxi-drs="domain-c9"]').click(force=True)
    assert _sent(app, '/api/vmware/v1/clusters/domain-c9/drs')[-1] == {'enabled': True, 'automation': 'FULLY_AUTOMATED'}
    page.locator('[data-esxi-drs-mode="domain-c8"]').select_option('PARTIALLY_AUTOMATED')
    assert _sent(app, '/api/vmware/v1/clusters/domain-c8/drs', 2)[-1] == {'enabled': True, 'automation': 'PARTIALLY_AUTOMATED'}
    # a refusal is said with the server's words
    page.locator('[data-esxi-ha="domain-c9"]').click(force=True)
    page.get_by_text('The cluster setting was not changed: HA cannot be configured on Lab').first.wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_an_account_without_cluster_rights_sees_drs_and_ha_and_cannot_switch_them(esxi):
    app = esxi(admin=False, permissions=['vmware.view', 'vmware.vm.view', 'vmware.host.view', 'vmware.datastore.view',
                                         'vmware.network.view'],
               extra={('GET', '/api/vmware/v1/clusters'): (200, CLUSTERS)})
    page = app.page
    _source(page)
    page.locator('[data-esxi-read="clusters"][data-esxi-read-state="ok"]').wait_for(timeout=5000)
    assert page.locator('[data-esxi-cluster-change]').count() == 0
    # who may not read the audit log gets no events and none are asked for
    assert page.locator('[data-esxi-events]').count() == 0
    assert ('GET', '/api/audit') not in app.server.calls
    assert not app.errors, app.errors


def _connection(page):
    dialog = page.locator('[data-cr-upd-dialog="esxi-connect"]')
    dialog.wait_for(timeout=5000)
    return dialog


def test_runtime_the_connection_dialog_changes_the_host(esxi):
    app = esxi(extra={('GET', '/api/vmware/v1/diagnose'): (200, {'fresh_soap_test': 'SUCCESS'}),
                      ('PUT', '/api/vmware/v1'): (200, dict(SERVER, name='esx01-new', host='10.0.0.19'))})
    page = app.page
    open_host(page)
    page.locator('[data-esxi-edit]').click()
    dialog = _connection(page)
    assert dialog.locator('.cr-sp-title').inner_text() == 'Connection to esx01'
    assert dialog.locator('[data-esxi-connect]').get_attribute('data-esxi-connect') == 'v1'
    values = {k: dialog.locator(f'[data-esxi-conn="{k}"]').input_value() for k in ('host', 'port', 'name', 'username', 'password')}
    assert values == {'host': '10.0.0.9', 'port': '443', 'name': 'esx01', 'username': 'root', 'password': ''}, values
    # nothing changed: the test takes the stored login, which only the server holds
    dialog.locator('[data-esxi-conn-test]').click()
    dialog.locator('[data-esxi-conn-result="ok"]').get_by_text('The ESXi host took the stored login.').wait_for(timeout=5000)
    assert ('GET', '/api/vmware/v1/diagnose') in app.server.calls
    # a new address needs the password again: nothing is sent without it
    dialog.locator('[data-esxi-conn="host"]').fill('10.0.0.19')
    dialog.locator('[data-esxi-conn-save]').click()
    dialog.locator('[data-esxi-conn-error="password"]').get_by_text('A new address needs the password again.').wait_for(timeout=3000)
    assert ('PUT', '/api/vmware/v1') not in app.server.calls
    dialog.locator('[data-esxi-conn="password"]').fill(SECRET)
    dialog.locator('[data-esxi-conn="name"]').fill('esx01-new')
    dialog.locator('[data-esxi-conn-save]').click()
    sent = _sent(app, '/api/vmware/v1')
    assert sent[-1] == {'name': 'esx01-new', 'host': '10.0.0.19', 'port': 443, 'username': 'root', 'password': SECRET,
                        'ssl_verify': False, 'notes': ''}, sent
    page.locator('[data-cr-upd-dialog="esxi-connect"]').wait_for(state='detached', timeout=5000)
    # the password went with the request that needs it and nowhere else
    assert not [u for u in app.server.urls if SECRET in u]
    kept = page.evaluate('() => JSON.stringify(Object.assign({}, localStorage)) + JSON.stringify(Object.assign({}, sessionStorage))')
    assert SECRET not in kept
    assert not app.errors, app.errors


def test_runtime_a_refused_change_stays_in_the_dialog_with_the_servers_words(esxi):
    app = esxi(extra={('PUT', '/api/vmware/v1'): (400, {'error': 'Re-enter the password when changing the host or port.'})})
    page = app.page
    open_host(page)
    page.locator('[data-esxi-edit]').click()
    dialog = _connection(page)
    dialog.locator('[data-esxi-conn="notes"]').fill('rack 7')
    dialog.locator('[data-esxi-conn-save]').click()
    dialog.locator('[data-esxi-conn-failed]').get_by_text('Re-enter the password', exact=False).wait_for(timeout=5000)
    assert dialog.locator('[data-esxi-conn="notes"]').input_value() == 'rack 7'
    assert not app.errors, app.errors


def test_runtime_the_menu_tests_the_stored_login_in_the_dialog(esxi):
    app = esxi(extra={('GET', '/api/vmware/v1/diagnose'): (200, {'fresh_soap_test': 'FAILED: InvalidLogin (password wrong or locked)'})})
    page = app.page
    open_host(page)
    page.locator('[data-esxi-host-menu]').click()
    page.locator('[data-esxi-test]').click()
    dialog = _connection(page)
    result = dialog.locator('[data-esxi-conn-result="error"]')
    result.wait_for(timeout=5000)
    assert result.inner_text().strip() == 'The connection did not work: InvalidLogin (password wrong or locked)'
    page.keyboard.press('Escape')
    page.locator('[data-cr-upd-dialog="esxi-connect"]').wait_for(state='detached', timeout=3000)
    assert not app.errors, app.errors


V2 = dict(SERVER, id='v2', name='esx02', host='10.0.0.20')


def test_runtime_connect_adds_a_host_and_opens_its_page(esxi):
    new = {('POST', '/api/vmware/test-connection'): (200, {'success': True, 'server_info': {'version': '8.0.3', 'build': '24022510'}}),
           ('POST', '/api/vmware'): (201, dict(V2, message='ESXi host added')),
           ('GET', '/api/vmware/v2/vms'): (200, [{'vm': 'vm-9', 'name': 'mail01', 'power_state': 'POWERED_ON'}])}
    for what in ('hosts', 'datastores', 'networks', 'clusters'):
        new[('GET', f'/api/vmware/v2/{what}')] = (200, [])
    app = esxi(extra=new)
    page = app.page
    page.locator('[data-esxi-add]').first.click()
    dialog = _connection(page)
    assert dialog.locator('.cr-sp-title').inner_text() == 'Connect ESXi host'
    # what is missing is said under its field, nothing is sent
    dialog.locator('[data-esxi-conn-save]').click()
    for field in ('host', 'password'):
        dialog.locator(f'[data-esxi-conn-error="{field}"]').wait_for(timeout=3000)
    assert not app.server.bodies.get('/api/vmware')
    dialog.locator('[data-esxi-conn="host"]').fill('10.0.0.20')
    dialog.locator('[data-esxi-conn="password"]').fill(SECRET)
    # the certificate check is off for a fresh host and says why
    assert not dialog.locator('[data-esxi-conn="ssl_verify"]').is_checked()
    dialog.locator('[data-esxi-conn-test]').click()
    dialog.locator('[data-esxi-conn-result="ok"]').wait_for(timeout=5000)
    assert 'ESXi 8.0.3, build 24022510' in dialog.locator('[data-esxi-conn-result="ok"]').inner_text()
    assert _sent(app, '/api/vmware/test-connection')[-1] == {'name': '10.0.0.20', 'host': '10.0.0.20', 'port': 443,
                                                              'username': 'root', 'password': SECRET, 'ssl_verify': False, 'notes': ''}
    app.server.extra[('GET', '/api/vmware')] = (200, [SERVER, V2])
    dialog.locator('[data-esxi-conn-save]').click()
    # the name is the address when none was typed; the new host opens on its page
    assert _sent(app, '/api/vmware')[-1]['name'] == '10.0.0.20'
    page.locator('[data-cr-esxi="v2"]').wait_for(timeout=8000)
    page.locator('[data-esxi-guest="vm-9"]').wait_for(timeout=8000)
    assert not [u for u in app.server.urls if SECRET in u]
    assert not app.errors, app.errors


def test_runtime_the_esxi_tab_of_add_cluster_opens_the_same_dialog(esxi):
    app = esxi()
    page = app.page
    page.locator('button[title="Add Cluster"]').first.click()
    page.locator('button', has_text=re.compile(r'^\s*ESXi\s*$')).first.click()
    dialog = _connection(page)
    assert dialog.locator('.cr-sp-title').inner_text() == 'Connect ESXi host'
    # the add cluster dialog made room for it
    assert page.locator('h2', has_text='Add Cluster').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_sidebar_is_flat_and_offers_the_first_host(esxi):
    app = esxi()
    page = app.page
    open_host(page)
    side = page.locator('.cr-sidebar, aside').first
    # no tree of hosts and guests under the ESXi host: the guests are the Guests tab
    for word in ('UNASSIGNED', 'Unassigned'):
        assert page.get_by_text(re.compile(rf'^{word}')).count() == 0, word
    assert side.get_by_text('legacy01').count() == 0
    # no host yet: the way to the first one, for who may add one
    app = esxi(extra={('GET', '/api/vmware'): (200, [])})
    page = app.page
    first = page.locator('[data-esxi-connect-first]')
    first.wait_for(timeout=8000)
    assert first.inner_text().strip() == 'Connect ESXi host'
    first.click()
    _connection(page)
    page.keyboard.press('Escape')
    viewer = esxi(admin=False, permissions=['vmware.view'], extra={('GET', '/api/vmware'): (200, [])})
    viewer.page.locator('.corp-tree-item', has_text='Testi').first.wait_for(timeout=8000)
    assert viewer.page.locator('[data-esxi-connect-first]').count() == 0
    assert not viewer.errors, viewer.errors


FACADE = {'id': 'v1', 'name': 'esx01', 'display_name': 'esx01', 'host': '10.0.0.9', 'connected': True,
          'status': 'running', 'cluster_type': 'esxi', 'enabled': True}
POOL = {'id': 'x1', 'name': 'Pool1', 'display_name': 'Pool1', 'host': '10.0.0.30', 'connected': True,
        'status': 'running', 'cluster_type': 'xcpng', 'type': 'xcpng', 'enabled': True}


def test_runtime_a_test_that_answers_after_an_edit_says_nothing_about_the_new_fields(esxi):
    app = esxi()
    page = app.page
    held = []
    page.route('**/api/vmware/test-connection', lambda route, request: held.append(route))
    page.locator('[data-esxi-add]').first.click()
    dialog = _connection(page)
    dialog.locator('[data-esxi-conn="host"]').fill('10.0.0.20')
    dialog.locator('[data-esxi-conn="password"]').fill(SECRET)
    dialog.locator('[data-esxi-conn-test]').click()
    for _ in range(50):
        if held:
            break
        page.wait_for_timeout(100)
    assert held, 'no test was asked for'
    # the address changes while the test is out: its answer is about the one before
    dialog.locator('[data-esxi-conn="host"]').fill('10.0.0.21')
    ok = {'success': True, 'server_info': {'version': '8.0.3', 'build': '24022510'}}
    held[0].fulfill(status=200, body=json.dumps(ok), headers={'Content-Type': 'application/json'})
    page.wait_for_timeout(500)
    assert dialog.locator('[data-esxi-conn-result]').count() == 0
    # a test of what the fields hold now answers
    page.unroute('**/api/vmware/test-connection')
    app.server.extra[('POST', '/api/vmware/test-connection')] = (200, ok)
    dialog.locator('[data-esxi-conn-test]').click()
    dialog.locator('[data-esxi-conn-result="ok"]').wait_for(timeout=5000)
    assert _sent(app, '/api/vmware/test-connection')[-1]['host'] == '10.0.0.21'
    assert not app.errors, app.errors


def test_runtime_hypervisor_migration_points_an_esxi_source_to_its_own_migration(esxi):
    app = esxi(clusters=[CLUSTER, POOL, FACADE], extra={('GET', '/api/xhm/migrations'): (200, []),
                                                         ('GET', '/api/clusters/v1/resources'): (200, [])})
    page = app.page
    # the stand-in of the ESXi host is no entry of the cluster list
    page.locator('.corp-tree-item', has_text='Testi').first.wait_for(timeout=8000)
    assert page.locator('.corp-tree-item', has_text='esx01').count() == 0
    page.get_by_text('Hypervisor Migration').first.click()
    page.get_by_text('Migrate VMs between Proxmox VE and XCP-ng, or offline from an ESXi host').wait_for(timeout=5000)
    page.locator('select', has=page.locator('option[value="v1"]')).first.select_option('v1')
    hint = page.locator('[data-xhm-esxi-hint]')
    hint.wait_for(timeout=5000)
    assert 'Its own migration copies it while it runs' in hint.inner_text()
    hint.locator('[data-xhm-esxi-open]').click()
    page.locator('[data-cr-esxi="v1"]').wait_for(timeout=8000)
    assert not app.errors, app.errors


@pytest.fixture
def storage(browser):  # noqa: F811
    from test_corp_redesigned_datastore_ui import _DsServer
    apps = []

    def _open(servers):
        extra = {('GET', '/api/vmware'): (200, servers), ('GET', '/api/pbs'): (200, []), ('POST', '/api/sse/token'): (200, {})}
        app = _GuardApp(browser, _DsServer(layout=LAYOUT, extra=extra))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _import_host(app):
    from test_corp_redesigned_datastore_ui import _tab
    page = _tab(app)
    group = page.locator('[data-cr-ds-group="esxi"]')
    # the group says what it is: the import storage of Proxmox VE, not the ESXi hosts of PegaProx
    assert group.text_content().strip().startswith('ESXi import storage (Proxmox VE)')
    group.click()
    page.locator('[data-cr-ds-row="e:e1"]').click()
    page.locator('[data-cr-ds-head="esxi"]').wait_for(timeout=5000)
    return page


def test_runtime_the_import_storage_leads_to_the_esxi_host_of_pegaprox(storage):
    # the import storage of the node reads esx01.lab, and PegaProx has an ESXi host at that address
    app = storage([dict(SERVER, host='esx01.lab')])
    page = _import_host(app)
    go = page.locator('[data-cr-ds-esxi-migrate="v1"]')
    go.wait_for(timeout=5000)
    assert go.inner_text().strip() == 'Migrate with PegaProx'
    app.server.extra[('GET', '/api/vmware/v1/vms')] = (200, [])
    go.click()
    page.locator('[data-cr-esxi="v1"]').wait_for(timeout=8000)
    assert not app.errors, app.errors


def test_runtime_the_import_storage_offers_to_connect_its_host(storage):
    app = storage([])
    page = _import_host(app)
    page.locator('[data-cr-ds-esxi-connect]').click()
    dialog = _connection(page)
    assert dialog.locator('[data-esxi-conn="host"]').input_value() == 'esx01.lab'
    assert dialog.locator('.cr-sp-title').inner_text() == 'Connect ESXi host'
    assert not app.errors, app.errors
