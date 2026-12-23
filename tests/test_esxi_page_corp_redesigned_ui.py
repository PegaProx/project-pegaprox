"""The ESXi page of Corporate Redesigned (web/src/cr_esxi.js): head, tabs, the guests and a guest in a panel.

- the head says how the host answers (connected, not reachable, login refused) with the address and
  counts that were read, a count that was not read is "-"; Connection opens the server dialog, the host
  is removed from the menu after a question of the redesign, which shows the server's refusal
- a broken connection is a callout under the head with the server's words, Reconnect and the way
  to the settings; the tabs Guests, Migrations (with how many run or wait) and Source
- the guest table: state, guest OS, vCPU, RAM and the last migration of each guest from the list of
  this host's runs (running, waiting for the switchover, completed and where, failed); a list that
  could not be read says so instead of "never migrated"; filters with counts, the selection feeds
  the bulk dialog, Migrate per row opens the wizard, a power action asks first and sends no confirm()
- the guest panel: the runs of this guest with their warnings, the hardware the host reports, its
  snapshots read from the host (create in a dialog, delete after a question), and folded away what
  changes the guest on the ESXi host: settings with an edit bar that sends only what changed, the
  network per NIC by its device key, rename, clone and a delete confirmed by the typed name
- what an account may not do is not offered; a read-only standby offers none of it

Source checks read web/src; the runtime tests drive the built bundle in headless Chromium against the
fake server of tests/test_ha_ui.py and skip without Playwright. MK Dec 2026
"""
import json
import os
import re

import pytest

from test_ha_ui import CLUSTER, VM, _FakeServer, _wait_for_call, browser  # noqa: F401
from test_corp_redesigned_guard_ui import _GuardApp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
GiB = 1024 ** 3
LAYOUT = 'corporate-redesigned'

SERVER = {'id': 'v1', 'name': 'esx01', 'host': '10.0.0.9', 'port': 443, 'server_type': 'esxi',
          'connected': True, 'status': 'connected', 'enabled': True, 'username': 'root'}
GUESTS = [
    {'vm': 'vm-1', 'name': 'legacy01', 'power_state': 'POWERED_ON', 'cpu_count': 2, 'memory_size_MiB': 4096,
     'guest_OS': 'Ubuntu Linux (64-bit)'},
    {'vm': 'vm-2', 'name': 'win2025', 'power_state': 'POWERED_OFF', 'cpu_count': 4, 'memory_size_MiB': 8192,
     'guest_OS': 'Microsoft Windows Server 2025 (64-bit)'},
    {'vm': 'vm-3', 'name': 'churn01', 'power_state': 'POWERED_OFF', 'cpu_count': 2, 'memory_size_MiB': 2048,
     'guest_OS': 'Debian GNU/Linux 12 (64-bit)'},
]
DETAIL = {
    'vm': 'vm-2', 'name': 'win2025', 'power_state': 'POWERED_OFF',
    'cpu': {'count': 4, 'sockets': 2, 'cores_per_socket': 2, 'hot_add_enabled': False},
    'memory': {'size_MiB': 8192, 'hot_add_enabled': True},
    'guest_OS': 'Microsoft Windows Server 2025 (64-bit)', 'guest_id': 'windows2022srvNext_64Guest',
    'hardware': {'version': 'vmx-21', 'firmware': 'efi', 'secure_boot': True, 'has_tpm': False,
                 'scsi_controller': 'vim.vm.device.ParaVirtualSCSIController', 'scsi_controller_pve': 'pvscsi',
                 'nic_type': 'vim.vm.device.VirtualVmxnet3', 'nic_type_pve': 'vmxnet3', 'disk_bus': 'scsi'},
    'notes': 'owner: ops',
    'controllers': {'scsi': [{'type': 'vim.vm.device.ParaVirtualSCSIController', 'pve_type': 'pvscsi', 'bus_number': 0}],
                    'sata': [], 'ide': []},
    'nics': [{'key': 4000, 'type': 'vim.vm.device.VirtualVmxnet3', 'pve_model': 'vmxnet3', 'mac_address': '00:50:56:aa:bb:01',
              'network': 'VM Network', 'label': 'Network adapter 1'},
             {'key': 4001, 'type': 'vim.vm.device.VirtualE1000e', 'pve_model': 'e1000e', 'mac_address': '00:50:56:aa:bb:02',
              'network': 'Backup', 'label': 'Network adapter 2'}],
    'disks': {'2000': {'label': 'Hard disk 1', 'capacity': 40 * GiB, 'bus': 'scsi',
                       'backing': {'datastore': 'datastore1', 'thin_provisioned': True}},
              '2001': {'label': 'Hard disk 2', 'capacity': 4 * GiB, 'bus': 'scsi',
                       'backing': {'datastore': 'datastore1', 'thin_provisioned': False}}},
    'guest_info': {'ip_address': None, 'host_name': None, 'tools_status': 'toolsNotRunning'},
}
WARNING = 'The source VM was left powered off: start it on the ESXi host if it is still needed'


def _run(mid, vm_id, name, status, phase, progress, started, **kw):
    out = {'id': mid, 'vmware_id': 'v1', 'vm_id': vm_id, 'vm_name': name, 'target_cluster': 'c1', 'target_node': 'pve1',
           'target_storage': 'local-lvm', 'proxmox_vmid': None, 'phase': phase, 'status': status, 'progress': progress,
           'error': None, 'wait_for_confirmation': phase == 'awaiting_confirmation',
           'awaiting_confirmation': phase == 'awaiting_confirmation', 'started_at': started, 'completed_at': None,
           'disk_progress': {}, 'phase_times': {}, 'total_downtime_seconds': None, 'warnings': [], 'log': [], 'config': {}}
    out.update(kw)
    return out


HOLD = _run('m-hold', 'vm-1', 'legacy01', 'running', 'awaiting_confirmation', 82, '2026-12-16T12:45:00')
DONE = _run('m-done', 'vm-2', 'win2025', 'completed', 'completed', 100, '2026-11-28T13:52:00', proxmox_vmid=124,
            total_downtime_seconds=80.2, warnings=[WARNING])
OLDER = _run('m-old', 'vm-2', 'win2025', 'failed', 'failed', 12, '2026-11-20T10:34:00', error='no space left on local-lvm')
RUNS = [HOLD, DONE, OLDER]
SNAPS = [{'snapshot': 'snapshot-11', 'name': 'before-update', 'description': 'patch day',
          'create_time': '2026-12-15T09:30:00', 'power_state': 'POWERED_OFF'}]


def reads(extra=None):
    """What the fake server answers for the ESXi host and its guests"""
    out = {('GET', '/api/vmware'): (200, [SERVER]), ('GET', '/api/pbs'): (200, []),
           ('POST', '/api/sse/token'): (200, {}),
           ('GET', '/api/vmware/v1/vms'): (200, GUESTS),
           ('GET', '/api/vmware/v1/hosts'): (200, [{'host': 'host-1', 'name': 'esx1.lab', 'connection_state': 'CONNECTED'}]),
           ('GET', '/api/vmware/v1/datastores'): (200, [{'datastore': 'ds-1', 'name': 'datastore1', 'type': 'VMFS',
                                                         'capacity': 500 * GiB, 'free_space': 200 * GiB}]),
           ('GET', '/api/vmware/v1/networks'): (200, [{'network': 'net-1', 'name': 'VM Network'},
                                                      {'network': 'net-2', 'name': 'Backup'},
                                                      {'network': 'net-3', 'name': 'DMZ'}]),
           ('GET', '/api/vmware/v1/clusters'): (200, []),
           ('GET', '/api/vmware/migrations'): (200, RUNS),
           ('GET', '/api/vmware/bulk-migrate'): (200, {'runs': []}),
           ('GET', '/api/audit'): (200, []),
           ('GET', '/api/vmware/v1/vms/vm-1'): (200, dict(DETAIL, vm='vm-1', name='legacy01', power_state='POWERED_ON')),
           ('GET', '/api/vmware/v1/vms/vm-2'): (200, DETAIL),
           ('GET', '/api/vmware/v1/vms/vm-3'): (200, dict(DETAIL, vm='vm-3', name='churn01')),
           ('POST', '/api/vmware/v1/vms/vm-1/watch'): (200, {'success': True}),
           ('POST', '/api/vmware/v1/vms/vm-2/watch'): (200, {'success': True}),
           ('POST', '/api/vmware/v1/vms/vm-3/watch'): (200, {'success': True}),
           ('DELETE', '/api/vmware/v1/vms/vm-2/watch'): (200, {'success': True}),
           ('GET', '/api/vmware/v1/vms/vm-1/snapshots'): (200, []),
           ('GET', '/api/vmware/v1/vms/vm-2/snapshots'): (200, SNAPS),
           ('GET', '/api/vmware/v1/vms/vm-3/snapshots'): (200, [])}
    for m in RUNS:
        out[('GET', f"/api/vmware/migrations/{m['id']}")] = (200, m)
        out[('GET', f"/api/vmware/migrations/{m['id']}/log")] = (200, {
            'id': m['id'], 'offset': 0, 'lines': ['[12:45:00] started'], 'next': 1, 'total': 1, 'dropped': 0,
            'status': m['status'], 'running': m['status'] == 'running'})
    out.update(extra or {})
    return out


def open_host(page):
    page.locator('button', has_text='esx01').first.click()
    page.locator('[data-cr-esxi="v1"]').wait_for(timeout=8000)
    page.locator('[data-esxi-guest="vm-1"]').wait_for(timeout=8000)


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


def _page_keys():
    src = _read('web', 'src', 'cr_esxi.js') + _read('web', 'src', 'dashboard.js')
    return sorted(set(re.findall(r"'(crEsxi[A-Za-z]+)'", src)))


# --- source ------------------------------------------------------------------------------------

def test_every_word_of_the_page_is_in_english_and_german_once_ahead_of_the_pinned_chain():
    keys = _page_keys()
    assert len(keys) > 100, keys
    blocks = _blocks()
    for lang in ('en', 'de'):
        block = blocks[lang]
        chain = block.index('// LW Oct 2026 (#625) - the banners of a group that fails over automatically')
        for key in keys:
            found = [m for m in re.finditer(rf"^\s*{key}: '((?:[^'\\]|\\.)*)',$", block, re.M)]
            assert len(found) == 1, (lang, key, len(found))
            assert found[0].start() < chain, (lang, key)
            assert chr(0x2014) not in found[0].group(1), (lang, key)
    # the placeholders survive the translation
    for key in keys:
        marks = [set(re.findall(r'\{[a-z]+\}', re.search(rf"^\s*{key}: '((?:[^'\\]|\\.)*)',$", blocks[lang], re.M).group(1)))
                 for lang in ('en', 'de')]
        assert marks[0] == marks[1], (key, marks)


def test_the_page_draws_and_reads_nothing_of_its_own():
    src = _read('web', 'src', 'cr_esxi.js')
    # every read and write is a handler of the dashboard, one state for both layouts
    for call in ('authFetch', 'fetch(', 'localStorage', 'sessionStorage', 'confirm(', 'prompt(', 'alert('):
        assert call not in src, call
    assert chr(0x2014) not in src
    # no English fallback after t(): it never applies, the key comes back instead
    assert not re.search(r"t\('[A-Za-z]+'\)\s*\|\|", src)
    dash = _read('web', 'src', 'dashboard.js')
    obj = dash[dash.index('const crEsxi = isCorpRedesigned && selectedVMware ? {'):]
    obj = obj[:obj.index('} : undefined;')]
    # the state goes in as it is, the power and the removal skip the browser's confirm: the page asked
    for part in ('vms: vmwareVms', 'runs: vmwareMigrations', 'sel: esxiBulkSel', 'setSel: setEsxiBulkSel',
                 'power: (id, action) => vmwarePowerAction(id, action, true)',
                 'remove: () => handleDeleteVMware(selectedVMware.id, true)'):
        assert part in obj, part
    # a page per host: the filter, the search and "Last read" of the host before do not carry over
    assert '<CrBoundary id="esxi"><CrEsxiPage key={crEsxi.server.id} esxi={crEsxi} /></CrBoundary>' in dash


def test_the_page_gets_what_belongs_to_the_host_shown_and_a_standby_refuses_in_its_own_words():
    dash = _read('web', 'src', 'dashboard.js')
    kit = dash[dash.index('const crEsxiRunKit = isCorpRedesigned ? {'):]
    kit = kit[:kit.index('} : undefined;')]
    # the effect moves the scope after the render: until then the held runs are another host's
    assert 'bulkRuns: esxiBulkRuns.scope === esxiBulkWanted ? esxiBulkRuns.runs : []' in kit
    assert 'bulkRead: esxiBulkRuns.scope === esxiBulkWanted ? esxiBulkRuns.read : undefined' in kit
    obj = dash[dash.index('const crEsxi = isCorpRedesigned && selectedVMware ? {'):]
    obj = obj[:obj.index('} : undefined;')]
    # a run's panel and its detail poll stay with the Migrations tab
    assert "if (tab !== 'tasks') setVmwareSelectedMigration(null);" in obj
    # the switchover and the rest-cancel of a dialog that was open when the standby turned read-only
    for name in ('esxiCutover', 'esxiCancelBulk'):
        head = dash[dash.index(f'const {name} = async'):]
        head = head[:head.index('let out;')]
        assert "if (haReadOnly) return { error: haRefusedRef.current?.(true) || t('connectionFailed') };" in head, name
    head = dash[dash.index('const handleDeleteVMware = async'):]
    head = head[:head.index('if (!asked')]
    assert 'if (haReadOnly && asked) return { error: haRefusedRef.current?.(true) };' in head


def test_a_snapshot_change_that_ends_after_another_guest_opened_reads_nothing_of_the_old_one():
    # the dialogs are modal while the host works, so only a way from outside the panel opens another guest then
    src = _read('web', 'src', 'cr_esxi.js')
    snaps = src[src.index('function CrEsxiSnapshots('):]
    snaps = snaps[:snaps.index('const list = read')]
    assert 'idNow.current = id;' in snaps
    assert 'if (idNow.current !== id) return;' in snaps and 'if (idNow.current === id) load();' in snaps


def test_the_markup_uses_classes_the_redesign_has():
    from test_ha_ui import _classes
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    missing = sorted(n for n in _classes(_read('web', 'src', 'cr_esxi.js')) if n not in have)
    assert not missing, missing


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('function CrEsxiPage(', 'data-esxi-row-migrate', 'data-esxi-host-menu', "crEsxiBulkGo:'Migrate together'"):
        assert needle in bundle, needle
    de = json.loads(_read('web', 'i18n', 'de.json'))
    assert de['crEsxiChangeTitle'] == 'Am ESXi-Host ändern' and de['crEsxiBulkGo'] == 'Gemeinsam migrieren'


# --- runtime -----------------------------------------------------------------------------------

@pytest.fixture
def esxi(browser):  # noqa: F811
    apps = []

    def _open(language='en', extra=None, theme='', **kw):
        kw.setdefault('role', 'standalone')
        server = _FakeServer(layout=LAYOUT, language=language, extra=reads(extra), clusters=[CLUSTER], resources=[VM], **kw)
        app = _GuardApp(browser, server, corp_theme=theme)
        app.dialogs = []
        app.page.on('dialog', lambda d: (app.dialogs.append(d.message), d.dismiss()))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _cells(page, vm):
    row = page.locator(f'[data-esxi-guest="{vm}"]')
    return {c: row.locator(f'td:nth-child({i + 1})').inner_text().strip() for i, c in enumerate(_heads(page))}


def _heads(page):
    return page.locator('[data-cr-table="esxi-guests"] thead th').evaluate_all('ths => ths.map(th => th.dataset.crCol)')


def _sent(app, path):
    return app.server.bodies.get(path, [])


def _panel(page, vm):
    page.locator(f'[data-esxi-guest="{vm}"]').click()
    panel = page.locator(f'[data-cr-esxi-guest="{vm}"]')
    panel.wait_for(timeout=5000)
    return panel


def test_runtime_the_head_says_how_the_host_answers_and_what_was_read(esxi):
    app = esxi(extra={('GET', '/api/vmware/v1/hosts'): (502, {'error': 'ESXi did not answer: read timed out'})})
    page = app.page
    open_host(page)
    head = page.locator('[data-cr-objhead="esxi"]')
    assert head.locator('.cr-objhead-name').inner_text().strip() == 'esx01'
    assert head.locator('[data-esxi-state]').get_attribute('data-esxi-state') == 'success'
    assert head.locator('[data-esxi-state]').inner_text().strip() == 'Connected'
    assert head.locator('[data-cr-meta="address"] dd').inner_text().strip() == '10.0.0.9:443'
    # what was read counts, what was not is a dash and never a 0
    counts = {k: head.locator(f'[data-esxi-count="{k}"]').inner_text().strip() for k in ('hosts', 'datastores', 'guests')}
    assert counts == {'hosts': '-', 'datastores': '1', 'guests': '3'}, counts
    assert head.locator('[data-cr-meta="read"]').count() == 1
    tabs = page.locator('[data-cr-tabs="esxi"] [role="tab"]').all_inner_texts()
    assert [re.sub(r'\s+', ' ', x).strip() for x in tabs] == ['Guests3', 'Migrations1 waiting', 'Source'], tabs
    assert page.locator('[data-esxi-tab-live]').get_attribute('class').endswith('cr-esxi-tabn-hold')
    # the Source tab has a panel for each list: the one that could not be read says so, the others show theirs
    page.locator('[data-esxi-tab="source"]').click()
    page.locator('[data-esxi-read="hosts"][data-esxi-read-state="error"]').wait_for(timeout=3000)
    page.locator('[data-esxi-read="networks"][data-esxi-read-state="ok"]').get_by_text('DMZ').wait_for(timeout=3000)
    assert page.locator('[data-esxi-read="datastores"][data-esxi-read-state="ok"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_a_refused_login_is_a_callout_under_the_head_with_the_way_to_fix_it(esxi):
    refused = 'The ESXi server refused the stored credentials (HTTP 401)'
    app = esxi(extra={('GET', '/api/vmware/v1/vms'): (401, {'error': refused, 'code': 'UPSTREAM_AUTH'})})
    page = app.page
    page.locator('button', has_text='esx01').first.click()
    callout = page.locator('[data-esxi-error="UPSTREAM_AUTH"]')
    callout.wait_for(timeout=8000)
    assert page.locator('[data-esxi-state]').inner_text().strip() == 'Login refused'
    assert callout.locator('[data-esxi-error-message]').inner_text().strip() == refused
    # the table says it could not read the guests; it does not say there are none
    page.get_by_text('The guests of this ESXi host could not be read, see the message above.').wait_for(timeout=3000)
    assert page.get_by_text('There are no guests on this ESXi host.').count() == 0
    assert page.locator('[data-esxi-count="guests"]').inner_text().strip() == '-'
    _shot(page, 'esxi-page-refused.png')
    n = app.server.calls.count(('GET', '/api/vmware/v1/vms'))
    app.server.extra[('GET', '/api/vmware/v1/vms')] = (200, GUESTS)
    callout.locator('[data-esxi-reconnect]').click()
    page.locator('[data-esxi-guest="vm-1"]').wait_for(timeout=5000)
    assert app.server.calls.count(('GET', '/api/vmware/v1/vms')) > n
    assert page.locator('[data-esxi-error]').count() == 0
    assert page.locator('[data-esxi-state]').inner_text().strip() == 'Connected'
    assert not app.errors, app.errors


def test_runtime_each_guest_says_what_its_last_migration_did(esxi):
    app = esxi()
    page = app.page
    open_host(page)
    assert _heads(page) == ['sel', 'name', 'state', 'os', 'cpu', 'mem', 'last', 'act']
    hold, done, never = _cells(page, 'vm-1'), _cells(page, 'vm-2'), _cells(page, 'vm-3')
    assert re.sub(r'\s+', ' ', hold['last']) == 'Waiting for switchover 82%', hold
    assert re.sub(r'\s+', ' ', done['last']) == 'Completed with warnings VM 124 on Testi', done
    assert never['last'] == 'Never migrated', never
    assert (hold['state'], done['state'], hold['mem'], done['cpu']) == ('Running', 'Stopped', '4 GiB', '4')
    # the run that waits marks its row
    assert 'cr-esxi-row-hold' in page.locator('[data-esxi-guest="vm-1"]').get_attribute('class')
    # the filters count, Not migrated leaves the migrated ones out, the search takes name and OS
    seg = {b.get_attribute('data-esxi-filter'): re.sub(r'\s+', ' ', b.inner_text()).strip()
           for b in page.locator('[data-esxi-filter]').all()}
    assert seg == {'all': 'All 3', 'on': 'Powered on 1', 'off': 'Powered off 2', 'never': 'Not migrated 1'}, seg
    page.locator('[data-esxi-filter="never"]').click()
    assert page.locator('[data-esxi-guest]').evaluate_all('rs => rs.map(r => r.dataset.esxiGuest)') == ['vm-3']
    page.locator('[data-esxi-filter="all"]').click()
    page.locator('[data-esxi-search]').fill('windows')
    assert page.locator('[data-esxi-guest]').evaluate_all('rs => rs.map(r => r.dataset.esxiGuest)') == ['vm-2']
    # the runs asked for are those of this host (the live runs of every host, limit=0, are the count
    # beside All migrations in the sidebar)
    asked = [u for u in app.server.urls if '/api/vmware/migrations?' in u and not u.endswith('?limit=0')]
    assert asked and all(u.endswith('?limit=50&vmware_id=v1') for u in asked), asked
    assert not app.errors, app.errors


def test_runtime_a_list_of_runs_that_could_not_be_read_is_not_never_migrated(esxi):
    app = esxi(extra={('GET', '/api/vmware/migrations'): (500, {'error': 'database is locked'})})
    page = app.page
    open_host(page)
    page.locator('[data-esxi-last="vm-3"] [data-esxi-last-state="error"]').wait_for(timeout=5000)
    assert page.get_by_text('Never migrated').count() == 0
    assert page.locator('[data-esxi-filter="never"]').count() == 0
    assert page.locator('[data-esxi-last="vm-3"] [data-esxi-last-state]').get_attribute('title') == 'database is locked'
    panel = _panel(page, 'vm-2')
    runs = panel.locator('[data-v2p-guest-migrations]')
    runs.locator('[data-cr-nc-state="error"]', has_text='database is locked').wait_for(timeout=3000)
    app.server.extra[('GET', '/api/vmware/migrations')] = (200, RUNS)
    runs.locator('[data-cr-nc-retry]').click()
    runs.locator('[data-esxi-run="m-done"]').wait_for(timeout=5000)
    page.locator('[data-esxi-last="vm-3"]', has_text='Never migrated').wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_the_selection_goes_to_the_bulk_dialog(esxi):
    app = esxi()
    page = app.page
    open_host(page)
    assert page.locator('[data-esxi-bulk-bar]').count() == 0
    page.locator('[data-esxi-bulk-pick="vm-2"]').check()
    bar = page.locator('[data-esxi-bulk-bar]')
    assert bar.locator('[data-esxi-bulk-count]').inner_text().strip() == '1 guest selected'
    # one guest can go on its own too
    assert bar.locator('[data-esxi-bulk-one]').count() == 1
    page.locator('[data-esxi-bulk-pick="vm-3"]').check()
    assert bar.locator('[data-esxi-bulk-count]').inner_text().strip() == '2 guests selected'
    assert bar.locator('[data-esxi-bulk-one]').count() == 0
    # a tick is no click on the row: no panel opened
    assert page.locator('[data-cr-sidepanel="esxi-guest"]').count() == 0
    _shot(page, 'esxi-page-selected.png')
    # select all takes what is shown: the guests that are off, after the filter
    page.locator('[data-esxi-bulk-clear]').click()
    page.locator('[data-esxi-filter="off"]').click()
    page.locator('[data-esxi-bulk-all]').check()
    assert bar.locator('[data-esxi-bulk-count]').inner_text().strip() == '2 guests selected'
    bar.locator('[data-esxi-bulk-open]').click()
    # the bulk wizard of the page (cr_esxi_bulk.js) names the guests it migrates
    page.locator('[data-esxi-bulk="2"]').wait_for(timeout=5000)
    sub = page.locator('[data-cr-upd-dialog="esxi-bulk"] .cr-sp-sub').inner_text()
    assert 'win2025' in sub and 'churn01' in sub and 'legacy01' not in sub
    assert not app.errors, app.errors


def test_runtime_a_search_or_a_filter_unticks_the_guests_it_hides(esxi):
    app = esxi()
    page = app.page
    open_host(page)
    page.locator('[data-esxi-bulk-pick="vm-2"]').check()
    page.locator('[data-esxi-bulk-pick="vm-3"]').check()
    bar = page.locator('[data-esxi-bulk-bar]')
    assert bar.locator('[data-esxi-bulk-count]').inner_text().strip() == '2 guests selected'
    # the search leaves win2025 in sight: churn01 goes out of the selection, not only out of view
    page.locator('[data-esxi-search]').fill('win2025')
    bar.locator('[data-esxi-bulk-count]', has_text='1 guest selected').wait_for(timeout=3000)
    page.locator('[data-esxi-search]').fill('')
    page.locator('[data-esxi-bulk-pick="vm-3"]').wait_for(timeout=3000)
    assert not page.locator('[data-esxi-bulk-pick="vm-3"]').is_checked()
    assert page.locator('[data-esxi-bulk-pick="vm-2"]').is_checked()
    # the guests that run hide win2025 as well: nothing is left to migrate
    page.locator('[data-esxi-filter="on"]').click()
    page.locator('[data-esxi-bulk-bar]').wait_for(state='detached', timeout=3000)
    assert not app.errors, app.errors


def test_runtime_migrate_in_a_row_opens_the_wizard_for_that_guest(esxi):
    app = esxi(extra={('GET', '/api/vmware/v1/vms/vm-2/migration-plan'): (200, {
        'source': {'name': 'win2025', 'power_state': 'POWERED_OFF', 'disks': [], 'nics': []},
        'method': 'SSHFS', 'requirements': [], 'esxi_host': '10.0.0.9'})})
    page = app.page
    open_host(page)
    page.locator('[data-esxi-row-migrate="vm-2"]').click()
    page.locator('[data-v2p-wizard="vm-2"]').wait_for(timeout=8000)
    assert ('GET', '/api/vmware/v1/vms/vm-2/migration-plan') in app.server.calls
    # the wizard of the page (cr_esxi_migrate.js) names the guest it migrates; the plan names no target
    # cluster, and it says so
    assert page.locator('[data-cr-upd-dialog="esxi-migrate"] .cr-sp-title').inner_text().strip() == 'Migrate win2025 to Proxmox VE'
    page.locator('[data-v2p-no-targets]').wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_a_power_action_asks_first_in_a_dialog_of_the_page(esxi):
    app = esxi(extra={('POST', '/api/vmware/v1/vms/vm-1/power/stop'): (200, {'message': 'ok'}),
                      ('POST', '/api/vmware/v1/vms/vm-3/power/start'): (200, {'message': 'ok'})})
    page = app.page
    open_host(page)
    page.locator('[data-esxi-row-menu="vm-1"]').click()
    menu = page.locator('[role="menu"]')
    items = [x.strip() for x in menu.locator('[role="menuitem"]').all_inner_texts()]
    assert items == ['Power off', 'Reset', 'Suspend'], items
    # the keyboard is in the menu, Escape hands it back
    assert page.evaluate('() => document.activeElement.dataset.esxiPower') == 'stop'
    page.keyboard.press('Escape')
    assert menu.count() == 0
    assert page.evaluate('() => document.activeElement.dataset.esxiRowMenu') == 'vm-1'
    page.locator('[data-esxi-row-menu="vm-1"]').click()
    page.locator('[data-esxi-power="stop"]').click()
    ask = page.locator('[data-cr-upd-dialog="nc-esxi-power"]')
    ask.wait_for(timeout=3000)
    assert 'Power off legacy01?' in ask.inner_text() and 'does not shut down first' in ask.inner_text()
    ask.locator('[data-cr-nc-confirm-cancel="esxi-power"]').click()
    assert not [c for c in app.server.calls if '/power/' in c[1]]
    page.locator('[data-esxi-row-menu="vm-1"]').click()
    page.locator('[data-esxi-power="stop"]').click()
    page.locator('[data-cr-nc-confirm-go="esxi-power"]').click()
    assert _wait_for_call(app, ('POST', '/api/vmware/v1/vms/vm-1/power/stop'))
    page.get_by_text('Power off: sent to the ESXi host').first.wait_for(timeout=3000)
    # powering on asks nothing
    page.locator('[data-esxi-row-menu="vm-3"]').click()
    page.locator('[data-esxi-power="start"]').click()
    assert _wait_for_call(app, ('POST', '/api/vmware/v1/vms/vm-3/power/start'))
    # and the browser was asked nothing at all
    assert app.dialogs == [], app.dialogs
    assert not app.errors, app.errors


def test_runtime_the_guest_panel_shows_its_runs_its_hardware_and_its_snapshots(esxi):
    app = esxi()
    page = app.page
    open_host(page)
    panel = _panel(page, 'vm-2')
    side = page.locator('[data-cr-sidepanel="esxi-guest"]')
    assert side.locator('.cr-sp-title').inner_text().strip() == 'win2025'
    assert side.locator('.cr-sp-sub').inner_text().strip() == 'Guest vm-2 on esx01 · Stopped'
    acts = [re.sub(r'\s+', ' ', x).strip() for x in panel.locator('.cr-esxi-sp-acts > button').all_inner_texts()]
    assert acts == ['Migrate', 'Power on', 'Snapshot'], acts
    # the runs of this guest, newest first, with what they left undone
    runs = panel.locator('[data-v2p-guest-migrations]')
    assert runs.locator('[data-esxi-run]').evaluate_all('rs => rs.map(r => r.dataset.esxiRun)') == ['m-done', 'm-old']
    assert runs.locator('[data-esxi-run="m-done"] [data-v2p-warnings]').inner_text().strip() == WARNING
    assert 'VM 124, Downtime 1 min 20 s' in runs.locator('[data-esxi-run="m-done"]').inner_text()
    assert runs.locator('[data-esxi-run="m-old"] .cr-esxi-run-err').inner_text().strip() == 'no space left on local-lvm'
    hw = panel.locator('[data-cr-nc-kv="esxi-hw"]')
    hw.wait_for(timeout=5000)
    row = lambda k: re.sub(r'\s+', ' ', hw.locator(f'[data-cr-nc-k="{k}"] dd').inner_text()).strip()  # noqa: E731
    assert row('cpu') == '2 sockets × 2 cores, 8 GiB'
    assert row('fw') == 'UEFI, Secure Boot on, no TPM'
    assert row('ctrl') == 'PVSCSI, as PVSCSI in Proxmox VE'
    assert row('net') == 'VMXNET 3 on VM Network E1000e on Backup'
    assert row('disks') == 'Hard disk 1, 40.0 GB, thin, datastore1 Hard disk 2, 4.0 GB, datastore1'
    assert row('tools') == 'Not running' and row('hwv') == 'vmx-21'
    snaps = panel.locator('[data-esxi-snaps]')
    snaps.locator('[data-esxi-snap="snapshot-11"]').wait_for(timeout=5000)
    assert 'before-update' in snaps.inner_text() and 'patch day' in snaps.inner_text()
    # folded: what changes the guest on the host
    assert panel.locator('[data-esxi-change]').get_attribute('data-esxi-change') == 'closed'
    assert panel.locator('[data-esxi-rename]').count() == 0
    assert side.locator('[data-esxi-panel-read]').inner_text().startswith('Read at ')
    _shot(page, 'esxi-page-guest-panel.png')
    # Open leads to the run on the Migrations tab
    runs.locator('[data-esxi-run-open="m-done"]').click()
    page.locator('[data-esxi-tab="migrations"][aria-selected="true"]').wait_for(timeout=3000)
    assert _wait_for_call(app, ('GET', '/api/vmware/migrations/m-done'))
    assert page.locator('[data-cr-sidepanel="esxi-guest"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_next_row_opens_in_the_same_panel_and_a_guest_that_cannot_be_read_says_so(esxi):
    app = esxi(extra={('GET', '/api/vmware/v1/vms/vm-3'): (403, {'error': 'Permission denied: You do not have access to this VM'}),
                      ('GET', '/api/vmware/v1/vms/vm-3/snapshots'): (500, {'error': 'snapshot listing failed'})})
    page = app.page
    open_host(page)
    _panel(page, 'vm-2').locator('[data-cr-nc-kv="esxi-hw"]').wait_for(timeout=5000)
    panel = _panel(page, 'vm-3')
    assert page.locator('[data-cr-sidepanel="esxi-guest"]').count() == 1
    err = panel.locator('[data-cr-nc-state="error"][data-cr-nc-for="esxi-hw"]')
    err.wait_for(timeout=5000)
    assert 'Permission denied: You do not have access to this VM' in err.inner_text()
    # nothing of the guest before shows under this one's name
    assert panel.locator('[data-cr-nc-kv="esxi-hw"]').count() == 0
    assert page.locator('[data-cr-sidepanel="esxi-guest"] .cr-sp-title').inner_text().strip() == 'churn01'
    snaps = panel.locator('[data-esxi-snaps="error"]')
    snaps.wait_for(timeout=5000)
    assert 'snapshot listing failed' in snaps.inner_text()
    assert snaps.locator('[data-esxi-snap-add]').count() == 0
    assert not app.errors, app.errors


def test_runtime_snapshots_are_taken_in_a_dialog_and_deleted_after_a_question(esxi):
    app = esxi(extra={('POST', '/api/vmware/v1/vms/vm-2/snapshots'): (201, {'message': 'Snapshot created'}),
                      ('DELETE', '/api/vmware/v1/vms/vm-2/snapshots/snapshot-11'): (200, {'message': 'Snapshot deleted'})})
    page = app.page
    open_host(page)
    panel = _panel(page, 'vm-2')
    panel.locator('[data-esxi-snap="snapshot-11"]').wait_for(timeout=5000)
    reads_before = app.server.calls.count(('GET', '/api/vmware/v1/vms/vm-2/snapshots'))
    panel.locator('[data-esxi-snap-new]').click()
    dlg = page.locator('[data-cr-upd-dialog="esxi-snap"]')
    dlg.wait_for(timeout=3000)
    name = dlg.locator('[data-esxi-snap-name]')
    assert re.fullmatch(r'before-migration-\d{8}-\d{4}', name.input_value()), name.input_value()
    name.fill('pre-cutover')
    dlg.locator('[data-esxi-snap-desc]').fill('before the switchover')
    dlg.locator('[data-esxi-snap-create]').click()
    assert _wait_for_call(app, ('POST', '/api/vmware/v1/vms/vm-2/snapshots'))
    assert _sent(app, '/api/vmware/v1/vms/vm-2/snapshots')[-1] == {'name': 'pre-cutover', 'description': 'before the switchover'}
    dlg.wait_for(state='detached', timeout=3000)
    for _ in range(30):
        if app.server.calls.count(('GET', '/api/vmware/v1/vms/vm-2/snapshots')) > reads_before:
            break
        page.wait_for_timeout(100)
    assert app.server.calls.count(('GET', '/api/vmware/v1/vms/vm-2/snapshots')) > reads_before
    panel.locator('[data-esxi-snap-del="snapshot-11"]').click()
    ask = page.locator('[data-cr-upd-dialog="nc-esxi-snap-del"]')
    ask.wait_for(timeout=3000)
    assert 'Delete the snapshot before-update?' in ask.inner_text()
    assert ('DELETE', '/api/vmware/v1/vms/vm-2/snapshots/snapshot-11') not in app.server.calls
    ask.locator('[data-cr-nc-confirm-go="esxi-snap-del"]').click()
    assert _wait_for_call(app, ('DELETE', '/api/vmware/v1/vms/vm-2/snapshots/snapshot-11'))
    assert app.dialogs == [], app.dialogs
    assert not app.errors, app.errors


def test_runtime_changes_on_the_host_are_folded_and_send_only_what_changed(esxi):
    app = esxi(extra={('PUT', '/api/vmware/v1/vms/vm-2/config'): (200, {'message': 'VM configuration updated'}),
                      ('PUT', '/api/vmware/v1/vms/vm-2/network'): (200, {'message': "Network changed to 'DMZ'"}),
                      ('POST', '/api/vmware/v1/vms/vm-2/rename'): (200, {'message': 'ok'}),
                      ('DELETE', '/api/vmware/v1/vms/vm-2'): (200, {'message': 'VM deleted'})})
    page = app.page
    open_host(page)
    panel = _panel(page, 'vm-2')
    panel.locator('[data-cr-nc-kv="esxi-hw"]').wait_for(timeout=5000)
    # it opens without a mouse
    panel.locator('[data-esxi-change-toggle]').focus()
    page.keyboard.press('Enter')
    panel.locator('[data-esxi-change="open"]').wait_for(timeout=2000)
    _shot(page, 'esxi-page-guest-change.png')
    # settings: what was typed shows in the edit bar, the save sends that and nothing else
    panel.locator('[data-esxi-cfg="cpu"]').fill('2')
    bar = panel.locator('[data-cr-nc-editbar="esxi-cfg"]')
    bar.wait_for(timeout=2000)
    assert bar.locator('[data-cr-nc-count]').get_attribute('data-cr-nc-count') == '1'
    bar.locator('[data-cr-nc-save="esxi-cfg"]').click()
    assert _wait_for_call(app, ('PUT', '/api/vmware/v1/vms/vm-2/config'))
    assert _sent(app, '/api/vmware/v1/vms/vm-2/config')[-1] == {'cpu_count': 2}
    # the network of the second NIC goes by its device key, not as the first one
    panel.locator('[data-esxi-nic="4001"]').select_option('DMZ')
    panel.locator('[data-cr-nc-save="esxi-net"]').click()
    assert _wait_for_call(app, ('PUT', '/api/vmware/v1/vms/vm-2/network'))
    assert _sent(app, '/api/vmware/v1/vms/vm-2/network') == [{'nic_key': 4001, 'network': 'DMZ'}]
    # rename in a dialog of its own
    panel.locator('[data-esxi-rename]').click()
    dlg = page.locator('[data-cr-upd-dialog="esxi-rename"]')
    dlg.locator('[data-esxi-name="rename"]').fill('win2025-old')
    dlg.locator('[data-esxi-name-go="rename"]').click()
    assert _wait_for_call(app, ('POST', '/api/vmware/v1/vms/vm-2/rename'))
    assert _sent(app, '/api/vmware/v1/vms/vm-2/rename')[-1] == {'name': 'win2025-old'}
    dlg.wait_for(state='detached', timeout=3000)
    # delete: only once the name is typed
    panel.locator('[data-esxi-delete]').click()
    ask = page.locator('[data-cr-upd-dialog="nc-esxi-delete"]')
    go = ask.locator('[data-cr-nc-confirm-go="esxi-delete"]')
    assert go.is_disabled()
    ask.locator('[data-esxi-delete-name]').fill('win202')
    assert go.is_disabled()
    ask.locator('[data-esxi-delete-name]').fill('win2025')
    go.click()
    assert _wait_for_call(app, ('DELETE', '/api/vmware/v1/vms/vm-2'))
    page.locator('[data-cr-sidepanel="esxi-guest"]').wait_for(state='detached', timeout=3000)
    assert app.dialogs == [], app.dialogs
    assert not app.errors, app.errors


def test_runtime_a_guest_that_runs_cannot_be_deleted_and_has_its_console(esxi):
    app = esxi()
    page = app.page
    open_host(page)
    panel = _panel(page, 'vm-1')
    panel.locator('[data-cr-nc-kv="esxi-hw"]').wait_for(timeout=5000)
    acts = [re.sub(r'\s+', ' ', x).strip() for x in panel.locator('.cr-esxi-sp-acts > button').all_inner_texts()]
    assert acts == ['Migrate', 'Power off', 'Snapshot'], acts
    panel.locator('[data-esxi-change-toggle]').click()
    assert panel.locator('[data-esxi-delete]').is_disabled()
    assert 'Power the guest off first.' in panel.locator('[data-cr-nc-danger="esxi-delete"]').inner_text()
    assert panel.locator('[data-esxi-console]').count() == 1
    assert panel.locator('[data-cr-nc-state="warning"][data-cr-nc-for="esxi-cfg-on"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_the_host_goes_after_a_question_that_shows_a_refusal(esxi):
    app = esxi(extra={('DELETE', '/api/vmware/v1'): (409, {'error': 'A bulk migration of this server is running'})})
    page = app.page
    open_host(page)
    page.locator('[data-esxi-host-menu]').click()
    page.locator('[data-esxi-remove]').click()
    ask = page.locator('[data-cr-upd-dialog="nc-esxi-remove"]')
    ask.wait_for(timeout=3000)
    assert 'Remove the ESXi host esx01?' in ask.inner_text() and 'The history of the migrations stays stored.' in ask.inner_text()
    ask.locator('[data-cr-nc-confirm-go="esxi-remove"]').click()
    ask.locator('[data-cr-nc-state="error"]', has_text='A bulk migration of this server is running').wait_for(timeout=3000)
    assert page.locator('[data-cr-esxi="v1"]').count() == 1
    app.server.extra[('DELETE', '/api/vmware/v1')] = (200, {'message': 'deleted'})
    app.server.extra[('GET', '/api/vmware')] = (200, [])
    ask.locator('[data-cr-nc-confirm-go="esxi-remove"]').click()
    page.locator('[data-cr-esxi="v1"]').wait_for(state='detached', timeout=3000)
    assert app.dialogs == [], app.dialogs
    assert not app.errors, app.errors


def test_runtime_what_the_account_may_not_do_is_not_offered(esxi):
    app = esxi(admin=False, permissions=['vmware.view', 'vmware.vm.view'])
    page = app.page
    open_host(page)
    assert _heads(page) == ['name', 'state', 'os', 'cpu', 'mem']
    head = page.locator('[data-cr-objhead="esxi"]')
    assert head.locator('[data-esxi-edit]').count() == 0 and head.locator('[data-esxi-host-menu]').count() == 0
    # the runs are not read without the right to read them
    assert not [u for u in app.server.urls if '/api/vmware/migrations' in u]
    panel = _panel(page, 'vm-1')
    panel.locator('[data-cr-nc-kv="esxi-hw"]').wait_for(timeout=5000)
    assert panel.locator('.cr-esxi-sp-acts').count() == 0
    assert panel.locator('[data-v2p-guest-migrations]').count() == 0 and panel.locator('[data-esxi-snaps]').count() == 0
    # a guest that runs keeps its console; nothing else changes it
    panel.locator('[data-esxi-change-toggle]').click()
    assert panel.locator('[data-esxi-console]').count() == 1
    for hook in ('data-esxi-rename', 'data-esxi-clone', 'data-esxi-delete', 'data-esxi-cfg'):
        assert panel.locator(f'[{hook}]').count() == 0, hook
    # a guest that is off has nothing to change here
    panel = _panel(page, 'vm-3')
    assert panel.locator('[data-esxi-change]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_read_only_standby_shows_everything_and_offers_no_change(esxi):
    app = esxi(role='standby')
    page = app.page
    open_host(page)
    assert _heads(page) == ['name', 'state', 'os', 'cpu', 'mem', 'last']
    assert page.locator('[data-esxi-last="vm-2"]', has_text='Completed with warnings').count() == 1
    assert page.locator('[data-esxi-edit]').count() == 0 and page.locator('[data-esxi-host-menu]').count() == 0
    panel = _panel(page, 'vm-1')
    panel.locator('[data-v2p-guest-migrations] [data-esxi-run="m-hold"]').wait_for(timeout=5000)
    assert panel.locator('.cr-esxi-sp-acts').count() == 0
    panel.locator('[data-esxi-change-toggle]').click()
    # the console of a guest that runs is the active's (#625)
    assert panel.locator('[data-esxi-console]').count() == 0
    assert panel.locator('[data-ha-on-active]').count() == 1
    assert not [c for c in app.server.calls if c[0] != 'GET' and c[1].startswith('/api/vmware') and not c[1].endswith('/watch')]
    assert not app.errors, app.errors


def test_runtime_not_migrated_needs_every_run_of_the_host(esxi):
    app = esxi()
    page = app.page

    def _older_left(route, request):
        # more runs than the first page holds: the older ones are not read
        route.fulfill(status=200, body=json.dumps(RUNS), headers={'Content-Type': 'application/json', 'X-History-More': '1'})
    page.route(re.compile(r'.*/api/vmware/migrations\?limit=\d+&vmware_id=v1$'), _older_left)
    open_host(page)
    page.locator('[data-esxi-last="vm-3"]', has_text='None among the runs read').wait_for(timeout=5000)
    assert sorted(b.get_attribute('data-esxi-filter') for b in page.locator('[data-esxi-filter]').all()) == ['all', 'off', 'on']
    assert not app.errors, app.errors


def test_runtime_a_ticked_guest_that_a_new_read_moves_out_of_the_filter_is_unticked(esxi):
    app = esxi(extra={('POST', '/api/vmware/v1/vms/vm-1/power/stop'): (200, {'message': 'ok'})})
    page = app.page
    open_host(page)
    page.locator('[data-esxi-filter="on"]').click()
    page.locator('[data-esxi-bulk-pick="vm-1"]').check()
    page.locator('[data-esxi-bulk-count="1"]').wait_for(timeout=3000)
    # powered off: the next read of the guests has it off, and Powered on no longer shows it
    app.server.extra[('GET', '/api/vmware/v1/vms')] = (200, [dict(GUESTS[0], power_state='POWERED_OFF')] + GUESTS[1:])
    page.locator('[data-esxi-row-menu="vm-1"]').click()
    page.locator('[data-esxi-power="stop"]').click()
    page.locator('[data-cr-nc-confirm-go="esxi-power"]').click()
    page.locator('[data-esxi-guest="vm-1"]').wait_for(state='detached', timeout=8000)
    # the bar counts and migrates only what is in sight
    page.locator('[data-esxi-bulk-bar]').wait_for(state='detached', timeout=3000)
    page.locator('[data-esxi-filter="all"]').click()
    assert not page.locator('[data-esxi-bulk-pick="vm-1"]').is_checked()
    assert not app.errors, app.errors


def test_runtime_the_clone_takes_the_name_it_proposes(esxi):
    app = esxi(extra={('POST', '/api/vmware/v1/vms/vm-2/clone'): (200, {'message': 'ok'})})
    page = app.page
    open_host(page)
    panel = _panel(page, 'vm-2')
    panel.locator('[data-cr-nc-kv="esxi-hw"]').wait_for(timeout=5000)
    panel.locator('[data-esxi-change-toggle]').click()
    panel.locator('[data-esxi-clone]').click()
    dlg = page.locator('[data-cr-upd-dialog="esxi-clone"]')
    assert dlg.locator('[data-esxi-name="clone"]').input_value() == 'win2025-clone'
    dlg.locator('[data-esxi-name-go="clone"]').click()
    assert _wait_for_call(app, ('POST', '/api/vmware/v1/vms/vm-2/clone'))
    assert _sent(app, '/api/vmware/v1/vms/vm-2/clone')[-1] == {'name': 'win2025-clone'}
    dlg.wait_for(state='detached', timeout=3000)
    # a rename still needs a name of its own
    panel.locator('[data-esxi-rename]').click()
    assert page.locator('[data-cr-upd-dialog="esxi-rename"] [data-esxi-name-go="rename"]').is_disabled()
    assert not app.errors, app.errors


def test_runtime_a_network_change_the_host_refused_stays_picked(esxi):
    app = esxi(extra={('PUT', '/api/vmware/v1/vms/vm-2/network'): (500, {'error': 'the port group DMZ is full'})})
    page = app.page
    open_host(page)
    panel = _panel(page, 'vm-2')
    panel.locator('[data-cr-nc-kv="esxi-hw"]').wait_for(timeout=5000)
    panel.locator('[data-esxi-change-toggle]').click()
    panel.locator('[data-esxi-nic="4001"]').select_option('DMZ')
    panel.locator('[data-cr-nc-save="esxi-net"]').click()
    assert _wait_for_call(app, ('PUT', '/api/vmware/v1/vms/vm-2/network'))
    page.get_by_text('the port group DMZ is full').first.wait_for(timeout=3000)
    page.wait_for_timeout(300)
    # still picked, for another try
    assert panel.locator('[data-esxi-nic="4001"]').input_value() == 'DMZ'
    assert panel.locator('[data-cr-nc-save="esxi-net"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_it_speaks_german(esxi):
    app = esxi(language='de')
    page = app.page
    open_host(page)
    tabs = [re.sub(r'\s+', ' ', x).strip() for x in page.locator('[data-cr-tabs="esxi"] [role="tab"]').all_inner_texts()]
    assert tabs == ['Gäste3', 'Migrationen1 wartet', 'Quelle'], tabs
    assert page.locator('[data-esxi-last="vm-3"]').inner_text().strip() == 'Noch nie migriert'
    assert re.sub(r'\s+', ' ', page.locator('[data-esxi-last="vm-1"]').inner_text()) .strip() == 'Wartet auf Umschalten 82%'
    page.locator('[data-esxi-bulk-pick="vm-2"]').check()
    page.locator('[data-esxi-bulk-pick="vm-3"]').check()
    assert 'Gemeinsam migrieren' in page.locator('[data-esxi-bulk-bar]').inner_text()
    _shot(page, 'esxi-page-de.png')
    panel = _panel(page, 'vm-2')
    panel.locator('[data-cr-nc-kv="esxi-hw"]').wait_for(timeout=5000)
    text = page.locator('[data-cr-sidepanel="esxi-guest"]').inner_text()
    for word in ('Migrationen dieses Gastes', 'Hardware auf ESXi', 'Am ESXi-Host ändern', 'Gast vm-2 auf esx01', '2 Sockel × 2 Kerne'):
        assert word.lower() in text.lower(), word
    for english in ('Never migrated', 'Hardware on ESXi', 'Change on the ESXi host', 'Guest vm-2'):
        assert english not in page.evaluate('() => document.body.innerText'), english
    assert not app.errors, app.errors
