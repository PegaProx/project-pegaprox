"""The migrations of an ESXi host and All migrations in Corporate Redesigned (web/src/cr_esxi_runs.js).

- the Migrations tab of the ESXi page is a table: guest and start, a status in words, the progress, the
  target (with the cause where a run stopped) and the downtime as a person reads it; what holds for its
  switchover comes first and is marked, a bulk run is one row that opens to its guests (the guests'
  runs are not listed twice), with the rest of the run cancelled from there after a question
- filters with counts (running, completed, problems), a search, Show older while the server says more
- a run opens in a panel on the right: the switchover of a run that holds for it (asked first, the
  server's refusal said in the dialog), its phases with the hold and what the mode skipped, its disks,
  key figures, what it left (warnings, the Windows outcome, the error) and its whole log in pieces
- a list that could not be read says so and is not "no migrations"; a read-only standby and an account
  that may not migrate see everything and are offered no switchover
- All migrations in the sidebar of the ESXi section counts what runs and waits over every host, and
  its page lists the runs of every host with their source and a filter by host

Source checks read web/src; the runtime tests drive the built bundle in headless Chromium against the
fake server of tests/test_ha_ui.py and skip without Playwright. MK Dec 2026
"""
import datetime
import json
import os
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from test_ha_ui import CLUSTER, VM, _FakeServer, _wait_for_call, browser  # noqa: F401
from test_corp_redesigned_guard_ui import _GuardApp
import test_esxi_page_corp_redesigned_ui as P

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
GiB = 1024 ** 3
LAYOUT = 'corporate-redesigned'
SERVER2 = dict(P.SERVER, id='v2', name='esx02', host='10.0.0.12')


def _t(clock):
    return f'2026-12-16T{clock}'


def _times(*spans):
    """(phase, start, end) as clock times of the day, end None while it runs"""
    def sec(c):
        h, m, s = map(int, c.split(':'))
        return h * 3600 + m * 60 + s
    return {ph: {'start': _t(a), 'end': _t(b) if b else None, 'duration': (sec(b) - sec(a)) if b else None}
            for ph, a, b in spans}


def _run(mid, vm_id, name, status, phase, progress, started, **kw):
    out = {'id': mid, 'vmware_id': 'v1', 'vm_id': vm_id, 'vm_name': name, 'target_cluster': 'c1', 'target_node': 'pve1',
           'target_storage': 'local-lvm', 'proxmox_vmid': None, 'phase': phase, 'status': status, 'progress': progress,
           'error': None, 'wait_for_confirmation': False, 'awaiting_confirmation': phase == 'awaiting_confirmation',
           'started_at': started, 'completed_at': None, 'disk_progress': {}, 'phase_times': {},
           'total_downtime_seconds': None, 'warnings': [], 'log': [],
           'config': {'transfer_mode': 'vmkfstools_clone', 'start_after': True, 'remove_source': False}}
    out.update(kw)
    return out


def _disk(copied, total):
    return {'copied': copied * GiB, 'total': total * GiB, 'pct': round(copied / total * 100, 1)}


HOLD = _run('m-hold', 'vm-1', 'legacy01', 'running', 'awaiting_confirmation', 82, _t('12:45:00'), proxmox_vmid=123,
            wait_for_confirmation=True,
            config={'transfer_mode': 'snapshot_zero', 'start_after': True, 'remove_source': True},
            phase_times=_times(('planning', '12:45:00', '12:45:07'), ('pre_sync', '12:45:07', '12:53:39'),
                               ('delta_sync', '12:53:39', '12:54:20'), ('awaiting_confirmation', '12:54:20', None)),
            disk_progress={'Hard disk 1': _disk(40, 40), 'Hard disk 2': _disk(4, 4)},
            log=['[12:45:00] === V2P migration legacy01 -> pve1/local-lvm (snapshot_zero) ===', '[12:45:00] Phase: planning'])
B_DONE = _run('m-b1', 'vm-3', 'churn01', 'completed', 'completed', 100, _t('12:40:05'), proxmox_vmid=124,
              total_downtime_seconds=31, completed_at=_t('12:52:10'))
B_RUN = _run('m-b2', 'vm-2', 'win2025', 'running', 'pre_sync', 42, _t('12:41:00'), proxmox_vmid=125,
             phase_times=_times(('planning', '12:41:00', '12:41:09'), ('pre_sync', '12:41:09', None)),
             disk_progress={'Hard disk 1': _disk(17, 40), 'Hard disk 2': _disk(0, 4)})
WARNING = 'The source VM was left powered off: start it on the ESXi host if it is still needed'
DONE = _run('m-done', 'vm-2', 'win2025', 'completed', 'completed', 100, '2026-11-28T13:52:00', proxmox_vmid=121,
            total_downtime_seconds=80.2, warnings=[WARNING], completed_at='2026-11-28T14:20:00',
            two_stage={'on': True, 'state': 'switched', 'boot_disk': 'scsi0', 'why': ''},
            phase_times=_times(('planning', '13:52:00', '13:52:10'), ('pre_sync', '13:52:10', '14:10:00'),
                               ('delta_sync', '14:10:00', '14:11:00'), ('cutover', '14:11:00', '14:11:20'),
                               ('verify', '14:11:20', '14:15:00'), ('cleanup', '14:15:00', '14:20:00'),
                               ('completed', '14:20:00', None)))
MIRROR = _run('m-mirror', 'vm-3', 'churn01', 'completed', 'completed', 100, '2026-11-26T22:10:00', proxmox_vmid=120,
              total_downtime_seconds=3254.373086452484, config={'transfer_mode': 'sshfs_boot', 'start_after': True},
              phase_times=_times(('planning', '22:10:00', '22:10:10'), ('cutover', '22:10:10', '23:05:00'),
                                 ('completed', '23:05:00', None)))
FAILED = _run('m-old', 'vm-2', 'win2025', 'failed', 'failed', 12, '2026-11-20T10:34:00', error='no space left on local-lvm',
              phase_times=_times(('planning', '10:34:00', '10:34:08'), ('pre_sync', '10:34:08', '10:40:00'),
                                 ('failed', '10:40:00', None)))
CUT = _run('m-cut', 'vm-1', 'legacy01', 'interrupted', 'pre_sync', 23, '2026-11-27T14:02:00',
           phase_times=_times(('planning', '14:02:00', '14:02:09'), ('pre_sync', '14:02:09', None)))
ELSEWHERE = _run('m-v2', 'vm-7', 'app02', 'running', 'delta_sync', 91, _t('11:00:00'), vmware_id='v2', target_node='pve2',
                 phase_times=_times(('planning', '11:00:00', '11:00:05'), ('pre_sync', '11:00:05', '12:30:00'),
                                    ('delta_sync', '12:30:00', None)))
RUNS = [HOLD, B_RUN, B_DONE, ELSEWHERE, DONE, CUT, MIRROR, FAILED]
BULK = {'id': 'r1', 'vmware_id': 'v1', 'vmware_name': 'esx01', 'user': 'admin', 'mine': True, 'width': 2,
        'settings': {'target_cluster': 'c1', 'target_node': 'pve1', 'target_storage': 'local-lvm', 'transfer_mode': 'vmkfstools_clone'},
        'state': 'running', 'reason': '', 'cancelled_by': '', 'holds_password': True,
        'created': int(datetime.datetime(2026, 12, 16, 12, 40).timestamp()), 'finished': None, 'total': 3,
        'counts': {'done': 1, 'migrating': 1, 'wait': 1}, 'current': ['vm-2'], 'may_cancel': True,
        'items': [{'vm_id': 'vm-3', 'name': 'churn01', 'state': 'done', 'note': '', 'migration_id': 'm-b1', 'proxmox_vmid': 124,
                   'phase': 'completed', 'progress': 100, 'began': 1, 'ended': 2, 'custom_network': False, 'custom_storage': False},
                  {'vm_id': 'vm-2', 'name': 'win2025', 'state': 'migrating', 'note': '', 'migration_id': 'm-b2', 'proxmox_vmid': 125,
                   'phase': 'pre_sync', 'progress': 42, 'began': 3, 'ended': None, 'custom_network': False, 'custom_storage': False},
                  {'vm_id': 'vm-4', 'name': 'db01', 'state': 'wait', 'note': '', 'migration_id': None, 'proxmox_vmid': None,
                   'phase': None, 'progress': 0, 'began': None, 'ended': None, 'custom_network': False, 'custom_storage': False}]}
LOG = ['[12:45:00] === V2P migration legacy01 -> pve1/local-lvm (snapshot_zero) ===', '[12:45:00] Phase: planning',
       '[12:45:07] Phase: pre_sync', '[12:45:07] snapshot copy of Hard disk 1 (40 GiB) on the ESXi host',
       '[12:53:39] Phase: delta_sync', '[12:54:20] Phase: awaiting_confirmation',
       '[12:54:20] === HOLD FOR CONFIRMATION: disks are staged and the source VM is STILL RUNNING on ESXi. ===',
       '[12:54:20] ERROR example of a line in red']


class _RunsServer(_FakeServer):
    """The fake server of test_ha_ui with the migration list and the bulk runs answered as their routes
    answer: vmware_id narrows them to one host, limit=0 leaves the stored runs out, items=1 adds the
    guests of a run. A test that sets its own answer in extra gets that one"""

    def __init__(self, runs=None, bulks=None, more=False, **kw):
        super().__init__(**kw)
        self.runs = list(RUNS if runs is None else runs)
        self.bulks = list([BULK] if bulks is None else bulks)
        self.more = more

    def handle(self, route):
        req = route.request
        parts = urlsplit(req.url)
        path = parts.path
        if req.method != 'GET' or path not in ('/api/vmware/migrations', '/api/vmware/bulk-migrate') or ('GET', path) in self.extra:
            return super().handle(route)
        self.calls.append(('GET', path))
        self.urls.append(req.url)
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        host = q.get('vmware_id', '')
        if path == '/api/vmware/migrations':
            rows = [m for m in self.runs if not host or m['vmware_id'] == host]
            if q.get('limit') == '0':
                rows = [m for m in rows if m['status'] == 'running']
            return route.fulfill(status=200, body=json.dumps(rows), headers={
                'Content-Type': 'application/json', 'X-History-More': '1' if self.more and q.get('limit') != '0' else '0'})
        runs = [dict(b) for b in self.bulks if not host or b['vmware_id'] == host]
        if q.get('items') != '1':
            for b in runs:
                b.pop('items', None)
        return route.fulfill(status=200, body=json.dumps({'runs': runs}), headers={'Content-Type': 'application/json'})


def reads(extra=None):
    out = P.reads()
    out.pop(('GET', '/api/vmware/migrations'), None)
    out.pop(('GET', '/api/vmware/bulk-migrate'), None)
    out[('GET', '/api/vmware')] = (200, [P.SERVER, SERVER2])
    for m in RUNS:
        out[('GET', f"/api/vmware/migrations/{m['id']}")] = (200, m)
        lines = LOG if m['id'] == 'm-hold' else [f"[{m['started_at'][11:19]}] Phase: planning"]
        out[('GET', f"/api/vmware/migrations/{m['id']}/log")] = (200, {
            'id': m['id'], 'offset': 0, 'lines': lines, 'next': len(lines), 'total': len(lines), 'dropped': 0,
            'status': m['status'], 'running': m['status'] == 'running'})
    out.update(extra or {})
    return out


@pytest.fixture
def runs(browser):  # noqa: F811
    apps = []

    def _open(language='en', extra=None, theme='', runs=None, bulks=None, more=False, **kw):
        kw.setdefault('role', 'standalone')
        server = _RunsServer(runs=runs, bulks=bulks, more=more, layout=LAYOUT, language=language, extra=reads(extra),
                             clusters=[CLUSTER], resources=[VM], **kw)
        app = _GuardApp(browser, server, corp_theme=theme)
        app.dialogs = []
        app.page.on('dialog', lambda d: (app.dialogs.append(d.message), d.dismiss()))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def open_tab(page):
    P.open_host(page)
    page.locator('[data-esxi-tab="migrations"]').click()
    page.locator('[data-cr-table="esxi-runs"] [data-esxi-mig="m-hold"]').wait_for(timeout=8000)


def open_run(page, mid):
    page.locator(f'[data-esxi-mig="{mid}"]').click()
    panel = page.locator(f'[data-cr-esxi-run="{mid}"]')
    panel.wait_for(timeout=5000)
    return panel


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


def _rows(page, table='esxi-runs'):
    return page.locator(f'[data-cr-table="{table}"] tbody > tr.cr-row').evaluate_all(
        'rs => rs.map(r => r.dataset.esxiMig || ("bulk:" + r.dataset.esxiGroupRow))')


def _cell(page, mid, col, table='esxi-runs'):
    heads = page.locator(f'[data-cr-table="{table}"] thead th').evaluate_all('ths => ths.map(th => th.dataset.crCol)')
    td = page.locator(f'[data-cr-table="{table}"] [data-esxi-mig="{mid}"] td:nth-child({heads.index(col) + 1})')
    return re.sub(r'\s+', ' ', td.inner_text()).strip()


def _steps(panel):
    return panel.locator('[data-v2p-step]').evaluate_all('els => els.map(e => [e.dataset.v2pStep, e.dataset.v2pStepState])')


# --- source ------------------------------------------------------------------------------------

def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.group(1), m.start()) for m in re.finditer(r'^            ([a-z]{2}): \{', src, re.M)]
    ends = [pos for _, pos in starts[1:]] + [len(src)]
    return {lang: src[pos:end] for (lang, pos), end in zip(starts, ends)}


def test_every_word_is_in_english_and_german_once_ahead_of_the_pinned_chain():
    src = _read('web', 'src', 'cr_esxi_runs.js') + _read('web', 'src', 'cr_esxi.js')
    keys = sorted(set(re.findall(r"t\('([A-Za-z0-9]+)'\)", src)) | set(re.findall(r"'(crEsxi[A-Za-z]+)'", src)))
    assert len(keys) > 120, len(keys)
    blocks = _blocks()
    for lang in ('en', 'de'):
        block = blocks[lang]
        chain = block.index('// LW Oct 2026 (#625) - the banners of a group that fails over automatically')
        for key in keys:
            found = [m for m in re.finditer(rf"^\s*{key}: ['\"]((?:[^'\"\\]|\\.)*)['\"],$", block, re.M)]
            assert len(found) == 1, (lang, key, len(found))
            if key.startswith('crEsxi'):
                assert found[0].start() < chain, (lang, key)
            assert chr(0x2014) not in found[0].group(1), (lang, key)
    for key in (k for k in keys if k.startswith('crEsxi')):
        marks = [set(re.findall(r'\{[a-z]+\}', re.search(rf"^\s*{key}: '((?:[^'\\]|\\.)*)',$", blocks[lang], re.M).group(1)))
                 for lang in ('en', 'de')]
        assert marks[0] == marks[1], (key, marks)


def test_the_view_reads_and_writes_nothing_itself():
    src = _read('web', 'src', 'cr_esxi_runs.js')
    for call in ('authFetch', 'fetch(', 'localStorage', 'sessionStorage', 'confirm(', 'prompt(', 'alert(', 'API_URL'):
        assert call not in src, call
    assert chr(0x2014) not in src
    assert not re.search(r"t\('[A-Za-z]+'\)\s*\|\|", src)
    dash = _read('web', 'src', 'dashboard.js')
    kit = dash[dash.index('const crEsxiRunKit = isCorpRedesigned ? {'):]
    kit = kit[:kit.index('} : undefined;')]
    # the writes go through the dashboard, the log through the same reader Modern has
    for part in ('cutover: esxiCutover', 'cancelBulk: esxiCancelBulk', 'logReader: authFetch', "mayMigrate: can('vmware.vm.migrate')"):
        assert part in kit, part
    assert 'function useEsxiMigrationLog(mid, running, authFetch)' in dash
    assert '<CrEsxiAllRuns esxi={crEsxiAll} />' in dash and '<CrEsxiAllRunsEntry active={sidebarEsxiRuns}' in dash
    # the old Tasks & Events view is Modern's only
    assert "{vmwareActiveTab === 'tasks' && !isCorpRedesigned && (" in dash
    # the file is built and shipped
    assert '    cr_esxi_runs.js\n' in _read('web', 'Dev', 'build.sh')
    assert '"web/src/cr_esxi_runs.js"' in _read('version.json')


def test_the_markup_uses_classes_the_redesign_has():
    from test_ha_ui import _classes
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    missing = sorted(n for n in _classes(_read('web', 'src', 'cr_esxi_runs.js')) if n not in have)
    assert not missing, missing


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('function CrEsxiRunsView(', 'function CrEsxiAllRuns(', 'data-esxi-all-runs', "crEsxiAllRuns:'All migrations'"):
        assert needle in bundle, needle
    de = json.loads(_read('web', 'i18n', 'de.json'))
    assert de['crEsxiAllRuns'] == 'Alle Migrationen' and de['crEsxiPhPreSync'] == 'Vorab-Kopie'


# --- runtime -----------------------------------------------------------------------------------

def test_runtime_the_tab_lists_the_runs_of_the_host_with_a_bulk_run_as_one_row(runs):
    app = runs()
    page = app.page
    open_tab(page)
    # what holds comes first, then what runs (the bulk run), then the newest; the guests of the bulk run
    # are under its row, and a run of another host is not here
    assert _rows(page) == ['m-hold', 'bulk:r1', 'm-done', 'm-cut', 'm-mirror', 'm-old']
    assert 'cr-esxi-row-hold' in page.locator('[data-esxi-mig="m-hold"]').get_attribute('class')
    status = {m: _cell(page, m, 'status') for m in ('m-hold', 'm-done', 'm-cut', 'm-mirror', 'm-old')}
    assert status == {'m-hold': 'Waiting for switchover', 'm-done': 'Completed Warnings: 1', 'm-cut': 'Interrupted',
                      'm-mirror': 'Completed', 'm-old': 'Failed'}, status
    assert _cell(page, 'm-mirror', 'downtime') == '54 min 14 s' and _cell(page, 'm-done', 'downtime') == '1 min 20 s'
    assert _cell(page, 'm-old', 'target') == 'Testi / pve1 no space left on local-lvm'
    assert _cell(page, 'm-cut', 'target') == 'Testi / pve1 Stopped in Pre-copy'
    assert _cell(page, 'm-hold', 'act') == 'Switch over...'
    # the bulk run is open while it runs: its guests with what each did
    group = page.locator('[data-esxi-group="r1"]')
    items = group.locator('[data-esxi-bulk-item]').evaluate_all('els => els.map(e => [e.dataset.esxiBulkItem, e.dataset.esxiBulkState])')
    assert items == [['vm-3', 'done'], ['vm-2', 'migrating'], ['vm-4', 'wait']], items
    assert 'VM 124, Downtime 31 s' in group.locator('[data-esxi-bulk-item="vm-3"]').inner_text()
    assert 'Pre-copy, 42%' in group.locator('[data-esxi-bulk-item="vm-2"]').inner_text()
    assert 'starts when a slot is free' in group.locator('[data-esxi-bulk-item="vm-4"]').inner_text()
    row = page.locator('[data-esxi-group-row="r1"]')
    assert '3 guests' in row.inner_text() and '2 at a time' in row.inner_text() and 'Running' in row.inner_text()
    # the reads are the host's, the bulk runs with their guests
    asked = [u for u in app.server.urls if '/api/vmware/migrations?' in u or '/api/vmware/bulk-migrate?' in u]
    assert any(u.endswith('/api/vmware/migrations?limit=50&vmware_id=v1') for u in asked), asked
    assert any(u.endswith('/api/vmware/bulk-migrate?items=1&vmware_id=v1') for u in asked), asked
    # filters with counts, a search
    seg = {b.get_attribute('data-esxi-mig-filter'): re.sub(r'\s+', ' ', b.inner_text()).strip()
           for b in page.locator('[data-esxi-mig-filter]').all()}
    assert seg == {'all': 'All 6', 'running': 'Running 2', 'done': 'Completed 2', 'problem': 'Problems 3'}, seg
    page.locator('[data-esxi-mig-filter="problem"]').click()
    assert _rows(page) == ['m-done', 'm-cut', 'm-old']
    page.locator('[data-esxi-mig-filter="all"]').click()
    page.locator('[data-esxi-mig-search]').fill('churn')
    assert _rows(page) == ['bulk:r1', 'm-mirror']
    page.locator('[data-esxi-mig-search]').fill('')
    # a click folds the bulk run
    row.click()
    assert page.locator('[data-esxi-group="r1"]').count() == 0 and row.get_attribute('aria-expanded') == 'false'
    _shot(page, 'esxi-runs-tab.png')
    assert not app.errors, app.errors


def test_runtime_a_run_that_holds_is_switched_over_after_a_question(runs):
    app = runs(extra={('POST', '/api/vmware/migrations/m-hold/confirm-cutover'): (
        403, {'error': 'Permission denied: this cutover removes the source guest, which needs vmware.vm.manage on it'})})
    page = app.page
    open_tab(page)
    panel = open_run(page, 'm-hold')
    side = page.locator('[data-cr-sidepanel="esxi-run"]')
    assert side.locator('.cr-sp-title').inner_text().strip() == 'legacy01'
    assert side.locator('.cr-sp-sub').inner_text().strip() == 'Migration m-hold · Waiting for switchover'
    gate = panel.locator('[data-esxi-run-gate]')
    assert 'Ready to switch over' in gate.inner_text() and 'The disks are on pve1' in gate.inner_text() and 'VM 123' in gate.inner_text()
    # the hold is a phase of its own, where the run held
    assert _steps(panel) == [['planning', 'done'], ['pre_sync', 'done'], ['delta_sync', 'done'], ['awaiting_confirmation', 'hold'],
                             ['cutover', 'open'], ['verify', 'open'], ['cleanup', 'open'], ['completed', 'open']]
    assert panel.locator('[data-v2p-step="pre_sync"]').get_attribute('title') == 'Pre-copy (8 min 32 s)'
    assert panel.locator('[data-esxi-run-disk]').count() == 2
    facts = panel.locator('[data-cr-nc-kv="esxi-run-facts"]')
    fact = lambda k: re.sub(r'\s+', ' ', facts.locator(f'[data-cr-nc-k="{k}"] dd').inner_text()).strip()  # noqa: E731
    assert fact('mode') == 'Snapshot-Iterative' and fact('switch') == 'On confirmation'
    assert fact('target') == 'Testi / pve1 / local-lvm, VM 123'
    assert fact('after') == 'The VM starts, the source guest is deleted on the ESXi host'
    # the switchover asks first; what the server refuses is said in the dialog, which stays
    panel.locator('[data-esxi-run-switch]').click()
    ask = page.locator('[data-cr-upd-dialog="esxi-switch"]')
    ask.wait_for(timeout=3000)
    assert 'Switch legacy01 over now?' in ask.inner_text()
    assert 'deletes the source guest on the ESXi host after the switchover' in ask.inner_text()
    assert not [c for c in app.server.calls if c[0] == 'POST' and 'cutover' in c[1]]
    ask.locator('[data-esxi-switch-go]').click()
    assert _wait_for_call(app, ('POST', '/api/vmware/migrations/m-hold/confirm-cutover'))
    ask.locator('[data-cr-nc-state="error"]', has_text='needs vmware.vm.manage').wait_for(timeout=3000)
    app.server.extra[('POST', '/api/vmware/migrations/m-hold/confirm-cutover')] = (200, {'message': 'ok'})
    ask.locator('[data-esxi-switch-go]').click()
    ask.wait_for(state='detached', timeout=3000)
    page.get_by_text('Switchover confirmed').first.wait_for(timeout=3000)
    # the cancel asks too, and so does the button of the row
    app.server.extra[('POST', '/api/vmware/migrations/m-hold/cancel-cutover')] = (200, {'message': 'ok'})
    panel.locator('[data-esxi-run-abort]').click()
    abort = page.locator('[data-cr-upd-dialog="nc-esxi-abort"]')
    assert 'The guest keeps running on the ESXi host' in abort.inner_text()
    abort.locator('[data-cr-nc-confirm-go="esxi-abort"]').click()
    assert _wait_for_call(app, ('POST', '/api/vmware/migrations/m-hold/cancel-cutover'))
    abort.wait_for(state='detached', timeout=3000)
    page.locator('[data-cr-sp-close]').click()
    page.locator('[data-esxi-mig-switch="m-hold"]').click()
    page.locator('[data-cr-upd-dialog="esxi-switch"]').wait_for(timeout=3000)
    assert app.dialogs == [], app.dialogs
    assert not app.errors, app.errors


def test_runtime_the_panel_shows_how_a_run_went_and_its_log(runs):
    app = runs()
    page = app.page
    open_tab(page)
    panel = open_run(page, 'm-done')
    assert 'Completed with warnings' in panel.locator('[data-esxi-run-result="completed"]').inner_text()
    assert 'VM 121 on Testi / pve1, Downtime 1 min 20 s' in panel.locator('[data-esxi-run-result="completed"]').inner_text()
    assert WARNING in panel.locator('[data-v2p-warnings]').inner_text()
    assert re.sub(r'\s+', ' ', panel.locator('[data-v2p-twostage-result]').inner_text()) == 'Boot disk: scsi0 (VirtIO SCSI)'
    # the whole log is read from its route
    panel.locator('[data-esxi-log-count]').wait_for(timeout=5000)
    assert _wait_for_call(app, ('GET', '/api/vmware/migrations/m-done/log'))
    assert panel.locator('[data-esxi-log-download]').count() == 1
    # the next row opens in the same panel: the phases Live Mirror does not have are skipped
    panel = open_run(page, 'm-mirror')
    assert _steps(panel) == [['planning', 'done'], ['pre_sync', 'skipped'], ['delta_sync', 'skipped'], ['cutover', 'done'],
                             ['verify', 'skipped'], ['cleanup', 'skipped'], ['completed', 'done']]
    assert panel.locator('[data-v2p-step="pre_sync"]').get_attribute('title') == 'Pre-copy: skipped'
    assert panel.locator('[data-v2p-step="cutover"]').get_attribute('title') == 'Switchover (54 min 50 s)'
    assert page.locator('[data-cr-sidepanel="esxi-run"]').count() == 1
    # where a run failed or stopped, and why
    panel = open_run(page, 'm-old')
    assert 'Failed in Pre-copy' in panel.locator('[data-esxi-run-result="failed"]').inner_text()
    assert panel.locator('[data-esxi-run-error]').inner_text().strip() == 'no space left on local-lvm'
    assert _steps(panel)[:3] == [['planning', 'done'], ['pre_sync', 'stopped'], ['delta_sync', 'open']]
    panel = open_run(page, 'm-cut')
    assert 'Stopped in Pre-copy' in panel.locator('[data-esxi-run-result="interrupted"]').inner_text()
    assert panel.locator('[data-v2p-step="pre_sync"]').get_attribute('data-tone') == 'stopped-warn'
    _shot(page, 'esxi-runs-panel.png')
    # Show guest: the guest on the Guests tab, in its panel
    page.locator('[data-esxi-run-guest]').click()
    page.locator('[data-esxi-tab="guests"][aria-selected="true"]').wait_for(timeout=3000)
    page.locator('[data-cr-esxi-guest="vm-1"]').wait_for(timeout=5000)
    # a completed run opens its VM in Proxmox VE
    page.locator('[data-esxi-tab="migrations"]').click()
    open_run(page, 'm-done')
    page.locator('[data-esxi-run-vm="121"]').click()
    page.locator('[data-cr-esxi="v1"]').wait_for(state='detached', timeout=5000)
    assert not app.errors, app.errors


def test_runtime_a_bulk_run_opens_to_its_guests_and_its_rest_is_cancelled_after_a_question(runs):
    app = runs(extra={('POST', '/api/vmware/bulk-migrate/r1/cancel'): (200, {'run': dict(BULK, may_cancel=False)})})
    page = app.page
    open_tab(page)
    group = page.locator('[data-esxi-group="r1"]')
    group.locator('[data-esxi-group-open="m-b2"]').click()
    panel = page.locator('[data-cr-esxi-run="m-b2"]')
    panel.wait_for(timeout=5000)
    # the guest is marked in its group, and its panel says it is part of the run
    assert 'cr-esxi-group-on' in group.locator('[data-esxi-bulk-item="vm-2"]').get_attribute('class')
    assert panel.locator('[data-esxi-run-group="r1"]').inner_text().strip() == 'Bulk migration, 3 guests'
    assert _steps(panel)[:2] == [['planning', 'done'], ['pre_sync', 'current']]
    page.locator('[data-cr-sp-close]').click()
    group.locator('[data-esxi-bulk-cancel]').click()
    ask = page.locator('[data-cr-upd-dialog="nc-esxi-bulk-cancel"]')
    ask.wait_for(timeout=3000)
    assert 'Guests that have not started yet (1) stay on the ESXi host' in ask.inner_text()
    ask.locator('[data-cr-nc-confirm-go="esxi-bulk-cancel"]').click()
    assert _wait_for_call(app, ('POST', '/api/vmware/bulk-migrate/r1/cancel'))
    ask.wait_for(state='detached', timeout=3000)
    assert app.dialogs == [], app.dialogs
    assert not app.errors, app.errors


def test_runtime_a_list_that_could_not_be_read_says_so(runs):
    app = runs(extra={('GET', '/api/vmware/migrations'): (500, {'error': 'database is locked'}),
                      ('GET', '/api/vmware/bulk-migrate'): (502, {'error': 'read timed out'})})
    page = app.page
    P.open_host(page)
    page.locator('[data-esxi-tab="migrations"]').click()
    err = page.locator('[data-esxi-runs-error]')
    err.wait_for(timeout=8000)
    assert 'database is locked' in err.inner_text()
    assert 'read timed out' in page.locator('[data-esxi-bulk-error]').inner_text()
    page.get_by_text('The migrations could not be read, see the message above.').wait_for(timeout=3000)
    assert page.get_by_text('No migrations from this ESXi host yet').count() == 0
    # read again: the runs are there, the guests of the bulk run on their own rows while it cannot be read
    del app.server.extra[('GET', '/api/vmware/migrations')]
    err.locator('[data-cr-nc-retry]').click()
    page.locator('[data-esxi-mig="m-hold"]').wait_for(timeout=5000)
    assert {'m-b1', 'm-b2'} <= set(_rows(page))
    assert page.locator('[data-esxi-runs-error]').count() == 0
    assert not app.errors, app.errors


def test_runtime_show_older_asks_for_more(runs):
    app = runs(more=True)
    page = app.page
    open_tab(page)
    assert not any(u.endswith('?limit=100&vmware_id=v1') for u in app.server.urls)
    page.locator('[data-v2p-older]').click()
    page.wait_for_function('() => true')
    for _ in range(30):
        if any(u.endswith('?limit=100&vmware_id=v1') for u in app.server.urls):
            break
        page.wait_for_timeout(100)
    assert any(u.endswith('?limit=100&vmware_id=v1') for u in app.server.urls), app.server.urls
    assert not app.errors, app.errors


def test_runtime_all_migrations_lists_every_host_and_counts_in_the_sidebar(runs):
    app = runs()
    page = app.page
    entry = page.locator('[data-esxi-all-runs]')
    entry.wait_for(timeout=8000)
    # the live runs of every host: three run, one of them waits for its switchover
    page.locator('[data-esxi-all-live="3"]').wait_for(timeout=5000)
    assert entry.locator('[data-esxi-all-live]').inner_text().strip() == '1 waiting'
    entry.click()
    page.locator('[data-cr-esxi-all] [data-esxi-mig="m-v2"]').wait_for(timeout=8000)
    assert _rows(page, 'esxi-all-runs')[:3] == ['m-hold', 'bulk:r1', 'm-v2']
    assert _cell(page, 'm-v2', 'source', 'esxi-all-runs') == 'esx02'
    asked = app.server.urls
    assert any(u.endswith('/api/vmware/migrations?limit=50') for u in asked), asked
    assert any(u.endswith('/api/vmware/migrations?limit=0') for u in asked), asked
    assert any(u.endswith('/api/vmware/bulk-migrate?items=1') for u in asked), asked
    assert page.locator('.cr-crumbs [data-cr-crumb="view"] .cr-crumb-text').inner_text().strip() == 'All migrations'
    head = page.locator('[data-cr-objhead="esxi-runs"]')
    assert head.locator('[data-esxi-all-count="waiting"]').inner_text().strip() == '1'
    # a filter by host
    page.locator('[data-esxi-mig-host]').select_option('v2')
    assert _rows(page, 'esxi-all-runs') == ['m-v2']
    page.locator('[data-esxi-mig-host]').select_option('')
    # a run opens here, and leads to its host
    page.locator('[data-esxi-mig="m-v2"]').click()
    side = page.locator('[data-cr-sidepanel="esxi-run"]')
    side.locator('[data-cr-esxi-run="m-v2"]').wait_for(timeout=5000)
    assert side.locator('.cr-sp-sub').inner_text().strip() == 'Migration m-v2 · esx02 · Running'
    _shot(page, 'esxi-runs-all.png')
    side.locator('[data-esxi-run-host]').click()
    page.locator('[data-cr-esxi="v2"]').wait_for(timeout=8000)
    page.locator('[data-esxi-tab="migrations"][aria-selected="true"]').wait_for(timeout=3000)
    page.locator('[data-cr-esxi-run="m-v2"]').wait_for(timeout=5000)
    assert not app.errors, app.errors


def test_runtime_a_standby_shows_the_runs_and_offers_no_switchover(runs):
    app = runs(role='standby')
    page = app.page
    open_tab(page)
    assert page.locator('[data-esxi-mig-switch]').count() == 0
    assert page.locator('[data-esxi-bulk-cancel]').count() == 0
    panel = open_run(page, 'm-hold')
    assert panel.locator('[data-esxi-run-gate]').count() == 1 and panel.locator('[data-esxi-run-switch]').count() == 0
    assert panel.locator('[data-esxi-run-abort]').count() == 0
    assert not [c for c in app.server.calls if c[0] != 'GET' and c[1].startswith('/api/vmware') and not c[1].endswith('/watch')]
    assert not app.errors, app.errors


def test_runtime_an_account_that_may_not_migrate_sees_no_runs(runs):
    app = runs(admin=False, permissions=['vmware.view', 'vmware.vm.view'])
    page = app.page
    P.open_host(page)
    assert page.locator('[data-esxi-tab="migrations"]').count() == 0
    assert page.locator('[data-esxi-all-runs]').count() == 0
    page.wait_for_timeout(500)
    assert not [u for u in app.server.urls if '/api/vmware/migrations' in u or '/api/vmware/bulk-migrate' in u]
    assert not app.errors, app.errors


def test_runtime_a_started_migration_opens_in_its_panel(runs):
    from test_esxi_mapping_verify import WIZ_DRY, WIZ_PLAN
    started = _run('m1', 'vm-1', 'legacy01', 'running', 'planning', 0, _t('13:00:00'),
                   phase_times=_times(('planning', '13:00:00', None)))
    app = runs(extra={('GET', '/api/vmware/v1/vms/vm-1/migration-plan'): (200, WIZ_PLAN),
                      ('POST', '/api/vmware/v1/vms/vm-1/migrate'): (200, WIZ_DRY),
                      ('GET', '/api/vmware/migrations/m1'): (200, started)})
    page = app.page
    P.open_host(page)
    page.locator('[data-esxi-row-migrate="vm-1"]').click()
    page.locator('[data-v2p-wizard]').wait_for(timeout=8000)
    # the wizard of the page (cr_esxi_migrate.js, its own tests in test_esxi_wizard_corp_redesigned_ui.py)
    page.locator('[data-v2p-target-storage]').select_option('local-lvm')
    page.locator('[data-v2p-next]').click()
    page.locator('[data-v2p-esxi-password]').fill('pw')
    while page.locator('[data-v2p-next]').count():
        page.locator('[data-v2p-next]').click()
        page.wait_for_timeout(100)
    page.locator('[data-v2p-check="check"][data-v2p-check-state="ok"]').wait_for(timeout=5000)
    page.locator('[data-v2p-support-ack]').check()
    page.locator('[data-v2p-start]').click()
    # the wizard is gone, the new run is open beside the Migrations tab
    page.locator('[data-v2p-wizard]').wait_for(state='detached', timeout=5000)
    page.locator('[data-esxi-tab="migrations"][aria-selected="true"]').wait_for(timeout=3000)
    panel = page.locator('[data-cr-esxi-run="m1"]')
    panel.wait_for(timeout=5000)
    assert _steps(panel)[0] == ['planning', 'current']
    assert page.locator('[data-cr-sidepanel="esxi-guest"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_bulk_run_with_a_guest_that_landed_with_warnings_is_no_plain_success(runs):
    warned = dict(B_DONE, warnings=[WARNING])
    clean = _run('m-b3', 'vm-2', 'win2025', 'completed', 'completed', 100, _t('12:41:00'), proxmox_vmid=125,
                 total_downtime_seconds=40, completed_at=_t('12:58:00'))
    done = dict(BULK, state='done', counts={'done': 2}, current=[], may_cancel=False, total=2,
                items=[BULK['items'][0], dict(BULK['items'][1], state='done', migration_id='m-b3', phase='completed', progress=100)])
    app = runs(runs=[HOLD, warned, clean], bulks=[done])
    page = app.page
    open_tab(page)
    row = page.locator('[data-esxi-group-row="r1"]')
    assert row.locator('[data-esxi-group-state="done"]').inner_text().strip() == 'Completed with warnings'
    row.click()
    group = page.locator('[data-esxi-group="r1"]')
    group.wait_for(timeout=3000)
    # the guest with the warning says so in its row; the other one is done
    assert group.locator('[data-esxi-bulk-item="vm-3"] [data-esxi-bulk-warned="1"]').inner_text().strip() == 'Completed with warnings'
    assert group.locator('[data-esxi-bulk-item="vm-2"] [data-esxi-bulk-warned]').count() == 0
    assert group.locator('[data-esxi-bulk-item="vm-2"] .cr-badge-success').count() == 1
    assert not app.errors, app.errors


def test_runtime_a_run_whose_own_read_failed_says_why_beside_the_listed_row(runs):
    app = runs(extra={('GET', '/api/vmware/migrations/m-old'): (500, {'error': 'database is locked'})})
    page = app.page
    held = []
    page.route(re.compile(r'.*/api/vmware/migrations/m-done$'), lambda route, request: held.append(route))
    open_tab(page)
    open_run(page, 'm-done')
    for _ in range(50):
        if held:
            break
        page.wait_for_timeout(100)
    assert held, 'the run was not read'
    # another run opens while that read is out, and its own read fails: the list's row stands in, with the reason
    panel = open_run(page, 'm-old')
    warn = panel.locator('[data-cr-nc-for="esxi-run-read"]')
    warn.wait_for(timeout=5000)
    assert 'database is locked' in warn.inner_text()
    assert panel.locator('[data-esxi-run-error]').inner_text().strip() == 'no space left on local-lvm'
    # the answer for the first run comes late: it clears nothing of the run open now
    held[0].fulfill(status=200, body=json.dumps(DONE), headers={'Content-Type': 'application/json'})
    page.wait_for_timeout(500)
    assert warn.count() == 1
    assert not app.errors, app.errors


def test_runtime_a_log_that_could_not_be_read_says_so_and_is_read_again(runs):
    log = '/api/vmware/migrations/m-done/log'
    app = runs(extra={('GET', log): (500, {'error': 'database is locked'})})
    page = app.page
    open_tab(page)
    panel = open_run(page, 'm-done')
    failed = panel.locator('[data-cr-nc-for="esxi-log-read"]')
    failed.wait_for(timeout=5000)
    assert failed.inner_text().strip().startswith('The log could not be read.')
    assert panel.get_by_text('The log has no lines yet.').count() == 0
    app.server.extra[('GET', log)] = (200, {'id': 'm-done', 'offset': 0, 'lines': ['[13:52:00] Phase: planning'], 'next': 1,
                                           'total': 1, 'dropped': 0, 'status': 'completed', 'running': False})
    failed.locator('[data-cr-nc-retry]').click()
    panel.locator('[data-esxi-log-count="1"]').wait_for(timeout=5000)
    assert failed.count() == 0
    assert '[13:52:00]' in panel.locator('.cr-esxi-log').inner_text()
    assert not app.errors, app.errors


def test_runtime_it_speaks_german(runs):
    app = runs(language='de')
    page = app.page
    open_tab(page)
    seg = [re.sub(r'\s+', ' ', b.inner_text()).strip() for b in page.locator('[data-esxi-mig-filter]').all()]
    assert seg == ['Alle 6', 'Laufend 2', 'Fertig 2', 'Probleme 3'], seg
    assert _cell(page, 'm-hold', 'status') == 'Wartet auf Umschalten'
    assert _cell(page, 'm-cut', 'target') == 'Testi / pve1 Angehalten in Vorab-Kopie'
    assert 'startet, wenn ein Platz frei wird' in page.locator('[data-esxi-bulk-item="vm-4"]').inner_text()
    panel = open_run(page, 'm-hold')
    panel.locator('[data-esxi-log-count]').wait_for(timeout=5000)
    text = page.locator('[data-cr-sidepanel="esxi-run"]').inner_text()
    for word in ('Bereit zum Umschalten', 'Jetzt umschalten', 'Ablauf', 'Eckdaten', 'Protokoll', 'Übertragungsmodus', 'Snapshot-Iterativ'):
        assert word.lower() in text.lower(), word
    body = page.evaluate('() => document.body.innerText')
    for english in ('Waiting for switchover', 'Key figures', 'Switch over now', 'Show guest', 'Bulk migration', 'Problems'):
        assert english not in body, english
    _shot(page, 'esxi-runs-de.png')
    assert not app.errors, app.errors
