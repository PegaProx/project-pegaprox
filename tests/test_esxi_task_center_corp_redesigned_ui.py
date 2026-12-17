"""ESXi migrations in the task center of Corporate Redesigned (web/src/cr_tasks.js).

- every ESXi migration this instance holds (running, or ended a few minutes ago) is a row of the task
  center on its target cluster: running with its phase and percentage, waiting for the switchover, done
  with where the VM landed and its warnings, failed with the error, interrupted as cut off
- an ESXi bulk run that still has guests waiting is a queued row, as a bulk migration of Proxmox VE is;
  the guests it started are the migration rows already
- Open leads to the migration panel on the Migrations tab of its host (the bulk run to its row there),
  from any page, the drawer making room; the VM a migration left opens from the resource column
- read when the task center opens and on refresh, never on a timer of its own; the page's poll of the
  live runs keeps them moving. An account that does not read ESXi migrations asks nothing; a read that
  failed is said in the bar and is no empty list

Source checks read web/src; the runtime tests drive the built bundle in headless Chromium against the
fake server of tests/test_esxi_runs_corp_redesigned_ui.py and skip without Playwright. MK Dec 2026
"""
import json
import os
import re

import pytest

from test_ha_ui import CLUSTER, VM, browser  # noqa: F401
from test_corp_redesigned_guard_ui import _GuardApp
import test_esxi_page_corp_redesigned_ui as P
import test_esxi_runs_corp_redesigned_ui as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
LAYOUT = 'corporate-redesigned'
LIVE = '/api/vmware/migrations?limit=0'
# a run that ended a moment ago is still among the live ones of the instance
JUST_DONE = R._run('m-just', 'vm-5', 'web01', 'completed', 'completed', 100, R._t('12:30:00'), proxmox_vmid=100,
                   completed_at=R._t('12:44:00'), warnings=[R.WARNING])
JUST_FAILED = R._run('m-fail', 'vm-6', 'mail01', 'failed', 'failed', 37, R._t('12:20:00'), completed_at=R._t('12:25:00'),
                     error='no space left on local-lvm')
LIVE_RUNS = [R.HOLD, R.B_RUN, R.ELSEWHERE, JUST_DONE, JUST_FAILED]


class _LiveServer(R._RunsServer):
    """limit=0 answers what the instance holds: the running runs and those that ended a few minutes ago"""

    def handle(self, route):
        req = route.request
        if req.method == 'GET' and req.url.endswith(LIVE) and ('GET', '/api/vmware/migrations') not in self.extra:
            self.calls.append(('GET', '/api/vmware/migrations'))
            self.urls.append(req.url)
            body = json.dumps(LIVE_RUNS)
            return route.fulfill(status=200, body=body, headers={'Content-Type': 'application/json', 'X-History-More': '0'})
        return super().handle(route)


@pytest.fixture
def tc(browser):  # noqa: F811
    apps = []

    def _open(language='en', extra=None, theme='', **kw):
        kw.setdefault('role', 'standalone')
        runs = LIVE_RUNS + [m for m in R.RUNS if m not in LIVE_RUNS]
        server = _LiveServer(runs=runs, layout=LAYOUT, language=language, extra=R.reads(extra),
                             clusters=[CLUSTER], resources=[VM], **kw)
        app = _GuardApp(browser, server, corp_theme=theme)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


ROWS = '''() => Array.from(document.querySelectorAll('[data-cr-table="tasks"] tbody tr.cr-row')).map(tr => {
    const keys = Array.from(document.querySelectorAll('[data-cr-table="tasks"] thead th')).map(th => th.dataset.crCol);
    const o = {};
    Array.from(tr.cells).forEach((td, i) => { o[keys[i]] = td.innerText.trim(); });
    const k = tr.querySelector('[data-cr-tc-key]');
    o._key = k ? k.dataset.crTcKey.split('|').slice(1).join('|') : '';
    const b = tr.querySelector('.cr-badge');
    o._badge = b ? b.className : '';
    const p = tr.querySelector('[data-cr-tc-pct]');
    o._pct = p ? p.dataset.crTcPct : null;
    const r = tr.querySelector('.cr-tc-result');
    o._result = r ? r.className : '';
    o._links = Array.from(tr.querySelectorAll('[data-cr-tc-target]')).map(x => x.dataset.crTcTarget + ':' + x.innerText.trim());
    return o;
})'''


def _open_drawer(page):
    page.locator('[data-cr-tc-toggle]').click()
    page.locator('[data-cr-table="tasks"] [data-cr-tc-key="c1|esxi:m-hold"]').wait_for(timeout=8000)
    page.locator('[data-cr-table="tasks"] [data-cr-tc-key="c1|esxibulk:r1"]').wait_for(timeout=8000)


def _rows(page):
    return {r['_key']: r for r in page.evaluate(ROWS)}


def _reads(app, url):
    return sum(1 for u in app.server.urls if u.endswith(url))


# --- source ------------------------------------------------------------------------------------

def test_the_task_center_takes_the_esxi_runs_through_its_job_rows():
    src = _read('web', 'src', 'cr_tasks.js')
    rows = src[src.index('function crJobRows('):src.index('function crEsxiTaskText(')]
    assert "if (kind === 'esxi') return job.runs.filter(m => m && m.id).map(crEsxiTaskRow);" in rows
    assert "type: kind === 'bulk' ? 'bulkmigrate' : s ? 'esxibulkmigrate' : 'batchrestore'," in rows
    # read on open and on refresh only, for an account the page says reads them
    assert "esxi: 'vmware/migrations?limit=0', esxibulk: 'vmware/bulk-migrate'" in src
    reads = src[src.index('const readJobs = (signal) => {'):src.index('// the other clusters: nothing for one the stream keeps live')]
    assert "if (navRef.current && navRef.current.esxiRuns) {" in reads
    assert src.count("crReadJobsJob(authFetch, 'esxi'") == 1 and src.count("crReadJobsJob(authFetch, 'esxibulk'") == 1
    dash = _read('web', 'src', 'dashboard.js')
    nav = dash[dash.index('const crTaskNav = isCorpRedesigned ? {'):]
    nav = nav[:nav.index('} : undefined;')]
    for part in ('esxiRuns: esxiLiveWanted,', "openEsxiRun: (m) => !!m && openEsxiHostAt(m.vmware_id, { tab: 'tasks', mid: m.id }),",
                 'openEsxiBulk: openEsxiBulkRun,'):
        assert part in nav, part
    assert "if (isCorpRedesigned && esxiLiveWanted && Array.isArray(esxiLive)) crTaskFeed.jobs('esxi', esxiLive);" in dash
    assert chr(0x2014) not in src


def test_a_poll_of_the_live_runs_that_failed_is_said_in_the_task_center():
    # the dashboard's poll keeps the rows moving; one that fails keeps them and the count, and the
    # task center says the read failed until a poll works again (30 s apart, too slow for the browser here)
    src = _read('web', 'src', 'dashboard.js')
    fn = src[src.index('const fetchEsxiLive = async () => {'):]
    fn = fn[:fn.index('\n            };') + 15]
    assert 'if (!r.error) setEsxiLive(r.list);' in fn
    assert "else crTaskFeed.jobs('esxi', null, r.status);" in fn
    jobs = _read('web', 'src', 'cr_tasks.js')
    assert "state: code === 403 ? 'denied' : 'error'" in jobs


def test_its_words_are_in_english_and_german():
    blocks = P._blocks()
    want = {'crTaskEsxiMigrate': ('ESXi migration', 'ESXi-Migration'),
            'crTaskQueuedEsxiBulk': ('ESXi bulk migration', 'ESXi-Sammelmigration'),
            'crTcEsxiFailed': ('ESXi migrations not read', 'ESXi-Migrationen nicht gelesen')}
    for key, (en, de) in want.items():
        for lang, word in (('en', en), ('de', de)):
            found = re.findall(rf"^\s*{key}: '((?:[^'\\]|\\.)*)',$", blocks[lang], re.M)
            assert found == [word], (lang, key, found)


# --- runtime -----------------------------------------------------------------------------------

def test_runtime_the_esxi_migrations_are_rows_of_the_task_center(tc):
    app = tc()
    page = app.page
    P.open_host(page)
    # the page's poll of the live runs already moves the bar: the newest running one, with its guest
    latest = page.locator('[data-cr-tc-latest]')
    latest.wait_for(timeout=8000)
    page.wait_for_function('() => (document.querySelector("[data-cr-tc-latest]") || {}).innerText.includes("ESXi migration (legacy01)")', timeout=8000)
    assert latest.get_attribute('data-cr-tc-latest-state') == 'running'
    before = (_reads(app, LIVE), _reads(app, '/api/vmware/bulk-migrate'))
    _open_drawer(page)
    page.wait_for_timeout(500)
    # one read of each when it opens
    assert (_reads(app, LIVE), _reads(app, '/api/vmware/bulk-migrate')) == (before[0] + 1, before[1] + 1)
    rows = _rows(page)
    hold, copying, other = rows['esxi:m-hold'], rows['esxi:m-b2'], rows['esxi:m-v2']
    assert (hold['state'], hold['type'], hold['resource'], hold['cluster'], hold['node']) == ('Running', 'ESXi migration', 'legacy01', 'Testi', 'pve1')
    assert hold['result'] == 'Waiting for switchover' and 'cr-tc-result-warning' in hold['_result'] and hold['_pct'] == '82'
    assert (copying['result'], copying['_pct']) == ('Pre-copy', '42')
    assert (other['result'], other['node']) == ('Catch-up', 'pve2')
    done, failed = rows['esxi:m-just'], rows['esxi:m-fail']
    # done with a warning, the VM it left on Proxmox VE opens from the resource column
    assert done['state'] == 'Done' and 'cr-badge-warning' in done['_badge'] and done['result'] == 'VM 100 on Testi, 1 warning'
    assert done['_links'] == ['guest:web01 (100)', 'cluster:Testi']
    assert (failed['state'], failed['result']) == ('Failed', 'no space left on local-lvm')
    # the bulk run waits with one guest: a queued row; its started guests are the rows above
    bulk = rows['esxibulk:r1']
    assert (bulk['state'], bulk['type'], bulk['result'], bulk['progress'], bulk['resource']) == \
        ('Queued', 'ESXi bulk migration', '1 waiting of 3', '1 of 3', 'esx01 → pve1')
    # the filter of the operation knows them
    types = page.locator('[data-cr-tc-type] option').all_inner_texts()
    assert 'ESXi migration' in types and 'ESXi bulk migration' in types
    _shot(page, 'task-center-esxi.png')
    assert not app.errors, app.errors


def test_runtime_open_leads_to_the_migration_panel_from_anywhere(tc):
    app = tc()
    page = app.page
    # from the page of another host
    page.locator('button', has_text='esx02').first.click()
    page.locator('[data-cr-esxi="v2"]').wait_for(timeout=8000)
    _open_drawer(page)
    page.locator('[data-cr-tc-key="c1|esxi:m-hold"]').click()
    panel = page.locator('[data-cr-esxi-run="m-hold"]')
    panel.wait_for(timeout=8000)
    assert page.locator('[data-cr-esxi="v1"]').count() == 1
    assert page.locator('[data-esxi-tab="migrations"]').get_attribute('aria-selected') == 'true'
    # the drawer made room for it
    assert page.locator('[data-cr-tc-toggle]').get_attribute('aria-expanded') == 'false'
    # and on the page of the same host, the next run opens at once
    _open_drawer(page)
    page.locator('[data-cr-tc-key="c1|esxi:m-b2"]').click()
    page.locator('[data-cr-esxi-run="m-b2"]').wait_for(timeout=8000)
    # a run of the other host from its context menu
    _open_drawer(page)
    page.locator('[data-cr-tc-key="c1|esxi:m-v2"]').click(button='right')
    page.locator('.corp-context-menu button', has_text=re.compile(r'^\s*Open\s*$')).first.click()
    page.locator('[data-cr-esxi-run="m-v2"]').wait_for(timeout=8000)
    assert page.locator('[data-cr-esxi="v2"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_the_bulk_row_opens_the_run_on_its_host(tc):
    app = tc()
    page = app.page
    page.locator('[data-cr-tc-toggle]').click()
    page.locator('[data-cr-tc-key="c1|esxibulk:r1"]').wait_for(timeout=8000)
    page.locator('[data-cr-tc-key="c1|esxibulk:r1"]').click()
    group = page.locator('[data-esxi-group-row="r1"]')
    group.wait_for(timeout=8000)
    assert group.get_attribute('aria-expanded') == 'true'
    page.locator('[data-esxi-group="r1"] [data-esxi-bulk-item="vm-4"]').wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_an_account_that_does_not_read_esxi_migrations_asks_nothing(tc):
    app = tc(admin=False, permissions=['vmware.view', 'vmware.vm.view', 'vm.view', 'cluster.view'])
    page = app.page
    P.open_host(page)
    page.locator('[data-cr-tc-toggle]').click()
    page.locator('[data-cr-table="tasks"]').wait_for(timeout=8000)
    page.wait_for_timeout(800)
    assert not any('/api/vmware/migrations' in u or '/api/vmware/bulk-migrate' in u for u in app.server.urls)
    assert page.locator('[data-cr-tc-key*="esxi"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_read_that_failed_is_said_and_no_empty_list(tc):
    app = tc(extra={('GET', '/api/vmware/migrations'): (500, {'error': 'database is locked'})})
    page = app.page
    page.locator('[data-cr-tc-toggle]').click()
    page.locator('[data-cr-tc-window]', has_text='ESXi migrations not read').wait_for(timeout=8000)
    assert page.locator('[data-cr-tc-key*="esxi:"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_it_speaks_german(tc):
    app = tc(language='de')
    page = app.page
    P.open_host(page)
    _open_drawer(page)
    rows = _rows(page)
    assert (rows['esxi:m-hold']['type'], rows['esxi:m-hold']['result']) == ('ESXi-Migration', 'Wartet auf Umschalten')
    assert rows['esxi:m-b2']['result'] == 'Vorab-Kopie'
    assert rows['esxibulk:r1']['type'] == 'ESXi-Sammelmigration'
    _shot(page, 'task-center-esxi-de.png')
    assert not app.errors, app.errors
