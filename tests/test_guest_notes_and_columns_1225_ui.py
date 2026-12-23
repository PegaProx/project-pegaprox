"""Notes, Pool and a column picker for the guest lists (#1225), in the browser.

Drives the built bundle in headless Chromium, in Modern and Corporate Redesigned. The page
around the lists comes from the fake server of tests/test_ha_ui.py; the guest page of All
Guests, the notes of a cluster's guests and the column choice are the real routes of the
app, as the user of the session, against faked cluster managers and a guest search index
filled the way the background reads fill it. So what a list shows is what the server
scoped for that user, and what the picker keeps is what the server stored. The server side
is tested in tests/test_guest_notes_and_columns_1225.py. Skips where Playwright is not
installed.
MK Dec 2026
"""
import json
import os
import re

import pytest

from pegaprox.background import guest_index
from pegaprox.core import list_columns

from test_ha_ui import _App, _blocks, _classes, _read, _toasts, LANGS, browser  # noqa: F401 (browser is a fixture)
from test_global_guest_table_ui import (C1, C2, C3, GUESTS_C1, GUESTS_C2, METRICS, _Clusters, _Server, _open_table,
                                        _rows, _wait_rows)

SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
NOTES = ('Owner: team A (Vienna)\nMaintenance window: sundays 02:00 to 04:00\n'
         'Depends on db01 and the shared NFS export of the backup site, ask before any change')
# what the list shows of it: one line
LINE = ' '.join(NOTES.split())
ROUTES = re.compile(r'^/api/(inventory/guests/page|user/list-columns|clusters/c[123]/guest-notes)$')
COLS = '/api/user/list-columns'
# the guests of the cluster Testi as its Resources list draws them (the fake server's /resources)
RESOURCES = [dict(g, cpu_percent=round(g['cpu'] * 100), mem_percent=25, pool='prod' if g['vmid'] in (100, 200) else '')
             for g in GUESTS_C1]


class _NotesServer(_Server):
    """_Server of the All Guests tests, with the routes of this change going to the app too."""

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url)
        bare = path.split('?')[0]
        if not req.url.startswith('http') or not ROUTES.match(bare) or (req.method, bare) in self.extra:
            return super().handle(route)
        raw = req.post_data or ''
        self.calls.append((req.method, bare))
        self.urls.append(req.url)
        if req.method != 'GET':
            self.sent.append((req.method, bare, json.loads(raw) if raw else None))
            # a view whose choice the server turns down (a write that fails)
            if bare == COLS and raw and json.loads(raw).get('view') in getattr(self, 'fail_views', ()):
                return route.fulfill(status=500, headers={'Content-Type': 'application/json'},
                                     body=json.dumps({'error': 'The column choice could not be saved'}))
            if self.role == 'standby':
                return route.fulfill(status=409, headers={'Content-Type': 'application/json'}, body=json.dumps(
                    {'error': 'This is a standby instance.', 'code': 'HA_STANDBY'}))
            r = getattr(self.client, req.method.lower())(bare, data=raw, headers={'Content-Type': 'application/json'})
        else:
            r = self.client.get(path)
        return route.fulfill(status=r.status_code, body=r.get_data(), headers={'Content-Type': 'application/json'})


def _index():
    """What the background reads put in the guest index: notes for web01, none for db01, ct01
    and the template never read."""
    guest_index.ingest('c1', 'qemu', 100, {'name': 'web01', 'description': NOTES}, 'running', 'pve1')
    guest_index.ingest('c1', 'qemu', 101, {'name': 'db01', 'description': ''}, 'running', 'pve2')
    guest_index.ingest('c2', 'qemu', 300, {'name': 'erp', 'description': 'ERP of customer X'}, 'running', 'b1')


@pytest.fixture
def app_for(browser, api, seed):  # noqa: F811
    apps = []

    def _open(user=None, clock=False, **kw):
        who = user or seed.user('admin', role='admin')
        _Clusters(api, GUESTS_C1, GUESTS_C2)
        _index()
        kw.setdefault('clusters', [C1, C2, C3])
        kw.setdefault('metrics', METRICS)
        kw.setdefault('resources', [dict(g) for g in RESOURCES])
        kw.setdefault('role', 'standalone')
        app = _App(browser, _NotesServer(api.as_user(who), **kw), clock=clock)
        app.user = who['username']
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _shot(app, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        app.page.wait_for_timeout(300)
        app.page.screenshot(path=os.path.join(SHOTS, f'{name}.png'))


def _pick(app, *ids):
    page = app.page
    page.locator('[data-col-picker]').first.click()
    menu = page.locator('[data-col-menu]')
    menu.wait_for(timeout=3000)
    for k in ids:
        menu.locator(f'[data-col-toggle="{k}"] input').click()
    heading = menu.locator('[data-col-heading]').inner_text()
    page.keyboard.press('Escape')
    menu.wait_for(state='detached', timeout=3000)
    return heading


def _puts(app):
    return [body for method, path, body in app.server.sent if path == COLS and method == 'PUT']


def _cell(page, row, col='notes'):
    return page.locator(f'{row} td[data-col="{col}"]')


# how wide the table is against the box that scrolls it, and the Notes column
FIT = '''() => { const t = document.querySelector('th[data-col="vmid"]').closest('table'); const b = t.parentElement;
    const n = document.querySelector('td[data-col="notes"]');
    return {scroll: b.scrollWidth, box: b.clientWidth, notes: n ? n.getBoundingClientRect().width : null}; }'''

NOTE_LOOK = '''el => { const s = getComputedStyle(el); const r = el.getBoundingClientRect();
    return {ellipsis: s.textOverflow === 'ellipsis', nowrap: s.whiteSpace === 'nowrap', cut: el.scrollWidth > el.clientWidth,
            width: r.width, title: el.title}; }'''


# --- All Guests ----------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_all_guests_shows_notes_and_pool_picked_per_account(app_for, layout):
    app = app_for(layout=layout)
    page = app.page
    _open_table(app, layout)
    heights = page.locator('[data-all-guests-row]').evaluate_all('rs => rs.map(r => r.getBoundingClientRect().height)')
    before = page.evaluate(FIT)
    assert before['scroll'] <= before['box'] + 1, before
    # off until picked, and the page asks for no notes then
    assert page.locator('th[data-col="notes"]').count() == 0 and page.locator('th[data-col="pool"]').count() == 0
    assert not [u for u in app.server.urls if 'notes=1' in u]

    assert _pick(app, 'notes', 'pool') == 'Columns for all guests'
    page.locator('[data-all-guests-row="c1:100"] [data-notes="ok"]').wait_for(timeout=5000)
    assert [u for u in app.server.urls if '/inventory/guests/page' in u and 'notes=1' in u]
    headers = page.locator('thead th[data-col]').evaluate_all('ts => ts.map(t => t.dataset.col)')
    assert headers[-2:] == ['pool', 'notes'] and headers[:2] == ['vmid', 'name']

    row = '[data-all-guests-row="c1:100"]'
    note = page.locator(f'{row} [data-notes="ok"]')
    look = note.evaluate(NOTE_LOOK)
    # one line, cut with an ellipsis, the whole text on hover
    assert look['ellipsis'] and look['nowrap'] and look['cut'] and look['width'] <= 321, look
    assert look['title'] == NOTES and note.inner_text() == LINE
    # never a taller row, and the notes take the room the row has, not more: the table still fits
    after = page.locator('[data-all-guests-row]').evaluate_all('rs => rs.map(r => r.getBoundingClientRect().height)')
    assert after == heights, (heights, after)
    fit = page.evaluate(FIT)
    assert fit['scroll'] <= fit['box'] + 1, fit
    # read and empty, not read yet, and a cluster of another kind are three different things
    assert _cell(page, '[data-all-guests-row="c1:101"]').locator('[data-notes]').get_attribute('data-notes') == 'empty'
    pending = _cell(page, '[data-all-guests-row="c1:200"]').locator('[data-notes]')
    assert pending.get_attribute('data-notes') == 'pending' and pending.inner_text() == 'not read yet'
    assert _cell(page, '[data-all-guests-row="c1:100"]', 'pool').inner_text() == '-'

    # a click shows the whole text over the list, Escape closes it
    note.click()
    panel = page.locator('[data-notes-panel]')
    panel.wait_for(timeout=3000)
    assert panel.inner_text() == NOTES
    box = panel.bounding_box()
    assert box['x'] >= 0 and box['x'] + box['width'] <= 1600
    _shot(app, f'all-guests-notes-{layout}')
    page.keyboard.press('Escape')
    panel.wait_for(state='detached', timeout=3000)

    # kept on the server for this account
    assert _puts(app)[-1] == {'list': 'all_guests', 'view': 'all', 'columns': {
        'cluster': True, 'node': True, 'cpu': True, 'mem': True, 'disk': True, 'uptime': True, 'ip': True,
        'tags': True, 'pool': True, 'notes': True}}
    assert list_columns.load(app.user)['all_guests']['all']['notes'] is True
    # another browser of the same account, with an older copy of the choice: the server's wins
    page.evaluate(f'''() => localStorage.setItem('pegaprox-listcols-{app.user}-all_guests',
                                                 JSON.stringify({{all: {{pool: false, notes: false}}}}))''')
    page.reload(wait_until='load')
    app.wait_for_app()
    _open_table(app, layout)
    page.locator('[data-all-guests-row="c1:100"] [data-notes="ok"]').wait_for(timeout=5000)
    assert page.locator('th[data-col="pool"]').count() == 1
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_containers_have_columns_of_their_own(app_for, layout):
    app = app_for(layout=layout)
    page = app.page
    _open_table(app, layout)
    _pick(app, 'notes')
    page.locator('[data-all-guests-type]').select_option('lxc')
    _wait_rows(app, ['c1:200'])
    # a view without a choice of its own shows what all guests show
    assert page.locator('th[data-col="notes"]').count() == 1
    assert _pick(app, 'notes', 'cpu') == 'Columns for containers'
    _wait_rows(app, ['c1:200'])
    assert page.locator('th[data-col="notes"]').count() == 0 and page.locator('th[data-col="cpu"]').count() == 0
    assert _puts(app)[-1]['view'] == 'lxc'
    page.locator('[data-all-guests-type]').select_option('')
    page.locator('[data-all-guests-row="c1:100"] [data-notes="ok"]').wait_for(timeout=5000)
    assert page.locator('th[data-col="cpu"]').count() == 1
    stored = list_columns.load(app.user)['all_guests']
    assert stored['all']['notes'] is True and stored['lxc']['notes'] is False and stored['lxc']['cpu'] is False
    # back to what all guests show
    page.locator('[data-all-guests-type]').select_option('lxc')
    _wait_rows(app, ['c1:200'])
    page.locator('[data-col-picker]').first.click()
    page.locator('[data-col-reset]').click()
    page.keyboard.press('Escape')
    page.locator('th[data-col="notes"]').wait_for(timeout=3000)
    assert 'lxc' not in list_columns.load(app.user)['all_guests']
    assert not app.errors, app.errors


def test_runtime_a_hidden_column_sorts_no_more_and_notes_are_searched(app_for):
    app = app_for(layout='modern')
    page = app.page
    _open_table(app, 'modern')
    page.locator('[data-all-guests-sort="node"]').click()
    page.wait_for_function('() => [...document.querySelectorAll("th[data-col=node]")].some(t => t.innerText.includes("▲"))',
                           timeout=5000)
    _pick(app, 'node')
    page.wait_for_function('() => !document.querySelector("th[data-col=node]")', timeout=5000)
    for _ in range(50):
        if 'sort=name' in app.server.urls[-1]:
            break
        page.wait_for_timeout(100)
    assert [u for u in app.server.urls if '/inventory/guests/page' in u][-1].endswith('sort=name&dir=asc')
    # the search field takes notes: as before
    page.locator('[data-all-guests-search]').fill('notes:sundays')
    _wait_rows(app, ['c1:100'])
    page.locator('[data-all-guests-search]').fill('notes:customer')
    _wait_rows(app, ['c2:300'])
    assert not app.errors, app.errors


def test_runtime_a_confined_account_sees_the_notes_of_its_own_guest_only(app_for, seed):
    seed.tenant('acme', ['c1'])
    seed.vm_acl('c1', 101, users=['ops'])
    guest_index.clear()
    app = app_for(user=seed.user('ops', role='user', tenant_id='t_none'))
    page = app.page
    guest_index.ingest('c1', 'qemu', 101, {'name': 'db01', 'description': 'db of team B'}, 'running', 'pve2')
    _open_table(app, 'modern')
    _pick(app, 'notes')
    page.locator('[data-all-guests-row="c1:101"] [data-notes="ok"]').wait_for(timeout=5000)
    assert _rows(page) == ['c1:101']
    assert page.locator('[data-notes="ok"]').inner_text() == 'db of team B'
    page.locator('[data-all-guests-search]').fill('notes:sundays')
    page.locator('[data-all-guests-empty]').wait_for(timeout=5000)
    # the account's own choice, not the admin's
    assert list(list_columns.load('ops')) == ['all_guests'] and list_columns.load('admin') == {}
    assert not app.errors, app.errors


# --- the Resources list of a cluster -------------------------------------------------------------

def _resources(app, layout):
    page = app.page
    if layout == 'corporate':
        page.locator('.corp-tree-item', has_text='Testi').first.click()
    else:
        page.get_by_text('Testi').first.click()
    page.locator('button', has_text='Resources').first.click()
    page.get_by_text('web01').first.wait_for(timeout=8000)
    if layout != 'corporate':
        page.locator('button[title="List View"]').first.click()
    page.locator('table th[data-col="vmid"]').first.wait_for(timeout=5000)
    page.wait_for_timeout(200)


def _row(page, name):
    return page.locator('table tbody tr', has=page.get_by_text(name, exact=True)).first


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_the_resources_list_has_notes_pool_and_its_own_choice(app_for, layout):
    app = app_for(layout=layout)
    page = app.page
    _resources(app, layout)
    heights = page.locator('table tbody tr').evaluate_all('rs => rs.map(r => r.getBoundingClientRect().height)')
    assert _pick(app, 'notes', 'pool', 'ip') == 'Columns for all guests'
    _row(page, 'web01').locator('[data-notes="ok"]').wait_for(timeout=5000)
    headers = page.locator('table thead th[data-col]').evaluate_all('ts => ts.map(t => t.dataset.col)')
    assert 'ip' not in headers and headers[-4:] == ['pool', 'notes', 'status', 'actions']
    # the notes of the page in one request to the server's index, none per guest
    asked = [u for u in app.server.urls if '/guest-notes' in u]
    assert len(asked) == 1 and asked[0].endswith('/api/clusters/c1/guest-notes?vmids=100,101,102,200')
    note = _row(page, 'web01').locator('[data-notes="ok"]')
    look = note.evaluate(NOTE_LOOK)
    assert look['ellipsis'] and look['cut'] and look['title'] == NOTES, look
    assert _row(page, 'db01').locator('td[data-col="notes"] [data-notes]').get_attribute('data-notes') == 'empty'
    assert _row(page, 'ct01').locator('td[data-col="notes"] [data-notes]').get_attribute('data-notes') == 'pending'
    assert _row(page, 'web01').locator('td[data-col="pool"]').inner_text() == 'prod'
    after = page.locator('table tbody tr').evaluate_all('rs => rs.map(r => r.getBoundingClientRect().height)')
    assert after == heights, (heights, after)
    # this list has no room to spare at 1600 pixels: the notes keep 6rem (and the cell's padding), the
    # other columns keep their width, and the list scrolls sideways as it does without them
    fit = page.evaluate(FIT)
    assert fit['notes'] <= 6 * 16 + 32 + 1, fit
    note.click()
    page.locator('[data-notes-panel]').wait_for(timeout=3000)
    assert page.locator('[data-notes-panel]').inner_text() == NOTES
    _shot(app, f'resources-notes-{layout}')
    page.keyboard.press('Escape')

    stored = list_columns.load(app.user)['resources']['all']
    assert (stored['notes'], stored['pool'], stored['ip'], stored['agent']) == (True, True, False, False)
    # the VM filter has columns of its own once picked there
    page.locator('button', has_text=re.compile(r'^VM$')).first.click()
    assert _pick(app, 'agent') == 'Columns for virtual machines'
    assert 'agent' in page.locator('table thead th[data-col]').evaluate_all('ts => ts.map(t => t.dataset.col)')
    assert list_columns.load(app.user)['resources']['qemu']['agent'] is True
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_notes_search_in_the_resources_list(app_for, layout):
    app = app_for(layout=layout)
    page = app.page
    _resources(app, layout)
    target = page.locator('input[placeholder="Search by name or ID..."]')
    target.first.fill('notes:SUNDAYS')
    status = page.locator('[data-notes-search]')
    status.wait_for(timeout=3000)
    # ct01 and the template were never read: their notes may hold it unseen
    page.wait_for_function('() => /: 2$/.test(document.querySelector("[data-notes-search]").innerText)', timeout=6000)
    assert status.inner_text() == 'Guests whose notes are not read yet, so not searched: 2'
    page.wait_for_function('() => document.querySelectorAll("table tbody tr").length === 1', timeout=6000)
    assert 'web01' in page.locator('table tbody tr').first.inner_text()
    assert [u for u in app.server.urls if '/guest-notes?q=sundays' in u]
    target.first.fill('web')
    page.wait_for_function('() => !document.querySelector("[data-notes-search]")', timeout=5000)
    assert not app.errors, app.errors


# holds the answer to one notes: query in the page for 1.5 seconds, and says when it let it go
HOLD_NOTES = '''q => { const real = window.fetch; window.__lateNotes = false;
    window.fetch = async (...a) => { const r = await real(...a);
        if (String(a[0]).includes('/guest-notes?q=' + q)) { await new Promise(ok => setTimeout(ok, 1500)); window.__lateNotes = true; }
        return r; }; }'''
ONLY_WEB01 = '''() => { const rs = document.querySelectorAll("table tbody tr");
    return rs.length === 1 && rs[0].innerText.includes("web01"); }'''


def test_runtime_notes_search_asks_when_the_typing_stops_and_a_late_answer_changes_nothing(app_for):
    # MK Dec 2026 - for one notes: query the server looks through the notes of every guest it
    # lists, so the list asks once the typing stops and not per key, and the answer to a query
    # typed over since does not replace the one for the text in the field
    app = app_for(layout='corporate')
    page = app.page
    _resources(app, 'corporate')
    target = page.locator('input[placeholder="Search by name or ID..."]').first
    target.press_sequentially('notes:sundays', delay=20)
    page.wait_for_function(ONLY_WEB01, timeout=6000)
    page.wait_for_function('() => /: 2$/.test(document.querySelector("[data-notes-search]").innerText)', timeout=6000)
    asked = [u.split('?', 1)[1] for u in app.server.urls if '/guest-notes?q=' in u]
    assert asked == ['q=sundays'], asked

    page.evaluate(HOLD_NOTES, 'zzz')
    with page.expect_request(lambda r: '/guest-notes?q=zzz' in r.url, timeout=5000):
        target.fill('notes:zzz')
    target.fill('notes:sundays')
    page.wait_for_function(ONLY_WEB01, timeout=6000)
    # the answer for zzz (no guest) was still held when the one for the text in the field came
    assert page.evaluate('window.__lateNotes') is False
    page.wait_for_function('() => window.__lateNotes === true', timeout=6000)
    page.wait_for_timeout(400)
    assert page.evaluate(ONLY_WEB01)
    assert page.locator('[data-notes-search]').inner_text() == 'Guests whose notes are not read yet, so not searched: 2'
    assert not app.errors, app.errors


def test_runtime_a_standby_keeps_the_choice_in_the_browser_and_says_so(app_for):
    app = app_for(role='standby', layout='modern')
    page = app.page
    _resources(app, 'modern')
    # the page of a standby that does not forward says so once, as it opens
    toasts = _toasts(page)
    _pick(app, 'pool')
    assert 'pool' in page.locator('table thead th[data-col]').evaluate_all('ts => ts.map(t => t.dataset.col)')
    page.locator('[data-col-picker]').first.click()
    page.locator('[data-col-local]').wait_for(timeout=3000)
    assert page.locator('[data-col-local]').inner_text() == 'Not saved on the server, kept in this browser only'
    page.keyboard.press('Escape')
    assert list_columns.load(app.user) == {}
    # no toast of its own about the standby for a choice of columns
    page.wait_for_timeout(300)
    assert _toasts(page) == toasts
    # what the server says (nothing) does not take it back on the next visit
    page.reload(wait_until='load')
    app.wait_for_app()
    _resources(app, 'modern')
    assert 'pool' in page.locator('table thead th[data-col]').evaluate_all('ts => ts.map(t => t.dataset.col)')
    page.locator('[data-col-picker]').first.click()
    page.locator('[data-col-local]').wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_the_picker_in_german(app_for):
    app = app_for(layout='corporate', language='de')
    page = app.page
    page.locator('[data-corp-tool="guests"]').click()
    page.locator('[data-all-guests-row]').first.wait_for(timeout=10000)
    page.locator('[data-col-picker]').first.click()
    text = page.locator('[data-col-menu]').inner_text()
    for needle in ('Spalten für alle Gäste', 'Notizen', 'Die Notizen des Gasts in Proxmox VE, im Hintergrund gelesen', 'Pool'):
        assert needle in text, needle
    page.keyboard.press('Escape')
    _pick(app, 'notes')
    assert page.locator('[data-all-guests-row="c1:200"] [data-notes]').inner_text() == 'noch nicht gelesen'
    assert not app.errors, app.errors


# --- the choice when reads and saves cross, or a save fails ----------------------------------------

# holds the answers to the requests whose URL holds `part` (and, given, whose method is `method`) in the
# page until the test calls window.__open(), and counts those it held and let go
HOLD = '''({part, method}) => { const real = window.fetch; window.__held = 0; window.__released = 0;
    const gate = new Promise(ok => { window.__open = ok; });
    window.fetch = async (...a) => { const r = await real(...a);
        const m = ((a[1] && a[1].method) || 'GET').toUpperCase();
        if (String(a[0]).includes(part) && (!method || m === method)) {
            window.__held++; await gate; window.__released++; }
        return r; }; }'''
# holds the PUTs of the column choice in the page before they go out (all of them, or the first only)
# until the test calls window.__open(); counts them, the reads of the choice the page took the answer
# of and the saves it was answered for. A count goes up a task after the answer, so the code of the
# page that handles it has run by then
GATE_PUT = '''first => { const real = window.fetch; window.__waiting = 0; window.__reads = 0; window.__saved = 0;
    const gate = new Promise(ok => { window.__open = ok; });
    const count = k => setTimeout(() => { window[k]++; }, 0);
    window.fetch = async (...a) => {
        const m = ((a[1] && a[1].method) || 'GET').toUpperCase();
        const cols = String(a[0]).includes('/user/list-columns');
        if (cols && m === 'PUT' && !(first && window.__waiting)) { window.__waiting++; await gate; }
        const r = await real(...a);
        if (cols && m === 'GET') { const json = r.json.bind(r); r.json = () => json().then(v => { count('__reads'); return v; }); }
        if (cols && m === 'PUT') count('__saved');
        return r; }; }'''
HAS_COL = '''c => [...document.querySelectorAll("table thead th[data-col]")].some(t => t.dataset.col === c)'''


def _headers(page):
    return page.locator('table thead th[data-col]').evaluate_all('ts => ts.map(t => t.dataset.col)')


def _drawn(page):
    """Two frames: what the page set before is on the screen."""
    page.evaluate('() => new Promise(ok => requestAnimationFrame(() => requestAnimationFrame(ok)))')


def test_runtime_a_late_first_read_does_not_undo_a_change(app_for):
    # MK Dec 2026 - the list reads the account's choice as it opens. A change made before that read
    # answers stays: the answer was read before the change was saved
    app = app_for(layout='modern')
    page = app.page
    page.evaluate(HOLD, {'part': '/user/list-columns', 'method': 'GET'})
    _open_table(app, 'modern')
    page.wait_for_function('() => window.__held >= 1', timeout=5000)
    _pick(app, 'notes')
    page.locator('[data-all-guests-row="c1:100"] [data-notes="ok"]').wait_for(timeout=5000)
    for _ in range(50):
        if 'all_guests' in list_columns.load(app.user):
            break
        page.wait_for_timeout(100)
    assert list_columns.load(app.user)['all_guests']['all']['notes'] is True
    # the read is still held until here: it answers now, with what the server had before the change
    assert page.evaluate('window.__released') == 0
    page.evaluate('window.__open()')
    page.wait_for_function('() => window.__released >= window.__held', timeout=8000)
    page.wait_for_timeout(300)
    assert page.locator('th[data-col="notes"]').count() == 1
    stored = page.evaluate(f"() => JSON.parse(localStorage.getItem('pegaprox-listcols-{app.user}-all_guests'))")
    assert stored['all']['notes'] is True and '_local' not in stored
    assert not app.errors, app.errors


def test_runtime_quick_changes_are_kept_in_the_order_they_were_made(app_for):
    # MK Dec 2026 - two clicks, the first save slow on its way: the server keeps the second
    app = app_for(layout='modern')
    page = app.page
    _open_table(app, 'modern')
    page.evaluate(GATE_PUT, True)
    _pick(app, 'notes', 'pool')
    page.locator('[data-all-guests-row="c1:100"] [data-notes="ok"]').wait_for(timeout=5000)
    # both changes are made and the first save is still held: the second waits behind it and has not
    # reached the server either
    page.wait_for_timeout(300)
    assert page.evaluate('window.__waiting') == 1 and _puts(app) == []
    page.evaluate('window.__open()')
    for _ in range(50):
        if len(_puts(app)) == 2:
            break
        page.wait_for_timeout(100)
    page.wait_for_timeout(300)
    puts = _puts(app)
    assert [(b['columns']['notes'], b['columns']['pool']) for b in puts] == [(True, False), (True, True)], puts
    stored = list_columns.load(app.user)['all_guests']['all']
    assert stored['notes'] is True and stored['pool'] is True
    assert not app.errors, app.errors


@pytest.mark.parametrize('fails', [False, True])
def test_runtime_a_list_opened_again_while_its_save_is_out_keeps_the_change(app_for, fails):
    # MK Dec 2026 - Pool picked, the list left for the syslog and opened again before the save went
    # out: the new list reads the choice from before that save and keeps the change all the same, and
    # what the save then says (kept, or not kept on the server) shows in the list open by then
    app = app_for(layout='modern')
    if fails:
        app.server.fail_views = ('all',)
    page = app.page
    _resources(app, 'modern')
    page.evaluate(GATE_PUT, False)
    _pick(app, 'pool')
    page.wait_for_function('() => window.__waiting === 1', timeout=5000)
    page.locator('button', has_text='Syslog').first.click()
    page.locator('table th[data-col="vmid"]').first.wait_for(state='detached', timeout=5000)
    page.locator('button', has_text='Resource Management').first.click()
    page.get_by_text('web01').first.wait_for(timeout=8000)
    if page.locator('button[title="List View"]').count():
        page.locator('button[title="List View"]').first.click()
    page.locator('table th[data-col="vmid"]').first.wait_for(timeout=5000)
    # the new list took the server's older answer
    page.wait_for_function('() => window.__reads >= 1', timeout=5000)
    _drawn(page)
    assert list_columns.load(app.user) == {}
    assert 'pool' in _headers(page)
    page.evaluate('window.__open()')
    # and the answer to the save
    page.wait_for_function('() => window.__saved >= 1', timeout=8000)
    _drawn(page)
    assert len(_puts(app)) == 1
    assert 'pool' in _headers(page)
    page.locator('[data-col-picker]').first.click()
    page.locator('[data-col-menu]').wait_for(timeout=3000)
    if fails:
        page.locator('[data-col-local]').wait_for(timeout=3000)
        assert list_columns.load(app.user) == {}
    else:
        assert page.locator('[data-col-local]').count() == 0
        assert list_columns.load(app.user)['resources']['all']['pool'] is True
    page.keyboard.press('Escape')
    assert not app.errors, app.errors


def test_runtime_a_view_the_server_did_not_keep_stays_marked_when_another_is_saved(app_for):
    # MK Dec 2026 - the save of the VM view fails, the one of all guests goes through: the VM view's
    # choice is still this browser's own, and a new visit does not trade it for the server's
    app = app_for(layout='modern')
    app.server.fail_views = ('qemu',)
    page = app.page
    _resources(app, 'modern')
    page.locator('button', has_text=re.compile(r'^VM$')).first.click()
    assert _pick(app, 'agent') == 'Columns for virtual machines'
    page.locator('[data-col-picker]').first.click()
    page.locator('[data-col-local]').wait_for(timeout=3000)
    page.keyboard.press('Escape')
    page.locator('button', has_text=re.compile(r'^All$')).first.click()
    assert _pick(app, 'pool') == 'Columns for all guests'
    page.wait_for_function(HAS_COL, arg='pool', timeout=5000)
    for _ in range(50):
        if 'all' in list_columns.load(app.user).get('resources', {}):
            break
        page.wait_for_timeout(100)
    page.wait_for_timeout(300)
    # all guests are kept on the server, so that view says nothing
    page.locator('[data-col-picker]').first.click()
    page.locator('[data-col-menu]').wait_for(timeout=3000)
    assert page.locator('[data-col-local]').count() == 0
    page.keyboard.press('Escape')
    assert list(list_columns.load(app.user)['resources']) == ['all']
    page.reload(wait_until='load')
    app.wait_for_app()
    _resources(app, 'modern')
    page.locator('button', has_text=re.compile(r'^VM$')).first.click()
    page.wait_for_function(HAS_COL, arg='agent', timeout=5000)
    page.wait_for_timeout(800)
    assert 'agent' in _headers(page)
    page.locator('[data-col-picker]').first.click()
    page.locator('[data-col-local]').wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_runtime_back_to_the_defaults_keeps_the_pick_of_the_old_menu_away(app_for):
    # MK Dec 2026 - the agent and disk I/O pick of the menu before, kept in the browser, shows until
    # the account picks; set back to the defaults, it does not come back on the next visit
    app = app_for(layout='modern')
    page = app.page
    legacy = f'pegaprox-vmcols-{app.user}'
    page.evaluate(f"() => localStorage.setItem('{legacy}', JSON.stringify(['agent']))")
    page.reload(wait_until='load')
    app.wait_for_app()
    _resources(app, 'modern')
    page.wait_for_function(HAS_COL, arg='agent', timeout=5000)
    page.locator('[data-col-picker]').first.click()
    page.locator('[data-col-reset]').click()
    page.keyboard.press('Escape')
    page.wait_for_function('c => !(' + HAS_COL + ')(c)', arg='agent', timeout=5000)
    page.wait_for_timeout(300)
    page.reload(wait_until='load')
    app.wait_for_app()
    _resources(app, 'modern')
    page.wait_for_timeout(1000)
    assert 'agent' not in _headers(page)
    # the old menu's pick is gone from the browser too
    assert page.evaluate(f"() => localStorage.getItem('{legacy}')") is None
    assert not app.errors, app.errors


def test_runtime_another_guest_on_the_id_never_shows_the_notes_read_for_the_one_before(app_for):
    # MK Dec 2026 - web01 goes, a new guest gets its id: the list asks for the notes of the new one
    # instead of showing those of web01 under its name
    from pegaprox.globals import cluster_managers
    app = app_for(layout='modern', clock=True)
    page = app.page
    _resources(app, 'modern')
    _pick(app, 'notes')
    _row(page, 'web01').locator('[data-notes="ok"]').wait_for(timeout=5000)
    asked = len([u for u in app.server.urls if '/guest-notes?vmids=' in u])
    app.server.resources = [dict(g, name='web99') if g['vmid'] == 100 else dict(g) for g in app.server.resources]
    cluster_managers['c1'].get_vm_resources.return_value = [
        dict(g, name='web99') if g['vmid'] == 100 else dict(g) for g in GUESTS_C1]
    page.clock.run_for(16000)
    page.get_by_text('web99', exact=True).first.wait_for(timeout=8000)
    cell = _row(page, 'web99').locator('td[data-col="notes"] [data-notes]')
    for _ in range(50):
        if cell.count() and cell.get_attribute('data-notes') == 'pending':
            break
        page.wait_for_timeout(100)
    assert cell.get_attribute('data-notes') == 'pending'
    assert len([u for u in app.server.urls if '/guest-notes?vmids=' in u]) > asked
    assert 'Owner: team A' not in page.locator('table tbody').inner_text()
    assert not app.errors, app.errors


def _relist(app, change):
    """The guests of Testi as the next update of the list brings them, to the page and to the
    server's routes alike."""
    from pegaprox.globals import cluster_managers
    app.server.resources = change(app.server.resources)
    cluster_managers['c1'].get_vm_resources.return_value = change(GUESTS_C1)


def test_runtime_a_guest_on_another_node_has_its_notes_asked_again_at_once(app_for):
    # MK Dec 2026 - the server does not hand out a read for a guest that is on another node since (a
    # guest made anew on its id there looks the same): the list asks again as the row shows the move,
    # not at its next minute, and does not keep showing what it had
    app = app_for(layout='modern', clock=True)
    page = app.page
    _resources(app, 'modern')
    _pick(app, 'notes')
    _row(page, 'web01').locator('[data-notes="ok"]').wait_for(timeout=5000)
    asked = len([u for u in app.server.urls if '/guest-notes?vmids=' in u])
    _relist(app, lambda rows: [dict(g, node='pve2') if g['vmid'] == 100 else dict(g) for g in rows])
    page.clock.run_for(16000)
    cell = _row(page, 'web01').locator('td[data-col="notes"] [data-notes]')
    for _ in range(50):
        if cell.count() and cell.get_attribute('data-notes') == 'pending':
            break
        page.wait_for_timeout(100)
    assert cell.get_attribute('data-notes') == 'pending'
    assert len([u for u in app.server.urls if '/guest-notes?vmids=' in u]) > asked
    assert not app.errors, app.errors


def test_runtime_notes_search_looks_again_when_another_guest_takes_the_place_of_one(app_for):
    # MK Dec 2026 - a notes: search that saw every guest, then web01 goes and web03 comes in the same
    # update, so the list has as many guests as before: the search asks again and finds web03
    app = app_for(layout='modern', clock=True)
    guest_index.ingest('c1', 'qemu', 102, {'name': 'tpl01', 'description': ''}, 'stopped', 'pve1')
    guest_index.ingest('c1', 'lxc', 200, {'hostname': 'ct01', 'description': ''}, 'running', 'pve2')
    guest_index.ingest('c1', 'qemu', 103, {'name': 'web03', 'description': 'restore on sundays only'}, 'running', 'pve1')
    page = app.page
    _resources(app, 'modern')
    page.locator('input[placeholder="Search by name or ID..."]').first.fill('notes:sundays')
    page.wait_for_function(ONLY_WEB01, timeout=6000)
    page.wait_for_function('() => document.querySelector("[data-notes-search]").innerText === '
                           '"Searched the notes of every guest"', timeout=6000)
    asked = len([u for u in app.server.urls if '/guest-notes?q=' in u])
    _relist(app, lambda rows: [dict(g, vmid=103, name='web03') if g['vmid'] == 100 else dict(g) for g in rows])
    page.clock.run_for(16000)
    page.wait_for_function('''() => { const rs = document.querySelectorAll("table tbody tr");
        return rs.length === 1 && rs[0].innerText.includes("web03"); }''', timeout=8000)
    assert len([u for u in app.server.urls if '/guest-notes?q=' in u]) > asked
    assert not app.errors, app.errors


def test_runtime_notes_search_looks_again_when_a_container_takes_the_id_of_a_vm(app_for):
    # MK Dec 2026 - web01 goes and a container comes on its id, with its name, node and state: the
    # update differs in the type only. The search asks again, the notes found for the VM are not
    # the container's
    app = app_for(layout='modern', clock=True)
    page = app.page
    _resources(app, 'modern')
    page.locator('input[placeholder="Search by name or ID..."]').first.fill('notes:sundays')
    page.wait_for_function(ONLY_WEB01, timeout=6000)
    asked = len([u for u in app.server.urls if '/guest-notes?q=' in u])
    _relist(app, lambda rows: [dict(g, type='lxc') if g['vmid'] == 100 else dict(g) for g in rows])
    page.clock.run_for(16000)
    for _ in range(80):
        if len([u for u in app.server.urls if '/guest-notes?q=' in u]) > asked:
            break
        page.wait_for_timeout(100)
    assert len([u for u in app.server.urls if '/guest-notes?q=' in u]) > asked
    # the container was never read: no hit, and the VM's is gone with it
    page.wait_for_function('() => !document.querySelector("table tbody").innerText.includes("web01")', timeout=6000)
    assert not app.errors, app.errors


def test_runtime_a_guest_put_in_another_pool_shows_it_in_the_list(app_for):
    # MK Dec 2026 - the list skips an update that changes nothing it shows; the pool is shown now
    app = app_for(layout='modern', clock=True)
    page = app.page
    _resources(app, 'modern')
    _pick(app, 'pool')
    pool = _row(page, 'web01').locator('td[data-col="pool"]')
    assert pool.inner_text() == 'prod'
    _relist(app, lambda rows: [dict(g, pool='dev') if g['vmid'] == 100 else dict(g) for g in rows])
    page.clock.run_for(16000)
    for _ in range(50):
        if pool.inner_text() == 'dev':
            break
        page.wait_for_timeout(100)
    assert pool.inner_text() == 'dev'
    assert not app.errors, app.errors


def test_runtime_notes_search_typed_before_the_rows_came_looks_again_once_they_are_there(app_for):
    # MK Dec 2026 - notes: typed while the list of the cluster is still empty, the rows after it
    app = app_for(layout='modern', clock=True, resources=[])
    page = app.page
    page.get_by_text('Testi').first.click()
    page.locator('button', has_text='Resources').first.click()
    target = page.locator('input[placeholder="Search by name or ID..."]').first
    target.wait_for(timeout=8000)
    target.fill('notes:sundays')
    page.locator('[data-notes-search]').wait_for(timeout=3000)
    page.wait_for_timeout(800)
    app.server.resources = [dict(g) for g in RESOURCES]
    page.clock.run_for(16000)
    page.get_by_text('web01').first.wait_for(timeout=8000)
    if page.locator('button[title="List View"]').count():
        page.locator('button[title="List View"]').first.click()
    page.wait_for_function(ONLY_WEB01, timeout=8000)
    page.wait_for_function('() => /: 2$/.test(document.querySelector("[data-notes-search]").innerText)', timeout=6000)
    assert not app.errors, app.errors


def test_runtime_notes_search_of_a_pool_without_notes_says_so(app_for):
    # MK Dec 2026 - the server reads no notes of an XCP-ng pool: its search says that, not that
    # every guest was searched
    from pegaprox.globals import cluster_managers
    app = app_for(layout='corporate')
    page = app.page
    _resources(app, 'corporate')
    cluster_managers['c1'].cluster_type = 'xcpng'
    page.locator('input[placeholder="Search by name or ID..."]').first.fill('notes:sundays')
    page.wait_for_function('() => { const s = document.querySelector("[data-notes-search]"); '
                           'return s && !/Searching/.test(s.innerText); }', timeout=6000)
    assert page.locator('[data-notes-search]').inner_text() == 'Notes are read for Proxmox VE guests only'
    assert not app.errors, app.errors


def test_runtime_notes_search_says_where_it_saw_the_start_of_the_notes_only(app_for):
    app = app_for(layout='modern')
    guest_index.ingest('c1', 'qemu', 101, {'name': 'db01', 'description': 'x' * 3000 + ' sundays'}, 'running', 'pve2')
    page = app.page
    _resources(app, 'modern')
    page.locator('input[placeholder="Search by name or ID..."]').first.fill('notes:sundays')
    page.wait_for_function(ONLY_WEB01, timeout=6000)
    page.wait_for_function('() => /2048/.test(document.querySelector("[data-notes-search]").innerText)', timeout=6000)
    assert page.locator('[data-notes-search]').inner_text() == (
        'Guests whose notes are not read yet, so not searched: 2 · '
        'Guests whose notes are longer than 2048 characters and were searched in their first 2048 only: 1')
    assert not app.errors, app.errors


def test_runtime_long_notes_open_inside_a_short_window(app_for):
    # MK Dec 2026 - a row near the top of a short window: the panel goes where it has the room and
    # scrolls, its start never above the window
    long_notes = '\n'.join(f'line {i}: maintenance contact and the steps after a restart' for i in range(60))
    app = app_for(layout='modern')
    guest_index.ingest('c1', 'qemu', 100, {'name': 'web01', 'description': long_notes}, 'running', 'pve1')
    page = app.page
    _open_table(app, 'modern')
    _pick(app, 'notes')
    note = page.locator('[data-all-guests-row="c1:100"] [data-notes="ok"]')
    note.wait_for(timeout=5000)
    height = 420
    page.set_viewport_size({'width': 1600, 'height': height})
    note.evaluate('el => el.scrollIntoView({block: "center"})')
    page.wait_for_timeout(300)
    top, bottom = note.evaluate('el => [el.getBoundingClientRect().top, el.getBoundingClientRect().bottom]')
    # less than 240 pixels below the row and less room above it than a panel of 60% of the window: on
    # top of the row it left the window
    assert height - bottom <= 240 and top < 0.6 * height, (top, bottom, height)
    note.click()
    page.locator('[data-notes-panel]').wait_for(timeout=3000)
    box = page.evaluate('''() => { const p = document.querySelector('[data-notes-panel]'); const r = p.getBoundingClientRect();
        return {top: r.top, bottom: r.bottom, scrolls: p.scrollHeight > p.clientHeight, inner: window.innerHeight}; }''')
    assert box['top'] >= 0 and box['bottom'] <= box['inner'], (top, box)
    assert box['scrolls'], box
    assert not app.errors, app.errors


def test_runtime_the_memory_column_is_named_in_the_language_of_the_page(app_for):
    app = app_for(layout='corporate', language='fr')
    page = app.page
    page.locator('[data-corp-tool="guests"]').click()
    page.locator('[data-all-guests-row]').first.wait_for(timeout=10000)
    page.locator('[data-col-picker]').first.click()
    assert page.locator('[data-col-toggle="mem"]').inner_text().strip() == 'Mémoire vive'
    assert not app.errors, app.errors


# --- the source ----------------------------------------------------------------------------------

KEYS = ['colPickForAll', 'colPickForVms', 'colPickForCts', 'colPickSameAsAll', 'colPickDefaults', 'colPickLocalOnly',
        'colPickPoolHint', 'colPickNotesHint', 'guestNotesPending', 'guestNotesPendingHint', 'guestNotesUnsupported',
        'guestNotesFailed', 'guestNotesEmpty', 'guestNotesCut', 'guestNotesSearching', 'guestNotesSearchPending',
        'guestNotesSearchAll', 'guestNotesSearchCut']


def _new_code():
    src = _read('web', 'src', 'tables.js')
    parts = [src[src.index('// LW Dec 2026 - every column of the two guest lists'):src.index('// Resource Table Component')]]
    i = src.index('// LW Dec 2026 - notes:<text> in the search field')
    parts.append(src[i:src.index('const filterLabels = {', i)])
    i = src.index('// LW Dec 2026 - the notes of the guests of the page (#1225)')
    parts.append(src[i:src.index('const agentCell = (r) =>', i)])
    i = src.index('// LW Dec 2026 - a guest\'s pool, cut to the width of its column')
    parts.append(src[i:src.index('return (', src.index('const modernCell = {', i))])
    return parts


def test_every_new_key_is_in_every_language_once_and_used():
    blocks = _blocks()
    for lang in LANGS:
        for key in KEYS:
            lines = re.findall(r'^ +' + key + r': (.+)$', blocks[lang], re.M)
            assert len(lines) == 1, (lang, key, len(lines))
            assert '\u2014' not in lines[0] and '\u2013' not in lines[0], (lang, key)
        for key in ('guestNotesSearchPending', 'guestNotesSearchCut'):
            holder = re.findall(r'^ +' + key + r': (.+)$', blocks[lang], re.M)[0]
            assert holder.count('{n}') == 1, (lang, key)
    used = set(re.findall(r"t\('((?:colPick|guestNotes)[A-Za-z]*)'\)", _read('web', 'src', 'tables.js')))
    assert used == set(KEYS), sorted(used ^ set(KEYS))


def test_no_em_dash_and_every_class_and_icon_exists():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    icons = set(re.findall(r'^ {12}([A-Z][A-Za-z0-9]*):', _read('web', 'src', 'icons.js'), re.M))
    for part in _new_code():
        assert '\u2014' not in part and '\u2013' not in part
        missing = sorted(n for n in _classes(part) if n not in have)
        assert not missing, f'not in static/css/tailwind.min.css: {missing}'
        assert set(re.findall(r'Icons\.([A-Z][A-Za-z0-9]*)', part)) <= icons


def test_the_austrian_flag_stays_on_german():
    assert "{ code: 'de', flag: '\U0001F1E6\U0001F1F9'," in _read('web', 'src', 'contexts.js')


def test_the_bundle_was_rebuilt():
    built = _read('web', 'index.html')
    for needle in ('function GuestNotesCell(', 'function useGuestListColumns(', '/user/list-columns', '/guest-notes?vmids=',
                   'data-notes-panel', 'colPickNotesHint'):
        assert needle in built, needle
