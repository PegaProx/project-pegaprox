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

    def _open(user=None, **kw):
        who = user or seed.user('admin', role='admin')
        _Clusters(api, GUESTS_C1, GUESTS_C2)
        _index()
        kw.setdefault('clusters', [C1, C2, C3])
        kw.setdefault('metrics', METRICS)
        kw.setdefault('resources', [dict(g) for g in RESOURCES])
        kw.setdefault('role', 'standalone')
        app = _App(browser, _NotesServer(api.as_user(who), **kw))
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


# --- the source ----------------------------------------------------------------------------------

KEYS = ['colPickForAll', 'colPickForVms', 'colPickForCts', 'colPickSameAsAll', 'colPickDefaults', 'colPickLocalOnly',
        'colPickPoolHint', 'colPickNotesHint', 'guestNotesPending', 'guestNotesPendingHint', 'guestNotesUnsupported',
        'guestNotesFailed', 'guestNotesEmpty', 'guestNotesCut', 'guestNotesSearching', 'guestNotesSearchPending',
        'guestNotesSearchAll']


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
        holder = re.findall(r'^ +guestNotesSearchPending: (.+)$', blocks[lang], re.M)[0]
        assert holder.count('{n}') == 1, lang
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
