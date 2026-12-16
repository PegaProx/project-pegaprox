"""What the ESXi screens of Modern and Corporate Redesigned say, and what they leave to the server.

- the wizard's Start says why it stays off (no target, the ESXi password, the support note, a
  check that is out of date, the guest login, a check that found problems), next to the button
  and in its tooltip; the password stays out of the check
- a click next to the wizard or the bulk dialog keeps it open, with what was typed
- the phase bar of a run: the hold for the switchover where the run held, a phase the mode
  skips, the phase a run stopped in
- a downtime as a person reads it, statuses and phases in the words of the UI language
- a read of hosts, datastores, networks or clusters that failed says so with the server's
  words, one still out says it is loading, a count that was not read is not a 0
- the Tasks & Events tab lists the migrations of the ESXi host shown, with source and target
- the firmware is on the Hardware step only; the downtime estimate is the server's
- the Migration tab of a guest lists the runs of that guest only
- Migrate is a button of its own; the gear menu opens on a click or Enter, not on hover (Modern;
  Corporate Redesigned has the guest in a panel of its ESXi page, tests/test_esxi_page_corp_redesigned_ui.py)
- the ESXi host in the cluster list opens its ESXi view
- the ESXi import storage dialog: a certificate switch the backend reads (off = verify) and a
  placeholder in the UI language

Source checks read web/src and the bundle; the runtime tests drive the built bundle in
headless Chromium against the fake server of tests/test_ha_ui.py and skip without Playwright.
MK Dec 2026
"""
import json
import os
import re

import pytest

from test_ha_ui import CLUSTER, ESXI_READS, SSE_TOKEN, VM, _App, _classes, _FakeServer, browser  # noqa: F401
from test_esxi_mapping_verify import WIZ_DRY, WIZ_PLAN, _migrate_bodies, _pick_target
from test_esxi_bulk import RUN
from test_v2p_migration_log_1278_ui import _task

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.environ.get('PEGAPROX_UI_SHOTS', '')
GiB = 1024 ** 3
KEYS = ['crEsxiStatusInterrupted', 'crEsxiDurSec', 'crEsxiDurMin', 'crEsxiDurHour', 'crEsxiTotalDisk',
        'crEsxiEstDowntime', 'crEsxiEstFromPlan', 'crEsxiDisksToTransfer', 'crEsxiGuestMigrations',
        'crEsxiNeedTarget', 'crEsxiNeedPassword', 'crEsxiReviewNotOk', 'crEsxiImportHostPlaceholder',
        'crEsxiImportCertHint']
NEED_PASSWORD = 'Enter the ESXi password on the Target step to start. The check runs without it.'
ACK = 'Please acknowledge the note above'
REFUSED = 'ESXi did not answer: read timed out'

HOST = {'host': 'host-1', 'name': 'esx1.lab', 'connection_state': 'CONNECTED', 'model': 'PowerEdge R650'}
DS = {'datastore': 'ds-1', 'name': 'datastore1', 'type': 'VMFS', 'capacity': 500 * GiB, 'free_space': 200 * GiB}
NET = {'network': 'net-1', 'name': 'VM Network', 'type': 'STANDARD_PORTGROUP'}
PLAN = dict(WIZ_PLAN, esxi_host='10.0.0.9', estimated_downtime_seconds=13)
# the ESXi host as Hypervisor Migration lists it among the clusters (core/esxi_cluster.py)
FACADE = {'id': 'v1', 'name': 'esx01', 'display_name': 'esx01', 'host': '10.0.0.9', 'connected': True,
          'status': 'running', 'cluster_type': 'esxi', 'enabled': True}


def _at(sec):
    return f'2026-12-16T10:{sec // 60:02d}:{sec % 60:02d}'


def _times(*spans):
    """(phase, start, end) in seconds after 10:00, end None while it runs"""
    return {ph: {'start': _at(a), 'end': _at(b) if b is not None else None,
                 'duration': (b - a) if b is not None else None} for ph, a, b in spans}


def _run(mid, name, status, phase, times, vm_id='vm-1', downtime=None, progress=None):
    return dict(_task(mid, name, status=status, vm_id=vm_id, phase=phase), phase_times=times,
                total_downtime_seconds=downtime, progress=100 if progress is None else progress)


# held at the switchover after the delta sync (the snapshot modes)
HOLD = _run('m-hold', 'hold01', 'running', 'awaiting_confirmation', _times(
    ('planning', 0, 10), ('pre_sync', 10, 300), ('delta_sync', 300, 320), ('awaiting_confirmation', 320, None)),
    progress=82)
# held before the delta sync, confirmed, and copying what changed now
HELD_EARLY = _run('m-early', 'early01', 'running', 'delta_sync', _times(
    ('planning', 0, 10), ('pre_sync', 10, 300), ('awaiting_confirmation', 300, 400), ('delta_sync', 400, None)),
    progress=90)
# Live Mirror: no pre-sync, delta sync, verify or clean-up
MIRROR = _run('m-mirror', 'mirror01', 'completed', 'completed', _times(
    ('planning', 0, 10), ('cutover', 10, 3300), ('completed', 3300, None)), downtime=3254.373086452484)
QUICK = _run('m-quick', 'quick01', 'completed', 'completed', _times(
    ('planning', 0, 10), ('pre_sync', 10, 200), ('delta_sync', 200, 260), ('cutover', 260, 280),
    ('verify', 280, 290), ('cleanup', 290, 300), ('completed', 300, None)), downtime=80.1)
FAILED = _run('m-failed', 'failed01', 'failed', 'failed', _times(
    ('planning', 0, 10), ('pre_sync', 10, 50), ('failed', 50, None)), progress=12)
CUT = _run('m-cut', 'cutoff01', 'interrupted', 'pre_sync', _times(('planning', 0, 10), ('pre_sync', 10, None)),
           progress=40)
# another guest of the same host, still running
FOREIGN = _run('m-foreign', 'elsewhere01', 'running', 'pre_sync', _times(('planning', 0, 10), ('pre_sync', 10, None)),
               vm_id='vm-9', progress=30)
RUNS = [HOLD, HELD_EARLY, FOREIGN, MIRROR, QUICK, FAILED, CUT]


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.group(1), m.start()) for m in re.finditer(r'^            ([a-z]{2}): \{', src, re.M)]
    ends = [pos for _, pos in starts[1:]] + [len(src)]
    return {lang: src[pos:end] for (lang, pos), end in zip(starts, ends)}


def _between(src, start, end):
    at = src.index(start)
    return src[at:src.index(end, at)]


def _added():
    dash = _read('web', 'src', 'dashboard.js')
    return [
        _between(dash, '// LW Dec 2026 - the words for the status and the phase of one ESXi migration',
                 '// LW Nov 2026 (#1252) - what an ESXi migration may install'),
        _between(dash, '{/* LW Dec 2026 - Migrate is a button of its own;', '{/* VM Detail Tabs */}'),
        _between(dash, '{/* LW Dec 2026 - the downtime is the server', '<div className="space-y-2 mb-4 text-xs text-gray-400">'),
        _between(dash, '{/* LW Dec 2026 - a Start that stays off says why', "{vmwareMigrateLoading ? t('starting')"),
        _between(dash, '{v2pPhaseSteps(m).map((st, idx) => {', '{/* #562'),
        _between(_read('web', 'src', 'storage.js'), '{/* LW Dec 2026 - the switch the backend reads;', '</label>'),
    ]


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


# --- source ------------------------------------------------------------------------------------

def test_every_new_word_is_in_english_and_german_once_and_in_front_of_the_pinned_chain():
    blocks = _blocks()
    for lang in ('en', 'de'):
        block = blocks[lang]
        for key in KEYS:
            found = re.findall(rf"^\s*{key}: '((?:[^'\\]|\\.)+)',", block, re.M)
            assert len(found) == 1, (lang, key, found)
            assert chr(0x2014) not in found[0]
        assert block.index('crEsxiNeedPassword:') < block.index('// LW Oct 2026 (#625) - the banners')
    # each one is used: through t(), or as the word of a status
    src = _read('web', 'src', 'dashboard.js') + _read('web', 'src', 'storage.js')
    for key in KEYS:
        assert f"t('{key}')" in src or f"interrupted: '{key}'" in src, key
    # the numbers survive in both languages
    for key, marks in (('crEsxiDurSec', {'{s}'}), ('crEsxiDurMin', {'{m}', '{s}'}), ('crEsxiDurHour', {'{h}', '{m}'})):
        for lang in ('en', 'de'):
            value = re.search(rf"^\s*{key}: '([^']*)',", blocks[lang], re.M).group(1)
            assert set(re.findall(r'\{[a-z]\}', value)) == marks, (lang, key, value)


def test_the_markup_uses_classes_the_static_build_has_and_no_long_dash():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = set()
    for block in _added():
        names |= _classes(block)
        assert chr(0x2014) not in block and chr(0x2013) not in block, block[:120]
    missing = sorted(n for n in names if n not in have)
    assert not missing, missing


def test_the_wizard_keeps_the_password_out_of_the_check_and_no_backdrop_closes_a_dialog():
    dash = _read('web', 'src', 'dashboard.js')
    # the check is built without the passwords, as before
    assert 'const key = JSON.stringify(buildVmwareMigrateBody(true));' in dash
    wizard = _between(dash, '{showVmwareMigrate && vmwareMigrationPlan && (', '{/* LW: 3-step wizard tabs */}')
    bulk = _between(dash, 'function EsxiBulkMigrate(', 'function EsxiBulkRuns(')
    for part in (wizard, bulk[bulk.index('return (\n                // LW Dec 2026'):]):
        head = part[:part.index('data-')]
        assert 'onClick' not in head, head
    # the hover menu is gone, the gear opens on a click
    assert 'group-hover:block' not in _between(dash, '{/* VM Header Card */}', '{/* VM Detail Tabs */}')


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('data-v2p-start-why', 'data-esxi-read-state', 'data-v2p-step-state', 'data-esxi-vm-migrate',
                   'data-esxi-import-skip-cert', '&vmware_id=', f"crEsxiNeedPassword:'{NEED_PASSWORD}'"):
        assert needle in bundle, needle
    de = json.loads(_read('web', 'i18n', 'de.json'))
    assert de['crEsxiNeedPassword'].startswith('Zum Starten das ESXi-Passwort')
    assert de['crEsxiImportHostPlaceholder'] == '192.168.1.100 oder esxi.local'


# --- runtime -----------------------------------------------------------------------------------

LAYOUTS = ['modern', 'corporate-redesigned']


@pytest.fixture
def esxi(browser):  # noqa: F811
    apps = []

    def _open(layout='modern', language='en', extra=None, clusters=None, hold=None):
        reads = {**ESXI_READS, **SSE_TOKEN,
                 ('GET', '/api/vmware/v1/hosts'): (200, [HOST]),
                 ('GET', '/api/vmware/v1/datastores'): (200, [DS]),
                 ('GET', '/api/vmware/v1/networks'): (200, [NET]),
                 ('GET', '/api/vmware/v1/clusters'): (200, []),
                 ('GET', '/api/vmware/v1/vms/vm-1/migration-plan'): (200, PLAN),
                 ('POST', '/api/vmware/v1/vms/vm-1/migrate'): (200, WIZ_DRY),
                 ('GET', '/api/vmware/migrations'): (200, RUNS),
                 ('GET', '/api/vmware/bulk-migrate'): (200, {'runs': []}),
                 ('GET', '/api/audit'): (200, [])}
        for r in RUNS:
            reads[('GET', f"/api/vmware/migrations/{r['id']}")] = (200, r)
            reads[('GET', f"/api/vmware/migrations/{r['id']}/log")] = (200, {
                'id': r['id'], 'offset': 0, 'lines': ['[10:00:00] started'], 'next': 1, 'total': 1, 'dropped': 0,
                'status': r['status'], 'running': False})
        reads.update(extra or {})
        app = _App(browser, _FakeServer(role='standalone', layout=layout, language=language, extra=reads,
                                        clusters=list(clusters or [CLUSTER]), resources=[VM]))
        apps.append(app)
        app.held = []
        if hold:
            # a read that has not answered yet: answered by the test through app.held
            app.page.route(re.compile(hold), lambda route, request: app.held.append(route))
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _server(page):
    page.get_by_text('esx01').first.click()
    page.get_by_text('legacy01').first.wait_for(timeout=8000)


def _guest(page):
    _server(page)
    page.get_by_text('legacy01').first.click()
    page.locator('[data-esxi-vm-migrate]').wait_for(timeout=8000)


def _wizard(page):
    _guest(page)
    page.locator('[data-esxi-vm-migrate]').click()
    page.locator('[data-v2p-wizard]').wait_for(timeout=8000)
    page.locator('option', has_text='Select cluster...').first.wait_for(state='attached', timeout=5000)


def _cr(page):
    return page.evaluate("() => document.body.getAttribute('data-corp-variant') === 'redesigned'")


def _tasks(page, tab='Tasks & Events'):
    _server(page)
    # the page of Corporate Redesigned has the runs as a table in its Migrations tab (cr_esxi_runs.js)
    if _cr(page):
        page.locator('[data-esxi-tab="migrations"]').click()
    else:
        page.locator('button', has_text=tab).first.click()
    _card(page, 'hold01').wait_for(timeout=8000)


def _card(page, name):
    if _cr(page):
        return page.locator('[data-esxi-mig]', has_text=name).first
    return page.locator('div.cursor-pointer', has_text=name).first


def _phases(page, name):
    """Where the phases of a run are: its card in Modern, the panel its row opens in Corporate Redesigned"""
    card = _card(page, name)
    if not _cr(page):
        return card
    mid = card.get_attribute('data-esxi-mig')
    card.click()
    panel = page.locator(f'[data-cr-esxi-run="{mid}"]')
    panel.locator('[data-v2p-step]').first.wait_for(timeout=5000)
    return panel


def _steps(card):
    return card.locator('[data-v2p-step]').evaluate_all('els => els.map(e => [e.dataset.v2pStep, e.dataset.v2pStepState])')


# Corporate Redesigned lists what is missing in the Review step of a wizard of its own
# (tests/test_esxi_wizard_corp_redesigned_ui.py)
OWN_WIZARD = 'Corporate Redesigned migrates in a wizard of its own, tested in test_esxi_wizard_corp_redesigned_ui.py'


@pytest.mark.parametrize('layout', ['modern', pytest.param('corporate-redesigned', marks=pytest.mark.skip(reason=OWN_WIZARD))])
def test_runtime_start_says_why_it_stays_off(esxi, layout):
    app = esxi(layout=layout)
    page = app.page
    _wizard(page)
    review_tab = page.locator('[data-v2p-wizard] button', has_text=re.compile(r'^\W*Review\s*$')).first
    target_tab = page.locator('[data-v2p-wizard] button', has_text=re.compile(r'^\W*Target\s*$')).first
    # the Review tab before a target: the reason is the target
    review_tab.click()
    why = page.locator('[data-v2p-start-why]')
    why.wait_for(timeout=3000)
    assert why.inner_text().strip() == 'Choose the target cluster, node and storage on the Target step.'
    target_tab.click()
    _pick_target(page)
    page.locator('button', has_text='Review and start').click()
    page.get_by_text('The plan fits the target node.').first.wait_for(timeout=5000)
    start = page.locator('[data-v2p-start]')
    # the check said it fits, and Start says what is missing for it
    assert start.is_disabled()
    assert why.inner_text().strip() == NEED_PASSWORD and start.get_attribute('title') == NEED_PASSWORD
    _shot(page, f'{layout}-start-why.png')
    assert 'esxi_password' not in _migrate_bodies(app)[-1]
    # the password is not part of the check: entered, the check stays current
    n = len(_migrate_bodies(app))
    target_tab.click()
    page.locator('input[placeholder="ESXi password"]').fill('pw')
    review_tab.click()
    page.get_by_text('The plan fits the target node.').first.wait_for(timeout=5000)
    assert len(_migrate_bodies(app)) == n
    assert why.inner_text().strip() == ACK
    page.locator('label', has_text='keep this in mind').locator('input').check()
    assert page.locator('[data-v2p-start-why]').count() == 0
    assert start.is_enabled() and start.get_attribute('title') is None
    # a check that found problems says so at the button too
    app.server.extra[('POST', '/api/vmware/v1/vms/vm-1/migrate')] = (200, dict(WIZ_DRY, ok=False, errors=['no room']))
    page.locator('button', has_text='Check again').click()
    page.get_by_text('The plan does not fit the target node:').first.wait_for(timeout=5000)
    assert why.inner_text().strip() == 'The check found something to fix first (see above).'
    assert start.is_disabled()
    assert not app.errors, app.errors


def test_runtime_a_click_next_to_the_wizard_or_the_bulk_dialog_keeps_it(esxi):
    app = esxi()
    page = app.page
    _wizard(page)
    _pick_target(page)
    page.locator('input[placeholder="ESXi password"]').fill('pw')
    page.mouse.click(8, 500)
    page.wait_for_timeout(300)
    assert page.locator('[data-v2p-wizard]').is_visible()
    assert page.locator('input[placeholder="ESXi password"]').input_value() == 'pw'
    page.locator('[data-v2p-wizard] button', has_text=re.compile(r'^\s*Cancel\s*$')).click()
    assert page.locator('[data-v2p-wizard]').count() == 0
    # the bulk dialog: its own close button closes it, a click beside it does not
    page.locator('button', has_text='Virtual Machines').first.click()
    page.locator('[data-esxi-bulk-all]').check()
    page.locator('[data-esxi-bulk-bar] button', has_text='Migrate to Proxmox').click()
    dlg = page.locator('[data-esxi-bulk]')
    dlg.wait_for(timeout=3000)
    dlg.locator('input[type="password"]').fill('pw-1')
    page.mouse.click(8, 500)
    page.wait_for_timeout(300)
    assert dlg.is_visible() and dlg.locator('input[type="password"]').input_value() == 'pw-1'
    dlg.locator('button[title="Close"]').click()
    assert page.locator('[data-esxi-bulk]').count() == 0
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_phase_bar_shows_the_hold_the_skipped_phases_and_where_a_run_stopped(esxi, layout):
    app = esxi(layout=layout)
    page = app.page
    _tasks(page)
    cr = _cr(page)
    assert _steps(_phases(page, 'hold01')) == [
        ['planning', 'done'], ['pre_sync', 'done'], ['delta_sync', 'done'], ['awaiting_confirmation', 'hold'],
        ['cutover', 'open'], ['verify', 'open'], ['cleanup', 'open'], ['completed', 'open']]
    assert _steps(_phases(page, 'early01')) == [
        ['planning', 'done'], ['pre_sync', 'done'], ['awaiting_confirmation', 'done'], ['delta_sync', 'current'],
        ['cutover', 'open'], ['verify', 'open'], ['cleanup', 'open'], ['completed', 'open']]
    mirror = _phases(page, 'mirror01')
    assert _steps(mirror) == [
        ['planning', 'done'], ['pre_sync', 'skipped'], ['delta_sync', 'skipped'], ['cutover', 'done'],
        ['verify', 'skipped'], ['cleanup', 'skipped'], ['completed', 'done']]
    # the redesign names the phases in its own words (Pre-copy, Switchover)
    assert mirror.locator('[data-v2p-step="pre_sync"]').get_attribute('title') == ('Pre-copy' if cr else 'Pre-Sync') + ': skipped'
    assert mirror.locator('[data-v2p-step="cutover"]').get_attribute('title') == ('Switchover' if cr else 'Cutover') + ' (54 min 50 s)'
    assert _steps(_phases(page, 'failed01'))[:3] == [['planning', 'done'], ['pre_sync', 'stopped'], ['delta_sync', 'open']]
    assert _steps(_phases(page, 'cutoff01'))[:3] == [['planning', 'done'], ['pre_sync', 'stopped'], ['delta_sync', 'open']]
    _shot(page, f'{layout}-tasks.png')
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_statuses_phases_and_downtimes_are_words(esxi, layout):
    app = esxi(layout=layout)
    page = app.page
    _tasks(page)
    cr = _cr(page)
    status = {name: _card(page, name).locator('[data-v2p-status]').inner_text().strip()
              for name in ('hold01', 'mirror01', 'failed01', 'cutoff01')}
    # the redesign says the hold in the status itself
    assert status == {'hold01': 'Waiting for switchover' if cr else 'Running', 'mirror01': 'Completed', 'failed01': 'Failed',
                      'cutoff01': 'Interrupted'}
    if cr:
        # the phase of a run that copies is beside its status; where an interrupted one stopped is a note on its target
        assert _card(page, 'early01').locator('[data-v2p-phase-chip]').inner_text().strip() == 'Catch-up'
        assert 'Stopped in Pre-copy' in _card(page, 'cutoff01').locator('[data-v2p-route]').inner_text()
        for name in ('hold01', 'mirror01', 'failed01', 'cutoff01'):
            assert _card(page, name).locator('[data-v2p-phase-chip]').count() == 0, name
    else:
        # the phase while it runs, and where an interrupted run stopped; not next to Completed or Failed
        assert _card(page, 'hold01').locator('[data-v2p-phase-chip]').inner_text().strip() == 'Awaiting Confirmation'
        assert _card(page, 'cutoff01').locator('[data-v2p-phase-chip]').inner_text().strip() == 'Pre-Sync'
        for name in ('mirror01', 'failed01'):
            assert _card(page, name).locator('[data-v2p-phase-chip]').count() == 0, name
    # a column named Downtime in the redesign, a word before the value in the cards
    lead = '' if cr else 'Downtime: '
    assert _card(page, 'mirror01').locator('[data-v2p-downtime]').inner_text().strip() == lead + '54 min 14 s'
    assert _card(page, 'quick01').locator('[data-v2p-downtime]').inner_text().strip() == lead + '1 min 20 s'
    _card(page, 'mirror01').click()
    page.get_by_text('VM 100 on Testi / pve1, Downtime 54 min 14 s' if cr else 'Completed! VMID: 100 - Downtime: 54 min 14 s').first.wait_for(timeout=5000)
    assert page.get_by_text('3254.37').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_words_speak_german(esxi):
    app = esxi(layout='corporate-redesigned', language='de')
    page = app.page
    _tasks(page, 'Aufgaben & Ereignisse')
    assert _card(page, 'mirror01').locator('[data-v2p-status]').inner_text().strip() == 'Abgeschlossen'
    assert _card(page, 'cutoff01').locator('[data-v2p-status]').inner_text().strip() == 'Unterbrochen'
    assert page.locator('[data-cr-table="esxi-runs"] th[data-cr-col="downtime"]').inner_text().strip() == 'Ausfallzeit'
    assert _card(page, 'mirror01').locator('[data-v2p-downtime]').inner_text().strip() == '54 min 14 s'
    _shot(page, 'corporate-redesigned-tasks-de.png')
    page.locator('[data-esxi-tab="guests"]', has_text='Gäste').click()
    page.locator('[data-esxi-guest="vm-1"]').click()
    page.locator('[data-esxi-vm-migrate]').click()
    # the wizard of the redesign: what the start still needs is listed on its Review step
    page.locator('[data-v2p-target-storage]').select_option('local-lvm')
    while page.locator('[data-v2p-next]').count():
        page.locator('[data-v2p-next]').click()
        page.wait_for_timeout(100)
    page.locator('[data-v2p-check="password"]').wait_for(timeout=5000)
    assert page.locator('[data-v2p-check="password"]').inner_text().strip().startswith('Das ESXi-Passwort fehlt.')
    page.locator('[data-v2p-support-ack]').check()
    assert page.locator('[data-v2p-start-why]').inner_text().strip() == 'Das ESXi-Passwort fehlt.'
    _shot(page, 'corporate-redesigned-start-why-de.png')
    assert not app.errors, app.errors


def test_runtime_a_bulk_run_names_the_phase_of_a_guest(esxi):
    run = dict(RUN, items=[dict(RUN['items'][0], phase='pre_sync'), RUN['items'][1]])
    app = esxi(extra={('GET', '/api/vmware/bulk-migrate'): (200, {'runs': [run]}),
                      ('GET', '/api/vmware/bulk-migrate/r1'): (200, {'run': run})})
    page = app.page
    _tasks(page)
    page.locator('[data-esxi-bulk-runs] button').first.click()
    phase = page.locator('[data-esxi-bulk-item="vm-1"] [data-esxi-bulk-phase]')
    phase.wait_for(timeout=5000)
    assert phase.inner_text().strip() == 'Pre-Sync'
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_failed_read_is_not_an_empty_list(esxi, layout):
    failing = {('GET', f'/api/vmware/v1/{what}'): (502, {'error': REFUSED})
               for what in ('hosts', 'datastores', 'networks', 'clusters')}
    app = esxi(layout=layout, extra=failing)
    page = app.page
    _server(page)
    cr = _cr(page)
    if cr:
        # the four lists are panels of the Source tab of the page
        page.locator('[data-esxi-tab="source"]').click()

    def view(tab, kind):
        if not cr:
            page.locator('button', has_text=re.compile(rf'^\s*{tab}\s*$')).first.click()
    for tab, kind in (('Hosts', 'hosts'), ('Datastores', 'datastores'), ('Networks', 'networks'), ('Clusters', 'clusters')):
        view(tab, kind)
        box = page.locator(f'[data-esxi-read="{kind}"][data-esxi-read-state="error"]')
        box.wait_for(timeout=5000)
        assert box.locator('[data-esxi-read-message]').inner_text().strip() == REFUSED, kind
        assert 'The list could not be loaded' in box.inner_text(), kind
    for empty in ('No hosts found', 'No datastores', 'No networks', 'No compute clusters found'):
        assert page.get_by_text(empty).count() == 0, empty
    # a count that was not read is not a 0 (the head of Corporate Redesigned has the word beside it)
    assert page.locator('[data-esxi-count="hosts"]').inner_text().strip() == ('-' if cr else 'Hosts: -')
    assert page.locator('[data-esxi-count="datastores"]').inner_text().strip() == ('-' if cr else 'Datastores: -')
    _shot(page, f'{layout}-read-failed.png')
    # read again: the hosts answer now
    app.server.extra[('GET', '/api/vmware/v1/hosts')] = (200, [HOST])
    view('Hosts', 'hosts')
    page.locator('[data-esxi-read="hosts"]').locator('button', has_text='Retry').click()
    page.get_by_text('esx1.lab').first.wait_for(timeout=5000)
    assert page.locator('[data-esxi-count="hosts"]').inner_text().strip() == ('1' if cr else 'Hosts: 1')
    assert not app.errors, app.errors


def test_runtime_a_read_still_out_says_it_is_loading(esxi):
    app = esxi(hold=r'.*/api/vmware/v1/hosts$')
    page = app.page
    _server(page)
    page.locator('button', has_text=re.compile(r'^\s*Hosts\s*$')).first.click()
    page.locator('[data-esxi-read="hosts"][data-esxi-read-state="loading"]').wait_for(timeout=5000)
    assert page.get_by_text('No hosts found').count() == 0
    assert page.locator('[data-esxi-count="hosts"]').inner_text().strip() == 'Hosts: -'
    for route in app.held:
        route.fulfill(status=200, body=json.dumps([HOST]), headers={'Content-Type': 'application/json'})
    page.get_by_text('esx1.lab').first.wait_for(timeout=5000)
    assert not app.errors, app.errors


def test_runtime_the_list_is_the_one_of_the_host_shown_with_source_and_target(esxi):
    app = esxi()
    page = app.page
    _tasks(page)
    asked = [u for u in app.server.urls if '/api/vmware/migrations?' in u]
    assert asked and all(u.endswith('?limit=50&vmware_id=v1') for u in asked), asked
    route = _card(page, 'hold01').locator('[data-v2p-route]').inner_text().strip()
    assert route == 'esx01 → Testi / pve1 / local-lvm', route
    assert not app.errors, app.errors


def test_runtime_the_migration_tab_of_a_guest_lists_its_runs_and_the_server_estimate(esxi):
    app = esxi()
    page = app.page
    _tasks(page)
    page.locator('button', has_text='Virtual Machines').first.click()
    page.get_by_text('legacy01').first.click()
    page.locator('button', has_text=re.compile(r'^\s*Migration\s*$')).first.click()
    card = page.locator('[data-v2p-guest-migrations]')
    card.wait_for(timeout=8000)
    text = card.inner_text()
    assert card.locator('h3').inner_text().strip().lower() == 'migrations of this guest'
    assert 'hold01' in text and 'cutoff01' in text, text
    # a running migration of another guest is not one of this guest's
    assert 'elsewhere01' not in text, text
    # no rule of thumb: the estimate comes from the server's plan, once the wizard read it
    est = page.locator('[data-v2p-est-downtime]')
    assert est.inner_text().strip() == '-'
    page.get_by_text('The estimate comes with the migration plan, when the wizard opens').first.wait_for(timeout=2000)
    page.locator('button:visible', has_text='Start Migration Wizard').first.click()
    page.locator('[data-v2p-wizard]').wait_for(timeout=8000)
    page.locator('[data-v2p-wizard] button', has_text=re.compile(r'^\s*Cancel\s*$')).click()
    assert est.inner_text().strip() == '~13 s'
    _shot(page, 'modern-guest-migration-tab.png')
    assert not app.errors, app.errors


def test_runtime_the_firmware_is_asked_once_on_the_hardware_step(esxi):
    app = esxi()
    page = app.page
    _wizard(page)
    _pick_target(page)
    for word in ('Auto-detect', 'Legacy BIOS (SeaBIOS)', 'UEFI (OVMF)'):
        assert page.locator('[data-v2p-wizard] option', has_text=word).count() == 0, word
    page.locator('[data-v2p-wizard] button', has_text=re.compile(r'^\W*Hardware\s*$')).first.click()
    page.locator('[data-v2p-wizard] option', has_text='OVMF (UEFI)').first.wait_for(state='attached', timeout=3000)
    assert page.locator('[data-v2p-wizard] select', has=page.locator('option', has_text='OVMF (UEFI)')).count() == 1
    assert not app.errors, app.errors


# Modern only: on the page of Corporate Redesigned rename, clone and delete are folded in the guest
# panel, opened by a button (test_esxi_page_corp_redesigned_ui.py checks it opens by key there)
@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_migrate_is_a_button_and_the_menu_opens_without_a_mouse(esxi, layout):
    app = esxi(layout=layout)
    page = app.page
    _guest(page)
    assert page.locator('[data-esxi-vm-migrate]').is_visible()
    assert page.locator('[data-esxi-vm-menu]').count() == 0
    gear = page.locator('[data-esxi-vm-more]')
    gear.focus()
    page.keyboard.press('Enter')
    menu = page.locator('[data-esxi-vm-menu]')
    menu.wait_for(timeout=2000)
    assert gear.get_attribute('aria-expanded') == 'true'
    assert [x.strip() for x in menu.locator('button').all_inner_texts()][:2] == ['Rename', 'Clone']
    page.keyboard.press('Escape')
    page.wait_for_timeout(200)
    assert menu.count() == 0
    gear.click()
    menu.wait_for(timeout=2000)
    _shot(page, f'{layout}-guest-menu.png')
    page.mouse.click(800, 900)
    page.wait_for_timeout(200)
    assert menu.count() == 0
    gear.click()
    menu.locator('button', has_text='Rename').click()
    page.wait_for_timeout(200)
    assert menu.count() == 0
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_esxi_host_in_the_cluster_list_opens_its_esxi_view(esxi, layout):
    app = esxi(layout=layout, clusters=[CLUSTER, FACADE])
    page = app.page
    if layout == 'modern':
        item = page.locator('div.card-hover', has_text='esx01').first
        item.wait_for(timeout=8000)
        # on its name: the Modern card has its rename and settings buttons in the middle
        item.get_by_text('esx01', exact=True).first.click()
    else:
        # the cluster list of the redesign leaves the stand-in out: the host is in the ESXi section of the sidebar.
        # The table of all clusters still lists it, and a click there opens the ESXi page as well
        page.locator('.corp-tree-item', has_text=CLUSTER['name']).first.wait_for(timeout=8000)
        assert page.locator('.corp-tree-item', has_text='esx01').count() == 0
        row = page.locator('[data-cr-table="dash-clusters"] tbody tr.cr-row', has_text='esx01').first
        row.wait_for(timeout=8000)
        row.click()
    page.get_by_text('legacy01').first.wait_for(timeout=8000)
    page.locator('[data-esxi-count="hosts"]').wait_for(timeout=3000)
    assert page.get_by_text('10.0.0.9:443').first.is_visible()
    assert page.locator('[data-cr-objhead="cluster"]').count() == 0
    assert not app.errors, app.errors


# --- runtime: the ESXi import storage of a Proxmox VE cluster ----------------------------------

@pytest.fixture
def storage(browser):  # noqa: F811
    from test_corp_redesigned_datastore_ui import _DsServer, _GuardApp
    apps = []

    def _open(layout='corporate-redesigned', language='en'):
        extra = {('POST', '/api/clusters/c1/esxi-hosts'): (200, {'success': True, 'storage': 'esxi-10-0-0-50'})}
        app = _GuardApp(browser, _DsServer(layout=layout, language=language, extra=extra))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _connect_dialog(page, layout):
    if layout == 'modern':
        page.locator('button[title="Connect ESXi Host"]').first.click()
    else:
        page.locator('[data-cr-ds-action="connect-esxi"]').click()
    dlg = page.locator('div.fixed.inset-0', has=page.locator('[data-esxi-import-skip-cert]'))
    dlg.wait_for(timeout=4000)
    return dlg


def _sent(app, page, n):
    for _ in range(30):
        if len(app.server.bodies.get('/api/clusters/c1/esxi-hosts', [])) >= n:
            break
        page.wait_for_timeout(100)
    return app.server.bodies['/api/clusters/c1/esxi-hosts'][n - 1]


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_import_storage_dialog_verifies_unless_told_not_to(storage, layout):
    from test_corp_redesigned_datastore_ui import _tab
    app = storage(layout=layout)
    page = _tab(app)
    dlg = _connect_dialog(page, layout)
    host = dlg.locator('input[type="text"]').first
    assert host.get_attribute('placeholder') == '192.168.1.100 or esxi.local'
    box = dlg.locator('[data-esxi-import-skip-cert]')
    assert not box.is_checked()
    assert 'self-signed certificate' in dlg.inner_text()
    _shot(page, f'{layout}-import-dialog.png')
    host.fill('10.0.0.50')
    dlg.locator('input[type="password"]').fill('pw')
    dlg.locator('button', has_text=re.compile(r'^\s*Connect\s*$')).click()
    sent = _sent(app, page, 1)
    assert sent['skip_cert_verification'] is False and sent['host'] == '10.0.0.50'
    # ticked, it says so; the next dialog starts unticked again
    page.wait_for_timeout(300)
    dlg = _connect_dialog(page, layout)
    assert not dlg.locator('[data-esxi-import-skip-cert]').is_checked()
    dlg.locator('input[type="text"]').first.fill('10.0.0.51')
    dlg.locator('input[type="password"]').fill('pw')
    dlg.locator('[data-esxi-import-skip-cert]').check()
    dlg.locator('button', has_text=re.compile(r'^\s*Connect\s*$')).click()
    sent = _sent(app, page, 2)
    assert sent['skip_cert_verification'] is True and sent['host'] == '10.0.0.51'
    assert not app.errors, app.errors


def test_runtime_the_import_storage_dialog_speaks_german(storage):
    from test_corp_redesigned_datastore_ui import _tab
    app = storage(language='de')
    page = _tab(app)
    dlg = _connect_dialog(page, 'corporate-redesigned')
    assert dlg.locator('input[type="text"]').first.get_attribute('placeholder') == '192.168.1.100 oder esxi.local'
    assert 'Zertifikatsprüfung überspringen' in dlg.inner_text()
    _shot(page, 'corporate-redesigned-import-dialog-de.png')
    assert not app.errors, app.errors
