"""Corporate Redesigned: a paused cluster, and a cluster added twice.

A paused cluster is not connected on purpose. The tree, the head of the cluster, the
dashboard and the alert strip say paused for it, never offline, and raise no alert for it;
the settings of the cluster hold Pause (with an optional note) and Resume, and show who
paused it, when and why. Two entries of one Proxmox VE cluster (the same cluster id) carry
a warning on both. Classic Corporate is frozen and Modern and Cloud keep their own words.

The source checks run everywhere; the runtime part drives the built bundle through the fake
server of tests/test_ha_ui.py and skips without Playwright.
LW Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import os
import re

import pytest

CLASSIC_GONE = 'drives a view of classic Corporate, unreachable since 1.6'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')
KEYS = ('crClPauseTitle', 'crClPauseHint', 'crClPause', 'crClResume', 'crClPauseDialogTitle', 'crClPauseNote',
        'crClPauseNoteHint', 'crClPausedBy', 'crClPausedHint', 'crClPauseDone', 'crClResumeDone',
        'crClPauseFailed', 'crClResumeFailed', 'crClNPaused', 'crClAddedTwice', 'crClAddedTwiceHint')
MARKER = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.start(), m.group(1)) for m in re.finditer(r'^            ([a-z]{2}): \{$', src, re.M)]
    ends = [s for s, _ in starts[1:]] + [len(src)]
    return {lang: src[a:b] for (a, lang), b in zip(starts, ends)}


# --- source ------------------------------------------------------------------------------------

def test_every_new_text_is_in_all_ten_languages_ahead_of_the_pinned_chain():
    blocks = _blocks()
    assert set(LANGS) <= set(blocks)
    for lang in LANGS:
        block = blocks[lang]
        marker = block.index(MARKER)
        for key in KEYS:
            found = re.findall(rf"^                {key}: '((?:[^'\\]|\\.)*)',$", block, re.M)
            assert len(found) == 1, (lang, key, found)
            assert block.index(f'                {key}: ') < marker, (lang, key)
            # the placeholders of the English text, in every language
            want = set(re.findall(r'\{(\w+)\}', re.search(rf"^                {key}: '((?:[^'\\]|\\.)*)',$",
                                                            blocks['en'], re.M).group(1)))
            assert set(re.findall(r'\{(\w+)\}', found[0])) == want, (lang, key)
    # the English text is no copy of the key and the German one no copy of the English
    assert re.search(r"^                crClPause: 'Pause',$", blocks['en'], re.M)
    assert re.search(r"^                crClPause: 'Pausieren',$", blocks['de'], re.M)


def test_the_words_are_only_corporate_redesigned_ones():
    """The tree row is shared with classic Corporate, which stays as it is: its paused tag and
    its added-twice tag hang on isCorpRedesigned, and OFFLINE is held back only there."""
    dash = _read('web', 'src', 'dashboard.js')
    item = dash[dash.index('function ClusterSidebarItem('):dash.index('function ClusterSidebarItem(') + 9000]
    assert "const crPaused = isCorpRedesigned && cluster.paused === true;" in item
    assert 'const crTwice = isCorpRedesigned &&' in item
    assert "{cluster.connected === false && !crPaused && <span" in item
    # the settings card, behind the same gate and never for a cluster of another site
    assert "{isCorpRedesigned && !selectedCluster.fed && selectedCluster.cluster_type !== 'esxi' && (" in dash
    assert "canEdit={!haReadOnly && can('cluster.config')}" in dash


def test_the_writes_send_the_csrf_header():
    dash = _read('web', 'src', 'dashboard.js')
    fn = dash[dash.index('const handleClusterPause = async'):]
    fn = fn[:fn.index('const handleRepinHostKeys')]
    assert "'X-Requested-With': 'XMLHttpRequest'" in fn and "method: 'POST'" in fn
    assert "${pause ? 'pause' : 'resume'}" in fn


def test_a_paused_cluster_raises_no_alert_and_is_no_offline_one():
    views = _read('web', 'src', 'cr_views.js')
    alerts = _read('web', 'src', 'cr_alerts.js')
    dc = _read('web', 'src', 'cr_datacenter.js')
    crAlerts = views[views.index('function crAlerts('):views.index('// --- dashboard')]
    assert crAlerts.index('if (c.paused === true) return;') < crAlerts.index("kind: 'offline'")
    items = alerts[alerts.index('function crAlertItems('):]
    assert items.index('if (c.paused === true) return;') < items.index("kind: 'disconnected'")
    assert 'const offline = s.clusters - s.connected - paused;' in views
    assert "if (c.paused === true) return { state: 'paused' };" in dc


# --- runtime -----------------------------------------------------------------------------------

from test_corp_redesigned_guard_ui import DETERMINISTIC, _GuardApp, _GuardServer  # noqa: E402

LAYOUT = 'corporate-redesigned'
BASE = {'host': '10.0.0.1', 'status': 'running', 'cluster_type': 'proxmox', 'enabled': True}
CLUSTERS = [
    dict(BASE, id='c1', name='Testi', display_name='Testi', connected=True, paused=False,
         pve_cluster_id='npqbcyeeaingijrjltyz', also_added_as=[{'id': 'c3', 'name': 'Testi again'}]),
    dict(BASE, id='c2', name='Maint', display_name='Maint', host='10.0.0.2', connected=False, status='stopped',
         paused=True, paused_by='alice', paused_at='2026-10-30T08:30:00+00:00', paused_note='switch swap in rack 4'),
    dict(BASE, id='c3', name='Testi again', display_name='Testi again', host='10.0.0.3', connected=True,
         paused=False, pve_cluster_id='npqbcyeeaingijrjltyz', also_added_as=[{'id': 'c1', 'name': 'Testi'}]),
]


@pytest.fixture(scope='module')
def browser():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip('Playwright is not installed')
    try:
        pw = sync_playwright().start()
    except Exception as e:
        pytest.skip(f'Playwright does not start here: {e}')
    try:
        br = pw.chromium.launch(headless=True, args=DETERMINISTIC)
    except Exception as e:
        pw.stop()
        pytest.skip(f'no Chromium for Playwright: {e}')
    yield br
    br.close()
    pw.stop()


@pytest.fixture
def app(browser):
    server = _GuardServer(layout=LAYOUT, extra={
        ('POST', '/api/clusters/c1/pause'): (200, {'success': True, 'paused': True}),
        ('POST', '/api/clusters/c2/resume'): (200, {'success': True, 'paused': False}),
    })
    a = _GuardApp(browser, server)
    a.server.clusters = [dict(c) for c in CLUSTERS]
    a.sent = []
    a.page.on('request', lambda r: a.sent.append((r.method, r.url.split('?')[0].split('pegaprox.test')[-1],
                                                    r.headers.get('x-requested-with')))
              if r.method == 'POST' else None)
    a.page.reload()
    a.wait_for_app()
    yield a
    a.close()


def _open_cluster(page, name):
    page.locator('.corp-tree-item', has_text=name).first.click()
    page.locator('[data-cr-objhead="cluster"]').wait_for(timeout=8000)
    page.wait_for_function('(n) => (document.querySelector(\'[data-cr-objhead="cluster"] .cr-objhead-name\') || {}).innerText === n',
                           arg=name, timeout=8000)


def _settings(page):
    page.locator('[data-cr-tab="settings"]').click()
    page.locator('[data-cr-cl-pause]').wait_for(timeout=8000)


def test_runtime_a_paused_cluster_says_paused_in_the_tree_and_the_head(app):
    page = app.page
    row = page.locator('.corp-tree-item', has_text='Maint').first
    row.wait_for(timeout=8000)
    assert row.locator('[data-cr-tree-paused]').inner_text() == 'Paused'
    assert 'OFFLINE' not in row.inner_text()
    # an entry that is offline for real still says so
    assert page.locator('.corp-tree-item', has_text='Testi').first.locator('[data-cr-tree-paused]').count() == 0

    _open_cluster(page, 'Maint')
    head = page.locator('[data-cr-objhead="cluster"]')
    assert head.locator('[data-cr-state]').get_attribute('data-cr-state') == 'paused'
    assert head.locator('[data-cr-state]').inner_text() == 'Paused'
    by = page.locator('[data-cr-cl-paused] [data-cr-cl-paused-by]').inner_text()
    assert by.startswith('Paused by alice on ') and '-' != by[-1]
    assert page.locator('[data-cr-cl-paused] [data-cr-cl-paused-note]').inner_text() == 'switch swap in rack 4'
    # the alert strip raises nothing for it
    page.wait_for_timeout(1000)
    assert page.locator('[data-cr-al-seg="disconnected"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_datacenter_tab_says_paused_not_disconnected(app):
    page = app.page
    _open_cluster(page, 'Maint')
    page.locator('[data-cr-tab="datacenter"]').click()
    page.locator('[data-cr-dc-sum]').wait_for(timeout=8000)
    assert page.locator('[data-cr-dc-sum]').get_attribute('data-cr-dc-state') == 'paused'
    assert page.locator('[data-cr-dc-callout="paused"]').count() == 1
    assert page.locator('[data-cr-dc-callout="disconnected"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_resume_in_the_settings_of_a_paused_cluster(app):
    page = app.page
    _open_cluster(page, 'Maint')
    _settings(page)
    card = page.locator('[data-cr-cl-pause="paused"]')
    assert 'switch swap in rack 4' in card.inner_text() and 'alice' in card.inner_text()

    card.locator('[data-cr-cl-resume]').click()

    page.wait_for_function('() => document.body.innerText.includes("Cluster resumed")', timeout=8000)
    assert ('POST', '/api/clusters/c2/resume', 'XMLHttpRequest') in app.sent
    assert app.server.bodies['/api/clusters/c2/resume'] == [{}]
    assert not app.errors, app.errors


def test_runtime_pause_with_a_note_from_the_settings(app):
    page = app.page
    _open_cluster(page, 'Testi')
    _settings(page)
    page.locator('[data-cr-cl-pause="running"] [data-cr-cl-pause-open]').click()
    dialog = page.locator('[data-cr-upd-dialog="cl-pause"]')
    dialog.wait_for(timeout=5000)
    assert 'Pause Testi' in dialog.inner_text()
    dialog.locator('[data-cr-cl-pause-note]').fill('  window 22:00-23:00  ')

    dialog.locator('[data-cr-cl-pause-go]').click()

    dialog.wait_for(state='detached', timeout=8000)
    assert app.server.bodies['/api/clusters/c1/pause'] == [{'note': 'window 22:00-23:00'}]
    assert ('POST', '/api/clusters/c1/pause', 'XMLHttpRequest') in app.sent
    assert page.locator('text=Cluster paused').count() >= 1
    assert not app.errors, app.errors


def test_runtime_a_refused_pause_keeps_the_dialog_and_says_why(app):
    app.server.extra[('POST', '/api/clusters/c1/pause')] = (409, {'error': 'The cluster is paused already',
                                                                  'code': 'CLUSTER_PAUSED'})
    page = app.page
    _open_cluster(page, 'Testi')
    _settings(page)
    page.locator('[data-cr-cl-pause-open]').click()
    dialog = page.locator('[data-cr-upd-dialog="cl-pause"]')
    dialog.locator('[data-cr-cl-pause-go]').click()
    page.wait_for_function('() => document.body.innerText.includes("The cluster is paused already")', timeout=8000)
    assert dialog.count() == 1
    assert not app.errors, app.errors


def test_runtime_two_entries_of_one_cluster_are_marked_on_both(app):
    page = app.page
    for name, other in (('Testi again', 'Testi'), ('Testi', 'Testi again')):
        row = page.locator('.corp-tree-item', has_text=name)
        row = row.filter(has_not_text='again') if name == 'Testi' else row
        mark = row.first.locator('[data-cr-tree-twice]')
        assert mark.count() == 1 and other in mark.get_attribute('title')
    _open_cluster(page, 'Testi again')
    badge = page.locator('[data-cr-objhead="cluster"] [data-cr-added-twice]')
    assert badge.inner_text() == 'Added twice' and 'as Testi.' in badge.get_attribute('title')
    assert page.locator('.corp-tree-item', has_text='Maint').first.locator('[data-cr-tree-twice]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_dashboard_counts_a_paused_cluster_apart(app):
    page = app.page
    page.locator('[data-cr-summary]').wait_for(timeout=8000)
    clusters = page.locator('[data-cr-stat="clusters"]').inner_text()
    assert '1 paused' in clusters and 'offline' not in clusters
    # no critical alert for it
    assert page.locator('[data-cr-stat="alerts"]').inner_text().split('\n')[1].strip() == '0'
    assert page.locator('[data-cr-cl-state="paused"]').count() == 1
    assert page.locator('[data-cr-show="offline"] .cr-seg-n').inner_text() == '0'
    page.locator('[data-cr-show="paused"]').click()
    assert page.locator('[data-cr-show="paused"] .cr-seg-n').inner_text() == '1'
    assert page.locator('[data-cr-cl-state]').count() == 1
    assert not app.errors, app.errors


@pytest.mark.skip(reason=CLASSIC_GONE)
def test_runtime_classic_corporate_is_left_as_it_was(browser):
    server = _GuardServer(layout='corporate')
    a = _GuardApp(browser, server)
    try:
        a.server.clusters = [dict(c) for c in CLUSTERS]
        a.page.reload()
        a.wait_for_app()
        row = a.page.locator('.corp-tree-item', has_text='Maint').first
        row.wait_for(timeout=8000)
        assert row.locator('[data-cr-tree-paused]').count() == 0 and 'OFFLINE' in row.inner_text()
        assert a.page.locator('[data-cr-tree-twice]').count() == 0
        assert not a.errors, a.errors
    finally:
        a.close()
