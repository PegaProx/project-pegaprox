"""Snapshots filled from the RRD of Proxmox VE, as Corporate Redesigned (Preview) shows them.

PegaProx fills what it missed of the last 35 minutes from the RRD of PVE once it can poll again
(background/metrics_gaps.py). The stored history says which points those are: metrics-history of a
node or guest lists their times in `filled`, the cluster's report summary counts them in `filled`.
Where a zoomed node or guest chart draws the stored history, the quality lines under the charts say
how many of its points in the range were filled; the footer of the Reports summary says how many of
its snapshots were. Nothing else changes, and the classic layouts show nothing of it.

The runtime tests run the bundle in headless Chromium on the fakes of test_corp_redesigned_perf_ui
and test_corp_redesigned_reports_ui. PEGAPROX_CR_BUNDLE=<file> serves another bundle (the
counterproof). Skips without Playwright. LW Dec 2026
"""
import json
import os
import re

import pytest

import test_corp_redesigned_perf_ui as pf
import test_corp_redesigned_reports_ui as rp
from test_corp_redesigned_guard_ui import DETERMINISTIC, FIXED, _GuardApp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')
KEYS = ('crPfFilled', 'crRpFilled')
BANNER = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically, for every user'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


# --- source ------------------------------------------------------------------------------------

def test_the_perf_view_counts_the_filled_points_of_the_zoomed_history_only():
    src = _read('web', 'src', 'cr_perf.js')
    fn = src[src.index('function crPfFilled(zoom)'):src.index('function CrPfQuality(')]
    assert "const s = zoom && zoom.range ? zoom.source('cpu') : null;" in fn
    assert "if (!s || !Array.isArray(s.filled)) return 0;" in fn
    assert 'x >= zoom.range.from && x <= zoom.range.to' in fn
    q = src[src.index('function CrPfQuality('):src.index('// --- the groups a user opens')]
    assert ("{filled > 0 && <p className=\"cr-pf-qline cr-muted\" data-cr-pf-filled={filled}>"
            "{crFill(t('crPfFilled'), { n: filled })}</p>}") in q
    # the node and the guest view both hand it over
    assert src.count('filled={crPfFilled(zoom)}') == 2


def test_the_report_footer_says_how_many_snapshots_were_filled():
    src = _read('web', 'src', 'cr_reports.js')
    assert ("{crRpNum(body.filled) && body.filled > 0 && <li data-cr-rp-filled={body.filled}>"
            "{crFill(t('crRpFilled'), { n: body.filled })}</li>}") in src


def test_only_the_redesign_shows_it():
    for name in os.listdir(os.path.join(ROOT, 'web', 'src')):
        if name.endswith('.js') and name not in ('cr_perf.js', 'cr_reports.js', 'translations.js'):
            body = _read('web', 'src', name)
            assert 'crPfFilled' not in body and 'crRpFilled' not in body and '.filled' not in body, name


def test_every_language_has_both_keys_before_the_banner_block():
    src = _read('web', 'src', 'translations.js')
    starts = [src.index(f'\n            {lang}: {{\n') for lang in LANGS]
    assert starts == sorted(starts)
    for lang, a, b in zip(LANGS, starts, starts[1:] + [len(src)]):
        block = src[a:b]
        banner = block.index(BANNER)
        for key in KEYS:
            assert block.count(f'\n                {key}: ') == 1, (lang, key)
            at = block.index(f'\n                {key}: ')
            assert at < banner, (lang, key)
            line = block[at:block.index('\n', at + 1)]
            assert '{n}' in line and chr(0x2014) not in line, (lang, line)
    de = src[starts[0]:starts[1]]
    assert 'aus dem RRD von Proxmox VE nachgetragen' in de
    for key in KEYS:
        at = de.index(f'\n                {key}: ')
        assert ' Sie ' not in de[at:de.index('\n', at + 1)], key


def test_the_bundle_and_the_language_files_carry_it():
    bundle = _read('web', 'index.html')
    for needle in ('crPfFilled', 'crRpFilled', 'data-cr-pf-filled', 'data-cr-rp-filled'):
        assert needle in bundle, needle
    for lang in LANGS:
        if lang == 'en':
            continue
        keys = json.loads(_read('web', 'i18n', f'{lang}.json'))
        assert all('{n}' in keys[k] for k in KEYS), lang


# --- runtime: the zoomed charts of a node ------------------------------------------------------

# the node's RRD of a coarse preset: a point every 30 minutes, so a zoom of two hours has five
COARSE = dict(pf.NODE_RRD, timestamps=[FIXED - 1800 * (71 - i) for i in range(70)])


@pytest.fixture(scope='module')
def browser():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip('Playwright is not installed')
    try:
        p = sync_playwright().start()
    except Exception as e:
        pytest.skip(f'Playwright does not start here: {e}')
    try:
        br = p.chromium.launch(headless=True, args=DETERMINISTIC)
    except Exception as e:
        p.stop()
        pytest.skip(f'no Chromium for Playwright: {e}')
    yield br
    br.close()
    p.stop()


@pytest.fixture
def history_with(monkeypatch):
    """metrics-history of the perf fake, with the times given as filled where they are in it
    (and one before the range, which the view must not count)."""
    filled = {}
    real = pf._history

    def answer(qs, kind, retention=pf.RETENTION):
        out = real(qs, kind, retention)
        ts = out['timestamps']
        out['filled'] = [ts[i] for i in filled.get('at', ()) if i < len(ts)] + ([ts[0] - 300] if ts else [])
        return out
    monkeypatch.setattr(pf, '_history', answer)
    return filled


@pytest.fixture
def perf_app(browser):
    apps = []

    def _open(**kw):
        app = _GuardApp(browser, pf._PfServer(layout='corporate-redesigned', **kw), viewport=(1600, 1000))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


_GEOM = """([a, b]) => {
    const c = document.querySelector('[data-cr-chart="cpu"] canvas');
    const ch = window.Chart.getChart(c);
    c.scrollIntoView({block: 'center'});
    const r = c.getBoundingClientRect(), sc = ch.scales.x, area = ch.chartArea;
    return {x0: r.left + sc.getPixelForValue(a), x1: r.left + sc.getPixelForValue(b), y: r.top + (area.top + area.bottom) / 2};
}"""


def _zoom(app, a, b):
    page = app.page
    pf._settle_charts(page, 4)
    g = page.evaluate(_GEOM, [a, b])
    page.mouse.move(g['x0'], g['y'])
    page.mouse.down()
    page.mouse.move(g['x1'], g['y'], steps=8)
    page.mouse.up()
    page.locator('[data-cr-pf-history]').wait_for(timeout=8000)


@pytest.mark.parametrize('view', ['node', 'guest'])
def test_runtime_a_zoom_into_the_stored_history_says_how_many_points_were_filled(perf_app, history_with, view):
    history_with['at'] = (3, 4, 5)
    if view == 'node':
        app = perf_app(node_rrd=COARSE)
        pf._node_monitor(app)
    else:
        app = perf_app(guest_rrd=dict(pf.GUEST_RRD, timestamps=COARSE['timestamps']))
        pf._guest_monitor(app)
    page = app.page
    page.locator('[data-cr-pf-quality]').wait_for(timeout=8000)
    assert page.locator('[data-cr-pf-filled]').count() == 0
    _zoom(app, 60, 64)
    assert len([u for u in app.server.urls if 'metrics-history' in u]) == 1
    line = page.locator('[data-cr-pf-filled]')
    assert line.get_attribute('data-cr-pf-filled') == '3'
    assert line.inner_text() == ('3 of the stored snapshots in this range were filled from the RRD of Proxmox VE '
                                 'after PegaProx could not poll (5-minute averages).')
    pf._no_errors(app)


def test_runtime_a_zoom_without_filled_points_says_nothing_of_them(perf_app, history_with):
    app = perf_app(node_rrd=COARSE)
    pf._node_monitor(app)
    _zoom(app, 60, 64)
    assert app.page.locator('[data-cr-pf-filled]').count() == 0
    pf._no_errors(app)


# --- runtime: the Reports summary -------------------------------------------------------------

@pytest.fixture
def report_app(browser):
    apps = []

    def _open(**kw):
        app = _GuardApp(browser, rp._RpServer(layout='corporate-redesigned', bundle=rp.BUNDLE, **kw),
                        viewport=(1600, 1000))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def test_runtime_the_report_footer_says_how_many_snapshots_were_filled(report_app):
    body = rp._summary()
    body['filled'] = 4
    app = report_app(summary=(200, body))
    page = app.page
    rp._reports(page)
    assert rp._settled(page) == 'ok'
    li = page.locator('[data-cr-rp-filled]')
    li.wait_for(timeout=5000)
    assert li.get_attribute('data-cr-rp-filled') == '4'
    assert li.inner_text() == ('4 of them were filled from the RRD of Proxmox VE after PegaProx could not poll '
                               'the cluster (5-minute averages).')
    # right under the line that says how many snapshots there are
    items = page.evaluate("() => Array.from(document.querySelectorAll('[data-cr-rp-foot] li')).map(li => li.innerText)")
    assert re.match(r'^48 snapshots', items[0]) and items[1].startswith('4 of them'), items
    rp._no_errors(app)


@pytest.mark.parametrize('filled', [None, 0, 'x'])
def test_runtime_a_report_without_filled_snapshots_says_nothing_of_them(report_app, filled):
    body = rp._summary()
    if filled is not None:
        body['filled'] = filled
    app = report_app(summary=(200, body))
    page = app.page
    rp._reports(page)
    assert rp._settled(page) == 'ok'
    page.locator('[data-cr-rp-history]').wait_for(timeout=5000)
    assert page.locator('[data-cr-rp-filled]').count() == 0
    assert 'filled from the RRD' not in page.locator('[data-cr-rp-foot]').inner_text()
    rp._no_errors(app)
