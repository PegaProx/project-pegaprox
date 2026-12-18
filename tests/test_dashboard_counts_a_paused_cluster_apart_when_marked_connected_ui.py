"""The dashboard of Corporate Redesigned (web/src/cr_views.js) counts a paused cluster as paused first.

A request on its way when an admin paused a cluster can still mark its manager connected. Such a
cluster is no connected one in the summary, so a disconnected cluster next to it is still counted
offline, and the Online and Not read filters of the cluster table leave it out.

In Chromium against the fake of the guard tests; skips without Playwright. MK Dec 2026
"""
import pytest

from test_corp_redesigned_cluster_pause_ui import BASE, LAYOUT, browser  # noqa: F401
from test_corp_redesigned_guard_ui import _GuardApp, _GuardServer

CLUSTERS = [
    dict(BASE, id='c1', name='Testi', display_name='Testi', connected=True, paused=False),
    dict(BASE, id='c2', name='Maint', display_name='Maint', host='10.0.0.2', connected=True,
         paused=True, paused_by='alice', paused_at='2026-10-30T08:30:00+00:00', paused_note=''),
    dict(BASE, id='c4', name='Gone', display_name='Gone', host='10.0.0.4', connected=False, status='stopped', paused=False),
]


@pytest.fixture
def app(browser):  # noqa: F811
    a = _GuardApp(browser, _GuardServer(layout=LAYOUT))
    a.server.clusters = [dict(c) for c in CLUSTERS]
    a.page.reload()
    a.wait_for_app()
    yield a
    a.close()


def test_runtime_a_paused_cluster_marked_connected_is_counted_paused_and_the_offline_one_offline(app):
    page = app.page
    page.locator('[data-cr-summary]').wait_for(timeout=8000)
    stat = page.locator('[data-cr-stat="clusters"]')
    text = stat.inner_text()
    assert '1 offline' in text and '1 paused' in text, text
    # connected: the one cluster that is neither paused nor offline
    assert stat.locator('.cr-stat-value').inner_text().replace(' ', '') == '1/3'
    # Online and Not read hold Testi alone (live or not yet read), never the paused one
    n = page.evaluate('''() => ['online', 'unread'].map(id => {
        const c = document.querySelector(`[data-cr-show="${id}"] .cr-seg-n`);
        return c ? Number(c.textContent) : 0; })''')
    assert sum(n) == 1, n
    for chip in ('online', 'unread'):
        if page.locator(f'[data-cr-show="{chip}"]').count():
            page.locator(f'[data-cr-show="{chip}"]').click()
            assert page.locator('[data-cr-cl-state="paused"]').count() == 0, chip
    page.locator('[data-cr-show="paused"]').click()
    assert page.locator('[data-cr-cl-state="paused"]').count() == 1
    assert not app.errors, app.errors
