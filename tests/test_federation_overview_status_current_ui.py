"""The overview keeps another site's cluster current and still reads its guest list less often.

Every 30 s the overview reads the datacenter status and the guest list of each connected
cluster. For another site's cluster the guest list (the large read, for the top guests and the
topology) is read every third round and not while the tab is hidden; its status, a few hundred
bytes, is read every round. The pages call a status older than 75 s not current and leave its
cluster out of their sums, so a status kept with the guest list for 90 s turned a healthy
remote cluster "Not current" between two reads, and its guests dropped out of the figures.

In Chromium with Playwright's clock (a poll round passes at once) against the fake of
tests/test_ha_ui.py and the linked site of tests/test_federation_linked_ui.py. A hidden tab
still reads nothing and catches up once when it is shown. Skips without Playwright.
"""
from test_federation_linked_ui import RID, SITE, _linked, _read, browser, open_app  # noqa: F401
from test_ha_ui import CLUSTER, VM

GIB = 1024 ** 3
STATUS_THERE = f'/api/clusters/{RID}/datacenter/status'
GUESTS_THERE = f'/api/clusters/{RID}/resources'


def _status(name, nodes, vms):
    return {'cluster': {'name': name, 'quorate': True, 'standalone': False, 'version': 3},
            'nodes': {'online': nodes, 'offline': 0, 'total': nodes},
            'guests': {'vms': {'running': vms - 1, 'stopped': 1, 'total': vms},
                       'containers': {'running': 0, 'stopped': 0, 'total': 0}},
            'resources': {'cpu': {'total': 32, 'used': 4.8, 'percent': 15.0},
                          'memory': {'total': 128 * GIB, 'used': 32 * GIB, 'percent': 25.0},
                          'storage': {'total': 2048 * GIB, 'used': 512 * GIB, 'percent': 25.0}},
            'hardware': None}


# the state of each row of All Clusters: the badge it carries, or ok
ROWS_JS = '''() => Object.fromEntries(Array.from(document.querySelectorAll(
    '[data-cr-table="dash-clusters"] tbody tr.cr-row')).map(tr => {
        const badge = tr.querySelector('[data-cr-cl-state]');
        return [tr.querySelector('td .cr-strong') ? tr.querySelector('td .cr-strong').innerText.trim() : '',
                badge ? badge.dataset.crClState : 'ok'];
    }))'''

VISIBILITY_JS = '''() => {
    let hidden = false;
    Object.defineProperty(Document.prototype, 'hidden', { configurable: true, get: () => hidden });
    Object.defineProperty(Document.prototype, 'visibilityState', { configurable: true, get: () => (hidden ? 'hidden' : 'visible') });
    window.__hide = (h) => { hidden = h; document.dispatchEvent(new Event('visibilitychange')); };
}'''


def _open(open_app):
    extra = _linked([SITE])
    extra[('GET', '/api/clusters/c1/datacenter/status')] = (200, _status('testi', 2, 2))
    extra[('GET', STATUS_THERE)] = (200, _status('hamburg', 3, 40))
    app = open_app(clock=True, role='standalone', layout='corporate-redesigned', clusters=[CLUSTER],
                   resources=[VM], extra=extra)
    page = app.page
    page.wait_for_function(f'() => {{ const r = ({ROWS_JS})(); return r["Testi"] === "ok" && r["Prod Hamburg"] === "ok"; }}',
                           timeout=20000)
    page.evaluate(VISIBILITY_JS)
    return app


def _asked(app, path):
    return app.server.calls.count(('GET', path))


def _round(app):
    app.page.clock.run_for(30000)
    app.page.wait_for_timeout(800)


def _rows(app):
    return app.page.evaluate(ROWS_JS)


def test_runtime_a_healthy_remote_cluster_stays_current_past_the_guest_list_cache(open_app):
    app = _open(open_app)
    page = app.page
    before = {p: _asked(app, p) for p in ('/api/clusters', STATUS_THERE, GUESTS_THERE)}
    seen = []
    # 160 s in steps of 5 s, the beat at which the dashboard looks at the age of a status: longer than
    # the guest list is kept and twice the freshness limit (75 s), whatever the phase of the rounds
    for _ in range(32):
        page.clock.run_for(5000)
        page.wait_for_timeout(300)
        rounds, status, guests = (_asked(app, p) - before[p] for p in ('/api/clusters', STATUS_THERE, GUESTS_THERE))
        seen.append((_rows(app), rounds, status, guests))
        assert seen[-1][0].get('Prod Hamburg') == 'ok', seen[-8:]
        assert seen[-1][0].get('Testi') == 'ok', seen[-8:]
    # its guests stay in the sums: 2 here, 40 there
    total = page.locator('[data-cr-stat="vms"] .cr-stat-value').inner_text().replace(' ', '')
    assert total.endswith('/42'), (total, seen[-1])
    rounds, status, guests = seen[-1][1:]
    assert rounds >= 5, seen[-1]
    # the status every round
    assert status == rounds, seen[-1]
    # the guest list not in the first two rounds, in the third, and not again until the sixth
    by_round = {r: g for _, r, _, g in seen}
    assert by_round[2] == 0 and by_round[3] == 1 and by_round[5] == 1, by_round
    assert not app.errors, app.errors


def _away(app, rounds):
    """Hidden for that many rounds, then shown: what it read while hidden and once it was shown."""
    page = app.page
    page.evaluate('() => window.__hide(true)')
    before = (_asked(app, STATUS_THERE), _asked(app, GUESTS_THERE))
    for _ in range(rounds):
        _round(app)
    hidden = (_asked(app, STATUS_THERE) - before[0], _asked(app, GUESTS_THERE) - before[1])
    page.evaluate('() => window.__hide(false)')
    page.wait_for_timeout(800)
    return hidden, (_asked(app, STATUS_THERE) - before[0], _asked(app, GUESTS_THERE) - before[1])


def test_runtime_a_hidden_tab_reads_nothing_there_and_catches_up_once(open_app):
    app = _open(open_app)
    # a minute away: nothing read meanwhile; shown, the status is read and the guest list of a
    # minute ago still counts
    assert _away(app, 2) == ((0, 0), (1, 0))
    assert _rows(app).get('Prod Hamburg') == 'ok'
    # two minutes away: shown, one round reads both
    assert _away(app, 4) == ((0, 0), (1, 1))
    assert _rows(app).get('Prod Hamburg') == 'ok'
    assert not app.errors, app.errors


# --- the source -----------------------------------------------------------------------------------

def test_the_status_is_read_before_the_kept_guest_list_is_used():
    dash = _read('web', 'src', 'dashboard.js')
    read = dash[dash.index('const readOne = async (cluster) => {'):]
    read = read[:read.index('// LW Nov 2026 - the other sites\' clusters four at a time')]
    status = read.index('/datacenter/status`')
    held = read.index('const held = cluster.fed ? remoteOverviewRef.current[cluster.id] : null;')
    assert status < held < read.index('/resources`'), 'the status is read before the guest list is kept'
    # a kept guest list never stands in for a status: lastUpdate is set with a status answer alone
    assert read.count('lastUpdate:') == 1
