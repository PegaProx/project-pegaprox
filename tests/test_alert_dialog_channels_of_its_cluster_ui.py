"""The alert rule dialog offers the channels of the cluster it is open for, and no other.

The dialog asks the cluster for its channels as it opens: the site that leads a cluster stores
and fires its rules, so another site's cluster names that site's channels. The answer came in
without a look at which cluster or which opening it belonged to. Opened for another site's
cluster, cancelled while that site was slow, opened again for one of this site's: the late
answer replaced the right options, and a rule saved with a channel id of the other site never
delivered, as the server keeps an id it does not know and its dispatcher finds no channel.

The options are kept with the cluster and the opening they were asked for now: a closed dialog
and a later opening drop what an earlier one asked, a late answer or a late failure changes
nothing, and the next dialog shows no option of the last one while its own are read.

In Chromium against the fake of tests/test_ha_ui.py and the linked site of
tests/test_federation_linked_ui.py; the channel answers are held and let go by the test.
Skips without Playwright.
"""
import json
import re

from test_federation_linked_ui import RID, SITE, _linked, _read, browser, open_app  # noqa: F401
from test_ha_ui import CLUSTER, SSE_TOKEN, VM

HERE = [{'id': 'ch-here', 'name': 'Team here', 'type': 'slack', 'enabled': True}]
THERE = [{'id': 'ch-there', 'name': 'Pager there', 'type': 'pagerduty', 'enabled': True}]
JSON = {'Content-Type': 'application/json'}


class _Held:
    """The channel reads of the page, held until the test lets each go."""

    def __init__(self, page):
        self.routes = []
        page.route(re.compile(r'.*/api/clusters/[^/]+/alert-channels$'), lambda route: self.routes.append(route))

    def wait(self, page, cid, n=1):
        for _ in range(60):
            if self.count(cid) >= n:
                return
            page.wait_for_timeout(100)
        raise AssertionError(f'no channel read for {cid}: {[r.request.url for r in self.routes]}')

    def count(self, cid):
        return sum(1 for r in self.routes if f'/clusters/{cid}/alert-channels' in r.request.url)

    def answer(self, cid, data, status=200):
        route = next(r for r in self.routes if f'/clusters/{cid}/alert-channels' in r.request.url)
        self.routes.remove(route)
        route.fulfill(status=status, body=json.dumps(data), headers=JSON)


def _open(open_app):
    extra = _linked([dict(SITE, admin=True)])
    extra.update(SSE_TOKEN)
    extra.update({
        ('GET', '/api/clusters/c1/alerts'): (200, {'alerts': []}),
        ('GET', '/api/clusters/c1/scripts'): (200, []),
        ('GET', '/api/schedules'): (200, []),
        ('POST', '/api/clusters/c1/alerts'): (200, {'success': True, 'alert': {}}),
    })
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER], resources=[VM], extra=extra)
    app.page.locator(f'[data-fed-cluster="{RID}"]').wait_for(timeout=8000)
    return app, _Held(app.page)


def _new_rule(page, cluster):
    if cluster == 'there':
        page.locator(f'[data-fed-cluster="{RID}"] button[data-fed-select]').click()
    else:
        page.get_by_text('Testi').first.click()
    page.wait_for_timeout(600)
    page.locator('button', has_text=re.compile(r'^\s*Automation\s*$')).first.click()
    page.get_by_role('button', name=re.compile(r'^\s*Alerts\s*$')).first.click()
    page.locator('button', has_text='New Alert').first.click()
    page.locator('select[name="metric"]').wait_for(timeout=3000)


def _cancel(page):
    page.locator('form button', has_text='Cancel').click()
    page.locator('select[name="metric"]').wait_for(state='detached', timeout=3000)


def _offered(page):
    """What the dialog offers to tick: Email, the channels, the note when it clears."""
    page.wait_for_timeout(400)
    form = page.locator('form').filter(has=page.locator('select[name="metric"]'))
    ticks = form.locator('label').filter(has=page.locator('input[type="checkbox"]')).all_inner_texts()
    return [re.sub(r'\s+', ' ', x).strip() for x in ticks]


def _notify_box(page):
    return re.sub(r'\s+', ' ', page.locator('form').filter(has=page.locator('select[name="metric"]'))
                  .locator('label', has_text='Notify via').locator('xpath=..').inner_text()).strip()


def test_runtime_a_late_answer_for_another_cluster_leaves_the_options_alone(open_app):
    app, held = _open(open_app)
    page = app.page
    # opened for the other site's cluster, cancelled while that site is slow
    _new_rule(page, 'there')
    held.wait(page, RID)
    _cancel(page)
    # opened for this site's: its answer first, the other site's after it
    _new_rule(page, 'here')
    held.wait(page, 'c1')
    held.answer('c1', HERE)
    page.get_by_text('Team here').wait_for(timeout=3000)
    held.answer(RID, THERE)
    offered = _offered(page)
    assert any('Team here' in o for o in offered), offered
    assert not any('Pager there' in o for o in offered), offered
    # an escalation step names the same channels
    page.locator('button', has_text='Add escalation step').click()
    steps = page.locator('form select[multiple] option').evaluate_all('o => o.map(x => x.value)')
    assert steps == ['email', 'ch-here'], steps
    # the rule saved names this cluster's channels alone
    page.locator('input[name="name"]').fill('CPU')
    page.locator('label', has_text='Team here').locator('input[type="checkbox"]').check()
    page.locator('form button[type="submit"]').click()
    for _ in range(30):
        if app.server.bodies.get('/api/clusters/c1/alerts'):
            break
        page.wait_for_timeout(100)
    body = app.server.bodies['/api/clusters/c1/alerts'][-1]
    assert sorted(body['channels']) == ['ch-here', 'email'], body
    assert not app.errors, app.errors


def test_runtime_a_late_failure_for_another_cluster_leaves_the_options_alone(open_app):
    app, held = _open(open_app)
    page = app.page
    _new_rule(page, 'there')
    held.wait(page, RID)
    _cancel(page)
    _new_rule(page, 'here')
    held.wait(page, 'c1')
    held.answer('c1', HERE)
    page.get_by_text('Team here').wait_for(timeout=3000)
    held.answer(RID, {'error': 'the site did not answer'}, status=502)
    offered = _offered(page)
    assert any('Team here' in o for o in offered), offered
    assert not app.errors, app.errors


def test_runtime_the_next_dialog_shows_none_of_the_last_ones_channels(open_app):
    app, held = _open(open_app)
    page = app.page
    _new_rule(page, 'there')
    held.wait(page, RID)
    held.answer(RID, THERE)
    page.get_by_text('Pager there').wait_for(timeout=3000)
    _cancel(page)
    # this site's cluster, its channels still on their way: none of the other site's meanwhile
    _new_rule(page, 'here')
    held.wait(page, 'c1')
    offered = _offered(page)
    assert not any('Pager there' in o for o in offered), offered
    assert 'Loading' in _notify_box(page), _notify_box(page)
    held.answer('c1', HERE)
    page.get_by_text('Team here').wait_for(timeout=3000)
    assert not any('Pager there' in o for o in _offered(page))
    assert not app.errors, app.errors


def test_runtime_an_earlier_opening_for_the_same_cluster_is_not_the_answer(open_app):
    app, held = _open(open_app)
    page = app.page
    _new_rule(page, 'here')
    held.wait(page, 'c1')
    _cancel(page)
    page.locator('button', has_text='New Alert').first.click()
    page.locator('select[name="metric"]').wait_for(timeout=3000)
    held.wait(page, 'c1', 2)
    # the second opening's answer first, then the first one's with a channel since removed
    second = held.routes[-1]
    held.routes.remove(second)
    second.fulfill(status=200, body=json.dumps(HERE), headers=JSON)
    page.get_by_text('Team here').wait_for(timeout=3000)
    held.answer('c1', [{'id': 'ch-gone', 'name': 'Removed since', 'type': 'slack', 'enabled': True}])
    offered = _offered(page)
    assert any('Team here' in o for o in offered) and not any('Removed since' in o for o in offered), offered
    assert not app.errors, app.errors


# --- the source -----------------------------------------------------------------------------------

def test_an_answer_counts_for_its_own_ask_alone():
    dash = _read('web', 'src', 'dashboard.js')
    loader = dash[dash.index('const loadAlertChannels = async () => {'):]
    loader = loader[:loader.index('\n            };\n')]
    ask = loader.index('const ask = ++alertChannelsAsk.current;')
    assert ask < loader.index('authFetch(')
    assert loader.index('if (ask !== alertChannelsAsk.current) return;') > loader.index('authFetch(')
    # the dialog shows the list of the selected cluster only, and drops its ask when it closes
    assert 'const alertChannelsMine = !!alertChannelsOf.cid && alertChannelsOf.cid === selectedCluster?.id;' in dash
    assert 'const alertChannels = alertChannelsMine ? alertChannelsOf.list : [];' in dash
    closed = dash[dash.index('if (showAlertModal) return;'):]
    assert closed.index('alertChannelsAsk.current++;') < closed.index('}, [showAlertModal]);')
    assert 'useEffect(() => { setShowAlertModal(false); setEditingAlert(null); }, [selectedCluster?.id]);' in dash
