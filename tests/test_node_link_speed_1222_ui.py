"""The link speed of the interfaces of a node in the browser: Configure > Network.

Corporate Redesigned draws the interfaces of a node in a table (web/src/cr_node.js). It has a
column "Link speed" now whose values are read on request only, like the SSH counters of the
Monitor tab: opening the sub tab asks nothing over SSH. A button in the head of the column reads
GET .../netstats once (the answer of get_node_netstats, every row with speed_mbps), then every row
says its speed ("10 Gbit/s") or "Unknown" where the kernel gave none; a read that failed is said
with its reason and a Retry, never as "Unknown"; another node starts unread.

The classic node dialog (NodeModal of web/src/node_modals.js) reads .../netstats when its Network
tab opens, for the counters, and does so as before; the card of an interface shows the speed
beside its type now. Modern and Cloud share the dialog; Classic Corporate opens it too (Actions >
Node Settings of a node page) and gets none of it there either.

The fake answers are in the shape of pegaprox/core/manager.py get_node_netstats and of the node
network of the other rounds. PEGAPROX_CR_BUNDLE=<file> serves another bundle (the counterproof
against the build before this change). Skips without Playwright.
"""
import json

import pytest

from test_corp_redesigned_guard_ui import NODE_NET, _exact, _GuardApp, _modern_cluster
from test_corp_redesigned_node_net_ui import (NET, NODE, _NetServer, _nn, _no_errors, _open_network,
                                              _settled_changes, browser, playwright)  # noqa: F401

LAYOUT = 'corporate-redesigned'
NETSTATS = NODE + '/netstats'
ROWS = ['eno1', 'eno2', 'bond0', 'vmbr0', 'vmbr0.20', 'vmbr1', 'vlan30']
SAID = {'eno1': '10 Gbit/s', 'eno2': '1 Gbit/s', **{n: 'Unknown' for n in ROWS[2:]}}
WAITING = {n: '-' for n in ROWS}
FAILED = (502, {'error': 'SSH read failed (auth, timeout, or empty)'})
NOT_READ = 'The link speed could not be read: SSH read failed (auth, timeout, or empty) (HTTP 502)'
NO_LIST = 'The link speed could not be read: the answer has no list of interfaces'
# the speed as the kernel gives it (Mbit/s) and as text; None where there is no speed
AS_TEXT = [('1000', 1000, '1 Gbit/s'), ('10000', 10000, '10 Gbit/s'), ('2500', 2500, '2.5 Gbit/s'),
           ('100', 100, '100 Mbit/s'), ('25000', 25000, '25 Gbit/s'), ('5', 5, '5 Mbit/s'),
           ('neg', -1, 'none'), ('zero', 0, 'none'), ('none', None, 'none'),
           ('text', '1000', 'none')]
JSON = {'Content-Type': 'application/json'}


def _answer(drop=(), **speeds):
    """The answer of get_node_netstats for the node of the rig: eno1 at 10 Gbit/s, eno2 at 1,
    nothing for the others, and lo, which has no card. `drop` leaves keys or a row out. A
    speed named for an interface the rig does not have adds the row of that interface."""
    rows = [{'iface': 'eno1', 'speed_mbps': 10000, 'rx_bytes': 1000, 'tx_bytes': 2000},
            {'iface': 'eno2', 'speed_mbps': 1000, 'rx_bytes': 1000, 'tx_bytes': 2000}]
    rows += [{'iface': n, 'speed_mbps': None} for n in ROWS[2:]]
    rows.append({'iface': 'lo', 'speed_mbps': None})
    for row in rows:
        row['speed_mbps'] = speeds.get(row['iface'], row['speed_mbps'])
        for key in drop:
            row.pop(key, None)
    rows += [{'iface': n, 'speed_mbps': speeds[n]} for n in speeds if n not in ROWS + ['lo']]
    if 'eno2' in drop:
        rows = [row for row in rows if row['iface'] != 'eno2']
    return {'interfaces': rows, 'count': len(rows)}


class _SpeedServer(_NetServer):
    """The node network fake with the counters and the speeds of pve1, and the reads of pve2."""

    def __init__(self, netstats=None, **kw):
        super().__init__(**kw)
        self.routes[('GET', NETSTATS)] = netstats or (200, _answer())
        other = NODE.replace('pve1', 'pve2')
        for tail in ('/ip', '/summary', '/network', '/network/changes'):
            self.routes[('GET', other + tail)] = self.routes[('GET', NODE + tail)]


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(layout=LAYOUT, viewport=(1600, 1000), **kw):
        app = _GuardApp(browser, _SpeedServer(layout=layout, **kw), viewport=viewport)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _state(page, state):
    page.wait_for_function("(s) => document.querySelector('th[data-cr-nn-speeds]')"
                           "?.dataset.crNnSpeeds === s", arg=state, timeout=8000)


def _column(page):
    _open_network(page)
    nn = _nn(page)
    _settled_changes(page, 'some')
    return nn


def _badge(page, name):
    return page.locator(f'[data-nic-speed="{name}"]')


def _head(nn):
    return nn.locator('th[data-cr-nn-speeds]')


def _cells(scope):
    return {c.get_attribute('data-cr-nn-speed'): c.inner_text().strip()
            for c in scope.locator('td[data-cr-nn-speed]').all()}


def _read(nn):
    assert nn.locator('[data-cr-nn-speed-read]').count() == 1, \
        'the column has no button to read the speeds'
    nn.locator('[data-cr-nn-speed-read]').click()


# --- the pure part -------------------------------------------------------------------------------

def test_rules_the_speed_as_text(browser):
    app = _GuardApp(browser, _SpeedServer(layout=LAYOUT))
    got = app.page.evaluate('''(v) => {
        const f = window.PegaProxNodeNet && window.PegaProxNodeNet.speedText;
        if (typeof f !== 'function') return 'no speedText in the bundle';
        return Object.fromEntries(v.map(([k, x]) => [k, f(x) === null ? 'none' : f(x)]));
    }''', AS_TEXT)
    # Gbit/s from 1000, with the decimals a 2.5 Gbit/s link needs; -1, 0, none and a text are none
    assert got == {k: said for k, _, said in AS_TEXT}, got
    app.close()


# --- Corporate Redesigned ------------------------------------------------------------------------

def test_runtime_opening_the_sub_tab_asks_for_no_speeds_and_the_column_waits(open_app):
    app = open_app()
    page = app.page
    nn = _column(page)
    page.wait_for_timeout(300)
    assert app.server.reads(NETSTATS) == 0
    assert _head(nn).count() == 1 and _head(nn).get_attribute('data-cr-nn-speeds') == 'unread'
    # the head of the column is two lines: the label above the button that reads
    assert _head(nn).inner_text().split('\n') == ['Link speed', 'Read']
    assert ' '.join(_head(nn).inner_text().split()) == 'Link speed Read'
    # the column sits between the state and the comment
    heads = nn.locator('thead th').all_inner_texts()
    assert len(heads) == 8 and heads[5].split()[:2] == ['Link', 'speed']
    assert _cells(nn) == WAITING
    assert {th.get_attribute('colspan') for th in nn.locator('tr.cr-nn-grow > th').all()} == {'8'}
    # the row of an interface that is going says it with the cells behind it
    assert nn.locator('tbody[data-cr-nn-group="removed"] td').last.get_attribute('colspan') == '7'
    assert nn.locator('[data-cr-nn-speed-error]').count() == 0
    _no_errors(app)


def widths(nn):
    """The width of every column of the head, in tenths of a pixel."""
    return nn.evaluate('''(nn) => [...nn.querySelectorAll('thead th')]
        .map((h) => Math.round(h.getBoundingClientRect().width * 10))''')


def test_runtime_the_button_reads_once_and_the_column_says_the_speeds(open_app):
    app = open_app()
    page = app.page
    nn = _column(page)
    opening = widths(nn)
    _read(nn)
    _state(page, 'ok')
    assert app.server.reads(NETSTATS) == 1
    assert _cells(nn) == SAID
    # the same words and the same width as before the read: the table does not jump
    assert _head(nn).inner_text().split('\n') == ['Link speed', 'Read']
    assert widths(nn) == opening
    known, unknown = (nn.locator(f'td[data-cr-nn-speed="{n}"]') for n in ('eno1', 'vmbr0'))
    assert 'cr-muted' not in (known.get_attribute('class') or '')
    assert not known.get_attribute('title')
    assert 'cr-muted' in unknown.get_attribute('class')
    assert 'No link speed is available' in unknown.get_attribute('title')
    assert nn.locator('[data-cr-nn-speed-error]').count() == 0
    _no_errors(app)


@pytest.mark.parametrize('answer,expected', [
    (_answer(drop=('eno2',)), {**SAID, 'eno2': 'Unknown'}),
    (_answer(drop=('speed_mbps',)), {**SAID, 'eno1': 'Unknown', 'eno2': 'Unknown'}),
], ids=['row missing', 'row without speed_mbps'])
def test_runtime_an_interface_the_answer_says_nothing_of_is_unknown(open_app, answer, expected):
    """An interface of the list that the answer does not name, or names without speed_mbps: the
    kernel gave none, which is not a failed read."""
    app = open_app(netstats=(200, answer))
    page = app.page
    nn = _column(page)
    _read(nn)
    _state(page, 'ok')
    assert _cells(nn) == expected
    assert nn.locator('[data-cr-nn-speed-error]').count() == 0
    _no_errors(app)


def test_runtime_an_interface_named_like_a_key_of_every_object_has_its_speed(open_app):
    """The kernel lets an interface be called __proto__, constructor or toString: names every
    plain object answers to. Such an interface is a row like any other: what the node said of
    it is what its cell says."""
    names = ['__proto__', 'constructor', 'toString']
    net = [dict(row) for row in NODE_NET] + [
        {'iface': name, 'type': 'eth', 'active': 1, 'exists': 1, 'families': ['inet'], 'method': 'manual'}
        for name in names]
    app = open_app(net=(200, net), netstats=(200, _answer(**{name: 1000 for name in names})))
    page = app.page
    nn = _column(page)
    _read(nn)
    _state(page, 'ok')
    cells = _cells(nn)
    assert {name: cells.get(name, 'NO CELL') for name in names} == {name: '1 Gbit/s' for name in names}, cells
    assert len(_cells(nn)) == len(ROWS) + len(names)
    _no_errors(app)


def test_runtime_a_failed_read_is_said_with_its_reason_and_not_as_unknown(open_app):
    app = open_app(netstats=FAILED)
    page = app.page
    nn = _column(page)
    _read(nn)
    said = nn.locator('[data-cr-nn-speed-error]')
    said.wait_for(timeout=8000)
    assert said.get_attribute('role') == 'alert'
    # the reason as the other callouts of the view give it: what the server said, and the status
    assert said.inner_text().split('\n') == [NOT_READ, '', 'Retry']
    assert _head(nn).get_attribute('data-cr-nn-speeds') == 'error'
    assert _cells(nn) == WAITING
    app.server.routes[('GET', NETSTATS)] = (200, _answer())
    said.locator('button', has_text=_exact('Retry')).click()
    _state(page, 'ok')
    assert app.server.reads(NETSTATS) == 2
    assert _cells(nn) == SAID and nn.locator('[data-cr-nn-speed-error]').count() == 0
    _no_errors(app)


def test_runtime_an_answer_without_the_interfaces_is_no_read(open_app):
    app = open_app(netstats=(200, {'count': 0}))
    page = app.page
    nn = _column(page)
    _read(nn)
    said = nn.locator('[data-cr-nn-speed-error]')
    said.wait_for(timeout=8000)
    assert said.inner_text().split('\n') == [NO_LIST, '', 'Retry']
    assert _cells(nn) == WAITING
    _no_errors(app)


def test_runtime_while_the_speeds_are_read_no_second_read_is_sent(open_app):
    app = open_app(netstats='hold')
    page = app.page
    nn = _column(page)
    _read(nn)
    _state(page, 'loading')
    assert _head(nn).locator('button').is_disabled()
    _head(nn).locator('button').click(force=True)
    page.wait_for_timeout(200)
    assert app.server.reads(NETSTATS) == 1 and _cells(nn) == WAITING
    app.server.held.pop().fulfill(status=200, body=json.dumps(_answer()), headers=JSON)
    _state(page, 'ok')
    assert _cells(nn) == SAID
    _no_errors(app)


def _other_node(page):
    page.locator('.corp-tree-child', has_text='pve2').first.click()
    page.locator('[data-cr-tabs="node"] [role="tab"]', has_text='Configure').click()
    nn = _nn(page)
    _settled_changes(page, 'some')
    return nn


def test_runtime_another_node_starts_unread(open_app):
    app = open_app()
    page = app.page
    nn = _column(page)
    _read(nn)
    _state(page, 'ok')
    nn = _other_node(page)
    assert _head(nn).get_attribute('data-cr-nn-speeds') == 'unread' and _cells(nn) == WAITING
    assert app.server.reads(NETSTATS) == 1
    assert app.server.reads(NETSTATS.replace('pve1', 'pve2')) == 0
    _no_errors(app)


@pytest.mark.parametrize('answer', [(200, _answer()), FAILED], ids=['ok', 'failed'])
def test_runtime_the_answer_of_a_node_that_was_left_lands_in_no_column(open_app, answer):
    """The answer of pve1, a good one or a failed one, arrives after pve2 is open: it lands in
    no column and in no callout."""
    app = open_app(netstats='hold')
    page = app.page
    nn = _column(page)
    _read(nn)
    _state(page, 'loading')
    route = app.server.held.pop()
    nn = _other_node(page)
    code, body = answer
    route.fulfill(status=code, body=json.dumps(body), headers=JSON)
    page.wait_for_timeout(500)
    assert _head(nn).get_attribute('data-cr-nn-speeds') == 'unread' and _cells(nn) == WAITING
    assert nn.locator('[data-cr-nn-speed-error]').count() == 0
    _no_errors(app)


def test_runtime_the_column_stays_narrow_at_1280(open_app):
    """The table of this rig fit its box at 1280 before the column. The head of the column is two
    lines, the label above the button, so the column costs about as much as its label is wide and
    not as much as both beside each other."""
    app = open_app(viewport=(1280, 900))
    page = app.page
    nn = _column(page)
    assert _head(nn).count() == 1, 'the table has no column of the link speed'
    widths = {}
    for state in ('unread', 'ok'):
        if state == 'ok':
            _read(nn)
            _state(page, 'ok')
        widths[state] = nn.evaluate('''(nn) => {
            const th = nn.querySelector('th[data-cr-nn-speeds]');
            const box = nn.querySelector('.cr-nn-scroll');
            const td = nn.querySelector('td[data-cr-nn-speed="eno1"]');
            return { th: th.getBoundingClientRect().width, over: box.scrollWidth - box.clientWidth,
                     td: td.getBoundingClientRect().width };
        }''')
        assert page.evaluate('() => document.scrollingElement.scrollWidth <= window.innerWidth')
    # no wider than a cell of the widest value with room to spare, in both states
    assert widths['unread']['th'] < 125 and widths['ok']['th'] < 125, widths
    # the page itself does not scroll sideways; the table takes what it needs from its own box
    assert 0 <= widths['ok']['over'] < 60, widths
    _no_errors(app)


def test_runtime_classic_corporate_shows_no_speed_column(open_app):
    app = open_app(layout='corporate')
    page = app.page
    _open_network(page, redesigned=False)
    page.get_by_text('vmbr0.20', exact=True).first.wait_for(timeout=8000)
    page.wait_for_timeout(300)
    assert page.locator('[data-cr-nn-speed-read], [data-cr-nn-speed]').count() == 0
    table = page.locator('.corp-datagrid').filter(has=page.get_by_text('vmbr0', exact=True))
    assert table.locator('thead th').count() == 7 and 'Link speed' not in table.inner_text()
    assert app.server.reads(NETSTATS) == 0
    _no_errors(app)


# --- the classic node dialog ---------------------------------------------------------------------

def _dialog_network(page):
    """The node dialog of the tree view, its Network tab, the counters read."""
    _modern_cluster(page)
    page.locator('button[title="Node Configuration"]').first.click()
    return _in_dialog_network(page)


def _in_dialog_network(page):
    page.locator('button', has_text=_exact('Network')).last.click()
    page.get_by_text('Interface Statistics').first.wait_for(timeout=8000)
    return page.locator('[data-nic-speed]')


def test_runtime_the_dialog_shows_the_speed_next_to_the_type(open_app):
    app = open_app(layout='modern')
    page = app.page
    cards = _dialog_network(page)
    page.wait_for_timeout(300)
    assert app.server.reads(NETSTATS) == 1          # the read the tab makes anyway, none more
    assert {c.get_attribute('data-nic-speed'): c.inner_text().strip() for c in cards.all()} == SAID
    assert {c.get_attribute('title') for c in cards.all()} == {'Link speed'}
    # the speed readable, an unknown one muted
    assert 'text-gray-300' in cards.first.get_attribute('class')
    assert 'text-gray-500' in _badge(page, 'vmbr0').get_attribute('class')
    # in the head of the card, beside the name and the type
    head = cards.first.locator('xpath=..')
    assert head.inner_text().split('\n')[:2] == ['eno1', 'eth']
    assert head.locator('[data-nic-speed="eno1"]').count() == 1
    _no_errors(app)


def test_runtime_a_card_whose_interface_the_answer_does_not_name_says_unknown(open_app):
    app = open_app(layout='modern', netstats=(200, _answer(drop=('eno2',))))
    page = app.page
    cards = _dialog_network(page)
    page.wait_for_timeout(300)
    assert cards.count() == 7, 'the cards show no speed'
    assert _badge(page, 'eno2').inner_text().strip() == 'Unknown'
    assert _badge(page, 'eno1').inner_text().strip() == '10 Gbit/s'
    _no_errors(app)


def test_runtime_the_dialog_without_counters_shows_no_speed(open_app):
    """The counters could not be read (no SSH): the cards are as before."""
    app = open_app(layout='modern', netstats=FAILED)
    page = app.page
    _modern_cluster(page)
    page.locator('button[title="Node Configuration"]').first.click()
    page.locator('button', has_text=_exact('Network')).last.click()
    page.get_by_text('eno1', exact=True).first.wait_for(timeout=8000)
    page.wait_for_timeout(500)
    assert app.server.reads(NETSTATS) == 1
    assert page.locator('[data-nic-speed]').count() == 0
    _no_errors(app)


def test_runtime_classic_corporate_shows_no_speed_in_the_dialog(open_app):
    """Classic Corporate opens the node dialog from a node page: Actions > Node Settings."""
    app = open_app(layout='corporate')
    page = app.page
    _open_network(page, redesigned=False)
    page.get_by_text('vmbr0.20', exact=True).first.wait_for(timeout=8000)
    page.locator('button', has_text=_exact('Actions')).first.click()
    page.get_by_text('Node Settings', exact=True).first.click()
    cards = _in_dialog_network(page)
    page.wait_for_timeout(300)
    assert app.server.reads(NETSTATS) == 1
    assert cards.count() == 0
    _no_errors(app)


def test_rules_what_is_shown_is_what_was_read_for_this_node():
    """What was read is kept with the node it was read for and is shown under that node alone
    (web/src/cr_node.js). The detail view of a node goes back to Summary when its node changes,
    in an effect, which is one frame later than the render of that frame."""
    import os
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           'web', 'src', 'cr_node.js'), encoding='utf-8') as fh:
        src = fh.read()
    start = src.index('const [speeds, setSpeeds] = useState(')
    code = src[start:src.index('const readChanges = () => {', start)]
    assert "useState({ state: 'unread', of: node })" in code and code.count('of: node') == 5, \
        'what was read is not kept with the node it was read for'
    view = src[start:src.index('data-cr-nn-speed-error', start)]
    assert "const shown = speeds.of === node ? speeds : { state: 'unread' };" in view
    assert 'speeds.' not in view.replace('speeds.of === node', ''), 'a place shows what another node read'
