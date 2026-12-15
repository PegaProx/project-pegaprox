"""What the QDevice view says about a node that runs no QDevice daemon.

`pvecm qdevice setup` (and the setup in PegaProx) covers the nodes that are in the cluster at
that time. A node that joins later gets the quorum.device section with corosync.conf, but no
node certificate and no running corosync-qdevice, often not even the package, so it answers
GET /cluster/config/qdevice with {}. Its row in the QDevice view says "No QDevice daemon",
and a warning note above the nodes names every such node, says that this is what a node that
joined after the setup looks like and that Proxmox VE wants the QDevice removed before nodes
are added or removed (and set up again once the node count is even), and gives one next step
by the node count of the cluster: even - "Remove QDevice", then "Set up QDevice" next to the
nodes with "Install corosync-qdevice where it is missing" left ticked; odd - "Remove QDevice",
as Proxmox VE advises against a QDevice for an odd number of nodes. The last line covers the
other way a node gets there: it was part of the setup and its daemon stopped, which
systemctl start corosync-qdevice on that node mends.

The button names are the labels of the real buttons, and only someone who has them reads
them: an administrator on an instance that acts, where the QNetd routes answer (what
QdeviceRemoveButton checks). Anyone else (a viewer, a standby that only shows, an instance
where the routes refuse) is told that an administrator can remove and set it up again.

A node that was not asked, or gave no answer, may well run its daemon and is not named. No
note where every node that answered runs its daemon, and none while the read is stale.

Source checks read web/src and the bundle; the runtime tests drive the built bundle in
headless Chromium against the fake server of tests/test_ha_ui.py, in both layouts, and skip
where Playwright is not installed.
LW Nov 2026
"""
import json
import os
import re

import pytest

from test_ha_ui import CLUSTER, NODE_METRICS, SSE_TOKEN, VM, _App, _FakeServer, browser  # noqa: F401
from test_qdevice_ui import ALERT_READS, QPATH, _select, _wait_for_call_n  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOTS = os.environ.get('PEGAPROX_SHOTS', '')
LANGS = ['de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru']
KEYS = ['qdeviceMissingNodes', 'qdeviceMissingWhy', 'qdeviceMissingEven', 'qdeviceMissingOdd',
        'qdeviceMissingEvenAdmin', 'qdeviceMissingOddAdmin', 'qdeviceMissingStopped']
PLACEHOLDERS = {'qdeviceMissingNodes': ['{nodes}'], 'qdeviceMissingWhy': [],
                'qdeviceMissingEven': ['{install}', '{remove}', '{setup}'], 'qdeviceMissingOdd': ['{n}', '{remove}'],
                'qdeviceMissingEvenAdmin': [], 'qdeviceMissingOddAdmin': ['{n}'], 'qdeviceMissingStopped': []}
WHY_EN = ('A node that joined the cluster after the QDevice was set up looks like this: it gets neither the '
          'certificate nor the daemon. Proxmox VE asks for the QDevice to be removed before nodes are added or '
          'removed; it can be set up again once the node count is even.')
EVEN_EN = ('Remove the QDevice with "Remove QDevice" and set it up again with "Set up QDevice" next to the nodes, '
           'leaving "Install corosync-qdevice where it is missing" ticked.')
ODD_EN = ('Remove the QDevice with "Remove QDevice". The cluster has 3 nodes, and Proxmox VE advises against '
          'a QDevice for an odd number of nodes.')
EVEN_ADMIN_EN = 'An administrator can remove the QDevice and set it up again.'
ODD_ADMIN_EN = ('An administrator can remove the QDevice. The cluster has 3 nodes, and Proxmox VE advises against '
                'a QDevice for an odd number of nodes.')
STOPPED_EN = ('If a node was part of the setup, its daemon has stopped instead: systemctl start corosync-qdevice '
              'starts it there again, and systemctl status corosync-qdevice says why it stopped.')
QNETD_HOSTS = {'hosts': [{'id': 'a1b2c3d4e5f6', 'name': 'witness', 'kind': 'ssh', 'address': '10.0.0.9', 'port': 5403,
                          'attachments': [{'cluster_id': 'c1', 'cluster_name': 'Testi'}], 'status': None}],
               'protocol': 2, 'default_port': 5403}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = [(m.start(), m.group(1)) for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M)]
    return {lang: src[pos:(starts[i + 1][0] if i + 1 < len(starts) else len(src))]
            for i, (pos, lang) in enumerate(starts)}


def _value(block, key):
    m = re.search(rf'^\s*{key}: (["\'])(.*)\1,$', block, re.M)
    return m.group(2) if m else None


def _en(key):
    return _value(_blocks()['en'], key)


def _detail():
    src = _read('web', 'src', 'node_modals.js')
    s = src.index('function QdeviceDetail(')
    return src[s:src.index('// Node Management Modal Component', s)]


def _step():
    src = _read('web', 'src', 'node_modals.js')
    s = src.index('function qdeviceMissingStep(t, count, access)')
    return src[s:src.index('function QdeviceDot(', s)]


# --- source --------------------------------------------------------------------------------

def test_there_are_ten_language_blocks():
    assert sorted(_blocks()) == sorted(LANGS)


@pytest.mark.parametrize('lang', LANGS)
def test_every_language_has_the_keys_once_next_to_the_other_qdevice_keys(lang):
    """Right after qdeviceStale, never at the end of a block: the end of each block is the
    pinned chain of HA keys."""
    block = _blocks()[lang]
    keys = re.findall(r'^ {16}([A-Za-z0-9_]+):', block, re.M)
    for key in KEYS:
        assert keys.count(key) == 1, (lang, key, keys.count(key))
    at = keys.index('qdeviceStale')
    assert keys[at + 1:at + 1 + len(KEYS)] == KEYS, lang
    assert keys[-1] not in KEYS and keys.index(KEYS[-1]) < len(keys) - 1, lang
    # the line on the package is gone with the removal that finishes without it
    assert 'qdeviceMissingPackage' not in keys, lang


@pytest.mark.parametrize('lang', LANGS)
def test_placeholders_and_names_survive_in_every_language(lang):
    block = _blocks()[lang]
    for key, want in PLACEHOLDERS.items():
        value = _value(block, key)
        assert value, (lang, key)
        assert sorted(re.findall(r'\{\w+\}', value)) == want, (lang, key, value)
        assert '\u2014' not in value and '\u2013' not in value, (lang, key)
    # the facts are the same in every language
    for key in ('qdeviceMissingWhy', 'qdeviceMissingOdd', 'qdeviceMissingOddAdmin'):
        assert 'Proxmox VE' in _value(block, key), (lang, key)
    stopped = _value(block, 'qdeviceMissingStopped')
    assert 'systemctl start corosync-qdevice' in stopped and 'systemctl status corosync-qdevice' in stopped, lang


def test_the_english_texts_are_the_agreed_ones():
    assert _en('qdeviceMissingNodes') == 'No QDevice daemon runs on {nodes}.'
    assert _en('qdeviceMissingWhy') == WHY_EN
    assert _en('qdeviceMissingEven') == EVEN_EN.replace('"Remove QDevice"', '"{remove}"').replace(
        '"Set up QDevice"', '"{setup}"').replace('"Install corosync-qdevice where it is missing"', '"{install}"')
    assert _en('qdeviceMissingOdd') == ODD_EN.replace('"Remove QDevice"', '"{remove}"').replace(
        'The cluster has 3', 'The cluster has {n}')
    assert _en('qdeviceMissingEvenAdmin') == EVEN_ADMIN_EN
    assert _en('qdeviceMissingOddAdmin') == ODD_ADMIN_EN.replace('The cluster has 3', 'The cluster has {n}')
    assert _en('qdeviceMissingStopped') == STOPPED_EN
    # the row text of such a node and the empty state of a cluster keep their meaning
    assert _en('qdeviceNoDaemon') == 'No QDevice daemon'
    # the labels the texts quote are those of the buttons and the option
    assert (_en('qdevRemove'), _en('qdevSetup'), _en('qdevInstallPackages')) == (
        'Remove QDevice', 'Set up QDevice', 'Install corosync-qdevice where it is missing')


def test_the_step_names_the_buttons_by_their_own_labels_and_only_with_access():
    step = _step()
    assert ("if (!access) return even ? t('qdeviceMissingEvenAdmin') : t('qdeviceMissingOddAdmin')"
            ".replace('{n}', () => String(count));") in step
    assert "const removeLabel = () => t('qdevRemove');" in step
    assert step.count(".replace('{remove}', removeLabel)") == 2
    assert ".replace('{setup}', () => t('qdevSetup'))" in step
    assert ".replace('{install}', () => t('qdevInstallPackages'))" in step
    # set up again only for an even count
    assert 'const even = count % 2 === 0;' in step and "if (even) {" in step
    detail = _detail()
    # the same access the Remove button goes by
    assert 'const access = useQnetdAccess();' in detail
    assert "{qdeviceMissingStep(t, nodeCount, access)}" in detail
    src = _read('web', 'src', 'node_modals.js')
    remove = src[src.index('function QdeviceRemoveButton('):src.index('function qdevHintShows(')]
    setup = src[src.index('function QdeviceSetupButton('):src.index('function QdeviceRemoveButton(')]
    assert 'const access = useQnetdAccess();' in remove and "<Icons.Trash />{t('qdevRemove')}" in remove
    assert "{t('qdevSetup')}" in setup
    assert "{t('qdevInstallPackages')}" in src


def test_only_nodes_that_answered_without_a_daemon_count():
    detail = _detail()
    assert 'n.answered && n.present === false' in detail
    # the count is every node of the list, online or not
    assert 'const nodeCount = ((d && d.nodes) || []).length;' in detail
    # a stale read sends nobody off to remove anything
    assert 'const lacking = d && !d.stale ?' in detail
    # the per-node row keeps its text
    assert "if (!n.present) return { tone: 'bad', text: t('qdeviceNoDaemon') };" in detail
    # in both layouts, after the stale note
    assert detail.count('{staleNote}\n') == 2 and detail.count('{lackNote}\n') == 2
    for part in detail.split('{staleNote}\n')[1:]:
        assert part.lstrip().startswith('{lackNote}')


def test_no_em_dash_in_the_added_code():
    detail = _detail()
    s = detail.index('const nodeCount')
    for added in (detail[s:detail.index('const rows = ', s)], _step()):
        assert '\u2014' not in added and '\u2013' not in added


def test_the_bundle_and_the_language_files_carry_it():
    built = _read('web', 'index.html')
    for needle in ('data-qdevice-lacking', 'qdeviceMissingEvenAdmin', 'qdeviceMissingStopped', WHY_EN[:60],
                   STOPPED_EN[:60]):
        assert needle in built, needle
    assert 'qdeviceMissingPackage' not in built
    for lang in LANGS:
        if lang == 'en':
            continue
        values = json.loads(_read('web', 'i18n', f'{lang}.json'))
        for key in KEYS:
            assert values.get(key), (lang, key)
        assert 'qdeviceMissingPackage' not in values, lang


# --- runtime -------------------------------------------------------------------------------

def _node(name, api=False, asked=True, answered=True, daemon=True, connected=True, online=True, error=None):
    """A row of the view as core/qdevice.py builds it."""
    row = {'node': name, 'online': online, 'api_host': api, 'asked': asked, 'answered': asked and answered,
           'present': None, 'connected': None, 'state': None, 'last_poll': None, 'echo_reply': None,
           'error': error}
    if asked and answered:
        row['present'] = daemon
        row['connected'] = daemon and connected
        if daemon:
            row.update(state='Connected' if connected else 'Connect failed',
                       last_poll='2026-11-30T08:00:01 (cast vote)', echo_reply='2026-11-30T08:00:00 (1s)')
    return row


def _qdev(*nodes):
    return {'present': True, 'answered_by': nodes[0]['node'], 'state': 'Connected', 'qnetd_host': '10.0.0.9:5403',
            'model': 'Net', 'algorithm': 'Fifty-Fifty split', 'tie_breaker': 'Node with lowest node ID',
            'last_poll': '2026-11-30T08:00:01 (cast vote)', 'echo_reply': '2026-11-30T08:00:00 (1s)',
            'read_at': '2026-11-30T08:00:05+00:00', 'nodes': list(nodes)}


FOUR_ONE_LATE = _qdev(_node('node-a', api=True), _node('node-b'), _node('node-c'), _node('node-d', daemon=False))
THREE_ONE_LATE = _qdev(_node('node-a', api=True), _node('node-b'), _node('node-c', daemon=False))
ALL_RUNNING = _qdev(_node('node-a', api=True), _node('node-b'), _node('node-c', connected=False), _node('node-d'))
UNKNOWN_TOO = _qdev(_node('node-a', api=True), _node('node-b', daemon=False), _node('node-c', asked=False),
                    _node('node-d', answered=False, error='no answer in time'),
                    _node('node-e', asked=False, online=False), _node('node-f'))
ONLY_UNKNOWN = _qdev(_node('node-a', api=True), _node('node-b', asked=False),
                     _node('node-c', answered=False, error='no answer in time'), _node('node-d'))


@pytest.fixture
def open_app(browser):  # noqa: F811
    """The app on the fake server with this QDevice view; qnetd: whether GET /api/qnetd/hosts
    answers (it is what tells the UI an administrator may act here), 404 otherwise."""
    apps = []

    def _open(qdevice, qnetd=False, clock=False, **kw):
        extra = dict(ALERT_READS)
        extra.update(SSE_TOKEN)
        extra[QPATH] = qdevice if isinstance(qdevice, tuple) else (200, qdevice)
        if qnetd:
            extra[('GET', '/api/qnetd/hosts')] = (200, QNETD_HOSTS)
            extra[('GET', '/api/qnetd/jobs')] = (200, {'jobs': []})
        kw.setdefault('role', 'standalone')
        app = _App(browser, _FakeServer(clusters=[CLUSTER], resources=[VM], metrics=NODE_METRICS, extra=extra, **kw),
                   clock=clock)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


def _view(app, layout):
    page = _select(app, layout)
    sel = '.corp-inline-tree [data-qdevice-entry="c1"]' if layout == 'corporate' else '[data-qdevice-entry="c1"]'
    entry = page.locator(sel).first
    entry.wait_for(timeout=5000)
    entry.click()
    view = page.locator('[data-qdevice-view]')
    view.wait_for(timeout=3000)
    return page, view


def _note(view, access):
    """The note once it settled: with access the step waits for the QNetd probe."""
    note = view.locator('[data-qdevice-lacking]')
    note.wait_for(timeout=3000)
    view.locator(f'[data-qdevice-lacking-step="{"buttons" if access else "admin"}"]').wait_for(timeout=5000)
    return note


def _row_state(view, node):
    return view.locator(f'[data-qdevice-node="{node}"] [data-qdevice-node-state]').inner_text().strip()


def _note_above_the_nodes(page):
    return page.evaluate("""() => {
        const note = document.querySelector('[data-qdevice-lacking]');
        const table = document.querySelector('[data-qdevice-view] table tbody tr[data-qdevice-node]');
        return !!(note && table && (note.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING));
    }""")


LABELS = ('Remove QDevice', 'Set up QDevice', 'Install corosync-qdevice where it is missing')


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_an_admin_with_the_buttons_reads_remove_then_set_up_for_an_even_cluster(open_app, layout):
    app = open_app(FOUR_ONE_LATE, qnetd=True, layout=layout)
    page, view = _view(app, layout)
    note = _note(view, True)
    assert note.get_attribute('data-qdevice-lacking') == 'node-d'
    assert note.get_attribute('data-qdevice-lacking-count') == 'even'
    text = note.inner_text()
    assert 'No QDevice daemon runs on node-d.' in text
    for want in (WHY_EN, EVEN_EN, STOPPED_EN):
        assert want in text, want
    assert 'odd number' not in text and 'An administrator' not in text
    assert note.locator('[data-qdevice-lacking-step]').inner_text().strip() == EVEN_EN
    # the button the note names is there, in this view
    remove = view.locator('[data-qdev-remove-open="c1"]')
    remove.wait_for(timeout=3000)
    assert remove.inner_text().strip() == 'Remove QDevice'
    # the row of the node keeps its own short text
    assert _row_state(view, 'node-d') == 'No QDevice daemon'
    assert _row_state(view, 'node-a') == 'Connected'
    assert _note_above_the_nodes(page)
    _shot(page, f'{layout}_qdevice_node_without_daemon_even.png')
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_an_admin_with_the_buttons_reads_remove_and_why_not_again_for_an_odd_cluster(open_app, layout):
    app = open_app(THREE_ONE_LATE, qnetd=True, layout=layout)
    page, view = _view(app, layout)
    note = _note(view, True)
    assert note.get_attribute('data-qdevice-lacking') == 'node-c'
    assert note.get_attribute('data-qdevice-lacking-count') == 'odd'
    text = note.inner_text()
    assert 'No QDevice daemon runs on node-c.' in text and WHY_EN in text and STOPPED_EN in text
    assert note.locator('[data-qdevice-lacking-step]').inner_text().strip() == ODD_EN
    # no setup advice for an odd count
    assert 'Set up QDevice' not in text and 'Install corosync-qdevice' not in text
    assert view.locator('[data-qdev-remove-open="c1"]').count() == 1
    _shot(page, f'{layout}_qdevice_node_without_daemon_odd.png')
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
@pytest.mark.parametrize('count', ['even', 'odd'])
def test_runtime_where_the_qnetd_routes_refuse_no_button_is_named(open_app, layout, count):
    """The fake server answers 404 on /api/qnetd/hosts here: no Remove button in the view, so
    the note names none and says who can act."""
    app = open_app(FOUR_ONE_LATE if count == 'even' else THREE_ONE_LATE, layout=layout)
    page, view = _view(app, layout)
    note = _note(view, False)
    page.wait_for_timeout(400)
    assert view.locator('[data-qdev-remove-open]').count() == 0
    text = note.inner_text()
    assert note.locator('[data-qdevice-lacking-step]').inner_text().strip() == (
        EVEN_ADMIN_EN if count == 'even' else ODD_ADMIN_EN)
    assert WHY_EN in text and STOPPED_EN in text
    for label in LABELS:
        assert label not in text, label
    assert not app.errors, app.errors


def test_runtime_a_standby_that_only_shows_names_no_button(open_app):
    app = open_app(FOUR_ONE_LATE, qnetd=True, role='standby', layout='modern')
    page, view = _view(app, 'modern')
    note = _note(view, False)
    page.wait_for_timeout(600)
    assert view.locator('[data-qdev-remove-open]').count() == 0
    assert note.locator('[data-qdevice-lacking-step]').get_attribute('data-qdevice-lacking-step') == 'admin'
    assert note.locator('[data-qdevice-lacking-step]').inner_text().strip() == EVEN_ADMIN_EN
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_no_note_while_every_node_that_answered_runs_its_daemon(open_app, layout):
    app = open_app(ALL_RUNNING, qnetd=True, layout=layout)
    page, view = _view(app, layout)
    view.locator('[data-qdev-remove-open="c1"]').wait_for(timeout=3000)
    assert view.locator('[data-qdevice-lacking]').count() == 0
    # counterproof that the view is rendered: the not connected node is in it
    assert _row_state(view, 'node-c') == 'Connect failed'
    assert 'No QDevice daemon' not in view.inner_text()
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_a_node_not_asked_or_without_answer_is_not_named(open_app, layout):
    app = open_app(UNKNOWN_TOO, qnetd=True, layout=layout)
    page, view = _view(app, layout)
    note = _note(view, True)
    assert note.get_attribute('data-qdevice-lacking') == 'node-b'
    text = note.inner_text()
    assert 'No QDevice daemon runs on node-b.' in text
    for other in ('node-a', 'node-c', 'node-d', 'node-e', 'node-f'):
        assert other not in text, other
    # six nodes in the list, offline and unasked ones counted: the even step
    assert note.get_attribute('data-qdevice-lacking-count') == 'even'
    assert note.locator('[data-qdevice-lacking-step]').inner_text().strip() == EVEN_EN
    assert _row_state(view, 'node-d') == 'No answer (no answer in time)'
    assert _row_state(view, 'node-e') == 'Offline'
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_only_unknown_nodes_give_no_note(open_app, layout):
    app = open_app(ONLY_UNKNOWN, qnetd=True, layout=layout)
    page, view = _view(app, layout)
    view.locator('[data-qdev-remove-open="c1"]').wait_for(timeout=3000)
    assert view.locator('[data-qdevice-lacking]').count() == 0
    assert _row_state(view, 'node-c') == 'No answer (no answer in time)'
    assert not app.errors, app.errors


def test_runtime_a_stale_read_takes_the_note_away_until_the_next_good_one(open_app):
    app = open_app(FOUR_ONE_LATE, layout='modern', clock=True)
    page, view = _view(app, 'modern')
    view.locator('[data-qdevice-lacking]').wait_for(timeout=3000)

    def next_read(answer):
        app.server.extra[QPATH] = answer
        n = app.server.calls.count(QPATH)
        page.clock.run_for(31000)
        assert _wait_for_call_n(app, n + 1)
        page.wait_for_timeout(400)

    next_read((503, {'error': 'The cluster did not answer'}))
    assert view.locator('[data-qdevice-stale]').count() == 1
    assert view.locator('[data-qdevice-lacking]').count() == 0
    next_read((200, FOUR_ONE_LATE))
    assert view.locator('[data-qdevice-stale]').count() == 0
    assert view.locator('[data-qdevice-lacking]').get_attribute('data-qdevice-lacking') == 'node-d'
    assert not app.errors, app.errors


def test_runtime_it_speaks_german_with_the_german_button_names(open_app):
    app = open_app(FOUR_ONE_LATE, qnetd=True, layout='corporate', language='de')
    page, view = _view(app, 'corporate')
    note = _note(view, True)
    text = note.inner_text()
    assert 'Auf node-d läuft kein QDevice-Dienst.' in text
    assert ('Dazu „QDevice entfernen“ wählen und das QDevice anschließend über „QDevice einrichten“ neben den '
            'Nodes neu einrichten; „corosync-qdevice installieren, wo es fehlt“ dabei angehakt lassen.') in text
    assert ('Proxmox VE sieht vor, das QDevice abzubauen, bevor Nodes hinzukommen oder wegfallen; danach lässt '
            'es sich wieder einrichten, sobald die Anzahl der Nodes gerade ist.') in text
    assert 'systemctl start corosync-qdevice' in text
    assert view.locator('[data-qdev-remove-open="c1"]').inner_text().strip() == 'QDevice entfernen'
    _shot(page, 'corporate_qdevice_node_without_daemon_de.png')
    assert not app.errors, app.errors
