"""The Incus image remotes in Settings > Server (settings_modal.js IncusImageRemotesSection).

The block lists the simplestreams servers the Incus clusters pull from, with what PegaProx
kept of each catalogue, and adds and removes one. It reads GET /api/incus/image-remotes on
its own and saves with PUT, the whole list as last read and only {name, url, allow_private}
of each: the catalogue state the server adds never goes back. It shows to an admin who sees
every cluster (the answer that opens the Federation tab); the server refuses anyone else and
the block shows that refusal. A standby shows where the settings are changed instead.

The pure helpers run in node; the runtime tests drive the built bundle in headless Chromium
against the fake server of the Federation tab tests. LW Dec 2026 (#542)
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from test_ha_ui import BASE, _classes, browser  # noqa: F401
from test_settings_federation_tab_ui import _FedApp, _FedServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT = [{'name': 'images', 'url': 'https://images.linuxcontainers.org', 'allow_private': False}]
STATE = {'fetched_at': None, 'age': None, 'stale': None, 'error': None}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def src():
    return _read('web', 'src', 'settings_modal.js')


def _block(src):
    return src[src.index('        // LW Dec 2026 - the image remotes of the Incus clusters'):
               src.index('        // LW Dec 2026 (#1244) - what the search of the dialog')]


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def _pure(src, expr):
    block = _block(src)
    head = block[:block.index('        function IncusImageRemotesSection(')]
    return _node(head + '\nprocess.stdout.write(JSON.stringify(' + expr + '));')


# -- the pure part ---------------------------------------------------------------------------

def test_a_save_sends_the_three_fields_of_each_remote_and_nothing_of_the_state(src):
    listed = [dict(DEFAULT[0], fetched_at=1766500000, age=5, stale=False, error=None),
              {'name': 'lan', 'url': 'https://mirror.lan/ss', 'allow_private': True, 'stale': True, 'error': 'x'},
              {'name': 'odd', 'url': 'https://odd.lan', 'allow_private': 'yes'}]
    out = _pure(src, '[incusRemotesBody(' + json.dumps(listed) + '), incusRemotesBody(null)]')
    assert out == [{'remotes': [DEFAULT[0], {'name': 'lan', 'url': 'https://mirror.lan/ss', 'allow_private': True},
                                {'name': 'odd', 'url': 'https://odd.lan', 'allow_private': False}]},
                   {'remotes': []}]


def test_a_remote_about_to_be_added_is_checked_before_it_goes_out(src):
    cases = [{'name': 'lan', 'url': 'https://mirror.lan/ss'},
             {'name': ' lan ', 'url': ' https://mirror.lan '},
             {'name': '', 'url': 'https://mirror.lan'},
             {'name': '-x', 'url': 'https://mirror.lan'},
             {'name': 'a' * 33, 'url': 'https://mirror.lan'},
             {'name': 'IMAGES', 'url': 'https://mirror.lan'},
             {'name': 'lan', 'url': 'http://mirror.lan'},
             {'name': 'lan', 'url': 'https://user@mirror.lan'},
             {'name': 'lan', 'url': 'https://mirror.lan/?x=1'},
             {'name': 'lan', 'url': 'https://'}]
    out = _pure(src, '[' + ', '.join(f'incusRemoteProblem({json.dumps(DEFAULT)}, {json.dumps(c)}, 16)'
                                     for c in cases) + ']')
    assert out == ['', '', 'srvIncusRemotesBadName', 'srvIncusRemotesBadName', 'srvIncusRemotesBadName',
                   'srvIncusRemotesTaken', 'srvIncusRemotesBadUrl', 'srvIncusRemotesBadUrl', 'srvIncusRemotesBadUrl',
                   'srvIncusRemotesBadUrl']
    full = [{'name': f'r{i}', 'url': f'https://r{i}.lan'} for i in range(2)]
    assert _pure(src, f"incusRemoteProblem({json.dumps(full)}, {{name: 'x', url: 'https://x.lan'}}, 2)") == \
        'srvIncusRemotesFull'


def test_adding_and_removing_keep_the_rest_of_the_list(src):
    out = _pure(src, f"[incusRemotesAdded({json.dumps(DEFAULT)}, {{name: ' lan ', url: ' https://m.lan ', "
                     f"allow_private: true}}), incusRemotesRemoved({json.dumps(DEFAULT)}, 'images'), "
                     f"incusRemotesRemoved({json.dumps(DEFAULT)}, 'nope')]")
    assert out == [DEFAULT + [{'name': 'lan', 'url': 'https://m.lan', 'allow_private': True}], [], DEFAULT]


# -- the source ------------------------------------------------------------------------------

def test_the_block_shows_once_in_the_server_tab_for_an_admin_who_sees_every_cluster(src):
    server = src[src.index("{activeTab === 'server' && ("):src.index("{activeTab === 'audit' && (")]
    line = '{isAdmin && fedManage && <IncusImageRemotesSection t={t} addToast={addToast} getAuthHeaders={getAuthHeaders} />}'
    assert server.count(line) == 1 and src.count('<IncusImageRemotesSection ') == 1
    block = _block(src)
    assert block.count('`${API_URL}/incus/image-remotes`') == 2
    assert "method: 'PUT'" in block and 'body: JSON.stringify(incusRemotesBody(next)),' in block
    assert 'if (saving || haStandby) return;' in block
    assert "{list && haStandby && <HaSettingsOnActive />}" in block
    # the form-data save of the tab knows nothing of the remotes
    save = src[src.index('const handleSaveServerSettings = async'):src.index('const handleCertFileChange')]
    assert 'incus' not in save.lower()


def _keys(src):
    block = _block(src)
    keys = set(re.findall(r"t\('(srvIncusRemotes\w+)'\)", block)) | set(re.findall(r"'(srvIncusRemotes\w+)'", block))
    keys |= {'retry'}
    return sorted(keys)


def _en_de():
    """{lang: {key: text}} of English and German, as translations.js has them."""
    tr = _read('web', 'src', 'translations.js')
    starts = {m.group(1): m.start() for m in re.finditer(r'^ {12}([a-z]{2}): \{$', tr, re.M)}
    out = {}
    for lang in ('en', 'de'):
        start = starts[lang]
        nxt = min([p for p in starts.values() if p > start] or [len(tr)])
        out[lang] = dict(re.findall(r"^ {16}(\w+): (['\"].*['\"]),?$", tr[start:nxt], re.M))
    return out


def test_every_key_is_there_in_english_and_german_with_its_placeholders(src):
    words = _en_de()
    for key in _keys(src):
        en, de = words['en'].get(key), words['de'].get(key)
        assert en and de, key
        assert sorted(re.findall(r'\{\w+\}', en)) == sorted(re.findall(r'\{\w+\}', de)), key
        assert '\u2014' not in en + de, key


def test_no_em_dash_and_every_class_in_the_static_build(src):
    block = _block(src)
    assert '\u2014' not in block and '\u2013' not in block
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    missing = sorted(n for n in _classes(block) - {'input'} if n not in have)
    assert not missing, f'not in static/css/tailwind.min.css: {missing}'


def test_the_bundle_was_rebuilt(src):
    bundle = _read('web', 'index.html')
    for needle in ('function IncusImageRemotesSection(', 'function incusRemoteProblem(', 'data-incus-remotes'):
        assert needle in bundle, needle
    # the block and the place it is rendered at (compiled JSX)
    assert bundle.count('IncusImageRemotesSection') >= 2


# -- runtime ---------------------------------------------------------------------------------

class _RemotesServer(_FedServer):
    """GET and PUT /api/incus/image-remotes on top of the Federation fake, the list kept here."""

    def __init__(self, remotes=None, refuse=None, **kw):
        super().__init__(**kw)
        self.remotes = [dict(STATE, **r) for r in (DEFAULT if remotes is None else remotes)]
        self.refuse = refuse
        self.puts = []

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if not req.url.startswith(BASE) or path != '/api/incus/image-remotes':
            return super().handle(route)
        self.calls.append((req.method, path))

        def answer(data, status=200):
            return route.fulfill(status=status, body=json.dumps(data), headers={'Content-Type': 'application/json'})
        if req.method == 'GET':
            return answer({'remotes': self.remotes, 'default': DEFAULT, 'max': 16})
        body = json.loads(req.post_data or '{}')
        self.puts.append(body)
        if self.refuse:
            return answer(self.refuse[1], self.refuse[0])
        self.remotes = [dict(STATE, **r) for r in body['remotes']]
        return answer({'remotes': self.remotes, 'default': DEFAULT, 'max': 16, 'success': True})


def _server_tab(browser, **kw):  # noqa: F811
    srv = _RemotesServer(extra={('GET', '/api/settings/server'): (200, {'domain': '', 'port': 5000})}, **kw)
    app = _FedApp(browser, srv)
    app.open_settings()
    app.page.wait_for_timeout(600)
    app.page.locator('button').filter(has_text=re.compile(r'^\s*Server\s*$')).first.click()
    app.page.wait_for_timeout(800)
    app.page.on('dialog', lambda d: d.accept())
    return app, app.page


def test_runtime_the_remotes_are_listed_added_and_removed(browser):  # noqa: F811
    remotes = [dict(DEFAULT[0])]
    app, page = _server_tab(browser, remotes=remotes)
    try:
        block = page.locator('[data-incus-remotes]')
        block.wait_for(timeout=5000)
        row = block.locator('[data-incus-remote="images"]')
        assert row.locator('[data-incus-remote-url]').inner_text() == 'https://images.linuxcontainers.org'
        assert row.locator('[data-incus-remote-state]').get_attribute('data-incus-remote-state') == 'new'
        assert row.locator('[data-incus-remote-reason]').count() == 0
        assert row.locator('[data-incus-remote-private]').count() == 0
        # at the default: nothing to restore
        assert block.locator('[data-incus-remotes-default]').count() == 0
        add = block.locator('[data-incus-remote-add]')
        assert add.is_disabled()
        block.locator('[data-incus-remote-new="name"]').fill('lan')
        block.locator('[data-incus-remote-new="url"]').fill('http://mirror.lan/ss')
        assert block.locator('[data-incus-remote-problem="srvIncusRemotesBadUrl"]').count() == 1 and add.is_disabled()
        block.locator('[data-incus-remote-new="url"]').fill('https://mirror.lan/ss')
        block.locator('[data-incus-remote-new="allow_private"]').check()
        assert not add.is_disabled()
        add.click()
        block.locator('[data-incus-remote="lan"]').wait_for(timeout=4000)
        assert app.server.puts == [{'remotes': [DEFAULT[0], {'name': 'lan', 'url': 'https://mirror.lan/ss',
                                                             'allow_private': True}]}]
        assert block.locator('[data-incus-remote="lan"] [data-incus-remote-private]').count() == 1
        # the form is empty again
        assert block.locator('[data-incus-remote-new="name"]').input_value() == ''
        # a name in the list already is refused before it goes out
        block.locator('[data-incus-remote-new="name"]').fill('LAN')
        block.locator('[data-incus-remote-new="url"]').fill('https://other.lan')
        assert block.locator('[data-incus-remote-problem="srvIncusRemotesTaken"]').count() == 1 and add.is_disabled()
        block.locator('[data-incus-remote-remove="images"]').click()
        page.wait_for_timeout(800)
        assert app.server.puts[-1] == {'remotes': [{'name': 'lan', 'url': 'https://mirror.lan/ss', 'allow_private': True}]}
        assert block.locator('[data-incus-remote="images"]').count() == 0
        # away from the default it can be restored
        block.locator('[data-incus-remotes-default]').click()
        block.locator('[data-incus-remote="images"]').wait_for(timeout=4000)
        assert app.server.puts[-1] == {'remotes': DEFAULT}
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_no_remote_says_so_and_the_state_of_a_catalogue_shows(browser):  # noqa: F811
    app, page = _server_tab(browser, remotes=[])
    try:
        block = page.locator('[data-incus-remotes]')
        block.locator('[data-incus-remotes-none]').wait_for(timeout=5000)
        assert block.locator('[data-incus-remote]').count() == 0
        app.server.remotes = [dict(DEFAULT[0], fetched_at=None, age=None, stale=None, error='images: answered HTTP 503'),
                              {'name': 'lan', 'url': 'https://m.lan', 'allow_private': True, 'fetched_at': 1766500000,
                               'age': 99999, 'stale': True, 'error': 'did not answer in time'}]
        app.ctx.close()
        app, page = _server_tab(browser, remotes=app.server.remotes)
        block = page.locator('[data-incus-remotes]')
        block.locator('[data-incus-remote="images"]').wait_for(timeout=5000)
        unread = block.locator('[data-incus-remote="images"] [data-incus-remote-state]')
        assert unread.get_attribute('data-incus-remote-state') == 'unread'
        assert unread.locator('[data-incus-remote-reason]').inner_text() == 'images: answered HTTP 503'
        stale = block.locator('[data-incus-remote="lan"] [data-incus-remote-state]')
        assert stale.get_attribute('data-incus-remote-state') == 'stale'
        assert stale.locator('[data-incus-remote-reason]').inner_text() == 'did not answer in time'
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_a_refusal_of_the_server_is_shown_and_the_list_read_again(browser):  # noqa: F811
    refusal = (403, {'error': 'The Incus image remotes are set by administrators who are not limited to a tenant '
                              'or to specific clusters', 'code': 'INCUS_REMOTES_ADMIN_ONLY'})
    app, page = _server_tab(browser, refuse=refusal)
    try:
        block = page.locator('[data-incus-remotes]')
        block.locator('[data-incus-remote="images"]').wait_for(timeout=5000)
        block.locator('[data-incus-remote-remove="images"]').click()
        block.locator('[data-incus-remotes-refused]').wait_for(timeout=4000)
        assert 'not limited to a tenant' in block.locator('[data-incus-remotes-refused]').inner_text()
        assert block.locator('[data-incus-remote="images"]').count() == 1
        assert len(app.server.puts) == 1
    finally:
        app.ctx.close()


LAN = {'name': 'lan', 'url': 'https://mirror.lan/ss', 'allow_private': True}


def _until(page, cond, seconds=5.0):
    for _ in range(int(seconds * 10)):
        if cond():
            return True
        page.wait_for_timeout(100)
    return cond()


def test_runtime_a_save_without_an_answer_reads_the_list_before_the_next_change(browser):  # noqa: F811
    """The server may have stored a save whose answer was lost: the next change is made on the list
    read again, so it does not put back what the lost one took out."""
    app, page = _server_tab(browser, remotes=DEFAULT + [LAN])
    try:
        srv = app.server

        def lost(route):
            if route.request.method != 'PUT':
                return route.fallback()
            body = json.loads(route.request.post_data or '{}')
            srv.puts.append(body)
            srv.remotes = [dict(STATE, **r) for r in body['remotes']]
            return route.abort()
        block = page.locator('[data-incus-remotes]')
        block.locator('[data-incus-remote="lan"]').wait_for(timeout=5000)
        page.route('**/api/incus/image-remotes', lost)
        block.locator('[data-incus-remote-remove="lan"]').click()
        assert _until(page, lambda: len(srv.puts) == 1)
        assert _until(page, lambda: block.locator('[data-incus-remote="lan"]').count() == 0
                      and block.locator('[data-incus-remote="images"]').count() == 1)
        page.unroute('**/api/incus/image-remotes')
        block.locator('[data-incus-remote-remove="images"]').click()
        assert _until(page, lambda: len(srv.puts) == 2)
        assert srv.puts[-1] == {'remotes': []}
    finally:
        app.ctx.close()


def test_runtime_a_list_that_was_not_read_again_offers_no_change(browser):  # noqa: F811
    app, page = _server_tab(browser, remotes=DEFAULT + [LAN])
    try:
        srv = app.server

        def down(route):
            if route.request.method == 'PUT':
                srv.puts.append(json.loads(route.request.post_data or '{}'))
                return route.abort()
            return route.fulfill(status=503, body=json.dumps({'error': 'PegaProx is restarting'}),
                                 headers={'Content-Type': 'application/json'})
        block = page.locator('[data-incus-remotes]')
        block.locator('[data-incus-remote="lan"]').wait_for(timeout=5000)
        page.route('**/api/incus/image-remotes', down)
        block.locator('[data-incus-remote-remove="lan"]').click()
        assert _until(page, lambda: len(srv.puts) == 1)
        block.locator('[data-incus-remotes-error]').wait_for(timeout=5000)
        # no list to change, until one is read
        assert block.locator('[data-incus-remote]').count() == 0 and block.locator('[data-incus-remote-remove]').count() == 0
        page.unroute('**/api/incus/image-remotes')
        block.locator('[data-incus-remotes-error] button').click()
        block.locator('[data-incus-remote="lan"]').wait_for(timeout=5000)
    finally:
        app.ctx.close()


def test_runtime_an_admin_who_does_not_see_every_cluster_gets_no_block(browser):  # noqa: F811
    app, page = _server_tab(browser, fed={'manage': False})
    try:
        page.get_by_text('Restart Server').first.wait_for(timeout=5000)
        assert page.locator('[data-incus-remotes]').count() == 0
        assert ('GET', '/api/incus/image-remotes') not in app.server.calls
    finally:
        app.ctx.close()


def test_runtime_a_standby_lists_them_and_says_where_they_are_changed(browser):  # noqa: F811
    app, page = _server_tab(browser, role='standby')
    try:
        block = page.locator('[data-incus-remotes]')
        block.locator('[data-incus-remote="images"]').wait_for(timeout=5000)
        assert block.locator('[data-ha-settings-on-active]').count() == 1
        assert block.locator('[data-incus-remotes-add]').count() == 0
        assert block.locator('[data-incus-remote-remove]').count() == 0
    finally:
        app.ctx.close()
