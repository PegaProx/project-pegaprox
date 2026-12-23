"""The OCFS2 switches in Settings > Server (settings_modal.js Ocfs2SwitchesSection).

ocfs2_enabled, ocfs2_online_grow, ocfs2_online_regions and ocfs2_fast_clone could only be set
through the API. They now sit in a block of the Server tab, for an admin who sees every cluster
(the answer that opens the Federation tab); the server stays the authority and refuses anyone
else (_refuse_ocfs2_switch, OCFS2_ADMIN_ONLY), and the block shows that refusal. The block reads
the switches itself from GET /api/settings/server, a stored true being on and anything else off,
and saves through POST /api/settings/server with exactly the switches turned over since they
were read: the form-data save of the tab never carries them, and a switch read a while ago is
not sent back over what another admin set in between. Turning the main switch on or off says
what that means before it is saved; a standby shows where the settings are changed instead.
The journal fence (ocfs2_journal_fence) sits there as well; the nodes act on it by themselves,
so with the main switch off it says that PegaProx does not write it to them, not that it does
not act. The VM start guard (ocfs2_vm_start_guard) is the nodes' own in the same way.

The pure part runs in node; the runtime tests drive the built bundle in headless Chromium against
the fake server of the Federation tab tests and skip where Playwright is not installed.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from test_ha_ui import browser  # noqa: F401
from test_settings_federation_tab_ui import _FedApp, _FedServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAIL = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'
SWITCHES = ('ocfs2_enabled', 'ocfs2_online_grow', 'ocfs2_online_regions', 'ocfs2_fast_clone', 'ocfs2_journal_fence',
            'ocfs2_vm_start_guard')
KEYS = ('srvOcfs2Title', 'srvOcfs2Intro', 'srvOcfs2Enabled', 'srvOcfs2EnabledHint', 'srvOcfs2Grow', 'srvOcfs2GrowHint',
        'srvOcfs2Regions', 'srvOcfs2RegionsHint', 'srvOcfs2FastClone', 'srvOcfs2FastCloneHint', 'srvOcfs2NeedsMain',
        'srvOcfs2TurnOn', 'srvOcfs2TurnOff', 'srvOcfs2Save', 'srvOcfs2Saved', 'srvOcfs2LoadFailed', 'srvOcfs2SaveFailed',
        'srvOcfs2JFence', 'srvOcfs2JFenceHint', 'srvOcfs2JFenceIdle', 'srvOcfs2VmGuard', 'srvOcfs2VmGuardHint',
        'srvOcfs2VmGuardIdle')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def src():
    return _read('web', 'src', 'settings_modal.js')


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def _pure(src, expr):
    head = src[src.index('        const OCFS2_SWITCH_ROWS'):src.index('        function Ocfs2SwitchesSection(')]
    return _node(head + '\nprocess.stdout.write(JSON.stringify(' + expr + '));')


# --- what is read and what a save sends --------------------------------------------------------

def test_only_a_stored_true_reads_as_on(src):
    settings = [{'ocfs2_enabled': True, 'ocfs2_online_grow': 'true', 'ocfs2_online_regions': 1, 'ocfs2_fast_clone': True,
                 'smtp_enabled': True},
                {'ocfs2_enabled': 'yes', 'ocfs2_fast_clone': None}, {}, None, []]
    out = _pure(src, json.dumps(settings) + '.map(ocfs2SwitchesRead)')
    assert out[0] == {'ocfs2_enabled': True, 'ocfs2_online_grow': False, 'ocfs2_online_regions': False, 'ocfs2_fast_clone': True,
                      'ocfs2_journal_fence': False, 'ocfs2_vm_start_guard': False}
    off = dict.fromkeys(SWITCHES, False)
    assert out[1:] == [off, off, off, off]


def test_a_save_sends_the_switches_turned_over_and_nothing_else(src):
    read = {'ocfs2_enabled': True, 'ocfs2_online_grow': False, 'ocfs2_online_regions': False, 'ocfs2_fast_clone': False,
            'ocfs2_journal_fence': True, 'ocfs2_vm_start_guard': True}
    cases = [[read, dict(read)],
             [read, dict(read, ocfs2_fast_clone=True)],
             [read, dict(read, ocfs2_enabled=False, ocfs2_online_regions=True)],
             # not booleans, or keys that are no switch, never go out
             [read, dict(read, ocfs2_fast_clone='true', smtp_enabled=True, ocfs2_online_grow=None)],
             [None, dict(read, ocfs2_fast_clone=True)],
             [read, None],
             [read, dict(read, ocfs2_journal_fence=False)],
             [read, dict(read, ocfs2_vm_start_guard=False)]]
    out = _pure(src, json.dumps(cases) + '.map(([r, d]) => ocfs2SwitchChanges(r, d))')
    assert out == [{}, {'ocfs2_fast_clone': True}, {'ocfs2_enabled': False, 'ocfs2_online_regions': True}, {}, {}, {},
                   {'ocfs2_journal_fence': False}, {'ocfs2_vm_start_guard': False}]
    rows = _pure(src, 'OCFS2_SWITCH_ROWS.map(r => r.key)')
    assert rows == list(SWITCHES)


def test_the_block_reads_and_saves_on_its_own_and_only_for_an_admin_who_sees_every_cluster(src):
    server = src[src.index("{activeTab === 'server' && ("):src.index("{activeTab === 'audit' && (")]
    assert server.count('<Ocfs2SwitchesSection ') == 1
    assert '{isAdmin && fedManage && <Ocfs2SwitchesSection t={t} addToast={addToast} getAuthHeaders={getAuthHeaders} />}' in server
    assert src.count('<Ocfs2SwitchesSection ') == 1
    block = src[src.index('function Ocfs2SwitchesSection('):src.index('// PegaProx - Settings Modal')]
    assert 'const changes = ocfs2SwitchChanges(read, draft);' in block
    assert 'body: JSON.stringify(changes),' in block
    assert block.count('`${API_URL}/settings/server`') == 2
    assert 'if (!dirty || saving || haStandby || loading || stale) return;' in block
    assert '{read && (haStandby ? <HaSettingsOnActive /> : (' in block
    # the refusal of the server is shown as it said it
    assert 'setRefused(await PegaProxApiErrors.message(r, t(\'srvOcfs2SaveFailed\')));' in block
    # the form-data save of the tab knows nothing of them
    save = src[src.index('const handleSaveServerSettings = async'):src.index('const handleCertFileChange')]
    assert 'ocfs2' not in save
    fetch_all = src[src.index('const fetchServerSettings = async () => {'):]
    fetch_all = fetch_all[:fetch_all.index('\n            };')]
    assert 'ocfs2' not in fetch_all


def test_the_words_are_english_once_before_the_pinned_tail_and_in_the_bundle(src):
    tr = _read('web', 'src', 'translations.js')
    start = tr.index('\n            en: {')
    en = tr[start:re.compile(r'^ {12}[a-z]{2}: \{$', re.M).search(tr, start + 10).start()]
    tail = en.index(TAIL)
    bundle = _read('web', 'index.html')
    for key in KEYS:
        assert len(re.findall(rf'^ {{16}}{key}: ', en, re.M)) == 1, key
        assert re.search(rf'^ {{16}}{key}: ', en, re.M).start() < tail, key
        assert f"'{key}'" in src, key
        assert key in bundle, key
    assert 'function Ocfs2SwitchesSection(' in bundle
    block = src[src.index('// LW Dec 2026 - the OCFS2 switches'):src.index('// PegaProx - Settings Modal')]
    assert '\u2014' not in block and '\u2013' not in block


# --- runtime ------------------------------------------------------------------------------------

READ = {'domain': '', 'port': 5000, 'ocfs2_enabled': True, 'ocfs2_online_grow': False, 'ocfs2_online_regions': False,
        'ocfs2_fast_clone': False, 'ocfs2_journal_fence': True, 'ocfs2_vm_start_guard': True}


def _server_tab(browser, fed=None, read=(200, READ), save=(200, {'success': True, 'restart_required': False}), role='standalone'):  # noqa: F811
    srv = _FedServer(fed=fed, role=role, extra={('GET', '/api/settings/server'): read, ('POST', '/api/settings/server'): save})
    app = _FedApp(browser, srv)
    app.open_settings()
    app.page.wait_for_timeout(600)
    app.page.locator('button').filter(has_text=re.compile(r'^\s*Server\s*$')).first.click()
    app.page.wait_for_timeout(800)
    return app, app.page


def _posts(app):
    return [b for b in app.server.bodies.get('/api/settings/server', [])]


def test_runtime_the_block_shows_the_switches_and_saves_only_the_one_turned(browser):  # noqa: F811
    app, page = _server_tab(browser)
    try:
        block = page.locator('[data-ocfs2-switches]')
        block.wait_for(timeout=5000)
        for key in SWITCHES:
            assert block.locator(f'[data-ocfs2-switch-input="{key}"]').is_checked() == READ[key], key
        save = block.locator('[data-ocfs2-switches-save]')
        assert save.is_disabled()
        block.locator('[data-ocfs2-switch-input="ocfs2_fast_clone"]').check()
        assert not save.is_disabled()
        # what the read said changes in between: the save still sends only what was turned here
        app.server.extra[('GET', '/api/settings/server')] = (200, dict(READ, ocfs2_enabled=False, ocfs2_fast_clone=True))
        save.click()
        page.wait_for_timeout(800)
        assert _posts(app) == [{'ocfs2_fast_clone': True}]
        # read again after the save
        assert block.locator('[data-ocfs2-switch-input="ocfs2_enabled"]').is_checked() is False
        idle = block.locator('[data-ocfs2-switch-idle]')
        assert idle.count() == 5
        # the nodes act on the journal fence themselves: with the main switch off it only stops reaching them
        fence = block.locator('[data-ocfs2-switch="ocfs2_journal_fence"] [data-ocfs2-switch-idle]').inner_text()
        assert 'writes it to the nodes only while OCFS2 datastores are on' in fence
        guard = block.locator('[data-ocfs2-switch="ocfs2_vm_start_guard"] [data-ocfs2-switch-idle]').inner_text()
        assert 'gives new VMs the hookscript, only while OCFS2 datastores are on' in guard
        assert block.locator('[data-ocfs2-switch="ocfs2_fast_clone"] [data-ocfs2-switch-idle]').inner_text() == \
            'Takes effect only while OCFS2 datastores are on.'
        assert save.is_disabled()
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_turning_the_main_switch_says_what_it_means_and_a_refusal_is_shown(browser):  # noqa: F811
    refusal = (403, {'error': 'The OCFS2 switches are set by administrators who are not limited to a tenant or to '
                              'specific clusters', 'code': 'OCFS2_ADMIN_ONLY'})
    app, page = _server_tab(browser, read=(200, dict(READ, ocfs2_enabled=False)), save=refusal)
    try:
        block = page.locator('[data-ocfs2-switches]')
        block.wait_for(timeout=5000)
        assert block.locator('[data-ocfs2-switch-warn]').count() == 0
        block.locator('[data-ocfs2-switch-input="ocfs2_enabled"]').check()
        assert 'format LUNs' in block.locator('[data-ocfs2-switch-warn="on"]').inner_text()
        block.locator('[data-ocfs2-switches-save]').click()
        block.locator('[data-ocfs2-switches-refused]').wait_for(timeout=4000)
        assert 'not limited to a tenant' in block.locator('[data-ocfs2-switches-refused]').inner_text()
        assert _posts(app) == [{'ocfs2_enabled': True}]
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_an_admin_who_does_not_see_every_cluster_gets_no_block(browser):  # noqa: F811
    app, page = _server_tab(browser, fed={'manage': False})
    try:
        page.get_by_text('Restart Server').first.wait_for(timeout=5000)
        assert page.locator('[data-ocfs2-switches]').count() == 0
        assert _posts(app) == []
    finally:
        app.ctx.close()
