"""The Force Stop of a guest in Corporate Redesigned says when it aborts a running shutdown.

A stop of a guest whose shutdown still runs aborts that shutdown first (pegaprox/core/manager.py
_stop_overrules_shutdown): Proxmox VE 8.2 and newer, never for an HA resource. The Force Stop of
the guest's Actions menu says so when the task list of the cluster has the guest's shutdown
running (qmshutdown for a VM, vzshutdown for a container), the guest is no HA resource (its row's
hastate, the HA read of the view) and the node's pveversion is 8.2 or newer. A version that was not
read says nothing. Classic Corporate keeps its label. The search help lists lock: and ha:.

The logic runs in node from web/src/cr_vm.js; the runtime tests drive the built bundle in headless
Chromium on the guest view fake of tests/test_corp_redesigned_vm_ui.py. They skip without
Playwright. LW Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import json
import os
import re
import shutil
import subprocess

import pytest

from test_corp_redesigned_guard_ui import FIXED, METRICS, TASKS, _upid
from test_corp_redesigned_vm_ui import _no_errors, _open_guest, browser, open_app, playwright  # noqa: F401
from test_ha_ui import LANGS, _blocks

CLASSIC_GONE = 'drives a view of classic Corporate, unreachable since 1.6'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS = ('searchSyntaxLock', 'searchSyntaxHa', 'crVmStopOverrule')
MARKER = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


# -- the logic --------------------------------------------------------------------------------------

def _fn():
    src = _read('web', 'src', 'cr_vm.js')
    m = re.search(r'\n        function crVmStopOverrules\(.*?\n        \}\n', src, re.S)
    assert m, 'no crVmStopOverrules in cr_vm.js'
    return m.group(0)


VM = {'vmid': 100, 'type': 'qemu', 'status': 'running', 'node': 'pve1'}
CT = {'vmid': 101, 'type': 'lxc', 'status': 'running', 'node': 'pve1'}
QM_DOWN = {'type': 'qmshutdown', 'vmid': 100, 'id': '100', 'status': 'running'}
VZ_DOWN = {'type': 'vzshutdown', 'vmid': 101, 'id': '101', 'status': 'running'}
NEW = 'pve-manager/8.2.4/faa83925c9641325'

CASES = {
    'vm': (VM, [QM_DOWN], NEW, False, True),
    'ct': (CT, [VZ_DOWN], 'pve-manager/9.1.2/abc', False, True),
    # the task list as the server answers it: the id as text only
    'id only': (VM, [{'type': 'qmshutdown', 'id': '100', 'status': 'running'}], NEW, False, True),
    'other tasks first': (VM, [{'type': 'qmigrate', 'vmid': 100, 'status': 'running'}, QM_DOWN], NEW, False, True),
    'shutdown ended': (VM, [dict(QM_DOWN, status='stopped')], NEW, False, False),
    'shutdown failed': (VM, [dict(QM_DOWN, status='failed')], NEW, False, False),
    'another guest': (VM, [dict(QM_DOWN, vmid=1000, id='1000')], NEW, False, False),
    'container shutdown of a vm id': (VM, [dict(VZ_DOWN, vmid=100, id='100')], NEW, False, False),
    'vm shutdown of a container id': (CT, [dict(QM_DOWN, vmid=101, id='101')], NEW, False, False),
    'no shutdown': (VM, [{'type': 'qmstart', 'vmid': 100, 'status': 'running'}], NEW, False, False),
    'no list': (VM, None, NEW, False, False),
    'ha row': (dict(VM, hastate='started'), [QM_DOWN], NEW, False, False),
    'ha read': (VM, [QM_DOWN], NEW, True, False),
    'pve 8.1': (VM, [QM_DOWN], 'pve-manager/8.1.10/abc', False, False),
    'pve 7.4': (VM, [QM_DOWN], 'pve-manager/7.4-17/abc', False, False),
    'pve 8.2.0': (VM, [QM_DOWN], 'pve-manager/8.2.0', False, True),
    'pve 10.0': (VM, [QM_DOWN], 'pve-manager/10.0.1', False, True),
    'version not read': (VM, [QM_DOWN], None, False, False),
    'xcp-ng host': (VM, [QM_DOWN], 'XCP-ng 8.3.0', False, False),
    'stopped guest': (dict(VM, status='stopped'), [QM_DOWN], NEW, False, False),
}


def _run():
    calls = {k: list(v[:4]) for k, v in CASES.items()}
    js = _fn() + '\nconst cases = %s;\nconst out = {};\n' % json.dumps(calls) + \
        'for (const [k, a] of Object.entries(cases)) out[k] = crVmStopOverrules(...a);\nconsole.log(JSON.stringify(out));\n'
    out = subprocess.run(['node', '-e', js], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


needs_node = pytest.mark.skipif(not shutil.which('node'), reason='needs node')


@needs_node
def test_the_menu_says_it_where_the_server_sends_it():
    got = _run()
    assert got == {k: v[4] for k, v in CASES.items()}


# -- the source -------------------------------------------------------------------------------------

@pytest.mark.parametrize('lang', LANGS)
def test_every_new_key_is_in_every_language_once_ahead_of_the_banner_chain(lang):
    block = _blocks()[lang]
    marker = block.index(MARKER)
    for key in KEYS:
        found = re.findall(rf'^ +{key}: (.*),$', block, re.M)
        assert len(found) == 1, (lang, key)
        assert block.index(f'                {key}: ') < marker, (lang, key)
        assert '\u2014' not in found[0], (lang, key)
        if lang != 'en':
            en = re.search(rf'^ +{key}: (.*),$', _blocks()['en'], re.M).group(1)
            assert found[0] != en, (lang, key)


def test_only_the_redesign_draws_the_label_and_the_bundle_has_it():
    modals = _read('web', 'src', 'vm_modals.js')
    at = modals.index('onForceStop(vm); setShowActionsMenu(false);')
    item = modals[at:modals.index('</button>', at)]
    assert '{isCorpRedesigned' in item and '<CrVmStopLabel ' in item and ": t('forceStop')}" in item
    dash = _read('web', 'src', 'dashboard.js')
    assert 'crNodeVersion={isCorpRedesigned ?' in dash
    assert "['lock:any', 'searchSyntaxLock']" in dash and "['ha:error', 'searchSyntaxHa']" in dash
    assert 'cluster: pool: lock: ha:' in dash
    bundle = _read('web', 'index.html')
    for needle in ('function crVmStopOverrules(', 'function CrVmStopLabel(', 'data-cr-vm-stop', 'crVmStopOverrule',
                   'searchSyntaxLock', 'searchSyntaxHa', 'lock: ha:'):
        assert needle in bundle, needle


# -- runtime ----------------------------------------------------------------------------------------

def _down(kind, vmid):
    return {'upid': _upid('pve1', 9, kind, vmid), 'node': 'pve1', 'type': kind, 'vmid': vmid, 'id': str(vmid),
            'status': 'running', 'starttime': FIXED - 900, 'user': 'root@pam', 'pegaprox_user': 'admin'}


def _tasks(*extra):
    return {('GET', '/api/clusters/c1/tasks'): (200, list(TASKS) + list(extra))}


def _stop_item(page, kind):
    page.locator(f'[data-cr-objhead="{kind}"] .cr-objhead-actions button', has_text='Actions').click()
    item = page.locator('.corp-dropdown [data-cr-vm-stop]')
    item.wait_for(timeout=5000)
    return item


def _settle(page, item, want, seconds=6):
    for _ in range(seconds * 10):
        if item.get_attribute('data-cr-vm-stop') == want:
            break
        page.wait_for_timeout(100)
    return item.get_attribute('data-cr-vm-stop'), item.inner_text().strip()


def test_runtime_a_container_in_a_running_shutdown(open_app):
    app = open_app(extra=_tasks(_down('vzshutdown', 101)))
    page = app.page
    _open_guest(page, 'ct01', kind='ct')
    item = _stop_item(page, 'ct')
    assert _settle(page, item, 'overrule') == ('overrule', 'Force Stop, aborting the running shutdown')
    # the item is the one that stops the guest, in the danger colour as before
    btn = item.locator('xpath=..')
    assert btn.evaluate('b => b.tagName') == 'BUTTON'
    assert btn.evaluate('b => getComputedStyle(b).color') == 'rgb(245, 79, 71)'
    box = btn.bounding_box()
    menu = page.locator('.corp-dropdown').bounding_box()
    assert box['x'] >= menu['x'] and box['x'] + box['width'] <= menu['x'] + menu['width'] + 0.5
    # the label wraps in the menu, the icon keeps the size of its neighbours'
    widths = page.evaluate('''() => Array.from(document.querySelectorAll('.corp-dropdown button > svg'))
        .map(s => s.getBoundingClientRect().width)''')
    assert len(set(widths)) == 1 and len(widths) > 3, widths
    _no_errors(app)


def test_runtime_an_ha_guest_keeps_its_label(open_app):
    # web01 is an HA resource (hastate started): its stop goes through ha-manager
    app = open_app(extra=_tasks(_down('qmshutdown', 100)))
    page = app.page
    _open_guest(page, 'web01')
    item = _stop_item(page, 'vm')
    page.wait_for_timeout(800)
    assert (item.get_attribute('data-cr-vm-stop'), item.inner_text().strip()) == ('stop', 'Force Stop')
    _no_errors(app)


def test_runtime_a_node_before_8_2_keeps_its_label(open_app):
    old = dict(METRICS, pve1=dict(METRICS['pve1'], pveversion='pve-manager/8.1.4/ec5affc9'))
    app = open_app(extra=_tasks(_down('vzshutdown', 101)), metrics=old)
    page = app.page
    _open_guest(page, 'ct01', kind='ct')
    item = _stop_item(page, 'ct')
    page.wait_for_timeout(800)
    assert item.get_attribute('data-cr-vm-stop') == 'stop'
    _no_errors(app)


def test_runtime_without_a_running_shutdown_it_is_the_plain_force_stop(open_app):
    # the shutdown of another guest, and one of this guest that ended
    ended = dict(_down('vzshutdown', 101), status='stopped', exitstatus='OK', endtime=FIXED - 800)
    app = open_app(extra=_tasks(_down('vzshutdown', 900), ended))
    page = app.page
    _open_guest(page, 'ct01', kind='ct')
    item = _stop_item(page, 'ct')
    page.wait_for_timeout(800)
    assert (item.get_attribute('data-cr-vm-stop'), item.inner_text().strip()) == ('stop', 'Force Stop')
    _no_errors(app)


def test_runtime_german(open_app):
    app = open_app(extra=_tasks(_down('vzshutdown', 101)), language='de')
    page = app.page
    _open_guest(page, 'ct01', kind='ct')
    page.locator('[data-cr-objhead="ct"] .cr-objhead-actions button', has_text='Aktionen').click()
    item = page.locator('.corp-dropdown [data-cr-vm-stop]')
    item.wait_for(timeout=5000)
    assert _settle(page, item, 'overrule') == ('overrule', 'Force Stop, bricht das laufende Herunterfahren ab')
    _no_errors(app)


@pytest.mark.skip(reason=CLASSIC_GONE)
def test_runtime_classic_corporate_keeps_its_force_stop(open_app):
    app = open_app(layout='corporate', extra=_tasks(_down('vzshutdown', 101)))
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('.corp-tree-child', has_text='ct01').first.click()
    page.locator('.corp-toolbar button', has_text='Actions').first.click()
    stop = page.locator('.corp-dropdown button', has_text='Force Stop')
    stop.wait_for(timeout=5000)
    assert stop.inner_text().strip() == 'Force Stop'
    assert page.locator('[data-cr-vm-stop]').count() == 0
    _no_errors(app)


def test_runtime_the_search_help_lists_lock_and_ha(open_app):
    app = open_app()
    page = app.page
    page.locator('header [data-search-syntax]').first.dispatch_event('click')
    help_ = page.locator('[data-search-syntax-help]')
    help_.wait_for(timeout=3000)
    examples = help_.locator('[data-search-syntax-example]')
    assert examples.count() == 9
    text = help_.inner_text()
    assert 'A config lock such as backup or snapshot, any for every lock' in text
    assert 'The HA state such as started or error, managed for every HA guest' in text
    assert 'pool: lock: ha:' in text
    for ex in ('lock:any', 'ha:error'):
        assert help_.locator(f'[data-search-syntax-example="{ex}"]').count() == 1
    box = help_.bounding_box()
    assert box['y'] + box['height'] <= 1000, box
    _no_errors(app)
