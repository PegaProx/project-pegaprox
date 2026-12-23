"""cetrafs in the Modern and the Cloud layout (web/src/datacenter.js, cloud.js).

Modern removes a cetrafs datastore the way Corporate Redesigned does: from the trash of its row
in Datacenter > Storage once the status named it, and from the CetraFS block, which also removes
the confs a node kept of one. The same permissions (admin.settings and storage.delete, nothing on
a read-only standby), the same dialog state with the id typed to arm it (useCetraRemove), the same
DELETE and the same words for every answer (cetraOutcome): the refusals, a datastore still in use,
a mount that stays busy with what holds it, a step that failed with what could not be taken back,
a write Proxmox VE never confirmed, nodes that were not read, and no answer at all.

Cloud (a preview) adds no storage of any type, so it installs, adds and removes nothing. Its
Storage page gets a read-only CetraFS panel while the cluster has a datastore row of PegaProx or a
storage of the plugin type (GET .../storage/cetrafs/datastores): the Experimental chip and the
warning, the status read with the button only, the items in words, the nodes, and one line on
where the rest is.

The status answers are built by the backend's own functions (node_facts, evaluate, public_view).
The runtime tests drive the built bundle in headless Chromium and skip without Playwright.
LW Dec 2026
"""
import json
import os
import re

import pytest

from pegaprox.core import cetrafs
from test_cetrafs_add_storage_warns_installs_checks_and_shows_the_status_ui import (
    CX, DS, LIST, ORPHAN, PLUGIN, SID, SID2, _gets, _no_raw_keys, _status, _storage)
from test_corp_redesigned_datacenter_ui import C1, _DcServer
from test_corp_redesigned_guard_ui import DETERMINISTIC, _GuardApp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NEW_KEYS = ('dcCetraRmUnread', 'cloudCetraElsewhere')
BANNER = '- the banners of a group that fails over automatically, for every user'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    """{lang: {key: value}} of web/src/translations.js, the one-line entries in either quote."""
    lines = _read('web', 'src', 'translations.js').split('\n')
    starts = [(i, m.group(1)) for i, ln in enumerate(lines) if (m := re.match(r'^ {12}([a-z][a-z]): \{', ln))]
    out = {}
    for n, (at, lang) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        block = {}
        for ln in lines[at + 1:end]:
            m = re.match(r'''^ {16}(\w+): (['"])((?:(?!\2)[^\\]|\\.)*)\2,$''', ln)
            if m:
                block[m.group(1)] = re.sub(r'\\(.)', r'\1', m.group(3))
        out[lang] = block
    return out


BLOCKS = _blocks()
EN, DE = BLOCKS['en'], BLOCKS['de']
DC = _read('web', 'src', 'datacenter.js')
CLOUD = _read('web', 'src', 'cloud.js')
DIALOG = DC[DC.index('function CetraRemoveDialog('):DC.index('// the cetrafs part of Add Storage')]
_AT = CLOUD.index('// LW Dec 2026 - cetrafs (highly experimental) on the Storage page')
PANEL = CLOUD[_AT:CLOUD.index('// NS 2026-06-11', _AT)]


def _fill(key, **v):
    out = EN[key]
    for k, x in v.items():
        out = out.replace('{%s}' % k, str(x))
    return out


# --- the source ------------------------------------------------------------------------------

def test_the_new_keys_are_said_in_english_and_german_before_the_banner_block():
    text = _read('web', 'src', 'translations.js')
    for k in NEW_KEYS:
        for lang in ('en', 'de'):
            assert k in BLOCKS[lang], (lang, k)
            v = BLOCKS[lang][k]
            assert sorted(re.findall(r'\{\w+\}', v)) == sorted(re.findall(r'\{\w+\}', EN[k])), (lang, k)
            assert '\u2014' not in v and '\u2013' not in v, (lang, k)
        assert f"'{k}'" in DC + CLOUD, k
    for lang in ('en', 'de'):
        start = text.index(f'\n            {lang}: {{\n')
        block = text[start:text.index('\n            },', start)]
        for k in NEW_KEYS:
            assert block.count(f'\n                {k}: ') == 1, (lang, k)
            assert block.index(f'\n                {k}: ') < block.index(BANNER), (lang, k)
    # Modern no longer sends anyone to the other layout to remove a datastore
    assert 'cetraRemoveInCr' not in text and 'cetraRemoveInCr' not in DC


def test_modern_draws_the_redesigns_remove_and_cloud_changes_nothing():
    # one DELETE of a datastore in the whole file: the hook both layouts open
    assert DC.count('/storage/cetrafs/datastores/${encodeURIComponent(sid)}') == 1
    assert 'fetch' not in DIALOG and 'rm.go' in DIALOG and 'rm.typed !== id' in DIALOG and '<CetraOutcomeBox out={rm.fail} />' in DIALOG
    assert '<CetrafsStatusPanel st={cetra} gate={cetraMay} rm={cetraRm} />' in DC and '<CetraRemoveDialog rm={cetraRm} />' in DC
    guard = DC[DC.index('cetraDeleteGuard.current = (sid) => {'):]
    guard = guard[:guard.index('};')]
    assert 'cetraMay.remove' in guard and 'isCorpRedesigned' not in guard
    # the panel of Cloud reads through the hooks of the other layouts and writes nothing
    for name in ('useCrCetraMenu(', 'useCetrafsStatus(', 'cetraItemText(', 'cetraCells(', 'cetraGate(', 'CETRA_GUIDE'):
        assert name in PANEL, name
    code = '\n'.join(ln for ln in CLOUD.split('\n') if not ln.strip().startswith('//'))
    assert 'storage/cetrafs' not in code and 'method:' not in PANEL and 'cetraRm' not in PANEL
    assert "'cetraBadge'" in PANEL and "'cetraBannerTitle'" in PANEL
    assert '<CloudCetrafs clusterId={cid} t={t} authFetch={authFetch} /><DatastoreTab' in CLOUD
    assert '\u2014' not in DIALOG + PANEL and 'LW Dec 2026' in PANEL


def test_every_icon_they_draw_exists():
    have = set(re.findall(r'^ {12}([A-Z]\w*): ', _read('web', 'src', 'icons.js'), re.M))
    used = set(re.findall(r'Icons\.(\w+)', DIALOG + PANEL))
    assert {'Trash', 'RotateCw', 'Disc', 'AlertTriangle', 'RefreshCw'} <= used
    assert used <= have, sorted(used - have)


def test_the_bundle_carries_it():
    bundle = _read('web', 'index.html')
    for needle in ('function CetraRemoveDialog', 'function CloudCetrafs', 'data-cetra-rm-typed', 'data-cetra-ds-remove',
                   'data-cloud-cetrafs', 'data-cloud-cetra-read', 'dcCetraRmUnread', 'cloudCetraElsewhere'):
        assert needle in bundle, needle
    assert 'cetraRemoveInCr' not in bundle


# --- runtime -----------------------------------------------------------------------------------

SHOTS = os.environ.get('PEGAPROX_CETRA_SHOTS')
MENU = {'datastores': [{'storage': SID, 'listed': True, 'disabled': False}, {'storage': SID2, 'listed': True, 'disabled': False}],
        'plugin_storages': [PLUGIN], 'experimental': True}
NONE = {'datastores': [], 'plugin_storages': [], 'experimental': True}
# what an account needs to remove: admin.settings and storage.delete, storage.view for the status
REMOVER = ['storage.view', 'storage.delete', 'admin.settings', 'cluster.view', 'node.view', 'vm.view']
VIEWER = ['storage.view', 'cluster.view', 'node.view', 'vm.view']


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
def open_app(browser):
    apps = []

    def _open(layout='modern', extra=None, public=False, storage=None, **kw):
        reads = {('GET', f'{C1}/datacenter/storage'): (200, LIST),
                 ('GET', f'{C1}/ocfs2/status'): (200, {'domains': []}),
                 ('GET', DS): (200, MENU),
                 ('GET', f'{CX}/status'): (200, _status(public=public))}
        reads.update(extra or {})
        app = _GuardApp(browser, _DcServer(layout=layout, extra=reads, **kw), storage=storage)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _shot(app, name, show=None):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        if show is not None:
            show.scroll_into_view_if_needed()
        app.page.wait_for_timeout(300)
        app.page.screenshot(path=os.path.join(SHOTS, f'{name}.png'))


def _deletes(app):
    return [p for m, p in app.server.calls if m == 'DELETE']


def _modern(app):
    """Datacenter > Storage of Modern with the status read: the list knows the datastores then."""
    page = _storage(app)
    panel = page.locator('[data-cetra-status]')
    panel.locator('[data-cetra-read]').click()
    panel.locator('[data-cetra-items]').wait_for(timeout=8000)
    return page, panel


def _row(page, sid):
    return page.locator('tr').filter(has=page.locator(f'span.font-medium.text-white:text-is("{sid}")')).first


def _remove_from_row(page, sid=SID):
    _row(page, sid).locator(f'[data-cetra-ds-remove="{sid}"]').click()
    dlg = page.locator(f'[data-cetra-rm="{sid}"]')
    dlg.wait_for(timeout=5000)
    return dlg


def _answer(app, dlg, status, body, code, step=None):
    """The dialog's outcome for one answer of the DELETE. The outcome of the answer before is
    marked first, so two answers of the same code in a row never read the old one."""
    app.server.extra[('DELETE', f'{DS}/{SID}')] = (status, body)
    dlg.evaluate("d => d.querySelectorAll('[data-cetra-outcome]').forEach(e => e.setAttribute('data-test-old', '1'))")
    sent = len(_deletes(app))
    dlg.locator('[data-cetra-rm-go]').click()
    sel = f'[data-cetra-outcome="{code}"]' + (f'[data-cetra-step="{step}"]' if step else '') + ':not([data-test-old])'
    out = dlg.locator(sel)
    out.wait_for(timeout=5000)
    assert len(_deletes(app)) == sent + 1
    return out


def _lines(out, attr='data-cetra-outcome-line'):
    return {li.get_attribute(attr): li.inner_text() for li in out.locator(f'[{attr}]').all()}


def _fail(code, step=None, **extra):
    return dict({'success': False, 'storage': SID, 'experimental': True, 'error_code': code, 'error': 'x'},
                **({'step': step} if step else {}), **extra)


def test_runtime_modern_removes_a_datastore_with_its_id_typed_and_says_every_answer(open_app):
    in_use = _fail('cetrafs_in_use', error=f'{SID} is still in use: Guest 101 uses it',
                   refusals=[{'code': 'guest_uses_storage', 'text': 'Guest 101 uses it (config, scsi0).'},
                             {'code': 'guest_uses_storage', 'text': 'Guest 102 uses it (snapshot pre, scsi1).'},
                             {'code': 'backup_job_uses_storage', 'text': 'The backup job backup-1 writes to it.'},
                             {'code': 'refs_unreadable', 'text': 'The HA resources could not be read.'}],
                   found={'volumes': [], 'guests': [101, 102], 'backups': ['backup-1'], 'ha': []})
    app = open_app(extra={('DELETE', f'{DS}/{SID}'): (409, in_use)})
    page, panel = _modern(app)
    row = _row(page, SID)
    assert row.locator('[data-cetra-badge="ds"]').inner_text() == EN['cetraDsBadge']
    assert row.locator(f'[data-cetra-ds-remove="{SID}"]').get_attribute('title') == EN['cetraRemove']
    # a storage PegaProx does not mount keeps the generic delete
    assert _row(page, 'local').locator('[data-cetra-ds-remove]').count() == 0
    dlg = _remove_from_row(page)
    text = dlg.inner_text()
    assert _fill('cetraRmTitle', id=SID) in text and EN['cetraBadge'] in text
    assert _fill('cetraRmText', id=SID) in text and EN['cetraRmKeeps'] in text and _fill('cetraRmType', id=SID) in text
    go, typed = dlg.locator('[data-cetra-rm-go]'), dlg.locator('[data-cetra-rm-typed]')
    for wrong in ('', SID.upper(), SID + ' ', SID[:-1]):
        typed.fill(wrong)
        assert go.is_disabled(), wrong
    go.click(force=True)
    page.wait_for_timeout(300)
    assert _deletes(app) == []
    typed.fill(SID)
    assert not go.is_disabled()
    _no_raw_keys(dlg)
    _shot(app, 'cetrafs_remove_modern', dlg)

    # still in use: one line per kind, a check that could not run with its own words
    out = _answer(app, dlg, 409, in_use, 'cetrafs_in_use')
    assert out.locator('[data-cetra-outcome-head]').inner_text() == _fill('cetraRmInUse', id=SID)
    lines = _lines(out)
    assert lines['guest_uses_storage'] == _fill('cetraRmGuests', vmids='101, 102')
    assert lines['backup_job_uses_storage'] == _fill('cetraRmBackups', ids='backup-1')
    assert EN['cetraRmUnread'] in lines['refs_unreadable'] and 'The HA resources could not be read.' in lines['refs_unreadable']
    assert out.locator('[data-cetra-outcome-line="guest_uses_storage"]').count() == 1
    assert typed.input_value() == SID
    _shot(app, 'cetrafs_remove_modern_in_use', dlg)

    # a mount that stays busy names the node and what holds it
    busy = _fail('cetrafs_busy', 'stop', rollback=[],
                 results=[{'node': 'pve1', 'ok': True, 'error_code': None, 'error': None, 'log': [], 'holders': []},
                          {'node': 'pve4', 'ok': False, 'error_code': 'still-mounted', 'error': 'x', 'log': [],
                           'holders': ['qemu-kvm 4242 (VM 101)', 'rsync 777']}])
    out = _answer(app, dlg, 409, busy, 'cetrafs_busy')
    assert out.locator('[data-cetra-outcome-head]').inner_text() == _fill('cetraRmBusy', id=SID)
    held = out.locator('[data-cetra-outcome-line="still-mounted"]')
    assert held.get_attribute('data-cetra-outcome-node') == 'pve4'
    assert held.locator('[data-cetra-outcome-holders]').inner_text() == 'qemu-kvm 4242 (VM 101)\nrsync 777'
    assert EN['cetraHolders'] in held.inner_text()

    # every step of the remove has its words, the server's reason under them
    for step, key in (('disable', 'cetraRmFailDisable'), ('stop', 'cetraRmFailStop'), ('storage', 'cetraRmFailStorage'),
                      ('drop', 'cetraRmFailDrop')):
        out = _answer(app, dlg, 502, _fail('cetrafs_remove_failed', step, error=f'reason of {step}', results=[], rollback=[]),
                      'cetrafs_remove_failed', step)
        assert out.locator('[data-cetra-outcome-head]').inner_text() == _fill(key, id=SID)
        assert _lines(out)['reason'] == f'reason of {step}'

    # what the rollback could not take back, on a node and in Proxmox VE
    left = _fail('cetrafs_remove_failed', 'stop', error='pve4 did not unmount', results=[
        {'node': 'pve4', 'ok': False, 'error_code': 'start-failed', 'error': 'x',
         'log': ['cetrafs-mount: no device'], 'holders': []}],
        rollback=[{'node': 'pve4', 'ok': False, 'error_code': 'start-failed', 'error': 'x', 'holders': []},
                  {'node': None, 'ok': False, 'error_code': 'storage', 'holders': [],
                   'error': f'the storage {SID} could not be enabled again: HTTP 500'}])
    out = _answer(app, dlg, 502, left, 'cetrafs_remove_failed', 'stop')
    assert out.locator('[data-cetra-outcome-head]').inner_text() == _fill('cetraFailLeft', id=SID)
    assert 'cetrafs-mount: no device' in out.locator('[data-cetra-outcome-log]').inner_text()
    back = out.locator('[data-cetra-outcome-left]')
    assert EN['cetraNotTakenBack'] in back.inner_text()
    rows = _lines(back, 'data-cetra-outcome-left-line')
    assert EN['cetraNodeErrStart'] in rows['start-failed'] and 'pve4' in rows['start-failed']
    assert EN['cetraPveStorage'] in rows['storage'] and f'the storage {SID} could not be enabled again' in rows['storage']
    _shot(app, 'cetrafs_remove_modern_left', dlg)

    # a disable whose answer got lost: never said as taken back
    out = _answer(app, dlg, 502, _fail('cetrafs_remove_failed', 'disable', unconfirmed=True, rollback=[]),
                  'cetrafs_remove_failed', 'disable')
    assert out.locator('[data-cetra-outcome-head]').inner_text() == _fill('cetraFailUnconfirmed', id=SID)

    # the refusals that changed nothing, as a warning
    for status, body, head in (
            (409, _fail('cetrafs_node_unreachable', nodes=['pve3']), _fill('cetraRmUnreachable', nodes='pve3')),
            (409, _fail('cetrafs_datastore_busy'), EN['cetraChangeBusy']),
            (409, _fail('cetrafs_plugin_storage'), _fill('cetraRmPlugin', id=SID)),
            (400, _fail('cetrafs_bad_request', error='the id is not one PegaProx takes'), EN['cetraBadRequest'])):
        out = _answer(app, dlg, status, body, body['error_code'])
        assert out.locator('[data-cetra-outcome-head]').inner_text() == head, body['error_code']
        assert 'yellow' in out.get_attribute('class'), body['error_code']
    assert _lines(out)['cetrafs_bad_request'] == 'the id is not one PegaProx takes'

    # no conf named it, a node that was not read may hold one: the nodes are named
    out = _answer(app, dlg, 404, _fail('cetrafs_not_a_datastore', unread=['pve3', 'pve5']), 'cetrafs_not_a_datastore')
    assert out.locator('[data-cetra-outcome-head]').inner_text() == _fill('cetraRmNotOurs', id=SID)
    assert _lines(out)['unread'] == _fill('dcCetraRmUnread', nodes='pve3, pve5')
    out = _answer(app, dlg, 404, _fail('cetrafs_not_a_datastore', unread=[]), 'cetrafs_not_a_datastore')
    assert out.locator('[data-cetra-outcome-line="unread"]').count() == 0

    # no answer at all (a proxy's 5xx): it may still be running, never said as refused
    out = _answer(app, dlg, 502, {'error': 'Bad gateway'}, 'none')
    assert out.locator('[data-cetra-outcome-head]').inner_text() == EN['cetraNoAnswer']
    _no_raw_keys(dlg)

    # it went: the dialog closes, says it, and the list and the status are read again
    listed, reads = len(_gets(app, f'{C1}/datacenter/storage')), len(_gets(app, f'{CX}/status'))
    app.server.extra[('DELETE', f'{DS}/{SID}')] = (200, {'success': True, 'storage': SID, 'nodes': ['pve1', 'pve2', 'pve4'],
                                                         'unchecked': ['pve3'], 'content_checked': False, 'results': [],
                                                         'experimental': True})
    dlg.locator('[data-cetra-rm-go]').click()
    page.get_by_text(_fill('cetraRemoved', id=SID)).first.wait_for(timeout=5000)
    page.get_by_text(EN['cetraRemovedUnlisted']).first.wait_for(timeout=5000)
    page.get_by_text(_fill('cetraRemovedUnchecked', nodes='pve3')).first.wait_for(timeout=5000)
    dlg.wait_for(state='detached', timeout=5000)
    page.wait_for_timeout(500)
    assert len(_gets(app, f'{C1}/datacenter/storage')) > listed and len(_gets(app, f'{CX}/status')) > reads
    # every one went to the datastore route, none to the generic delete; the one typed wrong went nowhere
    assert _deletes(app) == [f'{DS}/{SID}'] * 16, _deletes(app)
    assert not app.errors, app.errors


def test_runtime_modern_holds_the_dialog_while_the_remove_runs_and_cancel_closes_it(open_app):
    key = ('DELETE', f'{DS}/{SID}')
    app = open_app(hold=[key], extra={key: (409, _fail('cetrafs_datastore_busy'))})
    page, panel = _modern(app)
    dlg = _remove_from_row(page)
    dlg.locator('[data-cetra-rm-cancel]').click()
    dlg.wait_for(state='detached', timeout=5000)
    dlg = _remove_from_row(page)
    # the dialog opens again with nothing typed
    assert dlg.locator('[data-cetra-rm-typed]').input_value() == ''
    dlg.locator('[data-cetra-rm-typed]').fill(SID)
    dlg.locator('[data-cetra-rm-go]').click()
    dlg.locator('[data-cetra-rm-busy]').wait_for(timeout=5000)
    assert EN['cetraRemovingLong'] in dlg.inner_text() and EN['cetraRemoving'] in dlg.locator('[data-cetra-rm-go]').inner_text()
    assert dlg.locator('[data-cetra-rm-cancel]').is_disabled() and dlg.locator('[data-cetra-rm-go]').is_disabled()
    assert dlg.locator('[data-cetra-rm-typed]').is_disabled()
    app.server.release()
    dlg.locator('[data-cetra-outcome="cetrafs_datastore_busy"]').wait_for(timeout=5000)
    assert dlg.locator('[data-cetra-rm-busy]').count() == 0 and not dlg.locator('[data-cetra-rm-cancel]').is_disabled()
    assert _deletes(app) == [f'{DS}/{SID}']
    assert not app.errors, app.errors


def test_runtime_modern_removes_the_confs_a_node_kept_from_the_block(open_app):
    app = open_app(extra={('DELETE', f'{DS}/{ORPHAN}'): (200, {'success': True, 'storage': ORPHAN, 'nodes': ['pve1'],
                                                               'unchecked': [], 'results': [], 'experimental': True})})
    page, panel = _modern(app)
    buttons = panel.locator('[data-cetra-removable] [data-cetra-remove]')
    # the datastores and the confs left over, never a storage of the plugin type
    assert sorted(b.get_attribute('data-cetra-remove') for b in buttons.all()) == sorted([SID, SID2, ORPHAN])
    assert EN['cetraOrphanBadge'] in panel.locator(f'[data-cetra-remove="{ORPHAN}"]').inner_text()
    _shot(app, 'cetrafs_block_modern_remove', panel)
    panel.locator(f'[data-cetra-remove="{ORPHAN}"]').click()
    dlg = page.locator(f'[data-cetra-rm="{ORPHAN}"]')
    dlg.wait_for(timeout=5000)
    assert _fill('cetraRmOrphanText', id=ORPHAN, nodes='pve1') in dlg.inner_text()
    assert _fill('cetraRmText', id=ORPHAN) not in dlg.inner_text()
    dlg.locator('[data-cetra-rm-typed]').fill(ORPHAN)
    dlg.locator('[data-cetra-rm-go]').click()
    page.get_by_text(_fill('cetraRemoved', id=ORPHAN)).first.wait_for(timeout=5000)
    dlg.wait_for(state='detached', timeout=5000)
    # a datastore from the block opens the datastore text
    panel.locator(f'[data-cetra-remove="{SID2}"]').click()
    dlg = page.locator(f'[data-cetra-rm="{SID2}"]')
    dlg.wait_for(timeout=5000)
    assert _fill('cetraRmText', id=SID2) in dlg.inner_text()
    assert _deletes(app) == [f'{DS}/{ORPHAN}']
    assert not app.errors, app.errors


@pytest.mark.parametrize('perms', [
    [p for p in REMOVER if p != 'storage.delete'],
    [p for p in REMOVER if p != 'admin.settings'],
], ids=['without-storage.delete', 'without-admin.settings'])
def test_runtime_modern_remove_waits_for_its_permissions(open_app, perms):
    app = open_app(admin=False, permissions=perms)
    page, panel = _modern(app)
    assert panel.locator('[data-cetra-remove]').count() == 0 and panel.locator('[data-cetra-removable]').count() == 0
    trash = _row(page, SID).locator(f'[data-cetra-ds-remove="{SID}"]')
    assert trash.get_attribute('title') == EN['cetraNeedsRemove']
    # the trash says which permissions are missing, and neither remove goes out
    trash.click()
    page.get_by_text(EN['cetraNeedsRemove']).first.wait_for(timeout=5000)
    page.wait_for_timeout(300)
    assert page.locator('[data-cetra-rm]').count() == 0
    assert _deletes(app) == []
    assert not app.errors, app.errors


def test_runtime_modern_remove_with_its_permissions_and_no_more(open_app):
    app = open_app(admin=False, permissions=REMOVER)
    page, panel = _modern(app)
    assert panel.locator('[data-cetra-remove]').count() == 3
    dlg = _remove_from_row(page)
    assert _fill('cetraRmTitle', id=SID) in dlg.inner_text()
    assert not app.errors, app.errors


# --- Cloud -------------------------------------------------------------------------------------

def _cloud_storage(app, words=EN):
    """The Storage page of Cloud for the cluster it picked, Testi."""
    page = app.page
    page.locator('.cloud-nav-item', has_text=re.compile(r'^\s*%s\s*$' % re.escape(words['cloudNavStorageConfig']))).first.click()
    return page


def _cloud_panel(app, words=EN):
    page = _cloud_storage(app, words)
    panel = page.locator('[data-cloud-cetrafs]')
    panel.wait_for(timeout=8000)
    return page, panel


def test_runtime_cloud_reads_the_status_only_when_asked_and_says_where_the_rest_is(open_app):
    app = open_app(layout='cloud')
    page, panel = _cloud_panel(app)
    assert panel.locator('[data-cloud-cetra-badge]').inner_text() == EN['cetraBadge']
    warn = panel.locator('[data-cloud-cetra-warn]')
    assert EN['cetraBannerTitle'] in warn.inner_text() and EN['cetraBannerText'] in warn.inner_text()
    assert warn.locator('[data-cloud-cetra-guide]').get_attribute('href').endswith('/docs/cetrafs.md')
    assert EN['cetraNotRead'] in panel.locator('[data-cloud-cetra-not-read]').inner_text()
    assert panel.locator('[data-cloud-cetra-where]').inner_text() == EN['cloudCetraElsewhere']
    # the cheap list names the rows before any node is read
    assert f'{SID}, {SID2}' in panel.locator('[data-cloud-cetra-rows=""]').inner_text()
    assert PLUGIN in panel.locator('[data-cloud-cetra-rows="plugin"]').inner_text()
    page.wait_for_timeout(800)
    assert _gets(app, f'{CX}/status') == [] and len(_gets(app, DS)) == 1
    _shot(app, 'cetrafs_cloud_not_read', panel)
    panel.locator('[data-cloud-cetra-read]').click()
    panel.locator('[data-cloud-cetra-items]').wait_for(timeout=8000)
    full = _status()
    assert {li.get_attribute('data-cloud-cetra-item') for li in panel.locator('[data-cloud-cetra-item]').all()} == set(cetrafs.ITEMS)
    assert panel.locator('[data-cloud-cetra-item]').count() == len(full['items'])
    text = panel.inner_text()
    assert 'A cetrafs mount on pve4 has stopped (lease ran out)' in text
    assert _fill('cetraItemMountFailed', storage=SID, node='pve2') in text
    assert panel.locator('[data-cloud-cetra-state]').get_attribute('data-cloud-cetra-state') == full['state']
    assert EN['cetraUnknownTitle'] in panel.locator('[data-cloud-cetra-unknown]').inner_text()
    # the nodes with the cells of the other layouts
    nodes = panel.locator('[data-cloud-cetra-nodes]')
    assert [r.get_attribute('data-cloud-cetra-node') for r in nodes.locator('tbody tr').all()] == ['pve1', 'pve2', 'pve3', 'pve4']
    pve2 = nodes.locator('[data-cloud-cetra-node="pve2"]')
    assert '6.8.12-4-pve' in pve2.locator('[data-cloud-cetra-cell="kernel"]').inner_text()
    assert EN['cetraNotReadable'] in nodes.locator('[data-cloud-cetra-node="pve3"]').inner_text()
    assert 'loaded 0.11.1' in nodes.locator('[data-cloud-cetra-node="pve1"] [data-cloud-cetra-cell="module"]').inner_text()
    stores = {p.get_attribute('data-cloud-cetra-stores'): p.inner_text() for p in panel.locator('[data-cloud-cetra-stores]').all()}
    assert SID in stores['datastores'] and SID2 in stores['datastores'] and PLUGIN in stores['plugin']
    assert f'{ORPHAN} (pve1)' in stores['orphans']
    # the rows of the cheap list give way to the status
    assert panel.locator('[data-cloud-cetra-rows]').count() == 0
    assert panel.locator('[data-cloud-cetra-public]').count() == 0
    # read only: nothing to install, add or remove here, no write went out
    assert panel.locator('button').count() == 1
    for word in ('Install', 'Remove', 'Add'):
        assert panel.locator('button', has_text=word).count() == 0, word
    assert not [c for c in app.server.calls if c[0] in ('POST', 'PUT', 'DELETE') and '/cetrafs' in c[1]]
    assert len(_gets(app, f'{CX}/status')) == 1
    _no_raw_keys(panel)
    _shot(app, 'cetrafs_cloud_full', panel)
    assert not app.errors, app.errors


def test_runtime_cloud_shows_the_answer_without_cluster_admin(open_app):
    app = open_app(layout='cloud', public=True)
    page, panel = _cloud_panel(app)
    panel.locator('[data-cloud-cetra-read]').click()
    panel.locator('[data-cloud-cetra-public]').wait_for(timeout=8000)
    assert panel.locator('[data-cloud-cetra-public]').inner_text() == EN['cetraPublicNote']
    text = panel.inner_text()
    assert '6.8.12' not in text and '/dev/' not in text and 'dm-7' not in text
    pve2 = panel.locator('[data-cloud-cetra-node="pve2"]')
    assert pve2.locator('[data-cloud-cetra-cell="kernel"]').inner_text() == EN['cetraKernelOff']
    assert pve2.locator('[data-cloud-cetra-cell="next"]').inner_text() == '-'
    assert {li.get_attribute('data-cloud-cetra-item') for li in panel.locator('[data-cloud-cetra-item]').all()} == \
        {i['code'] for i in _status(public=True)['items']}
    _no_raw_keys(panel)
    _shot(app, 'cetrafs_cloud_public', panel)
    assert not app.errors, app.errors


def test_runtime_cloud_gives_every_tone_a_colour_and_darker_ones_on_its_light_theme(open_app):
    # a neutral cell (a kernel cetrafs is built for) is muted instead of left without a style, and
    # on the white card of the light theme each tone takes its darker shade (BP_CLOUD_TONE's)
    looks = {'dark': {'neutral': 'rgb(138, 164, 184)', 'error': 'rgb(248, 113, 113)', 'warning': 'rgb(224, 168, 46)'},
             'light': {'neutral': 'rgb(71, 85, 105)', 'error': 'rgb(185, 28, 28)', 'warning': 'rgb(133, 77, 14)'}}
    for theme, want in looks.items():
        app = open_app(layout='cloud', storage={'pegaprox-cloud-theme': theme})
        page, panel = _cloud_panel(app)
        assert page.evaluate('document.body.dataset.cloudTheme') == theme
        panel.locator('[data-cloud-cetra-read]').click()
        nodes = panel.locator('[data-cloud-cetra-nodes]')
        nodes.wait_for(timeout=8000)
        color = lambda loc: loc.evaluate('e => getComputedStyle(e).color')
        cell = lambda node, k: nodes.locator(f'[data-cloud-cetra-node="{node}"] [data-cloud-cetra-cell="{k}"]')
        got = {'neutral': color(cell('pve1', 'kernel')), 'error': color(cell('pve2', 'kernel')), 'warning': color(cell('pve4', 'next'))}
        assert got == want, (theme, got)
        # the warning on top and the edge of the card are the error tone
        assert color(panel.locator('[data-cloud-cetra-warn]')) == want['error'], theme
        assert panel.evaluate('e => getComputedStyle(e).borderLeftColor') == want['error'], theme
        _shot(app, f'cetrafs_cloud_{theme}', panel)
        assert not app.errors, app.errors


def test_runtime_cloud_says_a_busy_or_failed_read(open_app):
    app = open_app(layout='cloud', extra={('GET', f'{CX}/status'): (409, {'error': 'x', 'error_code': 'cetrafs_read_busy'})})
    page, panel = _cloud_panel(app)
    panel.locator('[data-cloud-cetra-read]').click()
    err = panel.locator('[data-cloud-cetra-error="cetrafs_read_busy"]')
    err.wait_for(timeout=5000)
    assert err.inner_text() == EN['cetraReadBusy']
    # a read that fails after one that answered keeps that one on screen, with the error
    app.server.extra[('GET', f'{CX}/status')] = (200, _status())
    panel.locator('[data-cloud-cetra-read]').click()
    panel.locator('[data-cloud-cetra-items]').wait_for(timeout=8000)
    app.server.extra[('GET', f'{CX}/status')] = (502, {'error': 'Proxmox VE did not list the nodes of this cluster'})
    panel.locator('[data-cloud-cetra-read]').click()
    page.get_by_text('Proxmox VE did not list the nodes of this cluster').first.wait_for(timeout=5000)
    assert panel.locator('[data-cloud-cetra-items]').count() == 1
    assert not app.errors, app.errors


@pytest.mark.parametrize('menu', [
    {'datastores': [], 'plugin_storages': [PLUGIN], 'experimental': True},
    {'datastores': [{'storage': SID, 'listed': False, 'disabled': False}], 'plugin_storages': [], 'experimental': True},
], ids=['plugin-storage-alone', 'a-row-alone'])
def test_runtime_cloud_shows_the_panel_for_a_plugin_storage_or_a_row_alone(open_app, menu):
    app = open_app(layout='cloud', extra={('GET', DS): (200, menu)})
    page, panel = _cloud_panel(app)
    assert panel.locator('[data-cloud-cetra-badge]').inner_text() == EN['cetraBadge']
    assert not app.errors, app.errors


@pytest.mark.parametrize('case', ['none', 'list-fails', 'no-storage-view'])
def test_runtime_cloud_has_no_panel_without_cetrafs(open_app, case):
    kw = {}
    if case == 'none':
        kw['extra'] = {('GET', DS): (200, NONE)}
    elif case == 'list-fails':
        kw['extra'] = {('GET', DS): (503, {'error': 'x', 'error_code': 'cetrafs_rows_unreadable'})}
    else:
        kw.update(admin=False, permissions=['cluster.view', 'node.view', 'vm.view'])
    app = open_app(layout='cloud', **kw)
    page = _cloud_storage(app)
    # the page is there, and it asked (or not) for the list
    page.locator('.cloud-mounted').first.wait_for(timeout=8000)
    page.wait_for_timeout(1200)
    assert page.locator('[data-cloud-cetrafs]').count() == 0
    assert len(_gets(app, DS)) == (0 if case == 'no-storage-view' else 1)
    assert _gets(app, f'{CX}/status') == []
    assert not app.errors, app.errors


def test_runtime_cloud_reads_the_list_of_the_cluster_shown_again_after_a_switch(open_app):
    app = open_app(layout='cloud')
    page, panel = _cloud_panel(app)
    panel.locator('[data-cloud-cetra-read]').click()
    panel.locator('[data-cloud-cetra-items]').wait_for(timeout=8000)
    # back on the page: a new mount reads the cheap list again, the status only on the button
    page.locator('.cloud-nav-item', has_text=re.compile(r'^\s*%s\s*$' % re.escape(EN['overview']))).first.click()
    page.wait_for_timeout(300)
    page, panel = _cloud_panel(app)
    assert panel.locator('[data-cloud-cetra-not-read]').count() == 1
    assert len(_gets(app, DS)) == 2 and len(_gets(app, f'{CX}/status')) == 1
    assert not app.errors, app.errors


def test_runtime_modern_knows_a_datastore_by_its_row_before_any_status_read(open_app):
    # the rows of the cheap list (no node login) mark the datastores of the storage list: its trash
    # is the remove of cetrafs before anyone read the status, and Modern draws no Cloud panel
    app = open_app()
    page = _storage(app)
    page.locator('[data-cetra-status]').wait_for(timeout=8000)
    trash = _row(page, SID).locator(f'[data-cetra-ds-remove="{SID}"]')
    trash.wait_for(timeout=8000)
    assert _gets(app, DS) == [DS] and _gets(app, f'{CX}/status') == []
    assert trash.get_attribute('title') == EN['cetraRemove']
    trash.click()
    page.locator(f'[data-cetra-rm="{SID}"]').wait_for(timeout=5000)
    assert _gets(app, f'{CX}/status') == [] and page.locator('[data-cloud-cetrafs]').count() == 0
    assert not app.errors, app.errors
    # a row Proxmox VE does not list as that directory storage marks nothing
    app = open_app(extra={('GET', DS): (200, dict(MENU, datastores=[{'storage': SID, 'listed': False, 'disabled': False}]))})
    page = _storage(app)
    page.locator('[data-cetra-status]').wait_for(timeout=8000)
    page.wait_for_timeout(800)
    assert _gets(app, DS) and _row(page, SID).locator('[data-cetra-ds-remove]').count() == 0


def test_the_cheap_list_of_the_fixture_is_the_scene():
    # the datastores and the plugin storage of the status scene, as the list route names them
    full = _status()
    assert {d['storage'] for d in MENU['datastores']} == {d['storage'] for d in full['datastores']}
    assert MENU['plugin_storages'] == [s['storage'] for s in full['plugin_storages']]
    assert set(json.loads(json.dumps(MENU))) == {'datastores', 'plugin_storages', 'experimental'}


def test_runtime_both_speak_german(open_app):
    app = open_app(language='de')
    page, panel = _modern(app)
    assert DE['cetraRemove'] in panel.locator(f'[data-cetra-remove="{SID}"]').inner_text()
    dlg = _remove_from_row(page)
    assert DE['cetraRmKeeps'] in dlg.inner_text() and DE['cetraBadge'] in dlg.inner_text()
    dlg.locator('[data-cetra-rm-typed]').fill(SID)
    out = _answer(app, dlg, 404, _fail('cetrafs_not_a_datastore', unread=['pve3']), 'cetrafs_not_a_datastore')
    assert out.locator('[data-cetra-outcome-line="unread"]').inner_text() == DE['dcCetraRmUnread'].replace('{nodes}', 'pve3')
    _no_raw_keys(dlg)
    assert not re.findall(r'\bdcCetra\w+', dlg.inner_text())
    assert not app.errors, app.errors
    app = open_app(layout='cloud', language='de')
    page, panel = _cloud_panel(app, DE)
    panel.locator('[data-cloud-cetra-read]').click()
    panel.locator('[data-cloud-cetra-items]').wait_for(timeout=8000)
    assert panel.locator('[data-cloud-cetra-where]').inner_text() == DE['cloudCetraElsewhere']
    assert DE['cetraBannerTitle'] in panel.inner_text() and DE['cetraBadge'] in panel.inner_text()
    _no_raw_keys(panel)
    assert not re.findall(r'\bcloudCetra\w+', panel.inner_text())
    _shot(app, 'cetrafs_cloud_de', panel)
    assert not app.errors, app.errors


def test_runtime_a_remove_whose_note_stayed_says_the_generic_delete_stays_refused(open_app):
    # the datastore is gone, but PegaProx could not drop its row: said, not only in the answer
    app = open_app(extra={('DELETE', f'{DS}/{ORPHAN}'): (200, {
        'success': True, 'storage': ORPHAN, 'nodes': ['pve1'], 'unchecked': [], 'results': [], 'experimental': True,
        'warnings': ['PegaProx could not drop its note of gone1 as a datastore: ...']})})
    page, panel = _modern(app)
    panel.locator(f'[data-cetra-remove="{ORPHAN}"]').click()
    dlg = page.locator(f'[data-cetra-rm="{ORPHAN}"]')
    dlg.wait_for(timeout=5000)
    dlg.locator('[data-cetra-rm-typed]').fill(ORPHAN)
    dlg.locator('[data-cetra-rm-go]').click()
    page.get_by_text(_fill('cetraRemoved', id=ORPHAN)).first.wait_for(timeout=5000)
    page.get_by_text(_fill('cetraRowNotDropped', id=ORPHAN)).first.wait_for(timeout=5000)
    assert not app.errors, app.errors
