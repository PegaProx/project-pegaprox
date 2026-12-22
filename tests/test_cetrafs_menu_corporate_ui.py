"""Datacenter > CetraFS in Corporate Redesigned (web/src/cr_cetrafs.js, wired in datacenter.js).

cetrafs is highly experimental in PegaProx, and the view says so: the Experimental badge next to
its name in the section list and in its head, the red warning of the Add Storage dialog on top.
The entry is there in Corporate Redesigned only, for an account that may view storage, and only
while GET .../storage/cetrafs/datastores names a datastore row or a storage of the plugin type;
the section falls back to Storage otherwise. The view reads the status (it logs in to every
node) when it opens and on Read again, never on a timer, and the guests when their tab opens.

Tabs: the datastores with their mount on each node and the node lines of the cluster file as one
node read them, with Mount again for a mount cetrafs stopped (admin.settings, the experimental
acknowledgement, every answer in words); the nodes as the Storage block shows them; the kernels
with the DKMS builds, the default headers and the pin advice; the guests with a disk on a
datastore and the aio=threads warning. The answer without cluster.admin renders in every tab.

The status answers are built by the backend's own functions (node_facts, evaluate, public_view),
the guest list and the restart answers as the routes give them. The runtime tests drive the
built bundle in headless Chromium and skip without Playwright.
LW Dec 2026
"""
import json
import os
import re
import time

import pytest

from pegaprox.core import cetrafs
from _cetrafs_fakes import KERNEL, SHIP, UUID, answer, conf_line
from test_cetrafs_add_storage_warns_installs_checks_and_shows_the_status_ui import (
    ADDED, CAW_YES, NEW, _add_button, _boot, _dir, _fill_form, _no_raw_keys, _open_dialog, _storage, _unit)
from test_corp_redesigned_datacenter_ui import C1, LAYOUT, _DcServer, _open_dc
from test_corp_redesigned_guard_ui import DETERMINISTIC, FIXED, _GuardApp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _blocks():
    """{lang: {key: value}} of web/src/translations.js, the one-line entries in either quote."""
    lines = open(os.path.join(ROOT, 'web', 'src', 'translations.js'), encoding='utf-8').read().split('\n')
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
SRC = open(os.path.join(ROOT, 'web', 'src', 'cr_cetrafs.js'), encoding='utf-8').read()
DC = open(os.path.join(ROOT, 'web', 'src', 'datacenter.js'), encoding='utf-8').read()


def _fill(key, **v):
    out = EN[key]
    for k, x in v.items():
        out = out.replace('{%s}' % k, str(x))
    return out


# --- the source ------------------------------------------------------------------------------

def test_every_key_of_the_view_is_said_in_english_and_german():
    used = set(re.findall(r"""\bt\(\s*['"]([A-Za-z0-9_]+)['"]""", SRC))
    used |= set(re.findall(r"'(crCetra\w+|cetra[A-Z]\w+)'", SRC))
    assert len(used) > 80
    assert used <= set(EN), sorted(used - set(EN))
    mine = {k for k in EN if k.startswith('crCetra')}
    # nothing the view no longer says stays behind, and the view's keys are its own
    assert mine == {k for k in used if k.startswith('crCetra')} | {k for k in re.findall(r"'(crCetra\w+)'", DC)}
    for k in mine:
        assert k in DE, k
        assert sorted(re.findall(r'\{\w+\}', DE[k])) == sorted(re.findall(r'\{\w+\}', EN[k])), k
        for v in (EN[k], DE[k]):
            assert '\u2014' not in v and '\u2013' not in v, k
    # the warnings of the Add Storage dialog, reused
    for k in ('cetraBadge', 'cetraBannerTitle', 'cetraBannerText', 'cetraAck', 'cetraGuide'):
        assert f"'{k}'" in SRC, k


def test_the_new_keys_stand_before_the_banner_block_of_each_language():
    text = open(os.path.join(ROOT, 'web', 'src', 'translations.js'), encoding='utf-8').read()
    banner = '- the banners of a group that fails over automatically, for every user'
    for lang in ('en', 'de'):
        start = text.index(f'\n            {lang}: {{\n')
        block = text[start:text.index('\n            },', start)]
        assert block.index("crCetraRsGuestsUnread:") < block.index(banner), lang
        assert block.count('crCetraTabStores:') == 1


def test_the_file_is_built_and_shipped():
    build = open(os.path.join(ROOT, 'web', 'Dev', 'build.sh'), encoding='utf-8').read()
    assert '    cr_ocfs2_ops.js\n    cr_cetrafs.js\n' in build
    files = json.load(open(os.path.join(ROOT, 'version.json'), encoding='utf-8'))['update_files']
    assert 'web/src/cr_cetrafs.js' in files
    bundle = open(os.path.join(ROOT, 'web', 'index.html'), encoding='utf-8').read()
    for needle in ('function CrCetrafs', 'function useCrCetraMenu', 'data-cr-cetra-menu', 'data-cr-cetra-rs-go',
                   '/guests', '/restart', 'data-cr-dc-nav-badge'):
        assert needle in bundle, needle


def test_every_icon_the_view_draws_exists():
    icons = open(os.path.join(ROOT, 'web', 'src', 'icons.js'), encoding='utf-8').read()
    have = set(re.findall(r'^ {12}([A-Z]\w*): ', icons, re.M))
    used = set(re.findall(r'Icons\.(\w+)', SRC)) | {'Disc'}
    assert used <= have, sorted(used - have)


def test_the_restart_refusals_of_the_contract_have_words():
    body = SRC[SRC.index('const CR_CETRA_RS_ERR = {'):]
    codes = set(re.findall(r'(cetrafs_\w+):', body[:body.index('};')]))
    assert codes == {'cetrafs_experimental_needs_ack', 'cetrafs_bad_request', 'cetrafs_node_offline',
                     'cetrafs_not_a_datastore', 'cetrafs_not_stopped', 'cetrafs_in_use_on_node',
                     'cetrafs_guests_unread', 'cetrafs_datastore_busy', 'cetrafs_node_unreachable', 'cetrafs_rows_unreadable'}
    assert "stop: 'crCetraRsFailStop', start: 'crCetraRsFailStart'" in SRC
    assert '\u2014' not in SRC and 'LW Dec 2026' in SRC


# --- the answers ------------------------------------------------------------------------------

SID, SID2, PLUGIN = 'san-cetra', 'cetra-b', 'old1'
DEVICE = '/dev/disk/by-id/wwn-0x6001405c0ffee0001'
DEV2 = DEVICE.replace('0001', '0002')
CX = f'{C1}/storage/cetrafs'
LIST_PATH = f'{CX}/datastores'
NEXT1, NEXT4 = '7.2.5-1-pve', '7.4.1-1-pve'
STORAGES = [_dir(SID), _dir(SID2, 'pve1,pve4', chain=True),
            {'storage': PLUGIN, 'type': 'cetrafs', 'path': f'/mnt/pve/{PLUGIN}', 'content': 'images', 'shared': 1},
            {'storage': 'local', 'type': 'dir', 'path': '/var/lib/vz', 'content': 'iso,vztmpl,backup'}]
MENU = {'datastores': [{'storage': SID, 'listed': True, 'disabled': False}, {'storage': SID2, 'listed': True, 'disabled': False},
                       {'storage': 'gone2', 'listed': False, 'disabled': False}],
        'plugin_storages': [PLUGIN], 'experimental': True}
HEADERS = 'pkg__proxmox_dash_default_dash_headers'


def _crow(dev, slot, label, ago, stale='no', this=False, departure='none'):
    return (f'{dev} {slot} state=REGISTERED label={label} last_seen={FIXED - ago} departure={departure} stale={stale}'
            + (' this' if this else ''))


def _scene():
    """pve1 runs san-cetra and holds a mount of cetra-b that cetrafs stopped (lease), reads the
    cluster file of both, boots a kernel next that DKMS has not built; pve2 runs 6.8 without a
    module, the unit of san-cetra failed and the default headers are missing; pve3 is offline;
    pve4 boots 7.4 next, the info of its san-cetra mount hangs and cetra-b is still mounting."""
    c1, c2 = conf_line(SID, device=DEVICE), conf_line(SID2, device=DEV2, uuid=UUID.replace('42a', '43a'))
    return {
        'pve1': cetrafs.node_facts('pve1', answer(
            conf=[c1, c2], unit=[_unit(SID), _unit(SID2)], mount=[f'dm-3 /mnt/pve/{SID}', f'dm-4 /mnt/pve/{SID2}'],
            info_rc=['dm-3 0', 'dm-4 0'],
            info=['dm-3 fenced no', 'dm-3 stopped none', 'dm-3 corruptions 0',
                  'dm-4 fenced yes', 'dm-4 stopped lease', 'dm-4 corruptions 0'],
            cluster=[_crow('dm-3', 0, 'pve1', 3, this=True), _crow('dm-3', 1, 'pve4', 200, stale='yes'),
                     _crow('dm-3', 2, 'pve2', 7200, departure='clean'),
                     _crow('dm-4', 0, 'pve1', 150, this=True), _crow('dm-4', 1, 'pve4', 2)],
            cluster_rc=['dm-3 0', 'dm-4 0'], boot=_boot(KERNEL, NEXT1), now=str(FIXED), **{HEADERS: '9.1.2'})),
        'pve2': cetrafs.node_facts('pve2', answer(
            kernel='6.8.12-4-pve', module='no', module_version='-', module_file='-', dkms=[], conf=[c1],
            unit=[_unit(SID, 'failed')], mount=[], info_rc=[], info=[], cluster=[], cluster_rc=[],
            boot=_boot('6.8.12-4-pve'), now=str(FIXED), **{HEADERS: '-'})),
        'pve3': cetrafs.unreadable('pve3', 'pve3 is not online in Proxmox VE'),
        'pve4': cetrafs.node_facts('pve4', answer(
            watching='yes', conf=[c1, c2], unit=[_unit(SID), _unit(SID2, 'activating')],
            mount=[f'dm-7 /mnt/pve/{SID}'], info_rc=['dm-7 hung'], info=[], cluster=[], cluster_rc=[],
            boot=_boot(KERNEL, NEXT4), now=str(FIXED), **{HEADERS: '-'})),
    }


def _status(public=False):
    online = {'pve1': True, 'pve2': True, 'pve3': False, 'pve4': True}
    facts = _scene()
    res = cetrafs.evaluate(online, facts, STORAGES, SHIP)
    out = dict(res, nodes=dict(sorted(facts.items())), bundle=SHIP, experimental=True, details=True)
    return cetrafs.public_view(out) if public else out


def _guest(vmid, name, node, kind='qemu', status='running', disks=()):
    disks = [{'key': k, 'aio': a} for k, a in disks]
    return {'vmid': vmid, 'name': name, 'node': node, 'type': kind, 'status': status, 'disks': disks,
            'threads': any(d['aio'] == 'threads' for d in disks)}


GUESTS = {'datastores': [
    {'storage': SID2, 'read': True, 'guests': [
        _guest(101, 'web01', 'pve1', disks=[('scsi0', None), ('scsi1', 'threads')]),
        _guest(102, 'db01', 'pve4', status='stopped', disks=[('virtio0', 'native')]),
        _guest(201, 'ct01', 'pve1', kind='lxc')]},
    {'storage': SID, 'read': False, 'guests': []}],
    'truncated': True, 'experimental': True}


def test_the_scene_says_what_the_view_draws():
    full, pub = _status(), _status(public=True)
    assert [d['storage'] for d in full['datastores']] == [SID2, SID]
    pve1 = {m['target']: m for m in full['nodes']['pve1']['mounts']}
    assert pve1[f'/mnt/pve/{SID2}']['fenced'] is True and pve1[f'/mnt/pve/{SID2}']['stopped'] == 'lease'
    rows = pve1[f'/mnt/pve/{SID}']['cluster']
    assert [r['label'] for r in rows] == ['pve1', 'pve4', 'pve2'] and rows[0]['this'] is True and rows[1]['stale'] is True
    assert full['nodes']['pve4']['mounts'][0]['hung'] is True and full['nodes']['pve4']['mounts'][0]['cluster'] is None
    assert {n: full['nodes'][n].get('default_headers') for n in ('pve1', 'pve2', 'pve4')} == \
        {'pve1': 'present', 'pve2': 'missing', 'pve4': 'missing'}
    codes = {(i['code'], i['node'], i['storage']) for i in full['items']}
    assert ('cetrafs_mount_stopped', 'pve1', SID2) in codes and ('cetrafs_mount_missing', 'pve2', SID) in codes
    assert ('cetrafs_mount_hung', 'pve4', SID) in codes and ('cetrafs_mount_waiting', 'pve4', SID2) in codes
    # the answer without cluster.admin: a mount count, the rows by storage, no uuid anywhere
    assert pub['details'] is False and pub['nodes']['pve1']['mounts'] == 2
    assert [r['label'] for r in pub['nodes']['pve1']['cluster'][SID]] == ['pve1', 'pve4', 'pve2']
    assert pub['nodes']['pve2']['default_headers'] == 'missing'
    assert 'uuid' not in json.dumps(pub) and KERNEL not in json.dumps(pub) and 'dm-3' not in json.dumps(pub)


# --- runtime -----------------------------------------------------------------------------------

SHOTS = os.environ.get('PEGAPROX_CETRA_SHOTS')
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

    def _open(layout=LAYOUT, extra=None, public=False, **kw):
        reads = {('GET', f'{C1}/datacenter/storage'): (200, STORAGES),
                 ('GET', f'{C1}/ocfs2/status'): (200, {'domains': []}),
                 ('GET', LIST_PATH): (200, MENU),
                 ('GET', f'{CX}/status'): (200, _status(public=public)),
                 ('GET', f'{CX}/guests'): (200, GUESTS)}
        reads.update(extra or {})
        app = _GuardApp(browser, _DcServer(layout=layout, extra=reads, **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _shot(app, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        app.page.wait_for_timeout(300)
        app.page.screenshot(path=os.path.join(SHOTS, f'{name}.png'), full_page=True)


def _gets(app, path):
    return [p for m, p in app.server.calls if m == 'GET' and p == path]


def _entry(page):
    return page.locator('.corp-subnav-item', has=page.locator('[data-cr-dc-nav-badge="cetrafs"]'))


def _menu(app):
    """Datacenter > CetraFS, its status read."""
    page = _open_dc(app)
    _entry(page).first.click()
    view = page.locator('[data-cr-cetra-menu]')
    view.wait_for(timeout=8000)
    return page, view


def _tab(view, name):
    view.locator(f'[data-cr-tabs="cetra"] [data-cr-cetra-tab-btn="{name}"]').click()
    panel = view.locator(f'[data-cr-cetra-tab="{name}"]')
    panel.wait_for(timeout=5000)
    return panel


def _read(view):
    view.locator('[data-cr-tabs="cetra"]').wait_for(timeout=8000)


def test_runtime_the_entry_waits_for_a_datastore_and_says_experimental(open_app):
    # no row and no storage of the plugin type: no entry, and nothing logs in to the nodes
    app = open_app(extra={('GET', LIST_PATH): (200, {'datastores': [], 'plugin_storages': [], 'experimental': True})})
    page = _open_dc(app)
    page.locator('.corp-subnav-item').filter(has_text=re.compile(r'^\s*Storage\s*$')).first.wait_for(timeout=5000)
    page.wait_for_timeout(400)
    assert len(_gets(app, LIST_PATH)) >= 1
    assert _entry(page).count() == 0 and not _gets(app, f'{CX}/status')
    assert not app.errors, app.errors
    # a list the server could not give: no entry either
    app = open_app(extra={('GET', LIST_PATH): (502, {'error': 'x', 'error_code': 'cetrafs_pve_unreadable'})})
    page = _open_dc(app)
    page.wait_for_timeout(600)
    assert _entry(page).count() == 0
    # a storage of the plugin type alone is enough
    app = open_app(extra={('GET', LIST_PATH): (200, {'datastores': [], 'plugin_storages': [PLUGIN], 'experimental': True})})
    page = _open_dc(app)
    _entry(page).first.wait_for(timeout=8000)
    # with a datastore: the entry after OCFS2 or Storage, its badge next to its name
    app = open_app()
    page = _open_dc(app)
    entry = _entry(page).first
    entry.wait_for(timeout=8000)
    names = [b.inner_text().strip() for b in page.locator('.corp-subnav-item').all()]
    at = next(i for i, n in enumerate(names) if n.startswith(EN['cetraStatusTitle']))
    assert names[at - 2:at] == ['Storage', EN['ocfs2Nav']], names
    assert entry.locator('[data-cr-dc-nav-badge="cetrafs"]').inner_text() == EN['cetraBadge']
    assert EN['cetraStatusTitle'] in entry.inner_text()
    # nothing read the status before the view opened
    assert not _gets(app, f'{CX}/status')
    assert not app.errors, app.errors


def test_runtime_an_added_datastore_brings_the_entry(open_app):
    # the storage list read after an add reads the list of the entry again
    empty = {'datastores': [], 'plugin_storages': [], 'experimental': True}
    # the guided add checks the typed path first
    app = open_app(extra={('GET', LIST_PATH): (200, empty), ('POST', LIST_PATH): (200, ADDED), ('POST', f'{CX}/caw-probe'): (200, CAW_YES)})
    page = _storage(app)
    page.wait_for_timeout(400)
    assert _entry(page).count() == 0
    page, form = _open_dialog(page)
    _fill_form(page, form)
    app.server.extra[('GET', LIST_PATH)] = (200, dict(empty, datastores=[{'storage': NEW, 'listed': True, 'disabled': False}]))
    _add_button(page).click()
    _entry(page).first.wait_for(timeout=8000)
    assert app.server.bodies[LIST_PATH][0]['storage'] == NEW
    assert not app.errors, app.errors


def test_runtime_no_entry_in_another_layout_or_without_storage_view(open_app):
    app = open_app(layout='modern')
    page = _storage(app)
    page.wait_for_timeout(500)
    assert page.locator('nav button', has_text='CetraFS').count() == 0
    # the modern layout reads the list too, for the rows of its storage list, and shows no entry
    assert _gets(app, LIST_PATH) == [LIST_PATH]
    assert not app.errors, app.errors
    app = open_app(admin=False, permissions=['cluster.view', 'node.view', 'vm.view'])
    page = _open_dc(app)
    page.wait_for_timeout(600)
    assert _entry(page).count() == 0 and not _gets(app, LIST_PATH)


def test_runtime_no_headers_advice_for_a_node_without_cetrafs(open_app):
    # the advice is to install cetrafs again: a node that has none of it gets no such line
    online = {'pve1': True, 'pve2': True, 'pve3': False, 'pve4': True, 'pve5': True}
    bare = answer(module='no', module_version='-', module_file='-', dkms=[], conf=[], unit=[], mount=[], info_rc=[],
                  info=[], cluster=[], cluster_rc=[], boot=_boot(KERNEL), now=str(FIXED),
                  **{'pkg.cetrafs-dkms': '-', 'pkg.cetrafs-tools': '-', HEADERS: '-'})
    facts = dict(_scene(), pve5=cetrafs.node_facts('pve5', bare))
    status = dict(cetrafs.evaluate(online, facts, STORAGES, SHIP), nodes=dict(sorted(facts.items())), bundle=SHIP,
                  experimental=True, details=True)
    assert status['nodes']['pve5']['default_headers'] == 'missing'
    assert status['nodes']['pve5']['packages']['cetrafs-dkms']['installed'] is False
    app = open_app(extra={('GET', f'{CX}/status'): (200, status)})
    page, view = _menu(app)
    _read(view)
    panel = _tab(view, 'kernels')
    panel.locator('tr[data-cr-cetra-knode="pve5"]').wait_for(timeout=5000)
    assert panel.locator('tr[data-cr-cetra-knode="pve5"] [data-cr-cetra-headers="missing"]').count() == 1
    advice = {li.get_attribute('data-cr-cetra-advice') for li in panel.locator('[data-cr-cetra-advice]').all()}
    assert 'pve5' not in advice and {'pve2', 'pve4'} <= advice
    assert not app.errors, app.errors
    # the answer without cluster.admin says a package as true or false, not as {installed}: the same rule
    pub = cetrafs.public_view(status)
    assert pub['nodes']['pve5']['packages']['cetrafs-dkms'] is False and pub['nodes']['pve2']['packages']['cetrafs-dkms'] is True
    assert pub['nodes']['pve5']['default_headers'] == 'missing'
    app = open_app(admin=False, permissions=VIEWER, extra={('GET', f'{CX}/status'): (200, pub)})
    page, view = _menu(app)
    _read(view)
    panel = _tab(view, 'kernels')
    panel.locator('tr[data-cr-cetra-knode="pve5"] [data-cr-cetra-headers="missing"]').wait_for(timeout=5000)
    advice = {li.get_attribute('data-cr-cetra-advice') for li in panel.locator('[data-cr-cetra-advice]').all()}
    assert 'pve5' not in advice and {'pve2', 'pve4'} <= advice, advice
    assert _fill('crCetraHeadersAdvice', node='pve5') not in panel.inner_text()
    assert not app.errors, app.errors


def _stor_row(page, sid):
    return page.locator('[data-cr-table="dc-storage"] tbody tr').filter(has=page.locator(f'text="{sid}"')).first


def test_runtime_the_storage_list_knows_a_datastore_by_its_row_before_any_status_read(open_app):
    # the rows of the list (no node login) mark the datastores: never the generic edit and delete,
    # and the remove of cetrafs, before anyone read the status
    app = open_app()
    page = _storage(app)
    row = _stor_row(page, SID)
    row.locator(f'[data-cr-cetra-ds-remove="{SID}"]').wait_for(timeout=8000)
    assert row.locator('[data-cr-cetra-ds]').inner_text() == EN['cetraDsBadge']
    assert row.locator(f'[data-cr-cetra-ds-edit="{SID}"]').get_attribute('title') == EN['cetraEditNo']
    assert row.locator(f'[data-cr-dc-stor-edit="{SID}"]').count() == 0
    assert row.locator(f'[data-cr-dc-stor-delete="{SID}"]').count() == 0
    assert _gets(app, f'{CX}/status') == []
    row.locator(f'[data-cr-cetra-ds-remove="{SID}"]').click()
    page.locator('[data-cr-upd-dialog="cetra-remove"]').wait_for(timeout=5000)
    assert _gets(app, f'{CX}/status') == []
    assert not app.errors, app.errors
    # a row Proxmox VE does not list as that directory storage marks nothing
    app = open_app(extra={('GET', LIST_PATH): (200, dict(MENU, datastores=[{'storage': SID, 'listed': False, 'disabled': False}]))})
    page = _storage(app)
    _stor_row(page, SID).wait_for(timeout=8000)
    page.wait_for_timeout(800)
    assert _gets(app, LIST_PATH) and _stor_row(page, SID).locator('[data-cr-cetra-ds]').count() == 0
    assert _stor_row(page, SID).locator('[data-cr-cetra-ds-remove]').count() == 0


def test_runtime_the_view_reads_when_it_opens_and_again_on_request_never_by_itself(open_app):
    key = ('GET', f'{CX}/status')
    app = open_app(hold=[key])
    page = _open_dc(app)
    _entry(page).first.click()
    view = page.locator('[data-cr-cetra-menu]')
    view.wait_for(timeout=8000)
    # the warning stands on top before anything is read
    banner = view.locator('[data-cr-cetra-menu-banner]')
    assert EN['cetraBannerTitle'] in banner.inner_text() and EN['cetraBannerText'][:40] in banner.inner_text()
    assert banner.locator('a').get_attribute('href').endswith('/docs/cetrafs.md')
    assert 'cr-callout-error' in banner.get_attribute('class')
    assert view.locator('[data-cr-cetra-menu-badge]').inner_text() == EN['cetraBadge']
    assert view.locator('[data-cr-nc-for="cetra-status"][data-cr-nc-state="loading"]').inner_text().strip() == EN['cetraReading']
    assert view.locator('[data-cr-cetra-again]').is_disabled()
    app.server.release()
    _read(view)
    assert len(_gets(app, f'{CX}/status')) == 1
    assert view.locator('[data-cr-cetra-menu-state="critical"]').count() == 1
    # no read on a timer
    page.wait_for_timeout(2500)
    assert len(_gets(app, f'{CX}/status')) == 1 and not _gets(app, f'{CX}/guests')
    view.locator('[data-cr-cetra-again]').click()
    page.wait_for_function('() => !document.querySelector("[data-cr-cetra-again]").disabled', timeout=8000)
    assert len(_gets(app, f'{CX}/status')) == 2
    _no_raw_keys(view)
    assert not app.errors, app.errors


def test_runtime_a_busy_or_failed_read_is_said(open_app):
    app = open_app(extra={('GET', f'{CX}/status'): (409, {'error': 'x', 'error_code': 'cetrafs_read_busy'})})
    page, view = _menu(app)
    state = view.locator('[data-cr-nc-for="cetra-status"]')
    state.wait_for(timeout=8000)
    assert state.get_attribute('data-cr-nc-state') == 'warning' and EN['cetraReadBusy'] in state.inner_text()
    assert state.get_attribute('data-cr-cetra-status-error') == 'cetrafs_read_busy'
    assert view.locator('[data-cr-tabs="cetra"]').count() == 0
    # a read that fails says the server's words; one after an answer keeps the answer on screen
    app.server.extra[('GET', f'{CX}/status')] = (502, {'error': 'Proxmox VE did not answer', 'error_code': 'cetrafs_pve_unreadable'})
    state.locator('[data-cr-nc-retry]').click()
    page.wait_for_function('() => { const s = document.querySelector(\'[data-cr-nc-for="cetra-status"]\'); '
                           'return s && s.getAttribute("data-cr-nc-state") === "error"; }', timeout=8000)
    assert 'Proxmox VE did not answer' in state.inner_text()
    app.server.extra[('GET', f'{CX}/status')] = (200, _status())
    state.locator('[data-cr-nc-retry]').click()
    _read(view)
    app.server.extra[('GET', f'{CX}/status')] = (409, {'error': 'x', 'error_code': 'cetrafs_read_busy'})
    view.locator('[data-cr-cetra-again]').click()
    old = view.locator('[data-cr-cetra-status-error="cetrafs_read_busy"]')
    old.wait_for(timeout=8000)
    assert _fill('crCetraStatusOld', why=EN['cetraReadBusy']) in old.inner_text()
    assert view.locator('[data-cr-tabs="cetra"]').count() == 1
    assert not app.errors, app.errors


def _store_detail(view, sid):
    view.locator(f'[data-cr-cetra-ds-row="{sid}"]').click()
    detail = view.locator(f'[data-cr-cetra-ds-detail="{sid}"]')
    detail.wait_for(timeout=5000)
    return detail


def _mount_row(detail, node):
    return detail.locator(f'tr[data-cr-cetra-mount-node="{node}"]')


def test_runtime_the_datastores_with_their_mounts_and_the_cluster_file(open_app):
    app = open_app()
    page, view = _menu(app)
    _read(view)
    panel = view.locator('[data-cr-cetra-tab="datastores"]')
    assert view.locator('[data-cr-tabs="cetra"] [data-cr-cetra-tab-btn="datastores"]').inner_text().strip() == _fill('crCetraTabStores', n=2)
    rows = [e.get_attribute('data-cr-cetra-ds-row') for e in panel.locator('[data-cr-cetra-ds-row]').all()]
    assert rows == [SID2, SID]
    sums = {sid: panel.locator('tbody tr', has=page.locator(f'[data-cr-cetra-ds-row="{sid}"]')).first for sid in rows}
    assert _fill('crCetraRunningOf', n=0, total=2) in sums[SID2].inner_text()
    assert sums[SID2].locator('[data-cr-cetra-ds-sum]').get_attribute('data-cr-cetra-ds-sum') == 'error'
    assert _fill('crCetraRunningOf', n=1, total=4) in sums[SID].inner_text() and DEVICE in sums[SID].inner_text()
    assert EN['cetraSnapChain'] in sums[SID2].inner_text() and 'pve1, pve4' in sums[SID2].inner_text()
    # a row PegaProx keeps that Proxmox VE does not list, and the storage of the plugin type
    assert _fill('crCetraUnlisted', ids='gone2') in panel.locator('[data-cr-cetra-unlisted]').inner_text()
    assert PLUGIN in panel.locator('[data-cr-cetra-menu-stores="plugin"]').inner_text()
    # the first is picked: cetrafs stopped its mount on pve1, pve4 still mounts it
    detail = panel.locator(f'[data-cr-cetra-ds-detail="{SID2}"]')
    detail.wait_for(timeout=5000)
    assert 'stopped (lease ran out)' in _mount_row(detail, 'pve1').inner_text()
    assert _mount_row(detail, 'pve1').locator('[data-cr-cetra-mount-state]').get_attribute('data-cr-cetra-mount-state') == 'stopped'
    assert _mount_row(detail, 'pve1').locator('[data-cr-cetra-restart="pve1"]').count() == 1
    assert EN['crCetraWaiting'] in _mount_row(detail, 'pve4').inner_text()
    assert _mount_row(detail, 'pve4').locator('[data-cr-cetra-restart]').count() == 0
    assert 'activating, enabled' in _mount_row(detail, 'pve4').inner_text()
    # its items: the stopped mount, the one still mounting
    items = {li.get_attribute('data-cr-cetra-menu-item') for li in detail.locator('[data-cr-cetra-menu-item]').all()}
    assert {'cetrafs_mount_stopped', 'cetrafs_mount_waiting'} <= items
    # the node lines of the cluster file as pve1 read them, which pve1 is, how long ago each was seen
    cl = detail.locator(f'[data-cr-cetra-cluster="{SID2}"]')
    assert cl.locator('[data-cr-cetra-reader-one]').inner_text() == _fill('crCetraReadOnNode', node='pve1')
    r0 = cl.locator('tr[data-cr-cetra-crow="0"]')
    assert 'pve1' in r0.inner_text() and r0.locator('[data-cr-cetra-crow-this]').inner_text() == EN['crCetraThisNode']
    assert _fill('crPfAgoM', n=3) in r0.inner_text() and 'REGISTERED' in r0.inner_text()
    assert _fill('crPfAgoS', n=2) in cl.locator('tr[data-cr-cetra-crow="1"]').inner_text()
    _shot(app, 'cetrafs_menu_datastores_cr')
    # the other one: running on pve1, its unit failed on pve2, not read on pve3, I/O hangs on pve4
    detail = _store_detail(view, SID)
    assert EN['cetraMountRunning'] in _mount_row(detail, 'pve1').inner_text()
    assert EN['crCetraUnitFailed'] in _mount_row(detail, 'pve2').inner_text()
    assert _mount_row(detail, 'pve2').locator('[data-cr-cetra-restart="pve2"]').count() == 1
    assert EN['cetraNotReadable'] in _mount_row(detail, 'pve3').inner_text()
    assert EN['cetraMountHung'] in _mount_row(detail, 'pve4').inner_text()
    assert _mount_row(detail, 'pve4').locator('[data-cr-cetra-restart]').count() == 0
    assert detail.locator('[data-cr-cetra-restart]').count() == 1
    cl = detail.locator(f'[data-cr-cetra-cluster="{SID}"]')
    stale = cl.locator('tr[data-cr-cetra-crow="1"]')
    assert stale.get_attribute('data-cr-cetra-crow-stale') == 'yes' and 'pve4' in stale.inner_text()
    gone = cl.locator('tr[data-cr-cetra-crow="2"]')
    assert 'clean' in gone.inner_text() and _fill('crPfAgoH', n=2) in gone.inner_text()
    _no_raw_keys(view)
    assert not app.errors, app.errors


def test_runtime_a_mount_whose_unit_failed_or_is_not_active_is_one_to_mount_again(open_app):
    # still mounted, its unit failed or inactive (a stop the mount refused earlier): restartable()
    # on the server mounts such one again, so the view offers it. A unit still on its way does not,
    # nor does a hung mount whatever its unit says
    for active, text, again in (('failed', EN['crCetraUnitFailed'], True),
                                ('inactive', _fill('crCetraUnitDown', state='inactive'), True),
                                ('activating', EN['cetraMountRunning'], False),
                                ('deactivating', EN['cetraMountRunning'], False)):
        s = _status()
        for node in ('pve1', 'pve4'):
            s['nodes'][node]['units'][SID] = dict(s['nodes'][node]['units'][SID], active=active)
        app = open_app(extra={('GET', f'{CX}/status'): (200, s)})
        page, view = _menu(app)
        _read(view)
        detail = _store_detail(view, SID)
        row = _mount_row(detail, 'pve1')
        assert text in row.inner_text(), (active, row.inner_text())
        assert row.locator('[data-cr-cetra-restart="pve1"]').count() == (1 if again else 0), active
        state = row.locator('[data-cr-cetra-mount-state]').get_attribute('data-cr-cetra-mount-state')
        assert state == ('stopped' if again else 'success'), (active, state)
        # the info of pve4's mount hangs: a restart would wait for it as well
        assert EN['cetraMountHung'] in _mount_row(detail, 'pve4').inner_text(), active
        assert _mount_row(detail, 'pve4').locator('[data-cr-cetra-restart]').count() == 0, active
        # pve1 no longer counts as running in the list
        line = view.locator('[data-cr-cetra-tab="datastores"] tbody tr', has=page.locator(f'[data-cr-cetra-ds-row="{SID}"]')).first
        assert _fill('crCetraRunningOf', n=0 if again else 1, total=4) in line.inner_text(), active
        if again:
            dlg = _restart_dialog(view, SID, 'pve1')
            assert text in dlg.locator('[data-cr-cetra-rs-state]').inner_text()
        _no_raw_keys(view)
        assert not app.errors, app.errors


def test_runtime_a_datastore_not_mounted_with_its_unit_at_rest_is_one_to_mount_again(open_app):
    # no mount, its conf there and its unit inactive (stopped by hand, or not started at boot):
    # restartable() on the server starts it, so the view offers it; not while the unit is on its way
    for active, again in (('inactive', True), ('activating', False)):
        s = _status()
        s['nodes']['pve2']['units'][SID] = dict(s['nodes']['pve2']['units'][SID], active=active)
        for i in s['items']:
            if i['code'] == 'cetrafs_mount_missing' and i['node'] == 'pve2':
                i['args'] = {'reason': 'not_mounted', 'unit': active}
        app = open_app(extra={('GET', f'{CX}/status'): (200, s)})
        page, view = _menu(app)
        _read(view)
        row = _mount_row(_store_detail(view, SID), 'pve2')
        assert EN['crCetraNotMounted'] in row.inner_text(), (active, row.inner_text())
        assert row.locator('[data-cr-cetra-restart="pve2"]').count() == (1 if again else 0), active
        assert not app.errors, app.errors


def test_runtime_the_cluster_file_as_another_node_read_it(open_app):
    # pve2 reads the file of san-cetra as well, and sees itself in another slot
    status = _status()
    rows = [dict(r, this=r['label'] == 'pve2') for r in status['nodes']['pve1']['mounts'][0]['cluster']]
    status['nodes']['pve2']['mounts'] = [dict(status['nodes']['pve1']['mounts'][0], device='dm-9', cluster=rows)]
    app = open_app(extra={('GET', f'{CX}/status'): (200, status)})
    page, view = _menu(app)
    _read(view)
    detail = _store_detail(view, SID)
    pick = detail.locator('[data-cr-cetra-reader]')
    assert pick.locator('option').all_inner_texts() == ['pve1', 'pve2'] and pick.input_value() == 'pve1'
    assert detail.locator('tr[data-cr-cetra-crow="0"] [data-cr-cetra-crow-this]').count() == 1
    pick.select_option('pve2')
    detail.locator('tr[data-cr-cetra-crow="2"] [data-cr-cetra-crow-this]').wait_for(timeout=5000)
    assert detail.locator('tr[data-cr-cetra-crow="0"] [data-cr-cetra-crow-this]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_datastores_without_cluster_admin(open_app):
    # admin.settings without cluster.admin: the answer names no device, the items say what stopped
    app = open_app(public=True, admin=False, permissions=VIEWER + ['admin.settings'])
    page, view = _menu(app)
    _read(view)
    panel = view.locator('[data-cr-cetra-tab="datastores"]')
    assert DEVICE not in panel.inner_text() and panel.locator('th', has_text=EN['cetraDevice']).count() == 0
    detail = panel.locator(f'[data-cr-cetra-ds-detail="{SID2}"]')
    detail.wait_for(timeout=5000)
    assert 'stopped (lease ran out)' in _mount_row(detail, 'pve1').inner_text()
    assert _mount_row(detail, 'pve1').locator('[data-cr-cetra-restart="pve1"]').count() == 1
    assert EN['crCetraWaiting'] in _mount_row(detail, 'pve4').inner_text()
    # the rows of the cluster file come by storage
    assert 'pve4' in detail.locator('tr[data-cr-cetra-crow="1"]').inner_text()
    detail = _store_detail(view, SID)
    assert EN['cetraMountRunning'] in _mount_row(detail, 'pve1').inner_text()
    assert EN['crCetraUnitFailed'] in _mount_row(detail, 'pve2').inner_text()
    assert EN['cetraMountHung'] in _mount_row(detail, 'pve4').inner_text()
    assert detail.locator('th', has_text=EN['crCetraUnit']).count() == 0
    assert detail.locator('tr[data-cr-cetra-crow]').count() == 3
    _no_raw_keys(view)
    assert not app.errors, app.errors
    # without admin.settings nothing is mounted again from here
    app = open_app(public=True, admin=False, permissions=VIEWER)
    page, view = _menu(app)
    _read(view)
    view.locator(f'[data-cr-cetra-ds-detail="{SID2}"]').wait_for(timeout=5000)
    assert view.locator('[data-cr-cetra-restart]').count() == 0
    _store_detail(view, SID)
    assert view.locator('[data-cr-cetra-restart]').count() == 0


def test_runtime_the_nodes_as_the_storage_block_shows_them(open_app):
    app = open_app()
    page, view = _menu(app)
    _read(view)
    panel = _tab(view, 'nodes')
    got = {li.get_attribute('data-cr-cetra-menu-item') for li in panel.locator('[data-cr-cetra-menu-items="all"] [data-cr-cetra-menu-item]').all()}
    assert {'cetrafs_experimental', 'cetrafs_kernel_unsupported', 'cetrafs_module_missing', 'cetrafs_mount_stopped',
            'cetrafs_mount_hung', 'cetrafs_next_kernel_unsupported', 'cetrafs_plugin_storage'} <= got
    assert f'pve2 runs a kernel cetrafs is not built for (only 7.0 to 7.3), so it cannot mount {SID}.' in panel.inner_text()
    assert 'pve3: the node' in panel.locator('[data-cr-cetra-menu-unknown]').inner_text()
    pve2 = panel.locator('tr[data-cr-cetra-menu-node="pve2"]')
    assert '6.8.12-4-pve' in pve2.inner_text() and EN['cetraNoModule'] in pve2.inner_text()
    pve1 = panel.locator('tr[data-cr-cetra-menu-node="pve1"]')
    assert KERNEL in pve1.inner_text() and NEXT1 in pve1.inner_text() and _fill('cetraMountsN', n=2) in pve1.inner_text()
    assert EN['cetraNotReadable'] in panel.locator('tr[data-cr-cetra-menu-node="pve3"]').inner_text()
    pve1.click()
    detail = panel.locator('[data-cr-cetra-menu-detail="pve1"]')
    detail.wait_for(timeout=5000)
    assert 'stopped (lease ran out)' in detail.locator(f'[data-cr-cetra-menu-mount="/mnt/pve/{SID2}"]').inner_text()
    assert 'stale_secs 120, hb_interval_secs 15' in detail.inner_text()
    assert detail.locator('[data-cr-cetra-menu-confs]').inner_text().startswith(EN['cetraConfsTitle'])
    assert panel.locator('[data-cr-cetra-menu-public]').count() == 0
    _no_raw_keys(panel)
    _shot(app, 'cetrafs_menu_nodes_cr')
    assert not app.errors, app.errors
    # without cluster.admin: flags, no kernels, and the note
    app = open_app(public=True, admin=False, permissions=VIEWER)
    page, view = _menu(app)
    _read(view)
    panel = _tab(view, 'nodes')
    assert KERNEL not in panel.inner_text() and EN['cetraKernelOff'] in panel.locator('tr[data-cr-cetra-menu-node="pve2"]').inner_text()
    assert panel.locator('[data-cr-cetra-menu-public]').inner_text() == EN['cetraPublicNote']
    panel.locator('tr[data-cr-cetra-menu-node="pve1"]').click()
    page.wait_for_timeout(300)
    assert panel.locator('[data-cr-cetra-menu-detail]').count() == 0
    _no_raw_keys(panel)
    assert not app.errors, app.errors


def test_runtime_the_kernels_with_their_builds_headers_and_pin_advice(open_app):
    app = open_app()
    page, view = _menu(app)
    _read(view)
    panel = _tab(view, 'kernels')
    row = lambda n: panel.locator(f'tr[data-cr-cetra-knode="{n}"]')
    assert KERNEL in row('pve1').inner_text() and NEXT1 in row('pve1').inner_text()
    cells = row('pve1').locator('td').all_inner_texts()
    assert cells[3:5] == [EN['yes'], EN['no']], cells
    assert row('pve1').locator('[data-cr-cetra-headers="present"]').inner_text() == EN['crCetraHeadersPresent']
    assert row('pve2').locator('[data-cr-cetra-headers="missing"]').inner_text() == EN['crCetraHeadersMissing']
    assert EN['crCetraSameKernel'] in row('pve2').inner_text()
    assert NEXT4 in row('pve4').inner_text()
    assert '-' in row('pve3').inner_text()
    advice = {li.get_attribute('data-cr-cetra-advice'): li for li in panel.locator('[data-cr-cetra-advice]').all()}
    assert set(advice) == {'pve1', 'pve2', 'pve4'}
    # the text of the status item, and the pin of the running kernel
    assert (f'pve1 boots kernel {NEXT1} next and DKMS has not built cetrafs for it: keep the running kernel pinned, '
            f'install proxmox-headers-{NEXT1} and run dkms autoinstall -k {NEXT1}.') in advice['pve1'].inner_text()
    assert advice['pve1'].locator('[data-cr-cetra-pin]').inner_text() == f'proxmox-boot-tool kernel pin {KERNEL}'
    assert _fill('cetraItemNextRange', node='pve4', storages=f'{SID2}, {SID}') in advice['pve4'].inner_text()
    assert _fill('crCetraHeadersAdvice', node='pve4') in advice['pve4'].inner_text()
    assert _fill('crCetraHeadersAdvice', node='pve2') in advice['pve2'].inner_text()
    # pve3, not read, gets none; nor does a node without cetrafs (below)
    assert advice['pve2'].locator('[data-cr-cetra-pin]').count() == 0
    assert panel.locator('[data-cr-cetra-kernels-public]').count() == 0
    _no_raw_keys(panel)
    _shot(app, 'cetrafs_menu_kernels_cr')
    assert not app.errors, app.errors
    # without cluster.admin: no kernel names, and the cells say why
    app = open_app(public=True, admin=False, permissions=VIEWER)
    page, view = _menu(app)
    _read(view)
    panel = _tab(view, 'kernels')
    assert KERNEL not in panel.inner_text() and NEXT1 not in panel.inner_text() and NEXT4 not in panel.inner_text()
    assert panel.locator('tr[data-cr-cetra-knode="pve1"] [data-cr-cetra-admin-only]').count() == 3
    assert EN['cetraKernelOff'] in panel.locator('tr[data-cr-cetra-knode="pve2"]').inner_text()
    assert EN['cetraKernelOn'] in panel.locator('tr[data-cr-cetra-knode="pve1"]').inner_text()
    assert panel.locator('[data-cr-cetra-kernels-public]').inner_text().strip() == EN['crCetraKernelsPublic']
    # the default headers stay, and the advice of the items comes without a kernel
    assert panel.locator('tr[data-cr-cetra-knode="pve2"] [data-cr-cetra-headers="missing"]').count() == 1
    advice = panel.locator('[data-cr-cetra-advice="pve1"]')
    assert 'pve1 boots a kernel next that DKMS has not built cetrafs for' in advice.inner_text()
    assert panel.locator('[data-cr-cetra-pin]').count() == 0
    _no_raw_keys(panel)
    assert not app.errors, app.errors


def test_runtime_the_guests_with_their_aio_and_the_threads_warning(open_app):
    key = ('GET', f'{CX}/guests')
    app = open_app(hold=[key])
    page, view = _menu(app)
    _read(view)
    # read when the tab opens, not before
    assert not _gets(app, f'{CX}/guests')
    panel = _tab(view, 'guests')
    assert panel.locator('[data-cr-nc-for="cetra-guests"][data-cr-nc-state="loading"]').inner_text().strip() == EN['crCetraGuestsReading']
    app.server.release()
    box = panel.locator(f'[data-cr-cetra-guests="{SID2}"]')
    box.wait_for(timeout=8000)
    assert len(_gets(app, f'{CX}/guests')) == 1
    assert panel.locator('[data-cr-cetra-truncated]').inner_text().strip() == _fill('crCetraGuestsCut', n=400)
    assert panel.locator(f'[data-cr-cetra-guests-unread="{SID}"]').inner_text().strip() == _fill('crCetraGuestsUnread', id=SID)
    web = box.locator('tr[data-cr-cetra-guest="101"]')
    assert 'web01' in web.inner_text() and 'pve1' in web.inner_text()
    assert web.locator('[data-cr-cetra-disk="scsi0"]').get_attribute('data-cr-cetra-aio') == 'default'
    assert EN['crCetraAioDefault'] in web.inner_text() and 'scsi1: aio=threads' in web.inner_text()
    warn = web.locator('[data-cr-cetra-threads="101"]')
    assert warn.inner_text() == EN['crCetraThreadsWarn'] and warn.get_attribute('title') == EN['crCetraThreadsWhy']
    assert '170 to 240 GiB' in EN['crCetraThreadsWhy']
    db = box.locator('tr[data-cr-cetra-guest="102"]')
    assert 'virtio0: aio=native' in db.inner_text() and db.locator('[data-cr-cetra-threads]').count() == 0
    ct = box.locator('tr[data-cr-cetra-guest="201"]')
    assert EN['container'] in ct.inner_text() and EN['crCetraNoAio'] in ct.inner_text()
    note = box.locator(f'[data-cr-cetra-threads-note="{SID2}"]')
    assert _fill('crCetraThreadsTitle', id=SID2, guests='101 (web01)') in note.inner_text()
    assert note.locator('a').get_attribute('href').endswith('/docs/cetrafs.md#guest-disks-and-aio')
    _no_raw_keys(panel)
    _shot(app, 'cetrafs_menu_guests_cr')
    # Read again reads the guests as well once they were read
    view.locator('[data-cr-cetra-again]').click()
    page.wait_for_function('() => !document.querySelector("[data-cr-cetra-again]").disabled', timeout=8000)
    page.wait_for_timeout(300)
    assert len(_gets(app, f'{CX}/guests')) == 2
    assert not app.errors, app.errors


def test_runtime_a_guest_read_that_is_busy_or_fails_is_said(open_app):
    app = open_app(extra={('GET', f'{CX}/guests'): (409, {'error': 'x', 'error_code': 'cetrafs_read_busy'})})
    page, view = _menu(app)
    _read(view)
    panel = _tab(view, 'guests')
    st = panel.locator('[data-cr-nc-for="cetra-guests"]')
    page.wait_for_function('() => { const s = document.querySelector(\'[data-cr-nc-for="cetra-guests"]\'); '
                           'return s && s.getAttribute("data-cr-nc-state") === "warning"; }', timeout=8000)
    assert EN['cetraReadBusy'] in st.inner_text() and st.get_attribute('data-cr-cetra-guests-error') == 'cetrafs_read_busy'
    for status, body, want in ((502, {'error': 'x', 'error_code': 'cetrafs_pve_unreadable'}, EN['crCetraGuestsPveUnread']),
                               (503, {'error': 'The datastore rows could not be read'}, 'The datastore rows could not be read'),
                               (500, None, EN['crCetraGuestsFailed'])):
        app.server.extra[('GET', f'{CX}/guests')] = (status, body)
        st.locator('[data-cr-nc-retry]').click()
        page.wait_for_function('(w) => { const s = document.querySelector(\'[data-cr-nc-for="cetra-guests"]\'); '
                               'return s && s.getAttribute("data-cr-nc-state") === "error" && s.innerText.includes(w); }',
                               arg=want, timeout=8000)
    _no_raw_keys(panel)
    assert not app.errors, app.errors


RS = f'{LIST_PATH}/{SID2}/restart'


def _restart_dialog(view, sid=SID2, node='pve1'):
    if sid != SID2:
        _store_detail(view, sid)
    view.locator(f'[data-cr-cetra-ds-detail="{sid}"] [data-cr-cetra-restart="{node}"]').click()
    dlg = view.page.locator('[data-cr-upd-dialog="cetra-restart"]')
    dlg.wait_for(timeout=5000)
    return dlg


def test_runtime_mount_again_asks_with_the_acknowledgement_and_goes(open_app):
    done = {'success': True, 'storage': SID2, 'node': 'pve1', 'result': 'mounted'}
    app = open_app(extra={('POST', RS): (200, done)})
    page, view = _menu(app)
    _read(view)
    # the guests of that node, once read, are named in the dialog
    _tab(view, 'guests').locator(f'[data-cr-cetra-guests="{SID2}"]').wait_for(timeout=8000)
    _tab(view, 'datastores')
    dlg = _restart_dialog(view)
    assert _fill('crCetraRsTitle', id=SID2, node='pve1') in dlg.inner_text()
    assert _fill('crCetraRsGuestsFirst', id=SID2, node='pve1') in dlg.inner_text()
    assert _fill('crCetraRsText', id=SID2, node='pve1') in dlg.inner_text()
    assert 'stopped (lease ran out)' in dlg.locator('[data-cr-cetra-rs-state]').inner_text()
    assert {e.get_attribute('data-cr-cetra-rs-guest') for e in dlg.locator('[data-cr-cetra-rs-guest]').all()} == {'101', '201'}
    assert _fill('crCetraRsGuestsSeen', id=SID2, node='pve1') in dlg.inner_text()
    assert EN['cetraBadge'] in dlg.inner_text()
    go, ack = dlg.locator('[data-cr-cetra-rs-go]'), dlg.locator('[data-cr-cetra-rs-ack]')
    assert go.is_disabled() and EN['cetraAck'] in dlg.inner_text()
    go.click(force=True)
    page.wait_for_timeout(300)
    assert not app.server.bodies.get(RS)
    ack.check()
    assert not go.is_disabled()
    _no_raw_keys(dlg)
    _shot(app, 'cetrafs_menu_restart_cr')
    reads = len(_gets(app, f'{CX}/status'))
    go.click()
    page.get_by_text(_fill('crCetraRsDone', id=SID2, node='pve1')).first.wait_for(timeout=8000)
    assert app.server.bodies[RS] == [{'node': 'pve1', 'experimental_ack': True}]
    dlg.wait_for(state='detached', timeout=5000)
    # the status is read again, and the list of the entry with the storage list
    page.wait_for_timeout(500)
    assert len(_gets(app, f'{CX}/status')) == reads + 1
    # the dialog asks again the next time
    dlg = _restart_dialog(view)
    assert dlg.locator('[data-cr-cetra-rs-go]').is_disabled()
    assert not app.errors, app.errors


def test_runtime_every_answer_of_mount_again_is_said(open_app):
    app = open_app(extra={('POST', RS): (504, {})})
    page, view = _menu(app)
    _read(view)
    dlg = _restart_dialog(view)
    dlg.locator('[data-cr-cetra-rs-ack]').check()
    go = dlg.locator('[data-cr-cetra-rs-go]')
    go.click()
    out = dlg.locator('[data-cetra-outcome]')
    out.wait_for(timeout=8000)
    assert dlg.locator('[data-cetra-outcome-head]').inner_text() == EN['cetraNoAnswer']
    page.wait_for_timeout(400)
    assert len(app.server.bodies[RS]) == 1
    guests = [{'vmid': 101, 'name': 'web01'}, {'vmid': 105}]
    cases = [
        (409, {'error_code': 'cetrafs_experimental_needs_ack'}, EN['cetraAckFirst'], 'warning'),
        (400, {'error_code': 'cetrafs_bad_request', 'error': 'node: not a node name'}, EN['cetraBadRequest'], 'warning'),
        (409, {'error_code': 'cetrafs_node_offline', 'nodes': ['pve1']}, _fill('cetraAddOffline', nodes='pve1'), 'warning'),
        (404, {'error_code': 'cetrafs_not_a_datastore'}, _fill('crCetraRsNotOurs', id=SID2, node='pve1'), 'warning'),
        (409, {'error_code': 'cetrafs_not_stopped', 'error': f'The unit of {SID2} on pve1 is activating: wait until it is done'},
         _fill('crCetraRsNotStopped', id=SID2, node='pve1'), 'warning'),
        (409, {'error_code': 'cetrafs_node_unreachable', 'error': 'pve1 could not be read (no answer in time): nothing was done'},
         _fill('crCetraRsUnreachable', node='pve1'), 'warning'),
        (503, {'error_code': 'cetrafs_rows_unreadable', 'error': 'x'}, EN['crCetraRsRowsUnread'], 'warning'),
        (409, {'error_code': 'cetrafs_in_use_on_node', 'guests': guests}, _fill('crCetraRsInUse', id=SID2, node='pve1'), 'warning'),
        (409, {'error_code': 'cetrafs_guests_unread'}, _fill('crCetraRsGuestsUnread', id=SID2, node='pve1'), 'warning'),
        (409, {'error_code': 'cetrafs_datastore_busy'}, EN['cetraChangeBusy'], 'warning'),
        (409, {'error_code': 'cetrafs_datastore_busy', 'nodes': ['pve4'], 'error': 'A step of an earlier cetrafs datastore change '
                                                                                   'still runs on pve4: try again once it is back'},
         EN['cetraChangeBusy'], 'warning'),
        (500, {'error_code': 'cetrafs_restart_failed', 'error': 'The cetrafs datastore could not be mounted again'},
         EN['crCetraRsFailed'], 'error'),
        (502, {'success': False, 'error_code': 'cetrafs_restart_failed', 'step': 'stop', 'error': f'pve1 did not unmount {SID2}: x',
               'holders': ['qemu-kvm 4242 (VM 101)']}, _fill('crCetraRsFailStop', id=SID2, node='pve1'), 'error'),
        (502, {'success': False, 'error_code': 'cetrafs_restart_failed', 'step': 'start', 'holders': [],
               'error': f'pve1 did not mount {SID2} again: The unit did not mount the volume (the cetrafs module could not be loaded)'},
         _fill('crCetraRsFailStart', id=SID2, node='pve1'), 'error'),
        (403, {'error': 'Permission denied: admin.settings'}, 'Permission denied: admin.settings', 'error'),
        (409, {'error_code': 'cetrafs_a_code_from_later', 'error': 'said by the server'}, 'said by the server', 'warning'),
    ]
    for status, body, head, tone in cases:
        app.server.extra[('POST', RS)] = (status, dict(body, storage=SID2))
        go.click()
        code = body.get('error_code') or 'none'
        page.wait_for_function('(h) => document.querySelector("[data-cr-upd-dialog=cetra-restart] [data-cetra-outcome-head]").innerText === h',
                               arg=head, timeout=8000)
        box = dlg.locator('[data-cetra-outcome]')
        assert box.get_attribute('data-cetra-outcome') == code
        assert ('cr-callout-warning' if tone == 'warning' else 'cr-callout-error') in box.get_attribute('class'), code
        if code == 'cetrafs_in_use_on_node':
            assert [li.inner_text() for li in box.locator('[data-cetra-outcome-line="guest"]').all()] == ['101 (web01)', '105']
        # the server's sentence comes along where it names what the headline cannot
        said = box.locator('[data-cetra-outcome-line="reason"]')
        if code in ('cetrafs_bad_request', 'cetrafs_not_stopped', 'cetrafs_node_unreachable', 'cetrafs_rows_unreadable') \
                or (code == 'cetrafs_datastore_busy' and body.get('nodes')) or code == 'cetrafs_restart_failed':
            assert said.inner_text() == body['error'], code
        elif code != 'none':
            assert said.count() == 0, code
        if body.get('step') == 'stop':
            assert box.get_attribute('data-cetra-step') == 'stop'
            assert box.locator('[data-cetra-outcome-holders]').inner_text() == 'qemu-kvm 4242 (VM 101)'
        if body.get('step') == 'start':
            assert box.get_attribute('data-cetra-step') == 'start' and box.locator('[data-cetra-outcome-holders]').count() == 0
        # the dialog stays, ready for another try
        assert not go.is_disabled()
    assert len(app.server.bodies[RS]) == 1 + len(cases)
    _no_raw_keys(dlg)
    assert not app.errors, app.errors


def test_runtime_a_restart_whose_datastore_left_falls_back_to_storage(open_app):
    # the list read after the restart names no datastore any more: the view gives way to Storage
    app = open_app(extra={('POST', f'{LIST_PATH}/{SID}/restart'): (200, {'success': True, 'storage': SID, 'node': 'pve2', 'result': 'mounted'})})
    page, view = _menu(app)
    _read(view)
    dlg = _restart_dialog(view, SID, 'pve2')
    dlg.locator('[data-cr-cetra-rs-ack]').check()
    app.server.extra[('GET', LIST_PATH)] = (200, {'datastores': [], 'plugin_storages': [], 'experimental': True})
    dlg.locator('[data-cr-cetra-rs-go]').click()
    page.locator('[data-cr-table="dc-storage"]').wait_for(timeout=8000)
    assert page.locator('[data-cr-cetra-menu]').count() == 0 and _entry(page).count() == 0
    assert app.server.bodies[f'{LIST_PATH}/{SID}/restart'] == [{'node': 'pve2', 'experimental_ack': True}]
    assert not app.errors, app.errors


def test_runtime_a_guest_read_that_is_not_complete_is_said_and_never_taken_for_none(open_app):
    # read false: a content list or a guest config did not come. What was read is listed, and
    # neither the tab nor Mount again says there is no guest
    guests = {'datastores': [
        {'storage': SID2, 'read': False, 'guests': [_guest(101, 'web01', 'pve1', disks=[('scsi0', None)])]},
        {'storage': SID, 'read': False, 'guests': []}], 'truncated': False, 'experimental': True}
    app = open_app(extra={('GET', f'{CX}/guests'): (200, guests)})
    page, view = _menu(app)
    _read(view)
    panel = _tab(view, 'guests')
    box = panel.locator(f'[data-cr-cetra-guests="{SID2}"]')
    box.locator('tr[data-cr-cetra-guest="101"]').wait_for(timeout=8000)
    assert box.locator(f'[data-cr-cetra-guests-unread="{SID2}"]').inner_text().strip() == _fill('crCetraGuestsUnread', id=SID2)
    none = panel.locator(f'[data-cr-cetra-guests="{SID}"]')
    assert none.locator(f'[data-cr-cetra-guests-unread="{SID}"]').count() == 1
    assert _fill('crCetraGuestsNone', id=SID) not in panel.inner_text() and none.locator('table').count() == 0
    _tab(view, 'datastores')
    dlg = _restart_dialog(view)
    assert dlg.locator('[data-cr-cetra-rs-guests-part]').inner_text() == _fill('crCetraRsGuestsPart', id=SID2, node='pve1')
    assert [e.get_attribute('data-cr-cetra-rs-guest') for e in dlg.locator('[data-cr-cetra-rs-guest]').all()] == ['101']
    assert dlg.locator('[data-cr-cetra-rs-no-guests]').count() == 0
    dlg.locator('[data-cr-cetra-rs-cancel]').click()
    dlg.wait_for(state='detached', timeout=5000)
    # nothing at all read for san-cetra: not complete, never none
    dlg = _restart_dialog(view, SID, 'pve2')
    assert dlg.locator('[data-cr-cetra-rs-guests-part]').inner_text() == _fill('crCetraRsGuestsPart', id=SID, node='pve2')
    assert dlg.locator('[data-cr-cetra-rs-no-guests]').count() == 0 and dlg.locator('[data-cr-cetra-rs-guest]').count() == 0
    _no_raw_keys(dlg)
    dlg.locator('[data-cr-cetra-rs-cancel]').click()
    dlg.wait_for(state='detached', timeout=5000)
    # a read that is complete and found none of that node says so
    app.server.extra[('GET', f'{CX}/guests')] = (200, dict(guests, datastores=[{'storage': SID, 'read': True, 'guests': []}]))
    view.locator('[data-cr-cetra-again]').click()
    page.wait_for_function('() => !document.querySelector("[data-cr-cetra-again]").disabled', timeout=8000)
    _tab(view, 'guests').locator(f'[data-cr-cetra-guests="{SID}"] table').wait_for(timeout=8000)
    _tab(view, 'datastores')
    dlg = _restart_dialog(view, SID, 'pve2')
    assert dlg.locator('[data-cr-cetra-rs-no-guests]').inner_text() == _fill('crCetraRsNoGuests', id=SID, node='pve2')
    assert dlg.locator('[data-cr-cetra-rs-guests-part]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_restart_that_answers_once_another_cluster_is_picked_reads_nothing_of_the_old_one(open_app):
    # the status, the storage list and the datastore rows of Testi are not read again over the
    # cluster shown by then
    key = ('POST', RS)
    app = open_app(hold=[key], extra={key: (200, {'success': True, 'storage': SID2, 'node': 'pve1', 'result': 'mounted'})})
    page, view = _menu(app)
    _read(view)
    dlg = _restart_dialog(view)
    dlg.locator('[data-cr-cetra-rs-ack]').check()
    dlg.locator('[data-cr-cetra-rs-go]').click()
    deadline = time.time() + 8
    while not app.server.held and time.time() < deadline:
        page.wait_for_timeout(50)
    assert app.server.held
    # the busy dialog stays on top: the tree is picked under it
    page.locator('.corp-tree-item', has_text='Prod').first.dispatch_event('click')
    page.wait_for_function('() => !document.querySelector("[data-cr-cetra-menu]")', timeout=8000)
    page.wait_for_timeout(600)
    old = {p: len(_gets(app, p)) for p in (f'{CX}/status', f'{C1}/datacenter/storage', LIST_PATH)}
    app.server.release()
    page.get_by_text(_fill('crCetraRsDone', id=SID2, node='pve1')).first.wait_for(timeout=8000)
    page.wait_for_timeout(800)
    assert {p: len(_gets(app, p)) for p in old} == old
    assert app.server.calls.count(('POST', RS)) == 1
    assert not app.errors, app.errors


def test_runtime_the_view_speaks_german(open_app):
    app = open_app(language='de')
    page = _open_dc(app)
    _entry(page).first.click()
    view = page.locator('[data-cr-cetra-menu]')
    view.wait_for(timeout=8000)
    _read(view)
    for name in ('datastores', 'nodes', 'kernels', 'guests'):
        panel = _tab(view, name)
        page.wait_for_timeout(200)
        _no_raw_keys(panel)
        assert not re.findall(r'\bcrCetra\w+', panel.inner_text()), name
    assert DE['crCetraTabKernels'] in view.locator('[data-cr-tabs="cetra"]').inner_text()
    assert DE['crCetraReadAgain'] in view.locator('[data-cr-cetra-again]').inner_text()
    assert not app.errors, app.errors


def test_runtime_last_seen_is_read_against_the_clock_of_the_node_that_read_the_file(open_app):
    # pve1's clock runs two hours ahead of the browser: the age of a line is the node's view of
    # it, and a line from after the node's own moment is no age at all
    for ahead, want in ((7200, _fill('crPfAgoH', n=2)), (-1000, '-')):
        s = _status()
        s['nodes']['pve1'] = dict(s['nodes']['pve1'], read_at=FIXED + ahead)
        app = open_app(extra={('GET', f'{CX}/status'): (200, s)})
        page, view = _menu(app)
        _read(view)
        detail = view.locator(f'[data-cr-cetra-tab="datastores"] [data-cr-cetra-ds-detail="{SID2}"]')
        detail.wait_for(timeout=5000)
        r0 = detail.locator(f'[data-cr-cetra-cluster="{SID2}"] tr[data-cr-cetra-crow="0"]')
        cells = r0.locator('td').all_inner_texts()
        assert want in cells, (ahead, cells)
        assert not app.errors, app.errors
