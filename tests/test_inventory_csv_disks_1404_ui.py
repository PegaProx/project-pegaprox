"""All-disks option on the guest inventory CSV export (#1404).

The source checks read web/src and run the extracted helpers in node: the columns, the
cell, the layout rule and the query of the export. The runtime tests drive the built
bundle in headless Chromium against the fake server of tests/test_ha_ui.py and skip
where Playwright or Chromium is not installed. The route behind the export is tested in
tests/test_inventory_csv_disks_1404.py.
LW Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import csv
import io
import json
import os
import re
import shutil
import subprocess

import pytest

from test_ha_ui import CLUSTER, SSE_TOKEN, VM, _App, _FakeServer, _classes, _toasts, _wait_for_call, browser  # noqa: F401

CLASSIC_GONE = 'drives a view of classic Corporate, unreachable since 1.6'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ['de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru']
KEYS = ['inventoryCsvDisks', 'inventoryCsvDisksPending']
HEADER = ['Cluster', 'VMID', 'Name', 'Type', 'Node', 'Status', 'Template', 'vCPU', 'CPU%', 'Mem (MiB)',
          'MemMax (MiB)', 'Disk allocated (GiB)', 'Disk used (GiB)', 'IP addresses', 'HA state', 'Pool', 'Tags']
# the count takes in every volume, EFI vars, TPM state and unused ones too, and says so
HEADER_WITH_DISKS = HEADER + ['Disks (count incl. EFI/TPM/unused)', 'Disks']
UNICODE_DASHES = re.compile(r'[\u2010-\u2015\u2212]')
# a guest that started, stopped or moved since its read is read again before its disks
# are handed out: the toast names it with the other reasons
PENDING_TOAST = ('Guests without a disk list: 1. Not read yet, not read again since the guest started, stopped '
                 'or moved, the read failed or the node is down. An export a little later may read more.')
START = '// LW Dec 2026 (#1404) - one cell listing'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _block(src, start, end):
    at = src.index(start)
    return src[at:src.index(end, at)]


def _export():
    src = _read('web', 'src', 'ui.js')
    assert START in src, 'the export has no cell for the volumes of a guest yet'
    return _block(src, START, '\n        // NS')


def _helpers_js():
    """The source helpers as they are, without the React component around them."""
    src = _export()
    return src[:src.index('\n        function InventoryCsvButton(')]


def _run_node(script):
    node = shutil.which('node')
    if not node:
        pytest.skip('node is needed to run the extracted helper')
    res = subprocess.run([node, '-e', script], capture_output=True, text=True, timeout=30, check=True)
    return json.loads(res.stdout)


# --- source --------------------------------------------------------------------------------

def test_the_three_active_mounts_pass_with_disks_and_classic_corporate_does_not():
    vm = _read('web', 'src', 'vm_modals.js')
    overview = _block(vm, 'function AllClustersOverview(', 'function GroupSettingsModal(')
    corp_branch = _block(overview, 'if (isCorporate) {', '\n            return (\n                <div className="space-y-6">')
    modern_branch = overview[overview.index('\n            return (\n                <div className="space-y-6">'):]

    corp_mounts = re.findall(r'<InventoryCsvButton[^>]*/>', corp_branch)
    modern_mounts = re.findall(r'<InventoryCsvButton[^>]*/>', modern_branch)
    assert len(corp_mounts) == 1 and 'withDisks' not in corp_mounts[0], corp_mounts
    assert len(modern_mounts) == 1 and re.search(r'\bwithDisks\b', modern_mounts[0]), modern_mounts

    prefix = "<InventoryCsvButton clusters={clusters} addToast={addToast} label={t('inventoryCsv')}"
    assert corp_mounts[0].startswith(prefix)
    assert modern_mounts[0].startswith(prefix)

    cr = _read('web', 'src', 'cr_views.js')
    cr_dash = _block(cr, 'function CrDashboard(', '// --- object views')
    cr_mounts = re.findall(r'<InventoryCsvButton[^>]*/>', cr_dash)
    assert len(cr_mounts) == 1 and re.search(r'\bwithDisks\b', cr_mounts[0]), cr_mounts
    assert cr_mounts[0].startswith(prefix)

    dash = _read('web', 'src', 'dashboard.js')
    cluster_export = _block(dash, 'quick CSV export of the current VM list', '/* Snapshot Overview Sub-Tab')
    dash_mounts = re.findall(r'<InventoryCsvButton[^>]*/>', cluster_export)
    assert len(dash_mounts) == 1 and 'clusterId={selectedCluster.id}' in dash_mounts[0], dash_mounts
    # the volumes are a Proxmox guest's: a cluster of another kind gets no box
    only_proxmox = "withDisks={!selectedCluster.cluster_type || selectedCluster.cluster_type === 'proxmox'}"
    assert only_proxmox in dash_mounts[0], dash_mounts


def test_the_option_is_offered_in_modern_and_redesigned_only():
    """The helper that decides, run for every layout: classic Corporate is frozen, and a
    mount that does not pass the option gets none."""
    assert 'inventoryCsvDisksOffered(withDisks, isCorporate, isCorpRedesigned)' in _export()
    out = _run_node(_helpers_js() + """
        process.stdout.write(JSON.stringify([
            inventoryCsvDisksOffered(true, false, false), inventoryCsvDisksOffered(true, true, true),
            inventoryCsvDisksOffered(true, true, false), inventoryCsvDisksOffered(false, false, false),
            inventoryCsvDisksOffered(undefined, true, true), inventoryCsvDisksOffered(true, undefined, undefined),
        ]));
    """)
    assert out == [True, True, False, False, False, True]


def test_the_query_asks_for_the_disks_only_when_the_box_is_ticked():
    """The query of the export, run in node: the flag only when asked, the cluster as it
    is written into a URL."""
    export = _export()
    assert 'const wantDisks = showDisks && allDisks;' in export
    assert 'inventoryCsvQuery(clusterId, wantDisks)' in export
    out = _run_node(_helpers_js() + """
        process.stdout.write(JSON.stringify([
            inventoryCsvQuery(undefined, false), inventoryCsvQuery('c1', false),
            inventoryCsvQuery(undefined, true), inventoryCsvQuery('c1', true),
            inventoryCsvQuery('a b&c', true), inventoryCsvQuery('c1', 'yes'), inventoryCsvQuery('c1', 0),
        ]));
    """)
    assert out == ['', '?cluster=c1', '?disks=1', '?cluster=c1&disks=1', '?cluster=a%20b%26c&disks=1',
                   '?cluster=c1&disks=1', '?cluster=c1']


def test_every_class_is_in_the_static_tailwind_build():
    shell = '\n'.join(line for line in _read('web', 'index.html.original').split('\n')
                      if 'data-corp-theme="light"' not in line)
    css = _read('static', 'css', 'tailwind.min.css') + shell
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = _classes(_export())
    assert 'cursor-pointer' in names
    missing = sorted(n for n in names if n not in have)
    assert not missing, f'not in static/css/tailwind.min.css: {missing}'


def test_columns_without_and_with_disks():
    script = _helpers_js() + """
        const label = g => g.cluster_name;
        const plain = inventoryCsvColumns(label);
        const off = inventoryCsvColumns(label, false);
        const on = inventoryCsvColumns(label, true);
        const countCol = on.find(c => c.key === 'disk_count');
        const disksCol = on.find(c => c.key === 'disks');
        const out = {
            plain: plain.map(c => c.label),
            off: off.map(c => c.label),
            on: on.map(c => c.label),
            tailKeys: on.slice(-2).map(c => c.key),
            counts: {
                two: countCol.map({ disks_state: 'ok', disks: [{}, {}] }),
                zero: countCol.map({ disks_state: 'ok', disks: [] }),
                pending: countCol.map({ disks_state: 'pending', disks: null }),
                partial: countCol.map({ disks_state: 'partial', disks: [{}, {}, {}] }),
                unsupported: countCol.map({ disks_state: 'unsupported', disks: null }),
                missing: countCol.map({}),
            },
            hasDisksMap: typeof disksCol.map === 'function',
        };
        process.stdout.write(JSON.stringify(out));
    """
    out = _run_node(script)
    assert out['plain'] == HEADER
    assert out['off'] == HEADER
    assert out['on'] == HEADER_WITH_DISKS
    assert out['tailKeys'] == ['disk_count', 'disks']
    assert out['counts'] == {'two': 2, 'zero': 0, 'pending': '', 'partial': 3, 'unsupported': '', 'missing': ''}
    assert out['hasDisksMap'] is True


def test_disk_cell_writes_a_volume_under_a_kib_in_bytes():
    """A config may name a size in bytes: rounded to KiB such a volume would read 0 KiB."""
    script = _helpers_js() + """
        const guest = { disks_state: 'ok', disks: [
            { slot: 'scsi0', storage: 'local-lvm', volume: 'vm-101-disk-0', size_bytes: 512 },
            { slot: 'scsi1', storage: 'local-lvm', volume: 'vm-101-disk-1', size_bytes: 0 },
            { slot: 'scsi2', storage: 'local-lvm', volume: 'vm-101-disk-2', size_bytes: 1023 },
            { slot: 'scsi3', storage: 'local-lvm', volume: 'vm-101-disk-3', size_bytes: 1024 },
        ] };
        process.stdout.write(JSON.stringify({cell: inventoryDiskCell(guest)}));
    """
    assert _run_node(script)['cell'] == (
        'scsi0 local-lvm:vm-101-disk-0 512 B; scsi1 local-lvm:vm-101-disk-1 0 B; '
        'scsi2 local-lvm:vm-101-disk-2 1023 B; scsi3 local-lvm:vm-101-disk-3 1 KiB')


def test_disk_cell_lists_a_partial_guest_and_says_so():
    """A volume whose name the server keeps back is listed with its slot, storage and
    size, and a partial list says that it is one."""
    script = _helpers_js() + """
        const guest = { disks_state: 'partial', disks: [
            { slot: 'scsi0', storage: 'local', volume: null, size_bytes: 1073741824 },
            { slot: 'scsi1', storage: 'local-lvm', volume: 'vm-100-disk-1', size_bytes: null },
        ] };
        process.stdout.write(JSON.stringify({cell: inventoryDiskCell(guest),
                                             empty: inventoryDiskCell({ disks_state: 'partial', disks: [] })}));
    """
    out = _run_node(script)
    assert out['cell'] == 'scsi0 local:(name left out) 1.0 GiB; scsi1 local-lvm:vm-100-disk-1; (partly read)'
    assert out['empty'] == '(partly read)'


def test_disk_cell_formats_ok_pending_unsupported_and_missing_size():
    script = _helpers_js() + """
        const GiB = 1073741824;
        const MiB = 1048576;
        const okGuest = {
            disks_state: 'ok',
            disks: [
                { slot: 'scsi0', storage: 'local-lvm', volume: 'vm-101-disk-0', size_bytes: 32 * GiB },
                { slot: 'scsi1', storage: 'local-lvm', volume: 'vm-101-disk-1', size_bytes: 1 * GiB },
                { slot: 'efidisk0', storage: 'local-lvm', volume: 'vm-101-disk-2', size_bytes: 4 * MiB },
                { slot: 'efidisk1', storage: 'local-lvm', volume: 'vm-101-disk-4', size_bytes: 128 * 1024 },
                { slot: 'unused0', storage: 'local-lvm', volume: 'vm-101-disk-3', size_bytes: null },
            ],
        };
        const out = {
            ok: inventoryDiskCell(okGuest),
            empty: inventoryDiskCell({ disks_state: 'ok', disks: [] }),
            pending: inventoryDiskCell({ disks_state: 'pending', disks: null }),
            unsupported: inventoryDiskCell({ disks_state: 'unsupported', disks: null }),
            other: inventoryDiskCell({ disks_state: 'other', disks: null }),
            missing: inventoryDiskCell({}),
        };
        process.stdout.write(JSON.stringify(out));
    """
    out = _run_node(script)
    assert out['ok'] == (
        'scsi0 local-lvm:vm-101-disk-0 32.0 GiB; '
        'scsi1 local-lvm:vm-101-disk-1 1.0 GiB; '
        'efidisk0 local-lvm:vm-101-disk-2 4 MiB; '
        'efidisk1 local-lvm:vm-101-disk-4 128 KiB; '
        'unused0 local-lvm:vm-101-disk-3'
    )
    assert out['empty'] == ''
    assert out['pending'] == 'not read'
    assert out['unsupported'] == 'n/a'
    assert out['other'] == 'n/a'
    assert out['missing'] == 'n/a'


# the last sentence of the toast in every language: a node can stay down, so a later export
# may read more and never surely will
MAYBE = {'de': 'kann weitere lesen', 'en': 'may read more', 'zh': '可能会读取更多',
         'pl': 'może odczytać więcej', 'fr': 'peut en lire davantage', 'es': 'puede leer más',
         'pt': 'pode ler mais', 'ko': '더 읽을 수 있습니다', 'it': 'può leggerne altri',
         'ru': 'может прочитать больше'}


def test_both_keys_are_in_all_ten_languages_with_placeholder():
    lines = _read('web', 'src', 'translations.js').split('\n')
    starts = [(i, m.group(1)) for i, ln in enumerate(lines) if (m := re.match(r'^ {12}([a-z]{2}): \{$', ln))]
    assert [lang for _, lang in starts] == LANGS
    for n, (at, lang) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        block = '\n'.join(lines[at + 1:end])
        for key in KEYS:
            vals = re.findall(rf'^ {{16}}{key}: "(.*)",$', block, re.M)
            assert len(vals) == 1, (lang, key, vals)
            assert vals[0] and vals[0] != key, (lang, key, vals[0])
            assert not UNICODE_DASHES.search(vals[0]), (lang, key, vals[0])
            if key == 'inventoryCsvDisksPending':
                assert '{n}' in vals[0], (lang, key, vals[0])
                assert MAYBE[lang] in vals[0], (lang, vals[0])


# --- runtime -------------------------------------------------------------------------------

GiB = 1024 ** 3
MiB = 1024 ** 2
ST = ('GET', '/api/storage-overview')
INV = ('GET', '/api/inventory/guests')


def _g(cid, name, vmid, guest, type_, node, status, **kw):
    row = {'cluster_id': cid, 'cluster_name': name, 'vmid': vmid, 'name': guest, 'type': type_, 'node': node,
           'status': status, 'template': False, 'vcpus': 2, 'cpu': 0.05, 'mem': GiB, 'memory': 4 * GiB,
           'disk_allocated': 32 * GiB, 'disk_used': None, 'ip_addresses': [], 'ha_state': '', 'pool': '',
           'tags': []}
    row.update(kw)
    return row


PLAIN_INVENTORY = {
    'guests': [
        _g('c1', 'Testi', 100, 'web01', 'qemu', 'pve1', 'running', disk_used=12 * GiB),
        _g('c1', 'Testi', 102, 'db01', 'lxc', 'pve2', 'stopped', disk_allocated=8 * GiB),
        _g('x1', 'Xen', 301, 'xen01', 'qemu', 'xhost', 'running'),
    ],
    'clusters': [
        {'cluster_id': 'c1', 'cluster_name': 'Testi', 'state': 'ok', 'count': 2},
        {'cluster_id': 'x1', 'cluster_name': 'Xen', 'state': 'ok', 'count': 1},
    ],
}

DISKS_INVENTORY = {
    'guests': [
        dict(PLAIN_INVENTORY['guests'][0], disks_state='ok', disks=[
            {'slot': 'scsi0', 'storage': 'local-lvm', 'volume': 'vm-100-disk-0', 'size_bytes': 32 * GiB},
            {'slot': 'efidisk0', 'storage': 'local-lvm', 'volume': 'vm-100-disk-1', 'size_bytes': 4 * MiB},
            {'slot': 'unused0', 'storage': 'local-lvm', 'volume': 'vm-100-disk-2', 'size_bytes': None},
        ]),
        dict(PLAIN_INVENTORY['guests'][1], disks_state='pending', disks=None),
        dict(PLAIN_INVENTORY['guests'][2], disks_state='unsupported', disks=None),
    ],
    'clusters': list(PLAIN_INVENTORY['clusters']),
    'disks_pending': 1,
}

CLUSTER_PLAIN = {
    'guests': [g for g in PLAIN_INVENTORY['guests'] if g['cluster_id'] == 'c1'],
    'clusters': [PLAIN_INVENTORY['clusters'][0]],
}
CLUSTER_DISKS = {
    'guests': [g for g in DISKS_INVENTORY['guests'] if g['cluster_id'] == 'c1'],
    'clusters': [DISKS_INVENTORY['clusters'][0]],
    'disks_pending': 1,
}


class _DisksServer(_FakeServer):
    """FakeServer that serves plain inventory without disks=1 and volumes with disks=1."""

    def __init__(self, plain, with_disks, **kw):
        super().__init__(**kw)
        self.plain = plain
        self.with_disks = with_disks

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if req.method == 'GET' and path == '/api/inventory/guests':
            self.extra[INV] = (200, self.with_disks if 'disks=1' in req.url else self.plain)
        return super().handle(route)


@pytest.fixture
def open_app(browser):
    if 'data-inventory-csv-disks' not in _read('web', 'index.html'):
        pytest.skip('web/index.html has not been rebuilt yet')
    apps = []

    def _open(plain=PLAIN_INVENTORY, with_disks=DISKS_INVENTORY, **kw):
        extra = dict(SSE_TOKEN)
        extra[ST] = (200, {'storages': [], 'clusters': []})
        extra.update(kw.pop('extra', {}))
        kw.setdefault('role', 'standalone')
        kw.setdefault('clusters', [CLUSTER])
        srv = _DisksServer(plain, with_disks, resources=[VM], extra=extra, **kw)
        app = _App(browser, srv)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _download(page, button):
    with page.expect_download(timeout=8000) as info:
        button.click()
    dl = info.value
    with open(dl.path(), encoding='utf-8-sig') as fh:
        return dl.suggested_filename, list(csv.reader(io.StringIO(fh.read())))


def _open_resources(app, layout, tab='Resources'):
    page = app.page
    if layout == 'modern':
        page.get_by_text('Testi').first.click()
    else:
        page.locator('.corp-tree-item', has_text='Testi').first.click()
    if layout == 'corporate-redesigned':
        page.locator('[data-cr-tab="resources"]').click()
    else:
        page.locator('button', has_text=tab).first.click()
    page.get_by_text('web01').first.wait_for(timeout=5000)
    page.wait_for_timeout(300)


def _one_piece(page, which):
    """The box and its button sit in one element of their own, which stands in the row: the
    two are not two children of the row, so a row that wraps takes both."""
    return page.evaluate("""which => {
        const box = document.querySelector(`[data-inventory-csv-disks="${which}"]`).closest('label'),
            button = document.querySelector(`[data-inventory-csv="${which}"]`);
        return box.parentElement === button.parentElement && box.parentElement.children.length === 2; }""", which)


def _fits_the_page(page):
    return page.evaluate('() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1')


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_the_box_stays_with_its_button_and_the_page_needs_no_sideways_scroll(open_app, layout):
    # German has the widest labels, and 1280 px is where the resources row begins to wrap
    app = open_app(layout=layout, plain=CLUSTER_PLAIN, with_disks=CLUSTER_DISKS, language='de')
    page = app.page
    page.set_viewport_size({'width': 1280, 'height': 800})
    page.locator('[data-inventory-csv-disks="all"]').wait_for(timeout=10000)
    page.wait_for_timeout(300)
    assert _one_piece(page, 'all') and _fits_the_page(page)
    _open_resources(app, layout, 'Ressourcen')
    page.locator('[data-inventory-csv-disks="c1"]').wait_for(timeout=5000)
    page.wait_for_timeout(300)
    assert _one_piece(page, 'c1') and _fits_the_page(page)
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_overview_export_without_and_with_disks(open_app, layout):
    app = open_app(layout=layout)
    page = app.page
    button = page.locator('[data-inventory-csv="all"]')
    box = page.locator('[data-inventory-csv-disks="all"]')
    button.wait_for(timeout=10000)
    box.wait_for(timeout=10000)
    assert not box.is_checked()

    # unticked: route is asked without the flag and the header stays the 17 known columns
    _, rows = _download(page, button)
    assert rows[0] == HEADER and len(rows) == 4
    inv_urls = [u for u in app.server.urls if '/api/inventory/guests' in u]
    assert inv_urls[-1].endswith('/api/inventory/guests')
    page.wait_for_timeout(300)
    assert not any('disk list' in x for x in _toasts(page)), _toasts(page)

    # ticked: route gets disks=1, two columns added at the end, pending toast appears
    box.check()
    _, rows = _download(page, button)
    assert rows[0] == HEADER_WITH_DISKS and len(rows) == 4
    assert rows[1][-2:] == [
        '3',
        'scsi0 local-lvm:vm-100-disk-0 32.0 GiB; efidisk0 local-lvm:vm-100-disk-1 4 MiB; unused0 local-lvm:vm-100-disk-2',
    ]
    assert rows[2][-2:] == ['', 'not read']
    assert rows[3][-2:] == ['', 'n/a']
    inv_urls = [u for u in app.server.urls if '/api/inventory/guests' in u]
    assert inv_urls[-1].endswith('/api/inventory/guests?disks=1')
    page.wait_for_timeout(300)
    toasts = _toasts(page)
    assert any(PENDING_TOAST in x for x in toasts), toasts
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_cluster_export_without_and_with_disks(open_app, layout):
    app = open_app(layout=layout, plain=CLUSTER_PLAIN, with_disks=CLUSTER_DISKS)
    page = app.page
    _open_resources(app, layout)
    button = page.locator('[data-inventory-csv="c1"]')
    box = page.locator('[data-inventory-csv-disks="c1"]')
    button.wait_for(timeout=5000)
    box.wait_for(timeout=5000)
    assert not box.is_checked()

    _, rows = _download(page, button)
    assert rows[0] == HEADER and [r[1] for r in rows[1:]] == ['100', '102']
    inv_urls = [u for u in app.server.urls if '/api/inventory/guests' in u]
    assert inv_urls[-1].endswith('/api/inventory/guests?cluster=c1')

    box.check()
    _, rows = _download(page, button)
    assert rows[0] == HEADER_WITH_DISKS
    assert rows[1][-2:] == [
        '3',
        'scsi0 local-lvm:vm-100-disk-0 32.0 GiB; efidisk0 local-lvm:vm-100-disk-1 4 MiB; unused0 local-lvm:vm-100-disk-2',
    ]
    assert rows[2][-2:] == ['', 'not read']
    inv_urls = [u for u in app.server.urls if '/api/inventory/guests' in u]
    assert inv_urls[-1].endswith('/api/inventory/guests?cluster=c1&disks=1')
    page.wait_for_timeout(300)
    toasts = _toasts(page)
    assert any(PENDING_TOAST in x for x in toasts), toasts
    assert not app.errors, app.errors


@pytest.mark.skip(reason=CLASSIC_GONE)
def test_runtime_classic_corporate_keeps_no_disks_checkbox(open_app):
    app = open_app(layout='corporate', plain=CLUSTER_PLAIN, with_disks=CLUSTER_DISKS)
    page = app.page
    page.locator('[data-inventory-csv="all"]').wait_for(timeout=10000)
    assert page.locator('[data-inventory-csv-disks="all"]').count() == 0
    _open_resources(app, 'corporate')
    page.locator('[data-inventory-csv="c1"]').wait_for(timeout=5000)
    assert page.locator('[data-inventory-csv-disks="c1"]').count() == 0
    assert not app.errors, app.errors
