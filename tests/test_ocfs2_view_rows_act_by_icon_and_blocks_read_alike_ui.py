"""The OCFS2 view and Datacenter > Storage in Corporate Redesigned read like the rest of the kit
(web/src/cr_ocfs2.js, cr_ocfs2_ops.js, cr_datacenter.js).

A row acts through icon buttons in one place, as the Storage table does with its gear and bin:
Mount of a datastore before its menu, the fix of a guest disk hint, Remove and Clear of a tested
kernel. Its words are the title and the label of the button. The options of a datastore and the
support bundle are dialogs of normal width. Settings > Remove domain is a section like the options
above it, with the danger button in its header and no button while datastores are left. The
datastore list says in its strip what a row does, the Datastores tile no longer repeats the
datastores the Status column names, and the members show a State column only while a node has
one. On Datacenter > Storage the Multipath block has the strip header of the storage table, and a
node row that opens shows a chevron.

The runtime tests drive the built bundle in headless Chromium with the fake server of the OCFS2
panel tests and skip where Playwright is not installed.
MK Dec 2026
"""
from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    C1, OC, _domain, _menu, _open_ocfs2, _open_storage, _reads, _status, _tab, browser, open_app)

HINTS = [{'code': 'datastore_disks_without_discard', 'severity': 'info', 'storage': 'san-ds1', 'count': 3, 'vmids': [104, 105],
          'message': '3 disk(s) without discard=on'},
         {'code': 'disk_error_policy', 'severity': 'info', 'storage': 'san-ds1', 'count': 2, 'vmids': [110, 111],
          'message': '2 disk(s) pass I/O errors on'}]


def _box(loc):
    return loc.evaluate('e => { const r = e.getBoundingClientRect(); return [Math.round(r.x), Math.round(r.width)]; }')


def test_runtime_the_options_and_the_support_bundle_are_dialogs_of_normal_width(open_app):
    app = open_app(extra=_reads(_status([_domain()])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.locator('[data-cr-oc-ds="san-ds1"]').wait_for(timeout=8000)
    _menu(page, dom, 'san-ds1', 'options')
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    dlg.locator('[data-cr-oc-ds-options-save]').wait_for(timeout=5000)
    assert 'cr-upd-dialog-wide' not in dlg.get_attribute('class')
    assert _box(dlg)[1] == 680
    dlg.locator('[data-cr-oc-dialog-close="ds-options"]').click()
    dlg.wait_for(state='detached', timeout=5000)
    page.locator('button[data-cr-oc-bundle="ppexample012"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-bundle"]')
    dlg.locator('[data-cr-oc-bundle-start]').wait_for(timeout=5000)
    assert 'cr-upd-dialog-wide' not in dlg.get_attribute('class')
    assert _box(dlg)[1] == 680
    # opening it reads nothing: a bundle is asked for with its button
    assert not [p for m, p in app.server.calls if 'support-bundles' in p]
    assert not app.errors, app.errors


def test_runtime_a_row_acts_by_icon_in_one_place(open_app):
    app = open_app(extra=_reads(_status([_domain(items=HINTS)])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    row = dom.locator('[data-cr-oc-ds="san-ds1"]')
    row.wait_for(timeout=8000)
    # node2 misses the datastore: Mount is an icon before the menu, its words in title and label
    mount = row.locator('[data-cr-oc-mount-missing="san-ds1"]')
    assert mount.inner_text().strip() == '' and 'cr-icon-btn' in mount.get_attribute('class')
    assert mount.get_attribute('title') == 'Mount missing' and mount.get_attribute('aria-label') == 'Mount san-ds1'
    acts = row.locator('.cr-oc-acts')
    assert acts.locator('.cr-btn').count() == 0 and acts.locator('.cr-icon-btn').count() == 2
    # the two icons sit at the right edge of their cell, the menu last
    cell = acts.locator('xpath=ancestor::td[1]')
    right = cell.evaluate('e => Math.round(e.getBoundingClientRect().right - parseFloat(getComputedStyle(e).paddingRight))')
    menu = row.locator('[data-cr-oc-menu-open="san-ds1"]')
    assert abs(sum(_box(menu)) - right) <= 1 and _box(mount)[0] < _box(menu)[0]
    mount.click()
    page.locator('[data-cr-upd-dialog="oc-datastore-mount"]').wait_for(timeout=8000)
    page.keyboard.press('Escape')
    # the fix of a guest disk hint: one icon in every row that has one, in the same column
    _tab(dom, 'guests')
    fixes = dom.locator('[data-cr-oc-hint-fix]')
    assert fixes.evaluate_all('xs => xs.map(x => [x.dataset.crOcHintFix, x.title, x.getAttribute("aria-label"), x.textContent.trim()])') == [
        ['datastore_disks_without_discard', 'Set discard=on', 'Set discard=on', ''],
        ['disk_error_policy', 'Pause on I/O errors', 'Pause on I/O errors', '']]
    assert len({_box(fixes.nth(i))[0] for i in range(2)}) == 1
    fixes.first.click()
    page.locator('[data-cr-upd-dialog^="oc-drive-fix"]').wait_for(timeout=8000)
    assert not app.errors, app.errors


def test_runtime_remove_domain_is_a_section_with_its_button_in_the_header(open_app):
    app = open_app(extra=_reads(_status([_domain()])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'settings')
    sec = dom.locator('[data-cr-nc-sec="oc-remove-domain-ppexample012"]')
    sec.wait_for(timeout=5000)
    # a section like Domain options: the same frame, no red rule of its own
    assert dom.locator('[data-cr-nc-danger]').count() == 0
    opts = dom.locator('[data-cr-nc-sec="oc-options-ppexample012"]')
    style = 'e => { const s = getComputedStyle(e); return [s.backgroundColor, s.borderLeftColor, s.borderLeftWidth]; }'
    assert sec.evaluate(style) == opts.evaluate(style)
    assert sec.locator('.cr-nc-title').inner_text() == 'Remove domain'
    assert sec.locator('.cr-nc-desc').inner_text() == 'Remove its datastores first.'
    assert sec.locator('button').count() == 0
    # without datastores the danger button sits in its header
    app.server.extra[('GET', f'{OC}/status')] = (200, _status([_domain(datastores=[])]))
    page.locator('[data-cr-oc-refresh]').click()
    go = sec.locator('.cr-nc-acts [data-cr-oc-remove-domain="ppexample012"]')
    go.wait_for(timeout=8000)
    assert 'cr-btn-danger' in go.get_attribute('class')
    assert sec.locator('.cr-nc-desc').inner_text() == 'Takes the domain off every node.'
    assert not app.errors, app.errors


def test_runtime_the_list_strip_says_what_a_row_does_and_the_tile_does_not_repeat_the_status(open_app):
    items = [{'code': 'images_growing', 'severity': 'critical', 'storage': 'san-ds1', 'count': 2,
              'message': '2 disk image(s) on san-ds1 are shorter than their virtual size.'}]
    app = open_app(extra=_reads(_status([_domain(items=items)])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.locator('[data-cr-oc-ds="san-ds1"]').wait_for(timeout=8000)
    strip = dom.locator('[data-cr-table="oc-stores"] .cr-table-toolbar')
    hint = strip.locator('[data-cr-oc-stores-hint]')
    assert hint.inner_text() == 'A row opens the datastore. Fill level counts the local alloc windows of the nodes.'
    # no second title over the tab of the same name, and no line under the table
    assert strip.locator('.cr-table-title').count() == 0
    assert dom.locator('[data-cr-oc-tab="oc-datastores"] .cr-sb-fine').count() == 0
    tile = dom.locator('[data-cr-stat="oc-stores"]')
    assert tile.locator('[data-cr-stat-note]').count() == 0
    assert tile.get_attribute('title') == 'needs a look: san-ds1'
    # a caption may take a second line rather than end in dots
    sub = dom.locator('[data-cr-stat="oc-heartbeat"] .cr-stat-sub')
    assert sub.evaluate('e => getComputedStyle(e).whiteSpace') == 'normal'
    assert not app.errors, app.errors


def test_runtime_the_members_show_a_state_column_only_while_a_node_has_one(open_app):
    app = open_app(extra=_reads(_status([_domain(members=[{'node': f'node{i}', 'number': i} for i in (1, 2, 3)])])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'nodes')
    table = dom.locator('[data-cr-table="oc-members"]')
    table.locator('tr[data-cr-oc-member]').first.wait_for(timeout=5000)
    heads = lambda: [h.strip() for h in table.locator('thead th').all_inner_texts()]  # noqa: E731
    assert 'State' not in heads() and 'Last check' in heads()
    out = [{'code': 'maint_node_out', 'severity': 'info', 'node': 'node2', 'message': 'node2 left the domain for its maintenance.'}]
    app.server.extra[('GET', f'{OC}/status')] = (200, _status([_domain(members=[{'node': f'node{i}', 'number': i} for i in (1, 2, 3)],
                                                                        items=out)]))
    page.locator('[data-cr-oc-refresh]').click()
    table.locator('thead th').filter(has_text='State').wait_for(timeout=8000)
    assert 'in maintenance' in table.locator('tr[data-cr-oc-member="node2"]').inner_text()
    assert not app.errors, app.errors


def test_runtime_multipath_has_the_strip_header_of_the_storage_table_and_a_chevron(open_app):
    stores = [{'storage': 'san-ds1', 'type': 'dir', 'path': '/mnt/pve/san-ds1', 'content': 'images', 'shared': 1}]
    mp = {'summary': {'total_nodes': 2, 'nodes_with_multipath': 1, 'total_devices': 1, 'healthy_devices': 0,
                      'degraded_devices': 1, 'failed_devices': 0},
          'nodes': {'node1': {'state': 'ok', 'running': True, 'installed': True, 'managed_by_pve': False,
                              'devices': [{'name': 'mpatha', 'wwid': '3600a', 'size_gb': 100, 'status': 'degraded',
                                           'active_paths': 1, 'total_paths': 2}]},
                    'node2': {'state': 'unknown', 'devices': [], 'error': 'node2 was not read within 20 s'}},
          'luns': [], 'name_conflicts': []}
    app = open_app(extra=_reads(_status([_domain()]), {('GET', f'{C1}/datacenter/storage'): (200, stores),
                                                       ('GET', f'{C1}/datacenter/multipath/status'): (200, mp)}))
    page = _open_storage(app)
    panel = page.locator('[data-cr-dc-mpath]')
    strip = page.locator('[data-cr-table="dc-storage"] .cr-table-toolbar .cr-table-title')
    title = panel.locator('.cr-panel-header .cr-panel-title')
    # the same words in capitals, size and colour as the strip of the storage table above it
    style = 'e => { const s = getComputedStyle(e); return [s.textTransform, s.fontSize, s.fontWeight, s.letterSpacing, s.color]; }'
    assert title.evaluate(style) == strip.evaluate(style)
    assert title.inner_text().strip() == 'MULTIPATH'
    assert 'as multipathd reports them' in panel.locator('.cr-panel-header').inner_text()
    panel.locator('[data-cr-dc-mp-refresh]').click()
    rows = panel.locator('[data-cr-table="dc-mpath-nodes"] tbody tr.cr-row')
    rows.first.wait_for(timeout=8000)
    assert 'degraded: 1' in panel.locator('.cr-panel-header').inner_text()
    node1 = rows.filter(has_text='node1')
    chev = node1.locator('.cr-dc-mp-chev')
    assert chev.count() == 1
    closed = chev.inner_html()
    node1.click()
    page.locator('[data-cr-row-detail="node1"]').wait_for(timeout=5000)
    assert chev.inner_html() != closed
    # the columns fill the table: the last one, the chevron, ends at its frame, no strip beside it
    wrap = panel.locator('[data-cr-table="dc-mpath-nodes"]')
    assert 0 <= sum(_box(wrap)) - sum(_box(wrap.locator('thead th').last)) <= 4
    assert not app.errors, app.errors
