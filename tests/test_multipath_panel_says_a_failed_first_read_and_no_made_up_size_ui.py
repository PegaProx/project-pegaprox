"""The Multipath panel of Datacenter > Storage (web/src/cr_datacenter.js) and the tiles of the OCFS2 view in Corporate Redesigned.

The six tiles of the OCFS2 view stand in two rows of three where the view is narrower than 780 px, and
fit as many as there is room for where it is wider.

A first Refresh that fails is said as a failed read with Refresh next to it, not as "not read yet",
which the panel says only before any read. A device whose size the probe did not report comes as 0
bytes from the parser: that is shown as a dash, and a reported size in the units the rest of the
redesign uses.

The runtime tests drive the built bundle in headless Chromium with the fake server of the OCFS2 panel
tests and skip where Playwright is not installed. MK Dec 2026
"""
from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    C1, _domain, _open_ocfs2, _open_storage, _reads, _status, browser, open_app)

STORES = [{'storage': 'san-ds1', 'type': 'dir', 'path': '/mnt/pve/san-ds1', 'content': 'images', 'shared': 1}]
ROUTE = ('GET', f'{C1}/datacenter/multipath/status')


def _device(name, size_bytes):
    return {'name': name, 'wwid': f'3600a{name}', 'size_bytes': size_bytes,
            'size_gb': round(size_bytes / 1024 ** 3, 2) if size_bytes else 0, 'status': 'healthy',
            'active_paths': 2, 'total_paths': 2}


MP = {'summary': {'total_nodes': 1, 'nodes_with_multipath': 1, 'nodes_unknown': 0, 'nodes_error': 0, 'total_devices': 2,
                  'healthy_devices': 2, 'degraded_devices': 0, 'failed_devices': 0},
      'nodes': {'node1': {'state': 'ok', 'running': True, 'installed': True, 'managed_by_pve': False,
                          'devices': [_device('mpatha', 100 * 1024 ** 3), _device('mpathb', 0)]}},
      'luns': [], 'name_conflicts': []}


def test_runtime_a_first_read_that_fails_says_so_with_refresh(open_app):
    app = open_app(extra=_reads(_status([_domain()]), {('GET', f'{C1}/datacenter/storage'): (200, STORES),
                                                       ROUTE: (500, {'error': 'the nodes did not answer'})}))
    page = _open_storage(app)
    sec = page.locator('[data-cr-dc-mpath]')
    assert sec.locator('[data-cr-nc-for="dc-mpath"]').get_attribute('data-cr-nc-state') == 'info'
    sec.locator('[data-cr-dc-mp-refresh]').click()
    failed = sec.locator('[data-cr-nc-for="dc-mpath"][data-cr-nc-state="error"]')
    failed.wait_for(timeout=8000)
    assert 'could not be read' in failed.inner_text()
    assert 'Not read yet' not in sec.inner_text()
    # its own Refresh reads again, and an answer replaces the failure
    app.server.extra[ROUTE] = (200, MP)
    failed.locator('[data-cr-nc-retry="dc-mpath"]').click()
    sec.locator('[data-cr-table="dc-mpath-nodes"] tbody tr').first.wait_for(timeout=8000)
    assert sec.locator('[data-cr-nc-for="dc-mpath"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_size_the_probe_did_not_report_is_a_dash(open_app):
    app = open_app(extra=_reads(_status([_domain()]), {('GET', f'{C1}/datacenter/storage'): (200, STORES), ROUTE: (200, MP)}))
    page = _open_storage(app)
    sec = page.locator('[data-cr-dc-mpath]')
    sec.locator('[data-cr-dc-mp-refresh]').click()
    rows = sec.locator('[data-cr-table="dc-mpath-nodes"] tbody tr')
    rows.first.wait_for(timeout=8000)
    rows.filter(has_text='node1').click()
    detail = sec.locator('[data-cr-row-detail="node1"]')
    detail.wait_for(timeout=5000)
    sizes = detail.locator('tbody tr').evaluate_all('rs => rs.map(r => [r.cells[0].textContent, r.cells[2].textContent])')
    assert sizes == [['/dev/mapper/mpatha', '100.0 GB'], ['/dev/mapper/mpathb', '-']], sizes
    assert not app.errors, app.errors


COLUMNS = """(w) => {
    const root = document.querySelector('[data-cr-oc-domain="ppexample012"]').closest('.cr-oc');
    root.style.width = w + 'px';
    const tiles = root.querySelector('[data-cr-oc-tiles]');
    return new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() =>
        done(getComputedStyle(tiles).gridTemplateColumns.split(' ').length))));
}"""


def test_runtime_the_ocfs2_tiles_stand_in_rows_of_three_in_a_narrow_view(open_app):
    app = open_app(extra=_reads(_status([_domain()])))
    page = _open_ocfs2(app)
    page.locator('[data-cr-oc-domain="ppexample012"] [data-cr-oc-tiles] [data-cr-stat]').first.wait_for(timeout=8000)
    # 640 px would fit five columns of the default rule: five tiles and one below them
    assert page.evaluate(COLUMNS, 640) == 3
    # wider, the tracks of auto-fit (empty ones collapse) hold all six in one row
    assert page.evaluate(COLUMNS, 1200) >= 6
    assert not app.errors, app.errors
