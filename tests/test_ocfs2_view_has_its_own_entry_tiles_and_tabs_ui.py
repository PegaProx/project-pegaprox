"""OCFS2 as a view of its own in Corporate Redesigned (web/src/cr_ocfs2.js, datacenter.js, cr_datacenter.js).

Datacenter has an OCFS2 entry right under Storage, in the redesign only and for storage.view only.
The view shows one domain at a time: six tiles, an attention line and tabs, Datastores first. Every
tab stays mounted, so the tested-kernel list is read once and a tab switch reads nothing. The tile
figures never turn a figure the status does not carry into 0; the findings are one row per code,
severity and datastore with the nodes that reported them. Datacenter > Storage of the redesign is a
kit table that keeps the three-way gate on Delete (lock, not read yet, Delete).

Source checks read web/src; the pure part of the module is run with node. The runtime tests drive
the built bundle in headless Chromium with the fake server of the OCFS2 panel tests and skip where
Playwright is not installed.
MK Dec 2026
"""
import json
import os
import re

import pytest

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    C1, OC, _domain, _ds, _gets, _js, _open_dc, _open_ocfs2, _open_storage, _read, _reads, _status, _tab, browser, open_app)


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


# --- the pure part ----------------------------------------------------------------------------

def test_the_findings_are_one_row_per_code_and_the_worst_come_first(mod):
    d = {'items': [{'code': 'paths_degraded', 'severity': 'warning', 'node': 'node2', 'message': 'one path on node2'},
                   {'code': 'paths_degraded', 'severity': 'warning', 'node': 'node1', 'message': 'one path on node1'},
                   {'code': 'paths_degraded', 'severity': 'warning', 'node': 'node1', 'message': 'again on node1'},
                   {'code': 'scripts_outdated', 'severity': 'info', 'node': 'node3', 'message': 'old scripts'},
                   {'code': 'images_growing', 'severity': 'critical', 'storage': 'san-ds1', 'message': 'grow'},
                   {'severity': 'warning', 'message': 'no code'}],
         'unknown': [{'what': 'kernel', 'node': 'node3', 'why': 'ssh'}]}
    rows = _js(mod, 'crOcHealthRows(%s)' % json.dumps(d))
    assert [(r['sev'], r['code'], r['nodes']) for r in rows] == [
        ('critical', 'images_growing', []), ('warning', 'paths_degraded', ['node1', 'node2']), ('warning', '', []),
        ('info', 'scripts_outdated', ['node3']), ('unread', 'unread', ['node3'])]
    paths = rows[1]
    assert [m['text'] for m in paths['msgs']] == ['one path on node2', 'one path on node1', 'again on node1']
    assert paths['topic'] == 'ocfs2TopicNetwork' and rows[0]['topic'] == 'ocfs2TopicDatastores'
    assert rows[4]['msgs'][0]['text'] == 'kernel · node3 · ssh'


def test_a_figure_the_status_does_not_carry_is_never_a_zero(mod):
    got = _js(mod, '''(() => { globalThis.crCompare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
        return [crOcSummary({}, []), crOcSummary({ nodes: { node1: { readable: true }, node2: { readable: false } },
            datastores: [{ storeid: 'a', size_bytes: 100, used_bytes: 40 }, { storeid: 'b' }] }, [])]; })()''')
    empty, half = got
    assert empty['stores'] == {'n': 0, 'size': None, 'used': None, 'pct': None, 'look': [], 'tone': ''}
    assert empty['heartbeat']['worst'] is None and empty['heartbeat']['seconds'] is None
    assert empty['regions'] is None and empty['kernels'] is None
    # one datastore without a size: no sum that would read as the whole
    assert half['stores']['size'] is None and half['stores']['pct'] is None
    assert (half['nodes']['read'], half['nodes']['all'], half['nodes']['unread']) == (1, 2, ['node2'])


def test_the_kernels_own_heartbeat_lines_count_on_the_heartbeat_tile(mod):
    # every node answers and the only fault is the kernel's heartbeat timeout: no OK on the tile
    d = {'state': 'critical', 'nodes': {'node1': {'readable': True}, 'node2': {'readable': True}},
         'items': [{'code': 'kmsg_hb_write_timeout', 'severity': 'critical', 'node': 'node1', 'message': 'timeout'}]}
    assert _js(mod, 'crOcHeartbeat(%s)' % json.dumps(d)) == 'critical'
    d['items'][0].update(code='kmsg_hb_io_error', severity='warning')
    assert _js(mod, 'crOcHeartbeat(%s)' % json.dumps(d)) == 'warning'
    d['items'] = []
    assert _js(mod, 'crOcHeartbeat(%s)' % json.dumps(d)) == 'ok'


def test_the_health_figures_count_what_was_not_read(mod):
    d = {'items': [], 'unknown': [{'node': 'node3', 'what': 'multipath', 'why': 'timed out'}]}
    got = _js(mod, '''(() => { globalThis.crCompare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
        const d = %s; return crOcSummary(d, crOcHealthRows(d)).health; })()''' % json.dumps(d))
    assert got == {'attention': 0, 'notes': 0, 'unread': 1, 'worst': ''}


def test_the_tabs_a_domain_shows(mod):
    got = _js(mod, '''[
        crOcTabList({ managed: true, datastores: [{ storeid: 'a' }] }, { full: true, mine: true, gate: { domain: true }, can: {} }),
        crOcTabList({ managed: true, options: {}, datastores: [] }, { full: true, mine: true, gate: {}, can: { timeouts: true, kernels: true } }),
        crOcTabList({ managed: false, kernel_pin_guard: false, aio: { pending: [{ vmid: 1 }] } }, { full: true, mine: false, gate: {}, can: {} }),
        crOcTabList({ managed: true, datastores: [] }, { full: true, mine: true, gate: { domain: true }, can: {} })]''')
    base = ['oc-datastores', 'oc-nodes', 'oc-heartbeat']
    assert got[0] == base + ['oc-health']
    assert got[1] == base + ['oc-kernels', 'oc-guests', 'oc-health', 'oc-settings']
    assert got[2] == base + ['oc-kernels', 'oc-guests', 'oc-health']
    # an empty domain of the Admin role: Settings holds its removal
    assert got[3] == base + ['oc-health', 'oc-settings']


def test_a_running_job_is_named_in_words_and_an_unknown_kind_as_given(mod):
    got = _js(mod, "[crOcKindWord(k => '<' + k + '>', 'datastore-grow'), crOcKindWord(k => k, 'something-new')]")
    assert got == ['<ocfs2KindDatastoreGrow>', 'something-new']
    # every kind the backend runs has a word
    kinds = set(re.findall(r"^OPS = \(([^)]*)\)", ''.join(_read('pegaprox', 'core', n) for n in sorted(os.listdir(
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'pegaprox', 'core'))) if n.startswith('ocfs2_')), re.M))
    names = {k for group in kinds for k in re.findall(r"'([a-z-]+)'", group)}
    table = mod[mod.index('        const CR_OC_JOB_KIND = {'):mod.index('        const crOcKindWord')]
    assert names and names <= set(re.findall(r"'([a-z-]+)': 'ocfs2Kind", table)), sorted(names)


# --- the wiring --------------------------------------------------------------------------------

def test_the_storage_list_of_the_redesign_keeps_the_gate_on_delete():
    cr = _read('web', 'src', 'cr_datacenter.js')
    fn = cr[cr.index('        function CrDcStorage('):cr.index('        function crDcMpDaemon(')]
    managed = fn.index('{managed(sid) ? (onOpenOcfs2 ? (')
    unread = fn.index(') : unread(sid) ? (')
    delete = fn.index('data-cr-dc-stor-delete={sid} onClick={() => onDelete(sid)}>')
    assert managed < unread < delete
    assert "title={t('ocfs2DeleteInPanel')}" in fn[managed:unread] and 'data-ocfs2-managed={sid}' in fn[managed:unread]
    assert "title={t('ocfs2DeleteUnread')} data-ocfs2-unread={sid}" in fn[unread:delete]
    assert fn.count('onDelete(') == 1
    dc = _read('web', 'src', 'datacenter.js')
    assert 'onDelete={deleteStorage} onOpenOcfs2={ocView ? () => setActiveSection(\'ocfs2\') : null} />' in dc
    # both reads of multipath are named, and both layouts call them
    assert dc.count('onClick={readMultipath}') == 1 and 'onRefresh={readMultipath} onSetup={openMultipathSetup}' in dc
    assert dc.count('onClick={openMultipathSetup}') == 1


def test_every_domain_and_tab_stays_mounted_and_is_only_hidden(mod):
    dom = mod[mod.index('        function CrOcDomain('):mod.index('        function CrOcfs2(')]
    assert '<div key={id} role="tabpanel" className="cr-oc-tabpanel" data-cr-oc-tab={id} aria-label={label[id]} hidden={id !== current}>' in dom
    view = mod[mod.index('        function CrOcfs2('):]
    assert 'hidden={!picked || d !== picked}' in view and '{domains.map(d => (' in view
    css = _read('web', 'index.html.original')
    assert '.cr-oc-domain[hidden], body[data-layout="corporate"][data-corp-variant="redesigned"] .cr-oc-tabpanel[hidden] { display: none !important; }' in css


# --- runtime -----------------------------------------------------------------------------------

def test_runtime_the_entry_is_under_storage_and_tabs_read_nothing(open_app):
    reads = _reads(_status([_domain()]), {('GET', '/api/ocfs2/kernels'): (200, {'kernels': [], 'shipped': []})})
    app = open_app(extra=reads)
    page = _open_ocfs2(app)
    names = page.locator('.corp-subnav-item').all_inner_texts()
    names = [n.strip() for n in names]
    assert names.index('OCFS2') == names.index('Storage') + 1
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.locator('[data-cr-oc-ds="san-ds1"]').wait_for(timeout=8000)
    # the tiles, Datastores open, the other tabs mounted and hidden
    assert dom.locator('[data-cr-oc-tiles] [data-cr-stat]').count() == 6
    assert dom.locator('[data-cr-tab="oc-datastores"]').get_attribute('aria-selected') == 'true'
    assert dom.locator('[data-cr-oc-tab="oc-guests"]').get_attribute('hidden') is not None
    # every tab is mounted at the open: the tested kernel list is read once, before its tab was ever shown
    kernels = lambda: [p for m, p in app.server.calls if m == 'GET' and p.startswith('/api/ocfs2/kernels')]  # noqa: E731
    for _ in range(80):
        if kernels():
            break
        page.wait_for_timeout(100)
    # and a second read, if one came, would have come by now
    page.wait_for_timeout(400)
    assert kernels() == ['/api/ocfs2/kernels']
    tabs = dom.locator('[role="tab"]').evaluate_all('xs => xs.map(x => x.dataset.crTab.slice(3))')
    assert tabs == ['datastores', 'nodes', 'heartbeat', 'kernels', 'guests', 'health', 'settings']
    calls = len(app.server.calls)
    # a switch through every tab, the Kernels tab too, and back reads nothing
    for tab in tabs[1:] + ['kernels', 'datastores']:
        _tab(dom, tab)
    page.wait_for_timeout(500)
    assert [c for c in app.server.calls[calls:] if c[1].startswith(OC) or c[1].startswith('/api/ocfs2')] == []
    assert kernels() == ['/api/ocfs2/kernels']
    # the attention line opens Health
    dom.locator('[data-cr-oc-attention-show]').click()
    assert dom.locator('[data-cr-oc-tab="oc-health"]').is_visible()
    assert dom.locator('[data-cr-oc-attention]').count() == 0
    assert not app.errors, app.errors


def test_runtime_without_storage_view_there_is_no_entry(open_app):
    app = open_app(admin=False, permissions=['node.view', 'vm.view'], extra=_reads(_status([_domain()])))
    page = _open_dc(app)
    page.locator('.corp-subnav-item').first.wait_for(timeout=8000)
    assert 'OCFS2' not in [n.strip() for n in page.locator('.corp-subnav-item').all_inner_texts()]
    assert not app.errors, app.errors


def test_runtime_the_health_tile_says_what_was_not_read_rather_than_nothing_to_report(open_app):
    d = _domain(state='ok', items=[], unknown=[{'node': 'node3', 'what': 'multipath', 'why': 'timed out'}])
    app = open_app(extra=_reads(_status([d])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    tile = dom.locator('[data-cr-stat="oc-health"]').inner_text()
    assert 'not read: 1' in tile and 'Nothing to report' not in tile, tile
    assert not app.errors, app.errors


HEALTHY_ON_NODE1 = {'state': 'ok', 'running': True, 'installed': True, 'managed_by_pve': False,
                   'devices': [{'name': 'mpatha', 'wwid': '3600a', 'size_gb': 100, 'status': 'healthy',
                                'active_paths': 2, 'total_paths': 2}]}
NOT_READ = {'state': 'unknown', 'devices': [], 'error': 'was not read within 20 s'}


# one node read with a healthy device and one not read; no node read, so no device counted at all
@pytest.mark.parametrize('nodes, total', [({'node1': HEALTHY_ON_NODE1, 'node2': NOT_READ}, 1),
                                          ({'node1': NOT_READ, 'node2': NOT_READ}, 0)], ids=['one-read', 'none-read'])
def test_runtime_multipath_gives_no_all_clear_while_a_node_was_not_read(open_app, nodes, total):
    stores = [{'storage': 'san-ds1', 'type': 'dir', 'path': '/mnt/pve/san-ds1', 'content': 'images', 'shared': 1}]
    unknown = sum(1 for n in nodes.values() if n['state'] == 'unknown')
    mp = {'summary': {'total_nodes': 2, 'nodes_with_multipath': 2 - unknown, 'nodes_unknown': unknown, 'nodes_error': 0,
                      'total_devices': total, 'healthy_devices': total, 'degraded_devices': 0, 'failed_devices': 0},
          'nodes': nodes, 'luns': [], 'name_conflicts': []}
    app = open_app(extra=_reads(_status([_domain()]), {('GET', f'{C1}/datacenter/storage'): (200, stores),
                                                       ('GET', f'{C1}/datacenter/multipath/status'): (200, mp)}))
    page = _open_storage(app)
    sec = page.locator('[data-cr-dc-mpath]')
    sec.locator('[data-cr-dc-mp-refresh]').click()
    sec.locator('[data-cr-table="dc-mpath-nodes"] tbody tr').first.wait_for(timeout=8000)
    line = sec.locator('.cr-dc-mp-titleline').inner_text()
    assert 'not all read' in line and 'all healthy' not in line, line
    assert not app.errors, app.errors


def test_runtime_a_refresh_that_fails_takes_the_all_clear_back(open_app):
    # the read before stays on screen, said to be that, and without its all healthy
    stores = [{'storage': 'san-ds1', 'type': 'dir', 'path': '/mnt/pve/san-ds1', 'content': 'images', 'shared': 1}]
    mp = {'summary': {'total_nodes': 1, 'nodes_with_multipath': 1, 'nodes_unknown': 0, 'nodes_error': 0, 'total_devices': 1,
                      'healthy_devices': 1, 'degraded_devices': 0, 'failed_devices': 0},
          'nodes': {'node1': HEALTHY_ON_NODE1}, 'luns': [], 'name_conflicts': []}
    route = ('GET', f'{C1}/datacenter/multipath/status')
    app = open_app(extra=_reads(_status([_domain()]), {('GET', f'{C1}/datacenter/storage'): (200, stores), route: (200, mp)}))
    page = _open_storage(app)
    sec = page.locator('[data-cr-dc-mpath]')
    sec.locator('[data-cr-dc-mp-refresh]').click()
    sec.locator('[data-cr-table="dc-mpath-nodes"] tbody tr').first.wait_for(timeout=8000)
    assert 'all healthy' in sec.locator('.cr-dc-mp-titleline').inner_text()
    assert sec.locator('[data-cr-nc-for="dc-mp-stale"]').count() == 0
    app.server.extra[route] = (500, {'error': 'the nodes did not answer'})
    sec.locator('[data-cr-dc-mp-refresh]').click()
    sec.locator('[data-cr-nc-for="dc-mp-stale"]').wait_for(timeout=8000)
    line = sec.locator('.cr-dc-mp-titleline').inner_text()
    assert 'refresh failed' in line and 'all healthy' not in line, line
    # a refresh that answers again clears it
    app.server.extra[route] = (200, mp)
    sec.locator('[data-cr-dc-mp-refresh]').click()
    page.wait_for_function("""() => !document.querySelector('[data-cr-dc-mpath] [data-cr-nc-for="dc-mp-stale"]')""", timeout=8000)
    assert 'all healthy' in sec.locator('.cr-dc-mp-titleline').inner_text()
    assert not app.errors, app.errors


def test_runtime_the_storage_page_reads_multipath_on_a_click_and_opens_a_node(open_app):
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
    sec = page.locator('[data-cr-dc-mpath]')
    assert sec.locator('[data-cr-nc-state="info"]').count() == 1
    assert not _gets(app, '/multipath/status') and not [p for m, p in app.server.calls if p.endswith('/multipath/status')]
    sec.locator('[data-cr-dc-mp-refresh]').click()
    rows = sec.locator('[data-cr-table="dc-mpath-nodes"] tbody tr')
    rows.first.wait_for(timeout=8000)
    assert 'degraded: 1' in sec.locator('.cr-dc-mp-titleline').inner_text()
    assert sec.locator('[data-cr-stat="mp-failed"] .cr-stat-value').inner_text().strip() == '0'
    rows.filter(has_text='node1').click()
    detail = sec.locator('[data-cr-row-detail="node1"]')
    assert '/dev/mapper/mpatha' in detail.inner_text() and '1 of 2' in detail.inner_text()
    # the managed datastore of the list leads to the view
    page.locator('[data-cr-dc-ocfs2-link] button').click()
    page.locator('[data-cr-oc-domain="ppexample012"]').wait_for(timeout=8000)
    assert not app.errors, app.errors
