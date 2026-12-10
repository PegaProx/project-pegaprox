"""The tabs of the OCFS2 view in Corporate Redesigned hold kit tables and dialogs (web/src/cr_ocfs2.js,
cr_ocfs2_ops.js, cr_updates.js, cr_nodecfg.js).

Every list of a tab is a table with one line per row; what a row has in detail opens under it.
The health list holds one line per code, severity and datastore with the nodes that reported it, and
a filter by severity. The LUN picker shows a LUN on one line with why it cannot be used, and every
refusal once a click away. A form that takes the password (a tested kernel, the pin guard, the guest
disk timeouts) sits in a dialog; Plan again and Start sit in the footer of a plan dialog. The pill
style the old panel had is gone.

Source checks read web/src; the pure part of the module is run with node. The runtime tests drive
the built bundle in headless Chromium with the fake server of the OCFS2 panel tests and skip where
Playwright is not installed.
MK Dec 2026
"""
import json
import re

import pytest

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    DIGEST, JOB_ID, OC, _domain, _js, _lun_entry, _open_dc, _open_ocfs2, _plan, _read, _reads, _status, _tab, browser, open_app,
    wwid)
from test_corp_redesigned_datacenter_ui import LAYOUT, _DcServer  # noqa: E402
from test_corp_redesigned_guard_ui import _GuardApp  # noqa: E402


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


@pytest.fixture(scope='module')
def ops():
    return _read('web', 'src', 'cr_ocfs2_ops.js')


def _fn(src, name):
    start = src.index(f'\n        function {name}(') + 1
    return src[start:src.index('\n        }\n', start) + 10]


# --- the pure part ----------------------------------------------------------------------------

def test_the_refusals_of_a_lun_are_one_per_code_with_the_nodes_the_worst_first(mod):
    refusals = [{'code': 'lun_single_path', 'severity': 'warning', 'node': 'node3', 'message': 'one path on node3'},
                {'code': 'lun_has_ocfs2', 'severity': 'refusal', 'node': 'node1', 'message': 'holds an OCFS2 on node1'},
                {'code': 'lun_has_ocfs2', 'severity': 'refusal', 'node': 'node2', 'message': 'holds an OCFS2 on node2'},
                {'code': 'lun_has_ocfs2', 'severity': 'refusal', 'node': 'node1', 'message': 'holds an OCFS2 on node1'},
                {'severity': 'refusal', 'message': 'no code'}]
    got = _js(mod, 'crOcLunRefusals(%s)' % json.dumps(refusals))
    assert [(r['code'], r['severity'], r['node']) for r in got] == [('lun_has_ocfs2', 'refusal', 'node1, node2'), ('', 'refusal', ''),
                                                                    ('lun_single_path', 'warning', 'node3')]
    # the first message stands for the line, every message of the code is kept for its title
    assert got[0]['message'] == 'holds an OCFS2 on node1' and got[0]['all'] == ['holds an OCFS2 on node1', 'holds an OCFS2 on node2']
    assert _js(mod, '[crOcLunRefusals(null), crOcLunRefusals([1, "x"])]') == [[], []]


def test_each_short_word_of_a_refusal_names_a_code_the_server_sends(mod):
    table = mod[mod.index('        const CR_OC_LUN_WHY = {'):mod.index('        const crOcLunWhy')]
    codes = re.findall(r'(lun_[a-z_]+): \'ocfs2LunWhy', table)
    backend = _read('pegaprox', 'core', 'ocfs2_eval.py') + _read('pegaprox', 'core', 'ocfs2_flows.py')
    assert len(codes) >= 20
    for code in codes:
        assert f"'{code}'" in backend, code
    assert _js(mod, "[crOcLunWhy('lun_is_lvm_pv'), crOcLunWhy('toString'), crOcLunWhy(null)]") == ['ocfs2LunWhyLvm', '', '']


# --- the wiring --------------------------------------------------------------------------------

def test_plan_again_and_start_go_into_the_footer_of_the_dialog(mod):
    upd = _read('web', 'src', 'cr_updates.js')
    dialog = _fn(upd, 'CrUpdDialog')
    assert '<CrUpdFootCtx.Provider value={slot}>{children}</CrUpdFootCtx.Provider>' in dialog
    assert '{footer}<span className="cr-upd-foot-slot" ref={setSlot} />' in dialog
    assert 'return slot ? ReactDOM.createPortal(children, slot) : children;' in _fn(upd, 'CrUpdFoot')
    flow = _fn(mod, 'CrOcFlow')
    foot = flow[flow.index('<CrUpdFoot>'):flow.index('</CrUpdFoot>')]
    assert 'data-cr-oc-replan={op}' in foot and 'data-cr-oc-start={op}' in foot
    assert '.cr-upd-foot-slot { display: contents; }' in _read('web', 'index.html.original')


def test_a_form_that_takes_the_password_sits_in_a_dialog(ops):
    for name, hook in (('CrOcKernels', 'data-cr-oc-kernel-password'), ('CrOcKernelGuard', 'data-cr-oc-kq-guard-password'),
                       ('CrOcGuestTimeouts', 'data-cr-oc-timeouts-password')):
        fn = _fn(ops, name)
        dialog = fn[fn.index('<CrUpdDialog id='):fn.index('</CrUpdDialog>')]
        assert fn.count(hook) == 1, name
        if hook in dialog:
            continue
        # the kernels build the field once and put it into the body of their dialog, for each kind of change
        field = fn[fn.index('const pw = ('):]
        assert field.index(hook) < field.index(');') and fn.count('{pw}') == dialog.count('{pw}') == 2, name


def test_the_domain_options_save_through_the_edit_bar_of_the_kit(mod):
    options = _fn(mod, 'CrOcOptions')
    assert "saveProps={{ 'data-cr-oc-options-save': '' }}" in options and '<CrNcEditBar id={`oc-options-${d.domain}`}' in options
    bar = _fn(_read('web', 'src', 'cr_nodecfg.js'), 'CrNcEditBar')
    # the hook goes on before the kit's own, which it cannot replace
    assert '{...(saveProps || {})} data-cr-nc-save={id}>' in bar


def test_the_pill_style_of_the_old_panel_is_gone(mod, ops):
    assert 'cr-oc-chip' not in mod and 'cr-oc-chip' not in ops
    assert 'cr-oc-chip' not in _read('web', 'index.html.original')


# --- runtime -----------------------------------------------------------------------------------

G = 1024 ** 3


def _rich():
    """A domain with something in every tab: members, scripts, network, heartbeat, regions, kernels, hints, findings."""
    d = _domain(items=[
        {'code': 'paths_degraded', 'severity': 'warning', 'node': 'node2', 'message': 'A LUN runs on one path on node2.'},
        {'code': 'paths_degraded', 'severity': 'warning', 'node': 'node3', 'message': 'A LUN runs on one path on node3.'},
        {'code': 'scripts_outdated', 'severity': 'info', 'node': 'node2', 'message': 'node2 runs scripts 2.'},
        {'code': 'disk_cache_unsafe', 'severity': 'warning', 'storage': 'san-ds1', 'vmid': 101, 'message': 'cache=unsafe'}],
        unknown=[{'what': 'multipath', 'node': 'node3', 'why': 'timed out'}])
    regions = {'count': 2, 'target': 4, 'max': 32, 'tolerance': 0, 'per_array': {'array-a': 1, 'array-b': 1}, 'verdict': 'spread',
               'as_planned': True, 'candidates': [],
               'list': [{'position': n + 1, 'wwid': wwid(n + 1), 'uuid': f'{n + 1:032x}', 'role': 'heartbeat', 'array': f'array-{"ab"[n]}',
                         'array_source': 'admin', 'nodes': {f'node{i}': {'state': 'live', 'num': n} for i in (1, 2, 3)}} for n in range(2)]}
    hb = {f'node{i}': {'source': 'watch', 'dead_ms': 60000, 'margin': 1, 'worst_pct': 5.0 * i,
                       'regions': [{'uuid': f'{n + 1:032x}', 'num': n, 'wwid': wwid(n + 1), 'now_ms': 300 * i, 'peak_1h_ms': 900,
                                    'peak_24h_ms': 2000, 'quorum': True, 'failed': False} for n in range(2)]} for i in (1, 2, 3)}
    net = {'o2net': {'node1': {'node2': {'mtu': 9000, 'small': 0, 'large': 0}}}}
    d['views'] = {'ocfs2_regions': regions, 'ocfs2_watch': {'heartbeat': {'nodes': hb}, 'network': net}}
    d['members'] = [{'node': f'node{i}', 'number': i} for i in (1, 2, 3)]
    d['nodes'] = {f'node{i}': {'readable': True, 'online': i != 3, 'error': None} for i in (1, 2, 3)}
    d['dead_time'] = {'mode': 'standard', 'threshold': 31, 'seconds': 60, 'fast_allowed': False, 'fast_why': 'not_spread',
                      'fast_ack': False, 'budget_s': 40, 'fast_seconds': 24, 'standard_seconds': 60}
    return d


ONE_LINE = 34


def _look(page):
    return page.evaluate('''() => ({
        page: document.documentElement.scrollWidth - window.innerWidth,
        tabs: [...document.querySelectorAll('.cr-oc-domain:not([hidden]) .cr-tabs')].map(e => e.scrollWidth - e.clientWidth),
        rows: [...document.querySelectorAll('.cr-oc-domain:not([hidden]) .cr-oc-tabpanel:not([hidden]) tr.cr-row')]
            .filter(e => e.offsetParent).map(e => Math.round(e.getBoundingClientRect().height)),
        inner: [...document.querySelectorAll('.cr-oc-domain:not([hidden]) .cr-oc-tabpanel:not([hidden]) .cr-table-scroll')]
            .filter(e => e.offsetParent).map(e => e.scrollWidth - e.clientWidth),
        pills: document.querySelectorAll('.cr-oc-chip').length,
    })''')


@pytest.mark.parametrize('theme,width,height', [('dark', 1366, 768), ('light', 1600, 1000)])
def test_runtime_every_tab_fits_the_window_with_one_line_rows(browser, theme, width, height):
    reads = _reads(_status([_rich()]), {('GET', '/api/ocfs2/kernels'): (200, {'kernels': [], 'shipped': []})})
    app = _GuardApp(browser, _DcServer(layout=LAYOUT, extra=reads), corp_theme=theme, viewport=(width, height))
    try:
        page = _open_ocfs2(app)
        dom = page.locator('[data-cr-oc-domain="ppexample012"]')
        dom.locator('[data-cr-oc-ds="san-ds1"]').wait_for(timeout=8000)
        tabs = dom.locator('[role="tab"]').evaluate_all('xs => xs.map(x => x.dataset.crTab)')
        assert tabs[:3] == ['oc-datastores', 'oc-nodes', 'oc-heartbeat'] and 'oc-health' in tabs
        for tab in tabs:
            dom.locator(f'[data-cr-tab="{tab}"]').click()
            page.wait_for_timeout(250)
            got = _look(page)
            assert got['page'] == 0 and got['tabs'] == [0], (tab, got)
            assert not got['rows'] or max(got['rows']) <= ONE_LINE, (tab, got)
            assert not any(got['inner']), (tab, got)
            assert got['pills'] == 0, tab
        assert not app.errors, app.errors
    finally:
        app.close()


def test_runtime_health_lists_a_finding_once_and_filters_by_severity(open_app):
    app = open_app(extra=_reads(_status([_rich()])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    # the tile opens Health on what needs attention: the two warnings
    dom.locator('[data-cr-stat="oc-health"]').click()
    health = dom.locator('[data-cr-oc-items="domain-ppexample012"]')
    health.wait_for(timeout=5000)
    chips = health.locator('[data-cr-oc-health-chip]')
    assert chips.evaluate_all('xs => xs.map(x => [x.dataset.crOcHealthChip, x.getAttribute("aria-pressed")])') == [
        ['attention', 'true'], ['notes', 'false'], ['unread', 'false'], ['all', 'false']]
    assert chips.evaluate_all('xs => xs.map(x => x.querySelector(".cr-seg-n").textContent)') == ['2', '1', '1', '4']
    rows = health.locator('tr[data-cr-oc-item]')
    # the worst first, then by topic: Guests before Network
    assert rows.evaluate_all('xs => xs.map(x => [x.dataset.crOcItem, x.dataset.crOcSev])') == [
        ['disk_cache_unsafe', 'warning'], ['paths_degraded', 'warning']]
    # one line for both nodes; a click shows what each one said
    paths = health.locator('tr[data-cr-oc-item="paths_degraded"]')
    assert 'node2, node3' in paths.inner_text() and paths.locator('.cr-badge').count() == 1
    paths.locator('td').first.click()
    detail = health.locator('.cr-oc-detail li')
    assert [' '.join(t.split()) for t in detail.all_inner_texts()] == ['node2 A LUN runs on one path on node2.',
                                                                         'node3 A LUN runs on one path on node3.']
    health.locator('[data-cr-oc-health-chip="all"]').click()
    assert rows.evaluate_all('xs => xs.map(x => x.dataset.crOcSev)') == ['warning', 'warning', 'info', 'unread']
    assert 'multipath · node3 · timed out' in health.locator('tr[data-cr-oc-item="unread"]').inner_text()
    assert not app.errors, app.errors


def test_runtime_the_members_keep_remove_and_remove_as_dead_in_their_menu(open_app):
    app = open_app(extra=_reads(_status([_rich()])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'nodes')
    members = dom.locator('[data-cr-oc-nodes="ppexample012"]')
    assert members.locator('[data-cr-oc-add-node="ppexample012"]').count() == 1
    assert members.locator('tr[data-cr-oc-member]').evaluate_all('xs => xs.map(x => x.dataset.crOcMember)') == ['node1', 'node2', 'node3']
    # three nodes: Remove stays off and says why; node3 is offline, so it can go as dead
    members.locator('[data-cr-oc-menu-open="node:node3"]').click()
    menu = page.locator('[data-cr-oc-menu-of="node:node3"]')
    remove = menu.locator('[data-cr-oc-remove-node="node3"]')
    assert remove.is_disabled() and remove.get_attribute('title')
    menu.locator('[data-cr-oc-dead-node="node3"]').click()
    page.locator('[data-cr-upd-dialog="oc-node-dead"]').wait_for(timeout=8000)
    page.keyboard.press('Escape')
    members.locator('[data-cr-oc-menu-open="node:node1"]').click()
    assert page.locator('[data-cr-oc-menu-of="node:node1"] [data-cr-oc-dead-node]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_plan_dialog_has_start_in_its_footer_and_cancel_until_the_job(open_app):
    done = dict(_plan('scripts-update'), steps=[{'id': f's{i}', 'text': f'step {i}'} for i in range(8)])
    job = {'id': JOB_ID, 'kind': 'scripts-update', 'state': 'done', 'error': '', 'created_at': '2026-12-02T08:00:00+00:00',
           'finished_at': None, 'started_by': 'admin', 'steps': []}
    app = open_app(extra=_reads(_status([_rich()]), {
        ('GET', f'{OC}/plan'): (200, done), ('POST', f'{OC}/scripts'): (202, {'success': True, 'job_id': JOB_ID, 'job': job}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, job)}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'nodes')
    dom.locator('[data-cr-oc-scripts-update]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-scripts-update"]')
    start = dlg.locator('footer.cr-sb-dfoot [data-cr-oc-start="scripts-update"]')
    start.wait_for(timeout=8000)
    assert dlg.locator('footer.cr-sb-dfoot [data-cr-oc-replan="scripts-update"]').count() == 1
    # the primary action is the last one; a long job folds its steps
    assert dlg.locator('footer.cr-sb-dfoot button').last.get_attribute('data-cr-oc-start') == 'scripts-update'
    assert dlg.locator('[data-cr-oc-plan-steps]').locator('xpath=ancestor::details').get_attribute('open') is None
    close = dlg.locator('[data-cr-oc-dialog-close="scripts-update"]')
    assert close.inner_text().strip() == 'Cancel'
    start.click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert close.inner_text().strip() == 'Close'
    assert app.server.bodies[f'{OC}/scripts'][-1] == {'digest': DIGEST}
    assert not app.errors, app.errors


def test_runtime_the_lun_picker_shows_a_lun_on_one_line_and_each_refusal_once(open_app):
    def refused(w, code, text):
        return [{'code': code, 'severity': 'refusal', 'node': n, 'message': f'{w} {text} on {n}.'} for n in ('node1', 'node2', 'node3')]
    lvm, ocfs = wwid(0x40), wwid(0x41)
    luns = {'luns': [_lun_entry(lvm, 100 * G, 's40', eligible=False, refusals=refused(lvm, 'lun_is_lvm_pv', 'is an LVM physical volume')),
                     _lun_entry(ocfs, 100 * G, 's41', eligible=False, refusals=refused(ocfs, 'lun_has_ocfs2', 'holds an OCFS2'))],
            'nodes': {}, 'unread_clusters': [], 'unread_other_clusters': 0}
    app = open_app(extra=_reads(_status([_rich()]), {('GET', f'{OC}/luns'): (200, luns)}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.locator('[data-cr-oc-add]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-datastore-create"]')
    dlg.locator('[data-cr-oc-luns]').wait_for(timeout=8000)
    # nothing can be picked: said above the list, which keeps each LUN on one line
    warn = dlg.locator('[data-cr-nc-for="oc-luns-none"]')
    assert warn.count() == 1 and warn.locator('button').inner_text().strip() == 'Read the LUNs again'
    heights = dlg.locator('[data-cr-oc-lun] > tr:first-child').evaluate_all('xs => xs.map(x => Math.round(x.getBoundingClientRect().height))')
    assert len(heights) == 2 and max(heights) <= ONE_LINE
    row = dlg.locator(f'[data-cr-oc-lun="{lvm}"]')
    assert row.locator('[data-cr-oc-lun-why]').inner_text() == 'an LVM physical volume'
    assert row.locator('[data-cr-oc-lun-badge]').get_attribute('data-cr-oc-lun-badge') == 'refused'
    assert row.locator(f'[data-cr-oc-lun-more="{lvm}"]').inner_text().strip() == 'Details (1)'
    assert row.locator('[data-cr-oc-item]').count() == 1 and not row.locator('[data-cr-oc-item]').is_visible()
    row.locator(f'[data-cr-oc-lun-more="{lvm}"]').click()
    item = row.locator('[data-cr-oc-item="lun_is_lvm_pv"]')
    assert item.is_visible() and 'node1, node2, node3' in item.inner_text()
    # each node said it in its own words: all of them show, not the first alone
    assert item.locator('[data-cr-oc-item-msg]').all_inner_texts() == [
        f'{lvm} is an LVM physical volume on {n}.' for n in ('node1', 'node2', 'node3')]
    assert row.locator('[data-cr-oc-paths]').count() == 3
    assert not app.errors, app.errors


def test_runtime_a_heartbeat_row_opens_its_regions(open_app):
    app = open_app(extra=_reads(_status([_rich()])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    dom.wait_for(timeout=8000)
    _tab(dom, 'heartbeat')
    writes = dom.locator('[data-cr-oc-hb-timing="ppexample012"]')
    assert writes.locator('tr[data-cr-oc-hb-node]').evaluate_all('xs => xs.map(x => x.dataset.crOcHbTone)') == ['success', 'success', 'success']
    assert writes.locator('[data-cr-oc-hb-table]').count() == 0
    writes.locator('tr[data-cr-oc-hb-node="node2"] td').first.click()
    assert writes.locator('[data-cr-oc-hb-table] [data-cr-oc-hb-row]').evaluate_all('xs => xs.map(x => x.dataset.crOcHbRow)') == [
        'node2:0', 'node2:1']
    # the dead time with its change beside the writes, the regions under both
    dead = dom.locator('[data-cr-nc-sec="oc-dead-ppexample012"]')
    assert dead.locator('[data-cr-oc-dead-change="ppexample012"]').inner_text().strip() == 'Change...'
    assert '60 s' in dead.locator('[data-cr-oc-dead-time="standard"]').inner_text()
    assert dom.locator('[data-cr-oc-regions="ppexample012"]').get_attribute('data-cr-oc-regions-state') == 'spread'
    assert not app.errors, app.errors
