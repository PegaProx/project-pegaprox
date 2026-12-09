"""What the disks on a datastore are promised, in the OCFS2 panel (web/src/cr_ocfs2.js, cr_ocfs2_ops.js).

Each datastore row tells the virtual sizes of its volumes against its size, what they take and how
many there are, as the status look read them last; a figure the status does not know is said to be
unknown and never shown as 0, and figures of an older read say so. Past 100 % the row is marked
overcommitted, and past the datastore's own overcommit warning in the tone of a warning. Disks opens
the volumes that take the most space, read from the status cache on that click and never on a timer;
without cluster.admin the server leaves out the guests the account may not see and the dialog says
how many. The options dialog sets and clears the warning, with the server switch off as well, as the
fill limit.

Pure parts run in node, the logic of a component over stand-in hooks; the runtime tests drive the
built bundle in headless Chromium and skip where Playwright is not installed. LW Dec 2026
"""
import json
import re

import pytest

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    OC, _domain, _ds, _fn, _js, _menu, _open_ocfs2, _read, _reads, _status, browser, open_app)
from test_ocfs2_panel_state_follows_the_latest_answer_ui import HOOKS, _head, _logic, _run

GIB = 1024 ** 3
AT = 1764590000.0


@pytest.fixture(scope='module')
def mod():
    return _read('web', 'src', 'cr_ocfs2.js')


@pytest.fixture(scope='module')
def ops():
    return _read('web', 'src', 'cr_ocfs2_ops.js')


def figures(**kw):
    out = {'provisioned_bytes': 190 * GIB, 'allocated_bytes': 76 * GIB, 'volume_count': 6, 'provisioned_pct': 190.0,
           'provisioned_at': AT, 'provisioned_stale': False, 'provisioned_why': None}
    out.update(kw)
    return out


UNKNOWN = {'provisioned_bytes': None, 'allocated_bytes': None, 'volume_count': None, 'provisioned_pct': None,
           'provisioned_at': None, 'provisioned_stale': False, 'provisioned_why': 'the storage list of Proxmox VE could not be read'}


# --- the pure parts ----------------------------------------------------------------------------

def test_the_figures_are_taken_in_the_shapes_the_status_sends(mod):
    cases = [dict(figures(), options={'overcommit_warn': 150}), dict(figures(provisioned_pct=120.0), options={'overcommit_warn': None}),
             figures(provisioned_pct=90.0), dict(figures(), options={'overcommit_warn': 190}), UNKNOWN,
             {'provisioned_bytes': '5', 'allocated_bytes': -1, 'volume_count': 1.5, 'provisioned_pct': 'x', 'provisioned_stale': 'yes'}]
    got = _js(mod, '%s.map(crOcProvisionedOf)' % json.dumps(cases))
    assert got[0] == {'prov': 190 * GIB, 'alloc': 76 * GIB, 'pct': 190.0, 'count': 6, 'at': AT, 'stale': False, 'why': '', 'warn': 150,
                      'over': True, 'high': True}
    # past the size without a warning set: overcommitted, no warning
    assert (got[1]['over'], got[1]['high'], got[1]['warn']) == (True, False, None)
    assert (got[2]['over'], got[2]['high']) == (False, False)
    # the warning is past it, not at it
    assert (got[3]['over'], got[3]['high']) == (True, False)
    assert got[4] == {'prov': None, 'alloc': None, 'pct': None, 'count': None, 'at': None, 'stale': False,
                      'why': UNKNOWN['provisioned_why'], 'warn': None, 'over': False, 'high': False}
    # a figure in another shape is no figure
    assert {k: got[5][k] for k in ('prov', 'alloc', 'count', 'pct', 'stale', 'over')} == \
        {'prov': None, 'alloc': None, 'count': None, 'pct': None, 'stale': False, 'over': False}


def test_the_warning_goes_out_as_a_whole_number_or_null_and_only_when_it_changed(mod):
    stored = {'fill_limit': 90, 'preallocation': 'off', 'guest_trim': False, 'space_reclaim': 'daily', 'subclusters': False,
              'overcommit_warn': None}
    got = _js(mod, '''[{ overcommit_warn: 150 }, { overcommit_warn: null }, { overcommit_warn: '150' }, { overcommit_warn: 150.5 },
        { overcommit_warn: undefined }].map(e => crOcStoreOptionsBody(e, %s))
        .concat([crOcStoreOptionsBody({ overcommit_warn: null }, { ...%s, overcommit_warn: 300 })])''' % (json.dumps(stored), json.dumps(stored)))
    assert got == [{'overcommit_warn': 150}, {}, {}, {}, {}, {'overcommit_warn': None}]
    got = _js(mod, "[crOcStoredOptions({ options: { overcommit_warn: 250 } }).overcommit_warn, crOcStoredOptions({ options: { overcommit_warn: '250' } }).overcommit_warn]")
    assert got == [250, None]


def test_the_disks_open_only_through_the_part_with_a_storage_id_and_disks_to_list(mod, ops):
    row = _fn(mod, 'crOcStoreView')
    assert ("const disks = crOcPart('CrOcVolumesDialog') && CR_OC_STOREID_RE.test(sid) && prov.count > 0\n"
            "                ? () => onOpen({ kind: 'ops', part: 'CrOcVolumesDialog', d, ds: raw }) : null;") in row
    # the line is no action of the menu: whoever sees the panel may open it
    assert 'const menu = mine ? [' in row and 'CrOcVolumesDialog' not in row[row.index('const menu = mine ? ['):row.index('] : [];')]
    dlg = _fn(ops, 'CrOcVolumesDialog')
    # the cache, on open, once, and nothing on a timer
    assert "await crOcCall(getAuthHeaders, 'GET', `${crOcBase(clusterId)}/datastores/${encodeURIComponent(storeid)}/volumes`);" in dlg
    assert 'useEffect(() => { read(); }, []);' in dlg and 'setTimeout' not in dlg and 'setInterval' not in dlg
    assert '\u2014' not in mod and '\u2014' not in ops


# --- the options dialog ------------------------------------------------------------------------

def _options(mod, scenario):
    logic = _logic(mod, 'CrOcStoreOptionsDialog', '\n            const alloc = (m) => {',
                   ['body', 'changed', 'overValid', 'setOver', 'setFill', 'edit', 'save'])
    return _run(HOOKS + _head(mod) + logic + """
const ds = (o) => ({ storeid: 'san-ds1', snapshot_mode: 'internal', region_pref: 'auto',
                     options: { preallocation: 'off', guest_trim: false, space_reclaim: 'daily', fill_limit: 90, ...(o || {}) } });
const ON = { fill: true, config: true, on: true }, OFF = { fill: true, config: false, on: false }, NONE = { fill: false, config: false };
let closed = 0;
const P = (gate, s) => ({ clusterId: 'c1', d: { domain: 'pp1', views: {} }, ds: s || ds(), gate, onClose: () => { closed += 1; },
                          onChanged: () => {} });
const puts = () => asked.filter(a => a.method === 'PUT').map(a => [a.url, a.body]);
async function scenario() {
%s
}""" % scenario)


def test_the_options_dialog_sets_the_warning_and_takes_it_away_again(mod):
    got = _options(mod, """
    let v = render(CrOcStoreOptionsDialog, P(OFF));
    const idle = [v.changed, v.body];
    v.setOver('50');
    v = render(CrOcStoreOptionsDialog, P(OFF));
    const low = [v.overValid, v.changed];
    v.save();
    await settle();
    const none = puts().length;
    v.setOver(' 150 ');
    v = render(CrOcStoreOptionsDialog, P(OFF));
    const body = v.body;
    const saving = v.save();
    await settle();
    await answer('/datastores/san-ds1/options', 200, { success: true, datastore: {} });
    await saving;
    // a datastore that has one: emptying the field takes it away
    H.state = []; H.refs = []; H.effects = [];
    v = render(CrOcStoreOptionsDialog, P(ON, ds({ overcommit_warn: 300 })));
    const kept = [v.changed, v.body];
    v.setOver('');
    v = render(CrOcStoreOptionsDialog, P(ON, ds({ overcommit_warn: 300 })));
    const cleared = v.body;
    // without the fill limit's gate nothing goes out
    H.state = []; H.refs = []; H.effects = [];
    v = render(CrOcStoreOptionsDialog, P(NONE));
    v.setOver('200');
    v = render(CrOcStoreOptionsDialog, P(NONE));
    return { idle, low, none, body, puts: puts(), closed, kept, cleared, blind: v.body };
""")
    assert got['idle'] == [False, {}]
    # below 100 holds the save back
    assert got['low'] == [False, False] and got['none'] == 0
    # with the switch off, as the fill limit
    assert got['body'] == {'overcommit_warn': 150}
    assert got['puts'] == [['/api/clusters/c1/ocfs2/datastores/san-ds1/options', {'overcommit_warn': 150}]] and got['closed'] == 1
    assert got['kept'] == [False, {}] and got['cleared'] == {'overcommit_warn': None}
    assert got['blind'] == {}


# --- runtime -----------------------------------------------------------------------------------

def _store(storeid='san-ds1', warn=None, **kw):
    ds = dict(_domain()['datastores'][0], storeid=storeid, storages=[storeid], region_pref='auto',
              options={'preallocation': 'off', 'guest_trim': False, 'space_reclaim': 'daily', 'fill_limit': 90,
                       'overcommit_warn': warn})
    ds.update(kw)
    return ds


VOLUMES = {'storeid': 'san-ds1', 'domain': 'ppexample012', 'limit': 500, 'hidden': 0,
           **figures(volume_count=3),
           'volumes': [{'vmid': 103, 'volid': 'san-ds1:103/vm-103-disk-1.raw', 'format': 'raw', 'size_bytes': 50 * GIB,
                        'allocated_bytes': 50 * GIB},
                       {'vmid': 101, 'volid': 'san-ds1:101/vm-101-disk-0.qcow2', 'format': 'qcow2', 'size_bytes': 32 * GIB,
                        'allocated_bytes': 10 * GIB},
                       {'vmid': None, 'volid': 'san-ds1:900/base-900-disk-0.qcow2', 'format': 'qcow2', 'size_bytes': 20 * GIB,
                        'allocated_bytes': None}]}
VOLS = f'{OC}/datastores/san-ds1/volumes'


def _volume_gets(app):
    return [p for m, p in app.server.calls if m == 'GET' and p.endswith('/volumes')]


def test_runtime_the_row_says_what_its_disks_are_promised_and_lists_them_on_a_click(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(warn=150, **figures())])]),
                                {('GET', VOLS): (200, VOLUMES)}))
    page = _open_ocfs2(app)
    row = page.locator('[data-cr-oc-ds="san-ds1"]')
    line = row.locator('[data-cr-oc-provisioned="san-ds1"]')
    line.wait_for(timeout=8000)
    # the row in short, with the disks to open; the panel says it whole
    assert line.locator('span').first.inner_text().strip() == '190.0 GB (190 %)'
    assert line.locator('[data-cr-oc-disks="san-ds1"]').inner_text().strip() == '6'
    assert line.locator('[data-cr-oc-disks="san-ds1"]').get_attribute('title') == 'Disks: 6 disks'
    panel = _ds(page, page.locator('[data-cr-oc-domain="ppexample012"]'), 'san-ds1')
    prov = panel.locator('[data-cr-nc-k="prov"]')
    assert prov.locator('dd > span').first.get_attribute('title') == 'Provisioned 190.0 GB of 100.0 GB (190 %) - allocated 76.0 GB, 6 disks'
    assert prov.inner_text().split('\n')[-1].startswith('190.0 GB of 100.0 GB (190 %)')
    page.keyboard.press('Escape')
    panel.wait_for(state='detached', timeout=5000)
    assert (line.get_attribute('data-cr-oc-prov-state'), line.get_attribute('data-cr-oc-prov-high')) == ('ok', '1')
    # past the datastore's own warning: the tone of a warning, on the line and the badge
    assert 'cr-nc-hint-warning' in line.locator('span').first.get_attribute('class')
    badge = row.locator('[data-cr-oc-badge="overcommit"] .cr-badge')
    assert badge.inner_text().strip() == 'Overcommitted' and 'cr-badge-warning' in badge.get_attribute('class')
    assert badge.get_attribute('title') == 'Above its warning at 150 %'
    assert line.locator('span').first.get_attribute('title').startswith('Read ')
    # nothing is read for the list before the click
    page.wait_for_timeout(500)
    assert _volume_gets(app) == []
    line.locator('[data-cr-oc-disks="san-ds1"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-volumes"]')
    dlg.locator('[data-cr-oc-volumes-read="ok"]').wait_for(timeout=8000)
    rows = dlg.locator('[data-cr-oc-volume]')
    assert rows.evaluate_all('xs => xs.map(x => x.dataset.crOcVolume)') == [v['volid'] for v in VOLUMES['volumes']]
    first = rows.nth(0).locator('td').all_inner_texts()
    assert [c.strip() for c in first] == ['103', 'san-ds1:103/vm-103-disk-1.raw', 'raw', '50.0 GB', '50.0 GB']
    # what the answer does not know is said to be missing, never a 0
    third = [c.strip() for c in rows.nth(2).locator('td').all_inner_texts()]
    assert third[0] != '0' and third[4] != '0 B' and third[3] == '20.0 GB'
    summary = dlg.locator('[data-cr-oc-volumes-sum]')
    assert summary.inner_text().startswith('Provisioned 190.0 GB of 100.0 GB (190 %)')
    assert 'cr-nc-hint-warning' in summary.get_attribute('class')
    assert dlg.locator('[data-cr-oc-volumes-at="ok"]').inner_text().startswith('Read ')
    assert dlg.locator('[data-cr-oc-volumes-hidden]').count() == 0 and dlg.locator('[data-cr-oc-volumes-top]').count() == 0
    page.wait_for_timeout(1500)
    assert _volume_gets(app) == [VOLS]
    dlg.locator('[data-cr-oc-dialog-close="volumes"]').click()
    dlg.wait_for(state='detached', timeout=5000)
    assert not app.errors, app.errors


def test_runtime_overcommit_without_a_warning_is_a_note_and_unknown_figures_are_no_zeros(open_app):
    stores = [_store('san-ds1', **figures(provisioned_pct=120.0, provisioned_bytes=120 * GIB)),
              _store('san-ds2', **UNKNOWN),
              _store('san-ds3', warn=500, **figures(provisioned_stale=True, provisioned_why='Proxmox VE did not list the content')),
              _store('san-ds4', **figures(provisioned_bytes=0, allocated_bytes=0, volume_count=0, provisioned_pct=0.0))]
    app = open_app(extra=_reads(_status([_domain(datastores=stores)])))
    page = _open_ocfs2(app)
    one = page.locator('[data-cr-oc-provisioned="san-ds1"]')
    one.wait_for(timeout=8000)
    badge = page.locator('[data-cr-oc-ds="san-ds1"] [data-cr-oc-badge="overcommit"] .cr-badge')
    assert 'cr-badge-info' in badge.get_attribute('class') and badge.get_attribute('title') == 'The disks on it may grow to 120 % of its size'
    assert one.get_attribute('data-cr-oc-prov-high') == '0' and 'cr-muted' in one.locator('span').first.get_attribute('class')
    two = page.locator('[data-cr-oc-provisioned="san-ds2"]')
    assert two.inner_text().strip() == 'not known' and two.get_attribute('data-cr-oc-prov-state') == 'unknown'
    assert two.locator('span').first.get_attribute('title') == UNKNOWN['provisioned_why']
    assert two.locator('[data-cr-oc-disks]').count() == 0
    assert page.locator('[data-cr-oc-ds="san-ds2"] [data-cr-oc-badge="overcommit"]').count() == 0
    three = page.locator('[data-cr-oc-provisioned="san-ds3"]')
    assert three.get_attribute('data-cr-oc-prov-state') == 'stale' and three.get_attribute('data-cr-oc-prov-high') == '0'
    assert re.search(r'^\(as of .+: the last read failed\)$', three.locator('.cr-oc-stale').get_attribute('aria-label'))
    # an empty datastore: zeros it really has, and no list to open
    four = page.locator('[data-cr-oc-provisioned="san-ds4"]')
    assert four.inner_text().strip() == '0 B (0 %)'
    assert four.locator('[data-cr-oc-disks]').count() == 0
    assert page.locator('[data-cr-oc-ds="san-ds4"] [data-cr-oc-badge="overcommit"]').count() == 0
    page.wait_for_timeout(1000)
    assert _volume_gets(app) == []
    assert not app.errors, app.errors


def test_runtime_the_options_dialog_sets_the_warning_with_the_switch_off(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(**figures())])], on=False), {
        ('PUT', f'{OC}/datastores/san-ds1/options'): (200, {'success': True, 'datastore': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    field = dlg.locator('[data-cr-oc-field="overcommit_warn"]')
    field.wait_for(timeout=5000)
    save = dlg.locator('[data-cr-oc-ds-options-save]')
    assert field.input_value() == '' and not field.is_disabled() and save.is_disabled()
    field.fill('50')
    assert save.is_disabled()
    assert dlg.locator('[data-cr-nc-field="oc-overcommit"] [data-cr-nc-hint="error"]').inner_text() == \
        'Empty for no warning, or a whole number from 100 to 1000.'
    field.fill('150')
    save.click()
    dlg.wait_for(state='detached', timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'overcommit_warn': 150}
    assert not app.errors, app.errors


def test_runtime_a_warning_that_is_set_is_taken_away_by_emptying_it(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(warn=300, **figures())])]), {
        ('PUT', f'{OC}/datastores/san-ds1/options'): (200, {'success': True, 'datastore': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    field = dlg.locator('[data-cr-oc-field="overcommit_warn"]')
    field.wait_for(timeout=5000)
    assert field.input_value() == '300'
    field.fill('')
    dlg.locator('[data-cr-oc-ds-options-save]').click()
    dlg.wait_for(state='detached', timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'overcommit_warn': None}
    assert not app.errors, app.errors


def test_runtime_without_cluster_admin_the_list_holds_the_guests_it_may_see(open_app):
    pub = dict(VOLUMES, hidden=2, volume_count=40, volumes=VOLUMES['volumes'][:2])
    ds = {k: v for k, v in _store(**figures(volume_count=40)).items() if k not in ('wwid', 'region_pref')}
    app = open_app(admin=False, permissions=['cluster.view', 'vm.view', 'storage.view', 'node.view'],
                   extra=_reads(_status([_domain(datastores=[ds])], full=False), {('GET', VOLS): (200, pub)}))
    page = _open_ocfs2(app)
    line = page.locator('[data-cr-oc-provisioned="san-ds1"]')
    line.wait_for(timeout=8000)
    # the panel offers this account no change, the list it may open
    assert page.locator('[data-cr-oc-menu-open]').count() == 0
    line.locator('[data-cr-oc-disks="san-ds1"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-volumes"]')
    dlg.locator('[data-cr-oc-volumes-read="ok"]').wait_for(timeout=8000)
    assert dlg.locator('[data-cr-oc-volume]').count() == 2
    assert dlg.locator('[data-cr-oc-volumes-hidden]').inner_text() == '2 more belong to guests you may not see.'
    assert dlg.locator('[data-cr-oc-volumes-top]').inner_text() == 'The 4 that take the most space, of 40.'
    assert not app.errors, app.errors


def test_runtime_a_list_that_cannot_be_read_says_why_and_reads_again_on_retry(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(**figures())])]),
                                {('GET', VOLS): (500, {'error': 'The OCFS2 domains could not be read'})}))
    page = _open_ocfs2(app)
    page.locator('[data-cr-oc-disks="san-ds1"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-volumes"]')
    dlg.locator('[data-cr-oc-volumes-read="error"]').wait_for(timeout=8000)
    assert 'could not be read' in dlg.inner_text()
    app.server.extra[('GET', VOLS)] = (200, dict(VOLUMES, **UNKNOWN, volumes=[]))
    dlg.locator('[data-cr-nc-retry="oc-volumes"]').click()
    dlg.locator('[data-cr-oc-volumes-read="ok"]').wait_for(timeout=8000)
    assert 'not known yet' in dlg.inner_text() and dlg.locator('[data-cr-oc-volume]').count() == 0
    assert dlg.locator('[data-cr-oc-volumes-none]').count() == 0
    assert len(_volume_gets(app)) == 2
    assert not app.errors, app.errors


def test_runtime_a_row_menu_near_the_bottom_of_the_window_opens_upwards(open_app):
    """A menu opened from a row near the bottom of the window opens above its button, so its last
    entry stays in the window; with room below it opens below. A row is one line now, so the
    window is made low enough for the row to sit near its bottom."""
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(**figures())])])))
    page = _open_ocfs2(app)
    btn = page.locator('[data-cr-oc-menu-open="san-ds1"]')
    btn.wait_for(timeout=8000)
    for height, up in ((640, '1'), (1400, '0')):
        page.set_viewport_size({'width': 1600, 'height': height})
        page.wait_for_timeout(300)
        btn.click()
        menu = page.locator('[data-cr-oc-menu-of="san-ds1"]')
        menu.wait_for(timeout=5000)
        b, m = btn.bounding_box(), menu.bounding_box()
        assert menu.get_attribute('data-cr-oc-menu-up') == up, (height, b, m)
        assert 0 <= m['y'] and m['y'] + m['height'] <= height, (height, b, m)
        assert (m['y'] + m['height'] <= b['y']) if up == '1' else (m['y'] >= b['y'] + b['height']), (height, b, m)
        last = menu.locator('[data-cr-oc-action]').last.bounding_box()
        assert last['y'] + last['height'] <= height, (height, last)
        page.mouse.click(5, 5)
        menu.wait_for(state='detached', timeout=5000)
    assert not app.errors, app.errors
