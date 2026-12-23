"""The write barriers of a datastore in the OCFS2 panel (web/src/cr_ocfs2.js).

Where the look names nodes that run a datastore without write barriers on an array that caches
writes (write_barrier_off), its row says so in a badge, its panel in a note with Write barriers
on, and its menu offers the same. That opens the options with the box ticked, says what they
cost as the lab measured it, and the save starts the job, which the dialog follows. A node the
last look saw without the barriers its line has is named and remounted on purpose. Off goes
out only with the box that says what it risks, and a datastore without them takes that word
alone; one an admin keeps that way gets a note, no badge. A node the last look saw still with
them after an off job is named, and off goes out once more with the word again.

The runtime tests drive the built bundle in headless Chromium and skip where Playwright is not
installed. LW Dec 2026
"""
import re

import pytest

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    JOB_ID, OC, _domain, _ds, _job, _menu, _open_ocfs2, _read, _reads, _status, browser, open_app)
from test_ocfs2_panel_gives_each_datastore_its_options_and_finishes_what_stopped_ui import _actions, _store

PUT = ('PUT', f'{OC}/datastores/san-ds1/options')
OFF = {'code': 'write_barrier_off', 'severity': 'warning', 'storage': 'san-ds1', 'nodes': ['node1', 'node3'],
       'message': 'san-ds1 runs without write barriers on node1, node3, where the map of its LUN reports a volatile '
                  'write cache (write back).'}
ACKED = dict(OFF, code='write_barrier_off_acknowledged', severity='info',
             message='san-ds1 runs without write barriers on node1, node3, as an administrator acknowledged.')


def _opts(**kw):
    o = {'preallocation': 'metadata', 'guest_trim': False, 'space_reclaim': 'daily', 'fill_limit': 90,
         'write_barrier': False, 'barrier_ack': False}
    o.update(kw)
    return o


def _started():
    return (202, {'success': True, 'datastore': {}, 'job_id': JOB_ID, 'job': _job('running')})


def _dialog(page):
    dlg = page.locator('[data-cr-upd-dialog="oc-ds-options"]')
    dlg.locator('[data-cr-oc-field="write_barrier"]').wait_for(timeout=5000)
    return dlg


def test_runtime_a_datastore_without_barriers_says_so_and_turns_them_on_through_a_job(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(options=_opts())], items=[OFF])]), {
        PUT: _started(), ('GET', f'{OC}/jobs/{JOB_ID}'): (200, dict(_job('done'), kind='datastore-options'))}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    row = dom.locator('[data-cr-oc-ds="san-ds1"]')
    row.wait_for(timeout=8000)
    badge = row.locator('[data-cr-oc-badge="barrier"] .cr-badge')
    assert badge.inner_text().strip() == 'No barriers' and 'cr-badge-warning' in badge.get_attribute('class')
    # the headline of the health list
    head = page.locator('[data-cr-oc-item="write_barrier_off"] [data-cr-oc-item-head]').inner_text()
    assert head == 'No write barriers on an array that caches writes'
    panel = _ds(page, dom, 'san-ds1')
    note = panel.locator('[data-cr-oc-barrier="san-ds1"]')
    assert note.get_attribute('data-cr-oc-sev') == 'warning'
    assert note.inner_text().startswith('san-ds1 runs without write barriers where the array caches writes')
    assert panel.locator('[data-cr-oc-barrier-row]').get_attribute('data-cr-oc-barrier-row') == 'off'
    note.locator('[data-cr-oc-barrier-on="san-ds1"]').click()
    dlg = _dialog(page)
    box = dlg.locator('[data-cr-oc-barrier-box]')
    assert box.is_checked()
    hint = dlg.locator('[data-cr-oc-field="write_barrier"]').inner_text()
    assert '18.12.2026' in hint and 'three times as long' in hint and 'never flushes pays nothing' in hint
    # on asks for no word
    assert dlg.locator('[data-cr-oc-barrier-ack]').count() == 0
    dlg.locator('[data-cr-oc-ds-options-save]').click()
    page.locator('[data-cr-oc-ds-options-job]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'write_barrier': True}
    assert not app.errors, app.errors


def test_runtime_the_menu_offers_them_where_the_look_names_a_node_without(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(options=_opts())], items=[OFF])])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu_, actions = _actions(page, dom, 'san-ds1')
    assert actions[:2] == ['options', 'barrier']
    _menu_.locator('[data-cr-oc-action="barrier"]').click()
    assert _dialog(page).locator('[data-cr-oc-barrier-box]').is_checked()
    assert not app.errors, app.errors


def test_runtime_nothing_named_no_action_and_no_badge(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(options=_opts(write_barrier=True))])])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    row = dom.locator('[data-cr-oc-ds="san-ds1"]')
    row.wait_for(timeout=8000)
    assert row.locator('[data-cr-oc-badge="barrier"]').count() == 0
    _m, actions = _actions(page, dom, 'san-ds1')
    assert 'barrier' not in actions
    page.keyboard.press('Escape')
    panel = _ds(page, dom, 'san-ds1')
    assert panel.locator('[data-cr-oc-barrier-row]').get_attribute('data-cr-oc-barrier-row') == 'on'
    assert panel.locator('[data-cr-oc-barrier]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_node_without_the_barriers_its_line_has_is_named_and_remounted(open_app):
    store = _store(options=_opts(write_barrier=True))
    views = {'ocfs2_datapath': {'datastores': {'san-ds1': {'barrier': {
        'want': True, 'ack': False, 'nodes': {'node1': {'barrier': True, 'write_cache': 'write back', 'fua': 1},
                                              'node2': {'barrier': False, 'write_cache': 'write back', 'fua': 1}}}}}}}
    drift = dict(OFF, nodes=['node2'])
    app = open_app(extra=_reads(_status([_domain(datastores=[store], items=[drift], views=views)]), {
        PUT: _started(), ('GET', f'{OC}/jobs/{JOB_ID}'): (200, dict(_job('done'), kind='datastore-options'))}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _m, actions = _actions(page, dom, 'san-ds1')
    assert 'barrier' in actions
    _m.locator('[data-cr-oc-action="barrier"]').click()
    dlg = _dialog(page)
    again = dlg.locator('[data-cr-oc-barrier-again]')
    assert again.get_attribute('data-cr-oc-barrier-again') == 'node2'
    assert again.locator('input').is_checked() and 'node2' in again.inner_text()
    # without the tick nothing is left to save
    again.locator('input').uncheck()
    save = dlg.locator('[data-cr-oc-ds-options-save]')
    assert save.is_disabled()
    again.locator('input').check()
    save.click()
    page.locator('[data-cr-oc-ds-options-job]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'write_barrier': True}
    assert not app.errors, app.errors


def test_runtime_a_node_an_off_job_left_with_them_is_remounted_with_the_word_once_more(open_app):
    # LW Dec 2026 - the word is kept and the row says off, but the last look saw node2 still
    # with them: the dialog names it, and off goes out again with the word
    store = _store(options=_opts(barrier_ack=True))
    views = {'ocfs2_datapath': {'datastores': {'san-ds1': {'barrier': {
        'want': False, 'ack': True, 'nodes': {'node1': {'barrier': False, 'write_cache': 'write back', 'fua': 1},
                                              'node2': {'barrier': True, 'write_cache': 'write back', 'fua': 1}}}}}}}
    app = open_app(extra=_reads(_status([_domain(datastores=[store], items=[ACKED], views=views)]), {
        PUT: _started(), ('GET', f'{OC}/jobs/{JOB_ID}'): (200, dict(_job('done'), kind='datastore-options'))}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = _dialog(page)
    again = dlg.locator('[data-cr-oc-barrier-again-off]')
    assert again.get_attribute('data-cr-oc-barrier-again-off') == 'node2'
    assert 'barrier=0 on node2' in again.inner_text() and not again.locator('input').is_checked()
    save = dlg.locator('[data-cr-oc-ds-options-save]')
    # nothing asked and nothing to save until the box is ticked, then the word once more
    assert dlg.locator('[data-cr-oc-barrier-ack]').count() == 0 and save.is_disabled()
    again.locator('input').check()
    ack = dlg.locator('[data-cr-oc-barrier-ack]')
    assert ack.count() == 1 and save.is_disabled()
    ack.locator('input').check()
    save.click()
    page.locator('[data-cr-oc-ds-options-job]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'write_barrier': False, 'barrier_ack': True}
    assert not app.errors, app.errors


def test_runtime_a_look_without_a_node_with_them_offers_no_off_again(open_app):
    store = _store(options=_opts(barrier_ack=True))
    views = {'ocfs2_datapath': {'datastores': {'san-ds1': {'barrier': {
        'want': False, 'ack': True, 'nodes': {'node1': {'barrier': False, 'write_cache': 'write back', 'fua': 1}}}}}}}
    app = open_app(extra=_reads(_status([_domain(datastores=[store], items=[ACKED], views=views)])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = _dialog(page)
    assert dlg.locator('[data-cr-oc-barrier-again-off]').count() == 0
    assert dlg.locator('[data-cr-oc-ds-options-save]').is_disabled()
    assert not app.errors, app.errors


def test_runtime_off_waits_for_the_box_that_says_what_it_risks(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(options=_opts(write_barrier=True))])]), {
        PUT: _started(), ('GET', f'{OC}/jobs/{JOB_ID}'): (200, dict(_job('done'), kind='datastore-options'))}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = _dialog(page)
    assert dlg.locator('[data-cr-oc-barrier-ack]').count() == 0
    dlg.locator('[data-cr-oc-barrier-box]').uncheck()
    save = dlg.locator('[data-cr-oc-ds-options-save]')
    ack = dlg.locator('[data-cr-oc-barrier-ack]')
    assert ack.count() == 1 and save.is_disabled()
    assert 'power loss of an array that caches writes' in ack.inner_text()
    ack.locator('input').check()
    save.click()
    page.locator('[data-cr-oc-ds-options-job]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'write_barrier': False, 'barrier_ack': True}
    assert not app.errors, app.errors


def test_runtime_a_datastore_without_them_takes_the_word_alone(open_app):
    app = open_app(extra=_reads(_status([_domain(datastores=[_store(options=_opts())], items=[OFF])]), {
        PUT: (200, {'success': True, 'datastore': {}})}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _menu(page, dom, 'san-ds1', 'options')
    dlg = _dialog(page)
    save = dlg.locator('[data-cr-oc-ds-options-save]')
    # the box is offered, nothing goes out without it
    assert not dlg.locator('[data-cr-oc-barrier-box]').is_checked() and save.is_disabled()
    dlg.locator('[data-cr-oc-barrier-ack] input').check()
    save.click()
    dlg.wait_for(state='detached', timeout=8000)
    assert app.server.bodies[f'{OC}/datastores/san-ds1/options'][-1] == {'write_barrier': False, 'barrier_ack': True}
    assert not app.errors, app.errors


def test_runtime_an_acknowledged_datastore_gets_a_note_and_no_badge(open_app):
    store = _store(options=_opts(barrier_ack=True))
    app = open_app(extra=_reads(_status([_domain(datastores=[store], items=[ACKED])])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    row = dom.locator('[data-cr-oc-ds="san-ds1"]')
    row.wait_for(timeout=8000)
    assert row.locator('[data-cr-oc-badge="barrier"]').count() == 0
    panel = _ds(page, dom, 'san-ds1')
    note = panel.locator('[data-cr-oc-barrier="san-ds1"]')
    assert note.get_attribute('data-cr-oc-sev') == 'info' and 'as acknowledged' in note.inner_text()
    assert panel.locator('[data-cr-oc-barrier-row]').inner_text().strip() == 'Off, acknowledged'
    page.keyboard.press('Escape')
    _menu(page, dom, 'san-ds1', 'options')
    # the word is kept: the dialog asks for it no more
    assert _dialog(page).locator('[data-cr-oc-barrier-ack]').count() == 0
    assert not app.errors, app.errors


def test_the_keys_are_in_every_language_and_say_the_lab_figures():
    src = _read('web', 'src', 'translations.js')
    hints = [ln for ln in src.splitlines() if ln.strip().startswith('ocfs2BarrierHint:')]
    assert len(hints) == 10
    # the date as each language writes it
    assert all(('18.12.2026' in h or '12 月 18 日' in h or '12월 18일' in h) and '64 MiB' in h and '70' in h for h in hints)
    # MK Dec 2026 - the 70 % names its workload (4 KiB, an fdatasync after each) in every language,
    # and the guest disk that keeps nothing of it (cache=unsafe drops the flushes of its guest)
    assert all('fdatasync' in h and len(re.findall(r'4[ -]KiB', h)) == 2 and 'cache=unsafe' in h for h in hints)
    # what costs a writer without flushes nothing is speed, not data
    assert not [h for h in hints if 'ничего не теряет' in h or 'nic nie traci' in h or 'no pierde nada' in h]
    assert len([ln for ln in src.splitlines() if ln.strip().startswith('ocfs2BarrierAgainOff:')]) == 10
