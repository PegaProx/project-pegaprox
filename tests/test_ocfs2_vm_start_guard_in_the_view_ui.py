"""The VM start guard in the OCFS2 view of Corporate Redesigned (cr_ocfs2.js) and in
Settings > Server (settings_modal.js).

The Guests tab of a managed domain shows what the status look found of the guard (its view
ocfs2_vmguard: lists for a cluster.admin, counts for anybody else): how many VMs on the
datastores have the hookscript, how many have none and how many of those run, how many have a
hookscript of their own. Guard VM starts opens the plan of op vm-guard, which wants the
password, and sends digest and password to POST .../vm-guard; it shows only where the caller
may write, the switch is on and a VM is without the hookscript or still runs the copy node
bundle 15 put on a datastore. The findings of the guard
carry their own headings and sit with the guests. The switch has its row next to the journal
fence, in every language.

LW Dec 2026
"""
import json
import re

from test_ocfs2_panel_reads_the_cache_and_plans_every_write_ui import (  # noqa: F401
    DIGEST, JOB_ID, OC, _domain, _job, _js, _open_ocfs2, _plan, _read, _reads, _status, _tab, browser, open_app)

VIEW = {'switch': True, 'unguarded': [101, 102], 'running_unguarded': 1, 'own': [103], 'guarded': 4, 'on_datastore': [],
        'twice': []}
CODES = ('vm_runs_twice', 'vm_start_unguarded', 'vm_start_guard_not_running', 'vm_start_guard_waiting',
         'vm_start_guard_differs', 'vm_start_own_hookscript', 'vm_start_guard_off', 'vm_guard_off', 'vm_guard_nothing',
         'vm_guard_left', 'vm_start_hookscript_on_datastore', 'vm_start_guard_storage', 'vm_start_snippet_missing')


def _mod():
    return _read('web', 'src', 'cr_ocfs2.js')


def test_the_view_of_the_guard_reads_lists_and_counts_alike():
    got = _js(_mod(), '[crOcVmGuardOf(%s), crOcVmGuardOf(%s), crOcVmGuardOf({}), crOcVmGuardOf({ views: { ocfs2_vmguard: 5 } })]' % (
        json.dumps({'views': {'ocfs2_vmguard': VIEW}}),
        json.dumps({'views': {'ocfs2_vmguard': {'switch': None, 'unguarded': 2, 'running_unguarded': 1, 'own': 0,
                                                'guarded': -3, 'on_datastore': 3, 'twice': 1}}})))
    assert got[0] == {'on': True, 'guarded': 4, 'unguarded': 2, 'running': 1, 'own': 1, 'twice': 0, 'moved': 0}
    assert got[1] == {'on': None, 'guarded': 0, 'unguarded': 2, 'running': 1, 'own': 0, 'twice': 1, 'moved': 3}
    assert got[2] is None and got[3] is None


def test_the_guests_tab_shows_for_the_guard_and_its_op_is_wired_like_the_others():
    mod = _mod()
    tabs = _js(mod, '''[crOcTabList(%s, { full: true, mine: true, gate: {}, can: {} }),
                        crOcTabList(%s, { full: true, mine: false, gate: {}, can: {} })]''' % (
        json.dumps({'managed': True, 'datastores': [{'storeid': 'a'}], 'views': {'ocfs2_vmguard': VIEW}}),
        json.dumps({'managed': False, 'views': {'ocfs2_vmguard': VIEW}})))
    assert 'oc-guests' in tabs[0] and 'oc-guests' not in tabs[1]
    got = _js(mod, "[crOcPlanParams('vm-guard', {}), CR_OC_WRITES['vm-guard']({}, { digest: 'd', password: 'p' }), "
                   "CR_OC_PASSWORD.includes('vm-guard'), crOcKindWord(k => k, 'vm-guard')]")
    assert got == [{}, {'method': 'POST', 'path': '/vm-guard', 'body': {'digest': 'd', 'password': 'p'}}, True,
                   'ocfs2KindVmGuard']
    assert "'vm-guard': { title: 'ocfs2VmGuardTitle', intro: 'ocfs2VmGuardIntro' }," in mod
    keys = _js(mod, 'Object.fromEntries(%s.map(c => [c, [crOcCodeKey(c), crOcTopic(c)]]))' % json.dumps(list(CODES)))
    for code in CODES:
        key, topic = keys[code]
        assert key.startswith('ocfs2Code'), code
        assert topic == 'ocfs2TopicGuests', code


def test_the_switch_row_sits_next_to_the_journal_fence():
    src = _read('web', 'src', 'settings_modal.js')
    rows = src[src.index('        const OCFS2_SWITCH_ROWS'):src.index('        // a stored true is on')]
    assert rows.index("key: 'ocfs2_journal_fence'") < rows.index(
        "{ key: 'ocfs2_vm_start_guard', label: 'srvOcfs2VmGuard', hint: 'srvOcfs2VmGuardHint', idle: 'srvOcfs2VmGuardIdle' }")
    tr = _read('web', 'src', 'translations.js')
    for key in ('srvOcfs2VmGuard', 'srvOcfs2VmGuardHint', 'srvOcfs2VmGuardIdle', 'ocfs2VmGuardButton', 'ocfs2KindVmGuard'):
        assert len(re.findall(rf'^ {{16}}{key}: ', tr, re.M)) == 10, key
    assert tr.count('the journal fence and the VM start guard are on until an administrator saves them') == 1
    block = src[src.index('// LW Dec 2026 - the OCFS2 switches'):src.index('// PegaProx - Settings Modal')]
    assert '\u2014' not in block and '\u2013' not in block


# --- runtime --------------------------------------------------------------------------------------

def test_runtime_the_guests_tab_counts_the_vms_and_guards_them_with_the_password(open_app):
    done = dict(_job('done', 2), kind='vm-guard')
    d = _domain(views={'ocfs2_vmguard': VIEW}, items=[
        {'code': 'vm_start_unguarded', 'severity': 'warning', 'message': '1 VM(s) run without the hookscript: VM 101.'}])
    app = open_app(extra=_reads(_status([d]), {
        ('GET', f'{OC}/plan'): (200, _plan('vm-guard', steps=[{'id': 'guard-node1', 'text': 'On node1: VM 101'}])),
        ('POST', f'{OC}/vm-guard'): (202, {'success': True, 'job_id': JOB_ID, 'job': done}),
        ('GET', f'{OC}/jobs/{JOB_ID}'): (200, done)}))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _tab(dom, 'guests')
    sec = dom.locator('[data-cr-oc-vmguard="ppexample012"]')
    sec.wait_for(timeout=5000)
    assert sec.locator('[data-cr-oc-vmguard-counts]').inner_text() == \
        '4 with the hookscript, 2 without (1 of them running), 1 with a hookscript of their own'
    dom.locator('[data-cr-oc-vmguard-go="ppexample012"]').click()
    dlg = page.locator('[data-cr-upd-dialog="oc-vm-guard"]')
    go = dlg.locator('[data-cr-oc-start="vm-guard"]')
    go.wait_for(timeout=8000)
    assert 'Guard the VM starts on SAN one' in dlg.inner_text()
    assert [u for u in app.server.urls if '/plan' in u][-1].endswith('/plan?op=vm-guard')
    assert go.is_disabled()
    dlg.locator('[data-cr-oc-password-input]').fill('secret')
    go.click()
    dlg.locator('[data-cr-oc-job="done"]').wait_for(timeout=8000)
    assert app.server.bodies[f'{OC}/vm-guard'][-1] == {'digest': DIGEST, 'password': 'secret'}
    dlg.locator('[data-cr-oc-dialog-close="vm-guard"]').click()
    assert not app.errors, app.errors


def test_runtime_the_button_shows_for_vms_that_run_the_hookscript_from_a_datastore(open_app):
    moved = dict(VIEW, unguarded=[], running_unguarded=0, on_datastore=[104, 105])
    app = open_app(extra=_reads(_status([_domain(views={'ocfs2_vmguard': moved})])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _tab(dom, 'guests')
    dom.locator('[data-cr-oc-vmguard-go="ppexample012"]').wait_for(timeout=5000)
    assert dom.locator('[data-cr-oc-vmguard-counts]').inner_text() == \
        '4 with the hookscript, 0 without (0 of them running), 1 with a hookscript of their own'
    assert not app.errors, app.errors


def test_runtime_no_button_where_every_vm_is_guarded_or_the_guard_is_off(open_app):
    off = dict(VIEW, switch=False)
    app = open_app(extra=_reads(_status([_domain(views={'ocfs2_vmguard': off})])))
    page = _open_ocfs2(app)
    dom = page.locator('[data-cr-oc-domain="ppexample012"]')
    _tab(dom, 'guests')
    sec = dom.locator('[data-cr-oc-vmguard="ppexample012"]')
    sec.wait_for(timeout=5000)
    assert sec.locator('[data-cr-oc-vmguard-go]').count() == 0
    assert 'Switched off in Settings > Server.' in sec.inner_text()
    assert not app.errors, app.errors
