"""A rolling update held for an OCFS2 domain, in Automation > Updates of Corporate Redesigned (cr_updates.js).

The run pauses with paused_reason ocfs2 while a domain cannot spare the next node, and the panel
says so with the server's message. Continue looks again. Two holds can also be accepted for that
node, each from its own dialog: ocfs2_busy (a process still holds a datastore at the reboot; the
other nodes then wait for its eviction) sends accept_ocfs2_risk, and ocfs2_domain_small (a domain
left with fewer than 3 nodes) sends it with the node name typed, so the accept never lands on
another node. Every other code offers Continue and Cancel only.

The start dialog offers "also update the held OCFS2 packages" (off) only where it can run: the
OCFS2 status of the cluster (the background's cache, it asks no node) says the switch is on and
a domain is managed. The body carries ocfs2_packages only then; without OCFS2 it is as before.

The pure part runs in node; the runtime tests drive the built bundle in headless Chromium against
the fake server of the Corporate Redesigned update tests and skip where Playwright is not installed.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from test_corp_redesigned_updates_ui import (_need, _open_start, _poll, _run, _tab, _upd, browser, open_app)  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAIL = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically'
KEYS = ('rollingPausedOcfs2', 'rollingOcfs2Hint', 'rollingOcfs2BusyHint', 'rollingOcfs2SmallHint', 'rollingAcceptOcfs2Risk',
        'rollingAcceptOcfs2Confirm', 'rollingAcceptOcfs2Small', 'rollingAcceptOcfs2SmallConfirm', 'rollingOcfs2TypeNode',
        'rollingOcfs2Packages', 'rollingOcfs2PackagesHint')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope='module')
def cr():
    return _read('web', 'src', 'cr_updates.js')


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def _pure(cr, expr):
    head = cr[cr.index('        const CR_UPD_OCFS2_ACCEPT'):cr.index('        function CrUpdRun(')]
    return _node(head + '\nprocess.stdout.write(JSON.stringify(' + expr + '));')


def _paused(code, node='node2', **more):
    details = {'node': node, 'code': code, 'phase': 'updating', 'message': f'held for {code}'}
    details.update(more)
    return {'status': 'paused', 'paused_reason': 'ocfs2', 'paused_details': details, 'current_node': node}


# --- which hold may be accepted, and with what ---------------------------------------------------

def test_only_a_busy_datastore_and_a_small_domain_can_be_accepted(cr):
    codes = ['ocfs2_busy', 'ocfs2_domain_small', 'ocfs2_second_node', 'ocfs2_domain_degraded', 'ocfs2_unreadable',
             'ocfs2_job_running', 'ocfs2_kernel_untested', 'ocfs2_kernel_not_ready', 'ocfs2_kernel_unknown',
             'ocfs2_kernel_canary_failed', 'ocfs2_rejoin_failed', 'ocfs2_fsck_running', '', 'OCFS2_BUSY']
    out = _pure(cr, json.dumps([_paused(c) for c in codes]) + '.map(crUpdOcfs2Hold)')
    by = dict(zip(codes, out))
    assert by['ocfs2_busy'] == {'code': 'ocfs2_busy', 'node': 'node2', 'message': 'held for ocfs2_busy', 'accept': True, 'typed': False}
    assert by['ocfs2_domain_small']['accept'] is True and by['ocfs2_domain_small']['typed'] is True
    assert [c for c in codes if by[c]['accept']] == ['ocfs2_busy', 'ocfs2_domain_small']
    assert not any(by[c]['typed'] for c in codes if c != 'ocfs2_domain_small')


def test_no_hold_outside_an_ocfs2_pause_and_no_accept_without_a_node(cr):
    runs = [dict(_paused('ocfs2_busy'), paused_reason='quorum'), dict(_paused('ocfs2_busy'), status='running'),
            {'status': 'paused', 'paused_reason': 'ocfs2', 'paused_details': None, 'current_node': 'node3'},
            {'status': 'paused', 'paused_reason': 'ocfs2', 'paused_details': {'code': 'ocfs2_busy'}, 'current_node': None},
            None]
    out = _pure(cr, json.dumps(runs) + '.map(crUpdOcfs2Hold)')
    assert out[0] is None and out[1] is None and out[4] is None
    # the node of the run stands in when the details name none
    assert out[2] == {'code': '', 'node': 'node3', 'message': '', 'accept': False, 'typed': False}
    assert out[3]['accept'] is False


def test_the_resume_body_wants_the_node_typed_for_a_small_domain(cr):
    cases = [['ocfs2_busy', ''], ['ocfs2_busy', 'anything'], ['ocfs2_domain_small', ''], ['ocfs2_domain_small', 'node'],
             ['ocfs2_domain_small', 'node3'], ['ocfs2_domain_small', 'NODE2'], ['ocfs2_domain_small', ' node2 '],
             ['ocfs2_domain_small', 'node2'], ['ocfs2_second_node', 'node2']]
    runs = [[dict(_paused(c), paused_details={'node': 'node2', 'code': c}), typed] for c, typed in cases]
    expr = json.dumps(runs) + '.map(([r, typed]) => crUpdOcfs2Accept(crUpdOcfs2Hold(r), typed))'
    out = _pure(cr, expr)
    # MK Dec 2026 - with the node and code of the hold the dialog showed, for the server to hold it
    # against the pause of the moment
    assert out[0] == out[1] == {'accept_ocfs2_risk': True, 'hold': {'node': 'node2', 'code': 'ocfs2_busy'}}
    assert out[2:6] == [None, None, None, None]
    assert out[6] == out[7] == {'accept_ocfs2_risk': True, 'typed': ['node2'], 'hold': {'node': 'node2', 'code': 'ocfs2_domain_small'}}
    assert out[8] is None
    assert _pure(cr, 'crUpdOcfs2Accept(null, "node2")') is None


def test_the_panel_offers_the_accept_only_for_those_and_sends_what_the_helper_built(cr):
    run = cr[cr.index('        function CrUpdRun('):cr.index('        // --- the start dialog')]
    assert 'const ocHold = crUpdOcfs2Hold(r);' in run
    assert '{ocHold && ocHold.accept && onAcceptOcfs2 && (' in run
    assert ") : reason === 'ocfs2' ? (" in run
    assert "write('POST', '/updates/rolling/resume', body);" in cr
    accept = cr[cr.index('const acceptOcfs2 = (hold, typed) => {'):]
    accept = accept[:accept.index('};')]
    assert 'const body = crUpdOcfs2Accept(hold, typed);' in accept and 'if (!body) return;' in accept
    dlg = cr[cr.index('function CrUpdOcfs2Dialog('):cr.index('function CrUpdatesLink(')]
    assert 'const ready = !!crUpdOcfs2Accept(hold, typed);' in dlg and 'disabled={!ready}' in dlg
    assert "onAccept={acceptOcfs2}" in cr and "setDlg({ kind: 'ocfs2', hold: crUpdOcfs2Hold(r) })" in cr


def test_the_package_option_rides_only_where_ocfs2_runs(cr):
    start = cr[cr.index('function CrUpdStartDialog('):cr.index('function CrUpdScheduleDialog(')]
    assert "if (pve && holds('storage.view')) {" in start
    assert '`${API_URL}/clusters/${encodeURIComponent(cid)}/ocfs2/status`' in start
    assert 'ocfs2Body.switches.enabled === true' in start and 'ocfs2Body.domains.some(x => x && x.managed === true)' in start
    assert '...(offerPkgs ? { ocfs2_packages: !!ocfs2Pkgs } : {}),' in start
    assert '{offerPkgs && (' in start and 'useState(false);' in start[start.index('const [ocfs2Pkgs'):]


def test_the_words_are_english_once_before_the_pinned_tail_and_in_the_bundle(cr):
    src = _read('web', 'src', 'translations.js')
    start = src.index('\n            en: {')
    en = src[start:re.compile(r'^ {12}[a-z]{2}: \{$', re.M).search(src, start + 10).start()]
    tail = en.index(TAIL)
    bundle = _read('web', 'index.html')
    for key in KEYS:
        assert len(re.findall(rf'^ {{16}}{key}: ', en, re.M)) == 1, key
        assert re.search(rf'^ {{16}}{key}: ', en, re.M).start() < tail, key
        assert f"'{key}'" in cr, key
        assert key in bundle, key
    assert '\u2014' not in cr and '\u2013' not in cr


# --- runtime ------------------------------------------------------------------------------------

def _held(code, node='node2'):
    return _run(status='paused', paused_reason='ocfs2', current_step='paused_ocfs2', nodes=['node1', 'node2', 'node3'],
                current_node=node, completed_nodes=['node1'], node_state={},
                paused_details={'node': node, 'code': code, 'phase': 'updating',
                                'message': f'Not rebooting {node}: a process still holds san-ds1' if code == 'ocfs2_busy'
                                else f'{node} is in a domain of 2 nodes'})


def test_runtime_a_busy_datastore_is_accepted_after_its_question(open_app):
    app = open_app(run=_held('ocfs2_busy'))
    page = _tab(app)
    _need(page, '[data-cr-upd-paused="ocfs2"]', 'the OCFS2 pause is shown')
    text = page.locator('[data-cr-upd-paused]').inner_text()
    assert 'Waiting for the OCFS2 domain of node2' in text and 'a process still holds san-ds1' in text
    page.locator('[data-cr-upd-act="ocfs2-accept"]').click()
    _need(page, '[data-cr-upd-dialog="ocfs2"]', 'the accept asks first')
    assert 'heartbeat dead time' in page.locator('[data-cr-upd-dialog="ocfs2"]').inner_text()
    page.keyboard.press('Escape')
    assert _upd(app, 'POST', '/rolling/resume') == []
    page.locator('[data-cr-upd-act="ocfs2-accept"]').click()
    page.locator('[data-cr-upd-confirm="ocfs2"]').click()
    _poll(app, lambda: _upd(app, 'POST', '/rolling/resume'))
    assert _upd(app, 'POST', '/rolling/resume')[0][2] == {'accept_ocfs2_risk': True, 'hold': {'node': 'node2', 'code': 'ocfs2_busy'}}
    assert app.errors == []


def test_runtime_a_small_domain_goes_on_only_with_the_node_typed(open_app):
    app = open_app(run=_held('ocfs2_domain_small'))
    page = _tab(app)
    _need(page, '[data-cr-upd-paused="ocfs2"]', 'the OCFS2 pause is shown')
    page.locator('[data-cr-upd-act="ocfs2-accept"]').click()
    dlg = page.locator('[data-cr-upd-dialog="ocfs2"]')
    dlg.wait_for(timeout=4000)
    confirm = page.locator('[data-cr-upd-confirm="ocfs2"]')
    assert confirm.is_disabled()
    page.locator('[data-cr-upd-ocfs2-typed-input]').fill('node3')
    assert confirm.is_disabled()
    page.locator('[data-cr-upd-ocfs2-typed-input]').fill('node2')
    assert not confirm.is_disabled()
    confirm.click()
    _poll(app, lambda: _upd(app, 'POST', '/rolling/resume'))
    assert _upd(app, 'POST', '/rolling/resume')[0][2] == {'accept_ocfs2_risk': True, 'typed': ['node2'],
                                                          'hold': {'node': 'node2', 'code': 'ocfs2_domain_small'}}
    assert app.errors == []


def test_runtime_any_other_hold_offers_continue_only(open_app):
    app = open_app(run=_held('ocfs2_kernel_untested'))
    page = _tab(app)
    _need(page, '[data-cr-upd-paused="ocfs2"]', 'the OCFS2 pause is shown')
    assert page.locator('[data-cr-upd-act="ocfs2-accept"]').count() == 0
    page.locator('[data-cr-upd-act="continue"]').click()
    _poll(app, lambda: _upd(app, 'POST', '/rolling/resume'))
    assert _upd(app, 'POST', '/rolling/resume')[0][2] == {}
    assert app.errors == []


STATUS = {'cluster_id': 'c1', 'full': True, 'switches': {'enabled': True, 'online_grow': False, 'online_regions': False,
                                                         'fast_clone': False},
          'defaults': {}, 'interval_s': 60, 'domains': [{'domain': 'san', 'managed': True, 'state': 'ok'}]}


@pytest.mark.parametrize('status, offered', [((200, STATUS), True),
                                             ((200, dict(STATUS, switches=dict(STATUS['switches'], enabled=False))), False),
                                             ((200, dict(STATUS, domains=[{'domain': 'other', 'managed': False}])), False),
                                             ((403, {'error': 'no'}), False)])
def test_runtime_the_start_dialog_offers_the_packages_only_with_a_managed_domain(open_app, status, offered):
    app = open_app(extra={('GET', '/api/clusters/c1/ocfs2/status'): status})
    page = _tab(app)
    dlg = _open_start(page)
    page.wait_for_timeout(800)
    opt = dlg.locator('[data-cr-upd-opt="ocfs2_packages"]')
    assert opt.count() == (1 if offered else 0)
    if offered:
        assert not opt.is_checked()
        opt.check()
    page.locator('[data-cr-upd-confirm="start"]').click()
    _poll(app, lambda: _upd(app, 'POST', '/updates/rolling'))
    body = _upd(app, 'POST', '/updates/rolling')[0][2]
    if offered:
        assert body['ocfs2_packages'] is True
    else:
        assert 'ocfs2_packages' not in body
    assert app.errors == []
