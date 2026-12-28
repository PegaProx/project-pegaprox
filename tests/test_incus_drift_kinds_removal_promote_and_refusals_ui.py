"""Drift of an Incus cluster in the web UI: the kinds of its tiles, a Promote of a removal, and what a refused or
failed write says (#542, phase 4b).

- The kind tiles of the drift tab (Modern, and Cloud which mounts it) are the kinds the scan of the cluster keeps:
  the status of the last scan names them, after a restart the policy read does (core/incus_drift.py INCUS_KINDS);
  a Proxmox VE cluster keeps its eight (counterproof).
- A Promote of a finding whose object was read and is gone drops the baseline of the object (api/drift.py,
  acknowledge_event): the button is offered, says so, asks first, and the answer's rebased is what the page says.
  rebased true does not tell a dropped baseline from one taken of the object found again meanwhile, so the page
  says what it says for any Promote, never that the object is gone.
  A finding of a node that did not answer has no state to take: Promote stays off there (counterproof), and an
  answer with rebased false says the baseline stayed.
- A Promote that could not write the new baseline (500) or not read the object (502), a reset that failed half way
  (500) and a finding that is no longer open (409 DRIFT_EVENT_NOT_OPEN) say so in the UI's words, with the server's
  sentence after them. A scan whose first baselines could not be written (seeding_failed) says none was stored.

The built bundle in headless Chromium against the fake of tests/_incus_ui4b.py, in Modern and Corporate Redesigned.
LW Dec 2026
"""
import copy
import re

import pytest

from _incus_ui3a import say3a
from _incus_ui4b import DRIFT_EVENTS, DRIFT_STATUS, INCUS_KINDS, open_app, say4b  # noqa: F401
from test_ha_ui import _read, browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _wait

REMOVED = {'id': 42, 'cluster_id': 'i1', 'kind': 'incus_profile', 'scope': 'default/spare', 'severity': 'warning',
           'summary': 'incus_profile default/spare: object removed', 'detected_at': '2026-12-26T08:30:02.000000',
           'status': 'open', 'acknowledged_at': None, 'acknowledged_by': None, 'category': 'deviation',
           'confirmed_by': None, 'confirmed_at': None, 'change_id': None,
           'diff': [{'path': '*', 'op': 'removed', 'before': {'description': '', 'config': {}, 'devices': {}}, 'after': None}]}
UNKNOWN = {'id': 43, 'cluster_id': 'i1', 'kind': 'incus_instance', 'scope': 'default/cold1', 'severity': 'info',
           'summary': 'incus_instance default/cold1: on offline node incus-3, presence unknown',
           'detected_at': '2026-12-26T08:30:03.000000', 'status': 'open', 'acknowledged_at': None, 'acknowledged_by': None,
           'category': 'deviation', 'confirmed_by': None, 'confirmed_at': None, 'change_id': None,
           'diff': [{'path': '*', 'op': 'unknown', 'before': {'type': 'container'}, 'after': None, 'node-offline': 'incus-3'}]}
EVENTS = {('GET', r'^/drift/events$'): (200, {'events': [UNKNOWN, REMOVED] + copy.deepcopy(DRIFT_EVENTS)})}
ACK = '/api/drift/events/{}/acknowledge'
NOT_OPEN = (409, {'error': 'This event is superseded, so it was not promoted: promote an open event of the scope',
                  'code': 'DRIFT_EVENT_NOT_OPEN'})
NOT_WRITTEN = (500, {'error': 'The new baseline could not be written, the event was not acknowledged'})
NOT_READ = (502, {'error': 'The current state of this object could not be read, the event was not acknowledged'})


def _en(key):
    return say4b(key)


def _no_errors(app, allowed=()):
    # the scripts list of the Automation tab logs its refusal (dashboard.js); a refusal a test asks for is its own
    errors = [e for e in app.errors if '[Scripts] Failed to load' not in e and not any(a in e for a in allowed)]
    assert not errors, errors


def _asked(page):
    """The texts of the confirmations the page asks; the fixture accepts each one."""
    seen = []
    page.on('dialog', lambda d: seen.append(d.message))
    return seen


def _modern_drift(app, name='Lab'):
    page = app.page
    if name == 'Lab':
        _modern_cluster(app)
    else:
        page.get_by_text(name, exact=True).first.click()
        page.wait_for_timeout(300)
    page.locator('button', has_text=say3a('compliance')).first.click()
    page.locator('[data-compliance-sub="drift"]').click()
    page.locator('[data-drift-filter="kind"]').wait_for(timeout=15000)
    return page


def _tiles(page):
    return page.locator('[data-drift-kind]').evaluate_all('xs => xs.map(x => x.getAttribute("data-drift-kind"))')


def _toast(page, text, timeout=6000):
    page.get_by_text(text, exact=False).first.wait_for(timeout=timeout)
    return True


def _toasts(page):
    return [x.strip() for x in page.locator('.toast-enter span.text-sm').all_inner_texts()]


# --- the kinds ---------------------------------------------------------------------------------------------------

def test_runtime_modern_the_tiles_are_the_kinds_the_incus_scan_keeps(open_app):
    app = open_app(layout='modern')
    page = _modern_drift(app)
    assert _wait(page, lambda: len(_tiles(page)) == 5, 10), _tiles(page)
    assert _tiles(page) == INCUS_KINDS
    # the counts and the read state of a kind are its own
    assert page.locator('[data-drift-kind="incus_instance"]').inner_text().splitlines()[1].strip() == '1'
    assert page.locator('[data-drift-kind="incus_network"] [data-drift-unread="partial"]').count() == 1
    assert page.locator('[data-drift-kind="vm_config"], [data-drift-kind="ha_rules"]').count() == 0
    _no_errors(app)


def test_runtime_modern_after_a_restart_the_policy_read_names_the_kinds(open_app):
    """No scan since the server started: the status names no kind, the policy read of an Incus cluster does."""
    status = dict(DRIFT_STATUS, kinds={}, coverage={}, last_scan_at=None)
    policy = {'checks': [], 'last_scan_at': None, 'kinds': ['incus_instance', 'incus_profile', 'incus_project']}
    app = open_app(layout='modern', answers={('GET', r'^/drift/status$'): (200, status), ('GET', r'^/drift/policy$'): (200, policy)})
    page = _modern_drift(app)
    assert _wait(page, lambda: _tiles(page) == policy['kinds'], 10), _tiles(page)
    _no_errors(app)


def test_runtime_modern_a_proxmox_cluster_keeps_its_eight_tiles(open_app):
    """Counterproof: the Proxmox VE cluster of the same page."""
    from test_corp_redesigned_guard_ui import DRIFT_READS
    app = open_app(layout='modern', extra=dict(DRIFT_READS))
    page = _modern_drift(app, 'Testi')
    assert _wait(page, lambda: len(_tiles(page)) == 8, 10), _tiles(page)
    assert _tiles(page) == ['vm_config', 'storage', 'network', 'cluster_options', 'firewall', 'ha_rules', 'backup_jobs', 'access']
    _no_errors(app)


# --- a Promote of a removal, and of what has no state -------------------------------------------------------------

def test_runtime_modern_a_removal_is_promoted_after_the_question_and_says_promoted_as_any_other(open_app):
    app = open_app(layout='modern', answers=EVENTS, extra={('POST', ACK.format(42)): (200, {'ok': True, 'rebased': True})})
    page = _modern_drift(app)
    asked = _asked(page)
    btn = page.locator('[data-drift-promote="42"]')
    btn.wait_for(timeout=10000)
    assert btn.get_attribute('title') == _en('driftPromoteRemovalHint')
    # a change of an object asks nothing
    assert page.locator('[data-drift-promote="41"]').get_attribute('title') is None
    btn.click()
    assert _wait(page, lambda: app.server.bodies.get(ACK.format(42)))
    assert asked == [_en('driftPromoteRemovalAsk')], asked
    assert app.server.bodies[ACK.format(42)] == [{'promote': True}]
    # the object may be back by then, its state the new baseline: the toast does not say it is gone
    said = []

    def promoted():
        said.extend(x for x in _toasts(page) if x not in said)
        return _en('driftPromoted') in said
    assert _wait(page, promoted), said
    assert said == [_en('driftPromoted')], said
    _no_errors(app)


def test_runtime_modern_a_promote_the_server_kept_its_baseline_for_says_so(open_app):
    """rebased false: acknowledged without a read (a node that did not answer), the baseline as it was."""
    app = open_app(layout='modern', answers=EVENTS, extra={('POST', ACK.format(43)): (200, {'ok': True, 'rebased': False})})
    page = _modern_drift(app)
    page.locator('[data-drift-promote="43"]').click()
    assert _toast(page, _en('driftPromotedKept'))
    assert app.server.bodies[ACK.format(43)] == [{'promote': True}]
    _no_errors(app)


@pytest.mark.parametrize('answer,head', [(NOT_WRITTEN, 'driftPromoteNotWritten'), (NOT_READ, 'driftPromoteNotRead'),
                                         (NOT_OPEN, 'apiErrDriftEventNotOpen')], ids=['500', '502', 'not-open'])
def test_runtime_modern_a_promote_that_did_nothing_says_why(open_app, answer, head):
    app = open_app(layout='modern', answers=EVENTS, extra={('POST', ACK.format(41)): answer})
    page = _modern_drift(app)
    page.locator('[data-drift-promote="41"]').click()
    assert _toast(page, f"{_en(head)}: {answer[1]['error']}")
    _no_errors(app, allowed=(str(answer[0]),))


def test_runtime_modern_a_reset_that_failed_and_a_seeding_that_failed_are_said(open_app):
    app = open_app(layout='modern', answers={('POST', r'^/drift/baseline$'): (500, {'error': 'internal error'}),
                                             ('POST', r'^/drift/scan$'): (200, {'ok': True, 'events_count': 0, 'seeded_baselines': 0,
                                                                                 'seeding_failed': True, 'unread': [],
                                                                                 'not_checked': []})})
    page = _modern_drift(app)
    page.locator('button', has_text=_en('driftSetBaseline')).first.click()
    assert _toast(page, f"{_en('driftResetNotDone')}: internal error")
    page.locator('button', has_text=_en('driftScan')).first.click()
    assert _toast(page, _en('driftSeedingFailed'))
    _no_errors(app, allowed=('500',))


def _cr_drift(app):
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.wait_for_timeout(300)
    page.locator('[data-cr-tab="compliance"]').click()
    page.locator('[data-compliance-sub="drift"]').click()
    page.locator('[data-cr-drift-loaded]').wait_for(timeout=15000)
    return page


def _cr_promote(page, eid):
    return page.locator(f'[data-cr-table="drift-findings"] [data-cr-drift-promote="{eid}"]')


def test_runtime_corporate_a_removal_is_promoted_and_says_promoted_as_any_other(open_app):
    app = open_app(layout='corporate-redesigned', answers=EVENTS,
                   extra={('POST', ACK.format(42)): (200, {'ok': True, 'rebased': True})})
    page = _cr_drift(app)
    asked = _asked(page)
    btn = _cr_promote(page, 42)
    assert not btn.is_disabled()
    assert btn.get_attribute('title') == _en('driftPromoteRemovalHint')
    assert btn.get_attribute('data-cr-drift-promote-removal') == ''
    btn.click()
    msg = page.locator('[data-cr-drift-msg="success"]')
    msg.wait_for(timeout=6000)
    assert asked == [_en('driftPromoteRemovalAsk')], asked
    assert msg.get_attribute('data-cr-drift-rebased') == 'true'
    # after the number of the finding
    assert msg.inner_text().strip().split(': ', 1)[-1] == _en('driftPromoted'), msg.inner_text()
    assert app.server.bodies[ACK.format(42)] == [{'promote': True}]
    _no_errors(app)


def test_runtime_corporate_a_finding_of_a_node_that_did_not_answer_stays_without_promote(open_app):
    """Counterproof: presence unknown has no state to take, its Promote stays off with its reason."""
    app = open_app(layout='corporate-redesigned', answers=EVENTS)
    page = _cr_drift(app)
    btn = _cr_promote(page, 43)
    assert btn.is_disabled()
    assert btn.get_attribute('title') == _en('crDriftPromoteUnknown')
    assert btn.get_attribute('data-cr-drift-promote-removal') is None
    assert not app.server.bodies.get(ACK.format(43))
    _no_errors(app)


def test_runtime_corporate_rebased_false_says_the_baseline_stayed(open_app):
    app = open_app(layout='corporate-redesigned', answers=EVENTS,
                   extra={('POST', ACK.format(41)): (200, {'ok': True, 'rebased': False})})
    page = _cr_drift(app)
    _cr_promote(page, 41).click()
    msg = page.locator('[data-cr-drift-msg="warning"]')
    msg.wait_for(timeout=6000)
    assert msg.get_attribute('data-cr-drift-rebased') == 'false'
    assert _en('driftPromotedKept') in msg.inner_text()
    _no_errors(app)


@pytest.mark.parametrize('answer,head', [(NOT_WRITTEN, 'driftPromoteNotWritten'), (NOT_READ, 'driftPromoteNotRead'),
                                         (NOT_OPEN, 'apiErrDriftEventNotOpen')], ids=['500', '502', 'not-open'])
def test_runtime_corporate_a_promote_that_did_nothing_says_why(open_app, answer, head):
    app = open_app(layout='corporate-redesigned', answers=EVENTS, extra={('POST', ACK.format(41)): answer})
    page = _cr_drift(app)
    _cr_promote(page, 41).click()
    msg = page.locator('[data-cr-drift-msg="error"]')
    msg.wait_for(timeout=6000)
    assert msg.inner_text().strip().endswith(f"{_en(head)}: {answer[1]['error']}"), msg.inner_text()
    _no_errors(app, allowed=(str(answer[0]),))


def test_runtime_corporate_a_reset_that_failed_and_a_seeding_that_failed_are_said(open_app):
    app = open_app(layout='corporate-redesigned',
                   answers={('POST', r'^/drift/baseline$'): (500, {'error': 'internal error'}),
                            ('POST', r'^/drift/scan$'): (200, {'ok': True, 'events_count': 0, 'seeded_baselines': 0,
                                                                'seeding_failed': True, 'already_open': 0, 'unread': [],
                                                                'not_checked': []})})
    page = _cr_drift(app)
    page.locator('[data-cr-drift-baseline]').click()
    failed = page.locator('[data-cr-drift-pagemsg="reset-failed"]')
    failed.wait_for(timeout=6000)
    assert failed.inner_text().strip() == f"{_en('driftResetNotDone')}: internal error"
    page.locator('[data-cr-drift-scan]').click()
    done = page.locator('[data-cr-drift-pagemsg="done"]')
    done.wait_for(timeout=6000)
    assert _en('driftSeedingFailed') in done.inner_text(), done.inner_text()
    _no_errors(app, allowed=('500',))


def test_the_promote_of_a_removal_is_what_the_server_does():
    """The server drops the baseline of a removal it read as gone and answers rebased; the page names a removal by
    the same diff the scan writes for it."""
    drift = _read('pegaprox', 'api', 'drift.py')
    assert "diffs = [{'path': '*', 'op': 'removed', 'before': bk['snapshot'], 'after': None}]" in drift
    assert "c.execute('DELETE FROM drift_baselines WHERE cluster_id=? AND kind=? AND scope=?'" in drift
    assert "return jsonify({'ok': True, 'rebased': rebased})" in drift
    dash = _read('web', 'src', 'dashboard.js')
    assert re.search(r"x\.path === '\*' && x\.op === 'removed'", dash)


def test_a_promote_says_no_more_than_rebased_tells():
    """rebased true is also the answer when the object was found again before the Promote and its state became the
    baseline (the snapshot branch above the DELETE): no word of any language, and no view, says the object is gone."""
    drift = _read('pegaprox', 'api', 'drift.py')
    promote = drift[drift.index('if snap is not None:'):drift.index("return jsonify({'ok': True, 'rebased': rebased})")]
    assert promote.index('_set_baseline(') < promote.index('DELETE FROM drift_baselines') < promote.index('rebased = True')
    for name in ('translations.js', 'dashboard.js', 'cr_drift.js'):
        assert 'driftPromotedRemoval' not in _read('web', 'src', name), name
