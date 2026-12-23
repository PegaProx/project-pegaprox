"""Compensating controls on the compliance dashboard, in the browser (#728).

A failed control under a mark that holds is compensated: counted apart from passed and
failed, never as passed, and the score stays the share of passed results. An expired mark
counts as failed again. An admin marks, changes and withdraws a control from the controls
table, the dialog shows every version; a reader sees the marks and their history only. Marks
that could not be read leave every failed control failed and the page says so. The report
lists the marks with justification, by and date. The server side is
tests/test_compliance_compensations_728.py. Runs against the fake of
tests/test_corp_redesigned_compliance_ui.py and skips without Playwright.
MK Dec 2026
"""
import json
import re
from types import SimpleNamespace

import pytest

from test_corp_redesigned_compliance_ui import _CmpServer, _compliance, _rows, _states, _card, browser  # noqa: F401
from test_corp_redesigned_dashboard_ui import _stat
from test_corp_redesigned_guard_ui import _GuardApp
from test_ha_ui import BASE

TODAY = '2026-12-15'
CORE = {'control': 'core_dumps', 'version': 1, 'state': 'compensated', 'active': True, 'expired': False,
        'justification': 'Core dumps go to the encrypted crash volume only\nsee ISMS-7',
        'evidence': 'https://wiki.example.test/isms-7', 'review_by': '2027-06-30', 'by': 'auditor',
        'at': '2026-12-01T09:30:00Z'}
SSH = {'control': 'ssh_perms', 'version': 1, 'state': 'compensated', 'active': False, 'expired': True,
       'justification': 'Jump host only', 'evidence': 'Ticket SEC-12', 'review_by': '2026-11-30', 'by': 'auditor',
       'at': '2026-10-01T09:30:00Z'}
# a link that is not http(s) stays text
PAM = {'control': 'pam_faillock', 'version': 1, 'state': 'compensated', 'active': True, 'expired': False,
       'justification': 'Lockout at the IdP', 'evidence': 'javascript:alert(1)', 'review_by': '', 'by': 'auditor',
       'at': '2026-12-02T09:30:00Z'}

MAPPING = {'family_labels': {'SYS': 'Systems'}, 'remediation': {}, 'severity': {}, 'recommended_timeline': {},
           'priority_level': {}, 'framework_meta': {}, 'posture_levels': [], 'glossary': {}, 'methodology': {},
           'mappings': {'bsi': {'core_dumps': [{'ref': 'SYS.1.3.A10', 'family': 'SYS', 'title': 'Core dumps'}],
                                'ssh_perms': [{'ref': 'SYS.1.3.A2', 'family': 'SYS', 'title': 'SSH'}]}}}


class _CompServer(_CmpServer):
    """The compliance fake plus the routes of the marks, with the rules of the real ones that
    the page depends on: a version per change, the version check, a withdrawal."""

    def __init__(self, comps=(), comp_manage=True, comp_status=200, put_refusal=None, **kw):
        extra = {('GET', '/api/compliance/mapping'): (200, MAPPING)}
        extra.update(kw.pop('extra', {}))
        super().__init__(extra=extra, **kw)
        self.versions = {}
        for c in comps:
            self.versions.setdefault(c['control'], []).append(dict(c))
        self.comp_manage = comp_manage
        self.comp_status = comp_status
        self.put_refusal = put_refusal
        self.sent = []
        # a standby's list that the sync has not brought up to date yet: answered instead
        self.stale_list = None

    def _version(self, control, state, fields):
        have = self.versions.get(control, [])
        review = fields.get('review_by') or ''
        expired = state == 'compensated' and bool(review) and review < TODAY
        v = {'control': control, 'version': len(have) + 1, 'state': state,
             'active': state == 'compensated' and not expired, 'expired': expired,
             'justification': fields.get('justification') or '', 'evidence': fields.get('evidence') or '',
             'review_by': review, 'by': 'admin', 'at': '2026-12-15T10:00:00Z'}
        self.versions.setdefault(control, []).append(v)
        return v

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        m = re.fullmatch(r'/api/clusters/c1/compliance/compensations(?:/([a-z0-9_]+))?(/history)?', path)
        if not (req.url.startswith(BASE) and m):
            return super().handle(route)
        control, hist = m.group(1), m.group(2)
        body = json.loads(req.post_data) if req.post_data else {}
        self.calls.append((req.method, path))
        if req.method != 'GET':
            self.sent.append((req.method, control, body))

        def answer(data, status=200):
            return route.fulfill(status=status, body=json.dumps(data), headers={'Content-Type': 'application/json'})

        have = self.versions.get(control, []) if control else []
        if req.method == 'GET' and control is None:
            if self.comp_status != 200:
                return answer({'error': 'The compensating controls cannot be read right now'}, self.comp_status)
            listed = self.stale_list if self.stale_list is not None else {k: vs[-1] for k, vs in self.versions.items()}
            return answer({'cluster_id': 'c1', 'today': TODAY, 'can_manage': self.comp_manage, 'compensations': listed})
        if req.method == 'GET' and hist:
            return answer({'cluster_id': 'c1', 'control': control, 'today': TODAY,
                           'versions': list(reversed(have)), 'truncated': False})
        if not self.comp_manage:
            return answer({'error': 'Compensating controls are marked by administrators who are not '
                                    'limited to a tenant or to specific clusters'}, 403)
        if 'version' in body and body['version'] != len(have):
            return answer({'error': f'Changed meanwhile - look at version {len(have)} and try again',
                           'current': have[-1] if have else None}, 409)
        holds = bool(have) and have[-1]['state'] == 'compensated'
        if req.method == 'PUT':
            if self.put_refusal:
                return answer({'error': self.put_refusal[1]}, self.put_refusal[0])
            base = have[-1] if holds else {}
            fields = {k: body[k] if k in body else base.get(k, '') for k in ('justification', 'evidence', 'review_by')}
            if not str(fields['justification']).strip():
                return answer({'error': 'Enter a justification'}, 400)
            changed = [k for k in fields if fields[k] != base.get(k, '')]
            if holds and not changed:
                return answer({'success': True, 'compensation': have[-1], 'changed': []})
            v = self._version(control, 'compensated', fields)
            return answer({'success': True, 'compensation': v, 'changed': changed if holds else ['state'] + changed})
        if req.method == 'DELETE':
            if not holds:
                return answer({'error': 'This control is not marked compensated on this cluster'}, 404)
            v = self._version(control, 'withdrawn', {'justification': body.get('reason') or ''})
            return answer({'success': True, 'compensation': v})
        return answer({'error': 'not mocked'}, 404)


@pytest.fixture
def open_app(browser):  # noqa: F811
    apps = []

    def _open(layout='corporate-redesigned', **kw):
        app = _GuardApp(browser, _CompServer(layout=layout, **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _wait_stat(page, sid, value):
    page.wait_for_function('([s, v]) => ((document.querySelector(`[data-cr-stat="${s}"] .cr-stat-value`) || {}).innerText || "")'
                           '.replace(/\\s+/g, "") === v', arg=[sid, value], timeout=20000)


def _comp_cell(page, control):
    return page.locator(f'[data-cr-table="cmp-controls"] [data-cr-cmp-comp-mark="{control}"]').first


def test_runtime_compensated_is_counted_apart_and_never_as_passed(open_app):
    app = open_app(comps=[CORE, SSH, PAM])
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '1')
    # the score stays the share of passed results: pve1 2 of 4, pve2 4 of 4
    assert _stat(page, 'score')['value'] == '75%'
    assert _stat(page, 'passed')['value'] == '6'
    # core_dumps failed on pve1 under a mark that holds; ssh_perms' mark has expired: failed again
    assert _stat(page, 'failed')['value'] == '1'
    assert _stat(page, 'compensated')['sub'] == '88% counting these'   # (75 + 100) / 2
    assert _stat(page, 'unchecked')['value'] == '2'
    assert _states(page) == {'fs_modules': 'passed', 'core_dumps': 'compensated', 'ssh_perms': 'failed',
                             'mount_options': 'partly', 'journald': 'partly'}
    rows = {r[2]: r for r in _rows(page, 'cmp-controls')}
    assert rows['core_dumps'][8] == 'Compensated on pve1' and rows['ssh_perms'][8] == 'Failed on pve1'
    assert page.locator('[data-cr-table="cmp-controls"] [data-cr-cmp-comp="active"]').count() == 1
    assert page.locator('[data-cr-table="cmp-controls"] [data-cr-cmp-comp="expired"]').count() == 1
    # the state says compensated already; the column names only the expired mark
    assert rows['ssh_perms'][4].startswith('Expired') and rows['core_dumps'][4] == 'Edit'
    counts = page.evaluate('''() => Object.fromEntries(Array.from(document.querySelectorAll('[data-cr-cmp-show]'))
        .map(b => [b.dataset.crCmpShow, b.querySelector('.cr-seg-n').innerText]))''')
    assert counts == {'all': '5', 'failed': '1', 'compensated': '1', 'unchecked': '2', 'passed': '1'}
    page.locator('[data-cr-cmp-show="compensated"]').click()
    assert list(_states(page)) == ['core_dumps']

    # a framework card: compensated beside passed and failed, its own figure next to the score
    bsi = _card(page, 'bsi')
    assert bsi['score'] == '75' and '1 compensated' in bsi['text'] and '1 failed' in bsi['text']
    assert page.locator('[data-cr-fw="bsi"] [data-cr-fw-withcomp]').get_attribute('data-cr-fw-withcomp') == '88'
    assert (page.locator('[data-cr-fw="bsi"] .cr-cmp-bar').get_attribute('aria-label')
            == '6 passed, 1 compensated, 1 failed, 2 not checked')
    # the nodes: failed without the compensated ones, which have a column while there are any
    nodes = {r[1]: r for r in _rows(page, 'cmp-nodes')}
    assert nodes['pve1'][2:7] == ['50%', '2', '1', '1', '1'] and nodes['pve2'][2:7] == ['100%', '4', '0', '0', '1']

    # the list of the marks: expired ones too, with who, when and the evidence
    page.locator('[data-cr-table="cmp-comps"]').wait_for(timeout=10000)
    states = page.evaluate('''() => Object.fromEntries(Array.from(document.querySelectorAll('[data-cr-table="cmp-comps"] [data-cr-cmp-comp-state]'))
        .map(el => [el.closest('tr').querySelector('.cr-mono').innerText, el.dataset.crCmpCompState]))''')
    assert states == {'core_dumps': 'active', 'ssh_perms': 'expired', 'pam_faillock': 'active'}
    text = page.locator('[data-cr-table="cmp-comps"]').inner_text()
    assert 'Core dumps go to the encrypted crash volume only' in text and 'auditor' in text and '2027-06-30' in text
    link = page.locator('[data-cr-table="cmp-comps"] a.cr-cmp-link')
    assert link.count() == 1 and link.get_attribute('href') == CORE['evidence']
    assert link.get_attribute('target') == '_blank' and link.get_attribute('rel') == 'noopener noreferrer'
    # not an http(s) address: text, never a link
    assert 'javascript:alert(1)' in text and page.locator('[data-cr-table="cmp-comps"] a[href^="javascript"]').count() == 0
    assert '\u2014' not in page.locator('[data-cr-compliance]').inner_text()
    assert app.errors == []


def test_runtime_an_admin_marks_changes_and_withdraws_and_every_version_shows(open_app):
    app = open_app()
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '0')
    assert page.locator('[data-cr-cmp-comps="0"]').count() == 1
    assert 'never counted as passed' in _stat(page, 'compensated')['sub']
    # offered where the control failed, not on a passed one
    assert _comp_cell(page, 'fs_modules').count() == 0
    _comp_cell(page, 'core_dumps').click()
    dlg = page.locator('[data-cr-cmp-comp-dialog="core_dumps"]')
    dlg.wait_for(timeout=10000)
    page.wait_for_function('() => document.body.innerText.includes("No versions yet")', timeout=10000)
    save = page.locator('[data-cr-cmp-comp-save]')
    assert save.is_disabled()      # no justification, no mark
    dlg.locator('[data-cr-cmp-field="justification"]').fill('Crash dumps go to the sealed volume')
    dlg.locator('[data-cr-cmp-field="evidence"]').fill('https://wiki.example.test/crash')
    dlg.locator('[data-cr-cmp-field="review_by"]').fill('2027-03-31')
    assert dlg.locator('[data-cr-cmp-field="review_by"]').get_attribute('min') == TODAY
    save.click()
    page.locator('[data-cr-cmp-comp-dialog]').wait_for(state='detached', timeout=10000)
    assert app.server.sent[-1] == ('PUT', 'core_dumps', {'justification': 'Crash dumps go to the sealed volume',
                                                         'evidence': 'https://wiki.example.test/crash',
                                                         'review_by': '2027-03-31', 'version': 0})
    _wait_stat(page, 'compensated', '1')
    assert _stat(page, 'failed')['value'] == '1' and _stat(page, 'score')['value'] == '75%'
    assert _states(page)['core_dumps'] == 'compensated'

    # a change is the next version, made on the one the form was filled from
    _comp_cell(page, 'core_dumps').click()
    dlg = page.locator('[data-cr-cmp-comp-dialog="core_dumps"]')
    dlg.locator('[data-cr-cmp-history="1"]').wait_for(timeout=10000)
    assert dlg.locator('[data-cr-cmp-field="justification"]').input_value() == 'Crash dumps go to the sealed volume'
    dlg.locator('[data-cr-cmp-field="justification"]').fill('Crash dumps go to the sealed volume, see ISMS-7')
    page.locator('[data-cr-cmp-comp-save]').click()
    page.locator('[data-cr-cmp-comp-dialog]').wait_for(state='detached', timeout=10000)
    assert app.server.sent[-1][0] == 'PUT' and app.server.sent[-1][2]['version'] == 1

    # withdrawn with a reason: the control is failed again, the history keeps all three
    page.wait_for_function('() => document.querySelector("[data-cr-table=cmp-comps] tbody tr.cr-row")', timeout=10000)
    page.locator('[data-cr-cmp-comp-open="core_dumps"]').click()
    dlg = page.locator('[data-cr-cmp-comp-dialog="core_dumps"]')
    dlg.locator('[data-cr-cmp-history="2"]').wait_for(timeout=10000)
    assert dlg.locator('[data-cr-cmp-comp-now="2"]').count() == 1
    page.locator('[data-cr-cmp-comp-withdraw]').click()
    dlg.locator('[data-cr-cmp-field="reason"]').fill('Volume retired')
    page.locator('[data-cr-cmp-comp-withdraw-confirm]').click()
    page.locator('[data-cr-cmp-comp-dialog]').wait_for(state='detached', timeout=10000)
    assert app.server.sent[-1] == ('DELETE', 'core_dumps', {'reason': 'Volume retired', 'version': 2})
    _wait_stat(page, 'compensated', '0')
    assert _stat(page, 'failed')['value'] == '2' and _states(page)['core_dumps'] == 'failed'
    # the chip went with the last compensated control
    assert page.locator('[data-cr-cmp-show="compensated"]').count() == 0
    _comp_cell(page, 'core_dumps').click()
    dlg = page.locator('[data-cr-cmp-comp-dialog="core_dumps"]')
    dlg.locator('[data-cr-cmp-history="3"]').wait_for(timeout=10000)
    assert dlg.locator('[data-cr-cmp-version]').evaluate_all('els => els.map(e => e.dataset.crCmpVersionState)') == [
        'withdrawn', 'compensated', 'compensated']
    assert 'Volume retired' in dlg.inner_text()
    assert app.errors == []


def test_runtime_a_reader_sees_the_marks_and_their_history_but_sets_none(open_app):
    app = open_app(comps=[CORE], comp_manage=False)
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '1')
    # nothing to mark on a failed control, the marked one opens read-only
    assert _comp_cell(page, 'ssh_perms').count() == 0
    assert _comp_cell(page, 'core_dumps').inner_text() == 'Details'
    _comp_cell(page, 'core_dumps').click()
    dlg = page.locator('[data-cr-cmp-comp-dialog="core_dumps"]')
    dlg.locator('[data-cr-cmp-history="1"]').wait_for(timeout=10000)
    assert dlg.locator('textarea, input').count() == 0
    assert page.locator('[data-cr-cmp-comp-save], [data-cr-cmp-comp-withdraw]').count() == 0
    assert 'Core dumps go to the encrypted crash volume only' in dlg.inner_text()
    assert [m for m, *_ in app.server.sent] == []
    assert app.errors == []


IID = 'b' * 32
RID = f'pve-b~{IID}'
# an admin at the other site: its own list there says can_manage
SITE = {'iid': IID, 'site': 'hamburg', 'url': 'https://b.example:5000', 'state': 'ok', 'admin': True,
        'perms': ['cluster.view', 'node.maintenance', 'admin.settings'], 'release': '1.6.0',
        'clusters': [{'id': RID, 'name': 'Testi Hamburg', 'cluster_type': 'proxmox', 'connected': True,
                      'nodes': 3, 'vms': 0}]}


class _Via:
    """A route as the fakes take it, under another url or with its answer edited on the way out."""

    def __init__(self, route, url=None, edit=None):
        self._route, self._edit = route, edit
        req = route.request
        self.request = SimpleNamespace(url=url or req.url, method=req.method, post_data=req.post_data)

    def fulfill(self, status=200, body='', headers=None):
        return self._route.fulfill(status=status, body=self._edit(body) if self._edit else body, headers=headers)

    def abort(self, *a, **kw):
        return self._route.abort(*a, **kw)


class _LinkedCompServer(_CompServer):
    """Linked mode: the federation runs and the cluster of another site answers through the
    relay what c1 answers here, its list of the marks with can_manage included."""

    def __init__(self, **kw):
        super().__init__(extra={('GET', '/api/federation/linked'): (200, {'home': None, 'sites': [SITE]})}, **kw)
        self.relayed = []

    def handle(self, route):
        url = route.request.url
        remote = f'{BASE}/api/clusters/{RID}/'
        if url.startswith(remote):
            self.relayed.append((route.request.method, url[len(remote):].split('?')[0]))
            return super().handle(_Via(route, url='{}/api/clusters/c1/{}'.format(BASE, url[len(remote):])))
        if url.split('?')[0] == BASE + '/api/auth/check':
            def flagged(body):
                data = json.loads(body)
                if data.get('authenticated'):
                    data['federation_enabled'] = True
                return json.dumps(data)
            return super().handle(_Via(route, edit=flagged))
        return super().handle(route)


def test_runtime_the_marks_of_another_sites_cluster_are_read_here_and_made_there(browser):  # noqa: F811
    """The relay carries the reads of the marks, not the writes: on a cluster of another site
    nothing is offered to mark, change or withdraw, even to an account that may there."""
    app = _GuardApp(browser, _LinkedCompServer(layout='corporate-redesigned', comps=[CORE]))
    try:
        page = app.page
        page.locator(f'[data-fed-cluster="{RID}"]').first.click()
        page.locator('[data-cr-tab="compliance"]').click()
        page.locator('[data-cr-compliance]').wait_for(timeout=20000)
        _wait_stat(page, 'compensated', '1')
        assert ('GET', 'compliance/compensations') in app.server.relayed
        # the failed control has nothing to mark, the marked one opens read-only
        assert _comp_cell(page, 'ssh_perms').count() == 0
        assert _comp_cell(page, 'core_dumps').inner_text() == 'Details'
        page.locator('[data-cr-table="cmp-comps"]').wait_for(timeout=10000)
        assert page.locator('[data-cr-cmp-comp-open="core_dumps"]').inner_text() == 'Details'
        dlg = _open_dialog(page, 'core_dumps')
        dlg.locator('[data-cr-cmp-history="1"]').wait_for(timeout=10000)
        assert dlg.locator('textarea, input').count() == 0
        assert page.locator('[data-cr-cmp-comp-save], [data-cr-cmp-comp-withdraw]').count() == 0
        assert 'Core dumps go to the encrypted crash volume only' in dlg.inner_text()
        assert app.server.sent == []
        assert app.errors == []
    finally:
        app.close()


def test_runtime_unread_marks_leave_every_failed_control_failed_and_say_so(open_app):
    app = open_app(comps=[CORE], comp_status=503)
    page = app.page
    _compliance(page)
    page.locator('[data-cr-cmp-comp-unread="503"]').wait_for(timeout=20000)
    assert _stat(page, 'failed')['value'] == '2' and _stat(page, 'compensated')['value'] == '0'
    assert _states(page)['core_dumps'] == 'failed'
    # no list, and nothing to mark: it is not known what is marked
    assert page.locator('[data-cr-cmp-comps]').count() == 0
    assert _comp_cell(page, 'core_dumps').count() == 0
    app.server.comp_status = 200
    page.locator('[data-cr-cmp-comp-retry]').click()
    _wait_stat(page, 'compensated', '1')
    assert page.locator('[data-cr-cmp-comp-unread]').count() == 0
    assert app.errors == [] or all('503' in e for e in app.errors)


def test_runtime_a_refused_save_says_why_and_keeps_the_dialog(open_app):
    app = open_app(put_refusal=(400, 'The review date has passed already - pick today or a later day'))
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '0')
    _comp_cell(page, 'core_dumps').click()
    dlg = page.locator('[data-cr-cmp-comp-dialog="core_dumps"]')
    dlg.locator('[data-cr-cmp-field="justification"]').fill('Covered by the crash volume')
    page.locator('[data-cr-cmp-comp-save]').click()
    dlg.locator('[data-cr-cmp-comp-error]').wait_for(timeout=10000)
    assert 'review date has passed' in dlg.locator('[data-cr-cmp-comp-error]').inner_text()
    assert dlg.locator('[data-cr-cmp-field="justification"]').input_value() == 'Covered by the crash volume'
    assert _stat(page, 'compensated')['value'] == '0'
    assert app.errors == [] or all('400' in e for e in app.errors)


def _open_dialog(page, control):
    _comp_cell(page, control).click()
    dlg = page.locator(f'[data-cr-cmp-comp-dialog="{control}"]')
    dlg.locator('[data-cr-cmp-history]').wait_for(timeout=10000)
    return dlg


def test_runtime_a_form_filled_from_an_older_version_is_never_saved_on_a_newer_one(open_app):
    """A read of the list that lands while the dialog is open brings another admin's version:
    the form still holds what was filled from the older one, and is not sent as made on the
    newer one. Loading the newer version fills form and version together."""
    app = open_app(comps=[CORE])
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '1')
    dlg = _open_dialog(page, 'core_dumps')
    dlg.locator('[data-cr-cmp-field="justification"]').fill('Mine, made on version 1')
    app.server.versions['core_dumps'].append(dict(CORE, version=2, justification='Theirs, version 2', by='other'))
    page.evaluate('() => document.querySelector("[data-cr-cmp-refresh]").click()')
    dlg.locator('[data-cr-cmp-comp-stale]').wait_for(timeout=10000)
    assert page.locator('[data-cr-cmp-comp-save]').is_disabled()
    assert dlg.locator('[data-cr-cmp-comp-now="1"]').count() == 1
    assert app.server.sent == []

    page.locator('[data-cr-cmp-comp-reload]').click()
    dlg.locator('[data-cr-cmp-comp-now="2"]').wait_for(timeout=10000)
    assert dlg.locator('[data-cr-cmp-field="justification"]').input_value() == 'Theirs, version 2'
    assert page.locator('[data-cr-cmp-comp-stale]').count() == 0
    dlg.locator('[data-cr-cmp-field="justification"]').fill('Mine, made on version 2')
    page.locator('[data-cr-cmp-comp-save]').click()
    page.locator('[data-cr-cmp-comp-dialog]').wait_for(state='detached', timeout=10000)
    assert app.server.sent == [('PUT', 'core_dumps', {'justification': 'Mine, made on version 2', 'evidence': CORE['evidence'],
                                                      'review_by': CORE['review_by'], 'version': 2})]
    assert app.errors == []


def test_runtime_a_save_refused_as_changed_meanwhile_offers_the_newer_version(open_app):
    app = open_app(comps=[CORE])
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '1')
    dlg = _open_dialog(page, 'core_dumps')
    # stored by another admin, and no read of this page has seen it
    app.server.versions['core_dumps'].append(dict(CORE, version=2, justification='Theirs', by='other'))
    dlg.locator('[data-cr-cmp-field="justification"]').fill('Mine')
    page.locator('[data-cr-cmp-comp-save]').click()
    dlg.locator('[data-cr-cmp-comp-error]').wait_for(timeout=10000)
    assert 'Changed meanwhile' in dlg.locator('[data-cr-cmp-comp-error]').inner_text()
    assert app.server.sent[-1][2]['version'] == 1
    dlg.locator('[data-cr-cmp-comp-stale]').wait_for(timeout=10000)
    assert page.locator('[data-cr-cmp-comp-save]').is_disabled()

    page.locator('[data-cr-cmp-comp-reload]').click()
    dlg.locator('[data-cr-cmp-comp-now="2"]').wait_for(timeout=10000)
    assert dlg.locator('[data-cr-cmp-field="justification"]').input_value() == 'Theirs'
    assert dlg.locator('[data-cr-cmp-comp-error]').count() == 0
    dlg.locator('[data-cr-cmp-history="2"]').wait_for(timeout=10000)
    # the withdrawal is made on the newer version as well
    page.locator('[data-cr-cmp-comp-withdraw]').click()
    page.locator('[data-cr-cmp-comp-withdraw-confirm]').click()
    page.locator('[data-cr-cmp-comp-dialog]').wait_for(state='detached', timeout=10000)
    assert app.server.sent[-1] == ('DELETE', 'core_dumps', {'reason': '', 'version': 2})
    _wait_stat(page, 'compensated', '0')
    assert app.errors == [] or all('409' in e for e in app.errors)


LIST = ('GET', '/api/clusters/c1/compliance/compensations')


def _list_read_after(app, page, n):
    """Waits until the page read the list more than n times, and a moment for the answer."""
    for _ in range(100):
        if app.server.calls.count(LIST) > n:
            break
        page.wait_for_timeout(100)
    assert app.server.calls.count(LIST) > n
    page.wait_for_timeout(500)


def test_runtime_a_stored_change_counts_at_once_while_the_list_read_lags(open_app):
    """On a standby the list is its own copy, which the sync updates a moment after the
    active stored the write: the page keeps the version the write answered with."""
    app = open_app(comps=[CORE])
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '1')
    app.server.stale_list = {'core_dumps': dict(CORE)}
    _open_dialog(page, 'core_dumps')
    n = app.server.calls.count(LIST)
    page.locator('[data-cr-cmp-comp-withdraw]').click()
    page.locator('[data-cr-cmp-comp-withdraw-confirm]').click()
    page.locator('[data-cr-cmp-comp-dialog]').wait_for(state='detached', timeout=10000)
    # the read after the write still has the mark that holds
    _list_read_after(app, page, n)
    assert _stat(page, 'compensated')['value'] == '0'
    assert _states(page)['core_dumps'] == 'failed' and _stat(page, 'failed')['value'] == '2'
    # and so does the next one: the withdrawn mark does not come back
    n = app.server.calls.count(LIST)
    page.locator('[data-cr-cmp-refresh]').click()
    _list_read_after(app, page, n)
    assert _stat(page, 'compensated')['value'] == '0' and _states(page)['core_dumps'] == 'failed'
    # caught up, the list is what holds
    app.server.stale_list = None
    n = app.server.calls.count(LIST)
    page.locator('[data-cr-cmp-refresh]').click()
    _list_read_after(app, page, n)
    assert _stat(page, 'compensated')['value'] == '0'
    assert app.errors == []


def test_runtime_a_dialog_belongs_to_the_cluster_it_was_opened_on(open_app):
    app = open_app(comps=[CORE])
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '1')
    dlg = _open_dialog(page, 'core_dumps')
    dlg.locator('[data-cr-cmp-field="justification"]').fill('Meant for Testi')
    # another cluster picked while it is open (the tree sits behind the dialog)
    page.evaluate('''() => Array.from(document.querySelectorAll('.corp-tree-item'))
        .find(el => el.innerText.includes('Prod')).click()''')
    page.locator('[data-cr-cmp-comp-dialog]').wait_for(state='detached', timeout=10000)
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('[data-cr-compliance]').wait_for(timeout=20000)
    _wait_stat(page, 'compensated', '1')
    assert page.locator('[data-cr-cmp-comp-dialog]').count() == 0
    assert app.server.sent == []


_FAKE_PDF = '''() => {
    window.__pdf = [];
    const doc = new Proxy({}, { get(_, prop) {
        if (prop === 'internal') return { pageSize: { getWidth: () => 210, getHeight: () => 297 }, getNumberOfPages: () => 1 };
        if (prop === 'lastAutoTable') return { finalY: 50 };
        if (prop === 'splitTextToSize') return (t) => [String(t)];
        if (prop === 'then') return undefined;
        return (...args) => {
            if (prop === 'autoTable') window.__pdf.push({ head: args[0].head, body: args[0].body });
            else if (prop === 'text') window.__pdf.push({ text: args[0] });
            else if (prop === 'save') window.__pdf.push({ saved: args[0] });
            return doc;
        };
    } });
    window.jspdf = { jsPDF: function () { return doc; } };
}'''


def _pdf_tables(page):
    """[(title, head, body)] of the report: a table's title is the text drawn just before it."""
    out, title = [], ''
    for item in page.evaluate('() => window.__pdf'):
        if 'text' in item:
            title = item['text'] if isinstance(item['text'], str) else ' '.join(item['text'])
        elif 'head' in item:
            out.append((title, item['head'][0], item['body']))
            title = ''
    return out


def test_runtime_the_report_lists_the_marks_with_justification_by_and_date(open_app):
    app = open_app(comps=[CORE, SSH, PAM])
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '1')
    page.evaluate(_FAKE_PDF)
    page.locator('[data-cr-fw="bsi"] [data-cr-fw-report]').click()
    page.wait_for_function('() => (window.__pdf || []).some(x => x.saved)', timeout=20000)
    tables = _pdf_tables(page)
    by_title = {t: (h, b) for t, h, b in tables}

    summary = dict(next(b for t, h, b in tables if t == 'Executive Summary'))
    assert summary['Passed'] == '6 (75%)' and summary['Failed'] == '1 (13%)'
    assert summary['Compensated'].startswith('1 (13%) - failed checks with a documented compensating control')
    assert summary['Passed or compensated'] == '7/8 (88%)'
    # the posture is the share of passed results, the marks do not lift it
    assert summary['Compliance posture'].endswith('(75%)')

    # a mark on a control nothing checked in this run is listed all the same, on no node
    head, body = by_title['Compensating controls (2)']
    assert head == ['Ref', 'PegaProx control', 'Affected Nodes', 'Justification', 'Evidence', 'Review by', 'Marked by']
    assert body == [['SYS.1.3.A10', 'core_dumps', 'pve1', CORE['justification'], CORE['evidence'], '2027-06-30',
                     'auditor, 2026-12-01 09:30:00 UTC (v1)'],
                    ['pam_faillock', 'pam_faillock', '-', PAM['justification'], PAM['evidence'], '-',
                     'auditor, 2026-12-02 09:30:00 UTC (v1)']]
    head, body = by_title['Expired compensating controls, counted as failed again (1)']
    assert body[0][:3] == ['SYS.1.3.A2', 'ssh_perms', 'pve1'] and body[0][5] == '2026-11-30'

    # the per-family detail says COMPENSATED for that node, the remediation plan leaves it out
    detail = next(b for t, h, b in tables if t.startswith('SYS'))
    assert [r[3:6] for r in detail if r[3] == 'core_dumps'] == [['core_dumps', 'COMPENSATED', 'PASS']]
    assert [r[3:6] for r in detail if r[3] == 'ssh_perms'] == [['ssh_perms', 'FAIL', 'PASS']]
    remediation = next(b for t, h, b in tables if t.startswith('Appendix B'))
    assert [r[5] for r in remediation] == ['ssh_perms']
    sev_head, sev = next((h, b) for t, h, b in tables if t.startswith('Findings Summary'))
    assert sev_head == ['Severity', 'Checked', 'Passed', 'Compensated', 'Failed', 'Coverage']
    assert sev[1] == ['MEDIUM', '8', '6', '1', '1', '75%']
    assert app.errors == []


def test_runtime_a_report_without_the_marks_says_none_was_applied(open_app):
    app = open_app(comps=[CORE], comp_status=503)
    page = app.page
    _compliance(page)
    page.locator('[data-cr-cmp-comp-unread]').wait_for(timeout=20000)
    page.evaluate(_FAKE_PDF)
    page.locator('[data-cr-fw="bsi"] [data-cr-fw-report]').click()
    page.wait_for_function('() => (window.__pdf || []).some(x => x.saved)', timeout=20000)
    texts = [x['text'] for x in page.evaluate('() => window.__pdf') if 'text' in x]
    flat = ' '.join(t if isinstance(t, str) else ' '.join(t) for t in texts)
    assert 'could not be read: none was applied in this report' in flat
    summary = dict(next(b for t, h, b in _pdf_tables(page) if t == 'Executive Summary'))
    assert summary['Failed'] == '2 (25%)' and summary['Compensated'].startswith('0 (0%)')


def test_runtime_a_report_with_expired_marks_only_holds_none_and_lists_them(open_app):
    app = open_app(comps=[SSH])
    page = app.page
    _compliance(page)
    _wait_stat(page, 'compensated', '0')
    page.evaluate(_FAKE_PDF)
    page.locator('[data-cr-fw="bsi"] [data-cr-fw-report]').click()
    page.wait_for_function('() => (window.__pdf || []).some(x => x.saved)', timeout=20000)
    by_title = {t: b for t, h, b in _pdf_tables(page)}
    assert by_title['Compensating controls (0)'][0][0] == ('No compensating control currently holds for the controls '
                                                           'of this framework on this cluster')
    assert by_title['Expired compensating controls, counted as failed again (1)'][0][1] == 'ssh_perms'


def _modern_compliance(page):
    page.get_by_text('Testi').first.click()
    page.locator('button', has_text=re.compile(r'^\s*Compliance\s*$')).first.click()
    page.get_by_text('Compliance Dashboard').first.wait_for(timeout=20000)


def test_runtime_modern_says_when_the_marks_could_not_be_read(open_app):
    app = open_app(layout='modern', comps=[CORE], comp_status=503)
    page = app.page
    _modern_compliance(page)
    notice = page.locator('[data-cmp-comp-unread="503"]')
    notice.wait_for(timeout=20000)
    assert 'could not be read' in notice.inner_text() and 'every failed control shows as failed' in notice.inner_text()
    assert page.locator('[data-cmp-compensated]').count() == 0
    app.server.comp_status = 200
    page.locator('[data-cmp-comp-retry]').click()
    page.locator('[data-cmp-compensated]').first.wait_for(timeout=20000)
    assert page.locator('[data-cmp-comp-unread]').count() == 0
    assert app.errors == [] or all('503' in e for e in app.errors)


def test_runtime_modern_cards_show_the_compensated_count(open_app):
    app = open_app(layout='modern', comps=[CORE])
    page = app.page
    page.get_by_text('Testi').first.click()
    page.locator('button', has_text=re.compile(r'^\s*Compliance\s*$')).first.click()
    page.get_by_text('Compliance Dashboard').first.wait_for(timeout=20000)
    page.locator('[data-cmp-compensated]').first.wait_for(timeout=20000)
    counts = page.locator('[data-cmp-compensated]').evaluate_all('els => els.map(e => [e.dataset.cmpCompensated, e.innerText])')
    assert counts and all(n == '1' and t == '1 compensated' for n, t in counts), counts
    assert app.errors == []
