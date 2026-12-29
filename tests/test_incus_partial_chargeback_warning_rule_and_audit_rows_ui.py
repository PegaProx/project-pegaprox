"""Three answers of the phase 4b server in the web UI (#542): the chargeback of a tenant that left an Incus cluster
out, the rule on the warnings Incus keeps itself, and the audit rows the phase 4b routes write.

- GET /api/tenants/<id>/chargeback names an Incus cluster whose guest list did not answer as a by_cluster line with
  unread true and says complete false (api/costs.py). The statement then shows its total as "at least", names the
  cluster, and draws no subtotal of 0 and no "0 VMs" for it; a statement without such a line shows its total as
  before (counterproof).
- The alert dialog of an Incus cluster offers incus_warning (EVENT_METRICS of background/alert_events.py) with the
  lowest severity Incus gives as its threshold (0, 1 or 2), and the rule list says which. The dialog of a Proxmox VE
  cluster does not offer it: the server refuses the rule there (counterproof).
- Each audit action of the phase 4b routes (drift, the CVE scan, the profiles, projects and client certificate of
  an Incus cluster) has a label in the audit log, read from the server code, not from a list kept here alone.

Source checks read web/src and pegaprox; the runtime tests drive the built bundle in headless Chromium against the
fake of tests/_incus_ui4b.py (PEGAPROX_INCUS_UI_BUNDLE serves another build: the one before this change fails them).
LW Dec 2026
"""
import os
import re

import pytest

from _incus_ui3a import say3a
from _incus_ui4b import ParityServer, say4b
from test_ha_ui import _App as _HaApp
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _wait

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _en(key):
    return say4b(key)


def _no_errors(app):
    # the scripts list of the Automation tab logs its refusal on Incus (dashboard.js), not a view of this test
    errors = [e for e in app.errors if '[Scripts] Failed to load' not in e]
    assert not errors, errors


# --- the chargeback -----------------------------------------------------------------------------------------------

TENANTS = [{'id': 'acme', 'name': 'Acme', 'clusters': ['c1', 'i1'], 'user_count': 2}]
READ = {'cluster_id': 'c1', 'cluster_name': 'Testi', 'subtotal': 12.5, 'monthly_subtotal': 12.5, 'vm_count': 1,
        'enough_data': True}
UNREAD = {'cluster_id': 'i1', 'cluster_name': 'Lab', 'subtotal': 0.0, 'monthly_subtotal': 0.0, 'vm_count': 0,
          'enough_data': False, 'unread': True, 'error': 'the guests of this cluster could not be read'}
ROW = {'cluster_id': 'c1', 'cluster_name': 'Testi', 'vmid': 100, 'name': 'web01', 'type': 'qemu', 'cost_total': 12.5,
       'monthly_total': 12.5}


def statement(partial):
    """GET /api/tenants/acme/chargeback as api/costs.py answers it: complete false only with an unread line."""
    out = {'tenant_id': 'acme', 'tenant_name': 'Acme', 'days': 30, 'currency': 'EUR', 'total': 12.5,
           'monthly_total': 12.5, 'by_cluster': [dict(READ)] + ([dict(UNREAD)] if partial else []), 'rows': [dict(ROW)],
           'computed_at': '2026-12-28T10:00:00'}
    if partial:
        out['complete'] = False
    return out


class _App(_HaApp):
    """The app of test_ha_ui, whose browser context goes again when the page does not come up: the fixture below
    never gets that app, so it could not close the context itself."""

    def __init__(self, browser, server):
        try:
            super().__init__(browser, server)
        except BaseException:
            ctx = getattr(self, 'ctx', None)
            if ctx is not None:
                ctx.close()
            raise


class Server(ParityServer):
    """ParityServer with the alert rules of i1 written: POST .../alerts is kept in writes and answered as done."""

    def _incus(self, method, sub, body):
        if method == 'POST' and sub == '/alerts':
            self.seen.append((method, sub, self._q(), body))
            self.writes.append((method, sub, {}, body))
            return 200, {'success': True, 'alert': dict(body, id='r9')}
        return super()._incus(method, sub, body)


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        extra = dict(kw.pop('extra', {}))
        extra.setdefault(('GET', '/api/alert-channels'), (200, []))
        extra.setdefault(('GET', '/api/clusters/c1/alerts'), (200, {'alerts': []}))
        extra.setdefault(('POST', '/api/clusters/c1/alerts'), (200, {'success': True, 'alert': {}}))
        app = _App(browser, Server(extra=extra, **kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _chargeback(app):
    page = app.page
    app.open_settings()
    page.locator('button', has_text='Tenants').first.click()
    page.locator('tr', has_text='Acme').locator('button[title="Chargeback"]').click()
    total = page.locator('[data-chargeback-total]')
    total.wait_for(timeout=8000)
    return page, total


def test_runtime_a_chargeback_that_left_an_incus_cluster_out_is_a_lower_bound(open_app):
    app = open_app(layout='modern', extra={('GET', '/api/tenants'): (200, TENANTS),
                                           ('GET', '/api/tenants/acme/chargeback'): (200, statement(True))})
    page, total = _chargeback(app)
    assert total.get_attribute('data-chargeback-total') == 'partial'
    assert total.inner_text().strip() == _en('chargebackAtLeast').replace('{total}', '12.5 EUR')
    note = page.locator('[data-chargeback-partial]').inner_text()
    assert note == _en('chargebackPartial').replace('{clusters}', 'Lab'), note
    # the cluster not read has no VMs and no subtotal to show, never 0
    row = page.locator('[data-chargeback-cluster="i1"]')
    assert row.locator('[data-chargeback-unread="i1"]').inner_text() == f"({_en('chargebackNotRead')})"
    assert '0 VMs' not in row.inner_text() and 'EUR/mo' not in row.inner_text(), row.inner_text()
    assert '12.5 EUR/mo' in page.locator('[data-chargeback-cluster="c1"]').inner_text()
    assert page.locator('[data-chargeback-csv-partial]').inner_text() == _en('chargebackCsvPartial')
    assert not app.errors, app.errors


def test_runtime_a_whole_chargeback_keeps_its_total(open_app):
    """Counterproof: every cluster read, no complete key: the total as it is, no note, every line with its subtotal."""
    app = open_app(layout='modern', extra={('GET', '/api/tenants'): (200, TENANTS),
                                           ('GET', '/api/tenants/acme/chargeback'): (200, statement(False))})
    page, total = _chargeback(app)
    assert total.get_attribute('data-chargeback-total') == 'whole'
    assert total.inner_text().strip() == '12.5 EUR'
    assert page.locator('[data-chargeback-partial], [data-chargeback-unread], [data-chargeback-csv-partial]').count() == 0
    assert not app.errors, app.errors


def test_the_partial_statement_is_read_from_the_lines_the_server_marks():
    src = _read('web', 'src', 'settings_modal.js')
    helper = src[src.index('const chargebackUnread'):src.index('const chargebackPartial')]
    assert 'c.unread === true' in helper
    assert "cb.complete === false" in src[src.index('const chargebackPartial'):]
    # and the server marks them that way
    costs = _read('pegaprox', 'api', 'costs.py')
    assert "'unread': True" in costs and "{'complete': False} if unread" in costs


# --- the rule on the warnings of Incus ----------------------------------------------------------------------------

INCUS_RULE = {'id': 'w1', 'name': 'Incus warns', 'cluster_id': 'i1', 'metric': 'incus_warning', 'operator': 'event',
              'threshold': 1, 'target_type': 'cluster', 'target_id': None, 'channels': [], 'enabled': True,
              'notify_resolved': True, 'severity': 'auto'}


def _alerts(app, cluster='Lab'):
    page = app.page
    if cluster == 'Lab':
        _modern_cluster(app)
    else:
        page.get_by_text(cluster, exact=True).first.click()
        page.wait_for_timeout(300)
    page.locator('button', has_text=re.compile(r'^\s*Automation\s*$')).first.click()
    page.get_by_role('button', name=re.compile(r'^\s*Alerts\s*$')).first.click()
    page.locator('button', has_text='New Alert').first.wait_for(timeout=8000)
    return page


def _metrics(page):
    return page.locator('select[name="metric"] option').evaluate_all('os => os.map(o => o.value)')


def test_runtime_an_incus_cluster_is_offered_the_rule_on_its_warnings(open_app):
    app = open_app(layout='modern', rules=[INCUS_RULE])
    page = _alerts(app)
    # the rule list says what it watches
    rule = page.locator('[data-alert-rule="w1"]')
    rule.wait_for(timeout=5000)
    assert f"{_en('incusWarningTitle')}: {_en('incusWarningModerate')}" in rule.inner_text(), rule.inner_text()
    page.locator('button', has_text='New Alert').first.click()
    sel = page.locator('select[name="metric"]')
    sel.wait_for(timeout=3000)
    assert 'incus_warning' in _metrics(page)
    sel.select_option('incus_warning')
    fields = page.locator('[data-event-fields="incus_warning"]')
    fields.wait_for(timeout=3000)
    assert page.locator('[data-event-help]').inner_text().strip() == _en('incusWarningHelp')
    levels = fields.locator('select[name="threshold"] option').evaluate_all('os => os.map(o => [o.value, o.textContent])')
    assert levels == [['0', _en('incusWarningLow')], ['1', _en('incusWarningModerate')], ['2', _en('incusWarningHigh')]], levels
    # an event rule: no condition, no percent threshold
    assert page.locator('select[name="operator"]').count() == 0
    page.locator('input[name="name"]').fill('High warnings')
    fields.locator('select[name="threshold"]').select_option('2')
    page.locator('form button[type="submit"]').last.click()
    assert _wait(page, lambda: [w for w in app.server.writes if w[1] == '/alerts'])
    body = [w[3] for w in app.server.writes if w[1] == '/alerts'][-1]
    assert (body['metric'], body['operator'], body['threshold']) == ('incus_warning', 'event', 2), body
    assert body['notify_resolved'] is True
    _no_errors(app)


def test_runtime_a_proxmox_cluster_is_not_offered_it(open_app):
    """Counterproof: the server refuses the rule on any other cluster, so the dialog of Testi does not offer it."""
    app = open_app(layout='modern')
    page = _alerts(app, 'Testi')
    page.locator('button', has_text='New Alert').first.click()
    page.locator('select[name="metric"]').wait_for(timeout=3000)
    metrics = _metrics(page)
    assert 'incus_warning' not in metrics and 'site_recovery' in metrics, metrics
    _no_errors(app)


def test_the_dialog_offers_the_metric_the_server_serves_with_its_range():
    events = _read('pegaprox', 'background', 'alert_events.py')
    assert "'incus_warning')" in events[events.index('EVENT_METRICS = ('):events.index('INCUS_METRICS = (')]
    assert "'incus_warning': (0, 0, 2)" in events
    dash = _read('web', 'src', 'dashboard.js')
    assert "EVENT_ALERT_METRICS.push('incus_warning');" in dash
    block = dash[dash.index('{alertMetricSel === \'incus_warning\' && ('):]
    block = block[:block.index('</select>')]
    assert re.findall(r'<option value="(\d)">', block) == ['0', '1', '2']


# --- the audit rows of phase 4b -----------------------------------------------------------------------------------

_SERVER = ('pegaprox/api/incus_cluster_api.py', 'pegaprox/api/incus_profiles_api.py', 'pegaprox/api/incus_projects_api.py',
           'pegaprox/api/drift.py', 'pegaprox/api/reports.py', 'pegaprox/core/incus.py')
_WRITE = re.compile(r"(?:log_audit|_audit_identity|_audit_drift|_incus_scan_audit|_audit)\((?:[^()'\"]|\([^()]*\))*?f?'"
                    r"([a-z_]+\.[a-z_.{}\"()A-Za-z]+)'")
_OURS = ('drift.', 'incus.identity.', 'incus.profile.', 'incus.project.', 'node.cve_scanned', 'cluster.cve_scanned')


def _written():
    """The audit actions of phase 4b the server code writes, its templates filled in from the code around them."""
    got = set()
    for name in _SERVER:
        src = _read(*name.split('/'))
        got |= {a for a in _WRITE.findall(src) if a.startswith(_OURS)}
        got |= {a for pair in re.findall(r"'(drift\.[a-z_]+)' if rebased else '(drift\.[a-z_]+)'", src) for a in pair}
    profiles = _read('pegaprox', 'api', 'incus_profiles_api.py')
    actions = re.search(r'_VERBS = \{([^}]*)\}', _read('pegaprox', 'core', 'incus_profiles.py')).group(1)
    filled = {
        'incus.profile.{result.get("action")}': [f'incus.profile.{a}' for a in re.findall(r"'(\w+)':", actions)],
        'incus.profile.{verb}_unknown': [f'incus.profile.{v}_unknown' for v in
                                         re.findall(r"_write_answer\(mgr, cluster_id, username, result, '(\w+)'", profiles)],
        'incus.project.{verb}_unknown': [f'incus.project.{v}_unknown' for v in
                                         re.findall(r"_audit_unknown\(username, mgr, cluster_id, result, '(\w+)'",
                                                    _read('pegaprox', 'api', 'incus_projects_api.py'))],
        'incus.identity.old_{how}': [f'incus.identity.old_{h}' for h in ('gone', 'removed', 'cleared')],
    }
    for template, actions in filled.items():
        if template in got:
            assert actions, template
            got.discard(template)
            got |= set(actions)
    # the incidents of drift are older than phase 4b and keep their raw name
    got.discard('drift.incident')
    return got


def _labels():
    src = _read('web', 'src', 'settings_modal.js')
    body = src[src.index('const getActionLabel = (action) => {'):]
    body = body[:body.index('return labels[action] || action;')]
    return dict(re.findall(r"^\s*'([a-z_.]+)': t\('(\w+)'\),$", body, re.M))


def test_every_audit_action_of_phase_4b_has_a_label():
    written = _written()
    # the five the dashboard named, among them
    assert {'node.cve_scanned', 'cluster.cve_scanned', 'incus.identity.new_listed', 'drift.acknowledged',
            'drift.baseline_promoted'} <= written, sorted(written)
    assert len(written) >= 30, sorted(written)
    labels = _labels()
    assert sorted(written - set(labels)) == []
    tr = _read('web', 'src', 'translations.js')
    for action in sorted(written):
        key = labels[action]
        assert len(re.findall(rf'^ {{16}}{key}: ', tr, re.M)) == 10, key
        assert _en(key) != key


AUDIT = [{'id': n, 'timestamp': '2026-12-28T10:00:00', 'user': 'admin', 'action': a, 'details': 'x', 'ip_address': '10.0.0.9',
          'severity': 'info'} for n, a in enumerate(['drift.baseline_promoted', 'node.cve_scanned', 'incus.identity.new_listed',
                                                     'incus.project.limits_changed'])]


def test_runtime_the_audit_log_names_the_rows_of_phase_4b(open_app):
    app = open_app(layout='modern', extra={('GET', '/api/audit/search'): (200, {'entries': AUDIT, 'total': len(AUDIT), 'offset': 0})})
    page = app.page
    app.open_settings()
    page.locator('button', has_text='Audit Log').first.click()
    page.get_by_text('10.0.0.9').first.wait_for(timeout=8000)
    text = page.locator('body').inner_text()
    for key in ('auditDriftBaselinePromoted', 'auditNodeCveScanned', 'auditIncusIdentityNewListed', 'auditIncusProjectLimitsChanged'):
        assert _en(key) in text, key
    assert 'incus.identity.new_listed' not in page.locator('table').first.inner_text()
    assert not app.errors, app.errors
