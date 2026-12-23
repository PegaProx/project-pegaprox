"""Set up QDevice at the quorum gate of a rolling update, in the Updates tab of Corporate Redesigned.

The classic update manager (Modern, and classic Corporate until 1.6 retired it) offers Set up
QDevice next to Continue anyway when a run is held for its quorum, the cluster has no QDevice and
an even node count (tests/test_qdevice_wizard_ui.py). The redesign had no such button, so an
account moved off classic Corporate lost the way from there. It shows the same component now
(QdeviceQuorumButton, in the kit of the redesign): the same access gate (the QNetd routes answer
the account), the same node count read and the same setup dialog, and the run is read again
once the dialog closes, so the plain Continue goes on with the QDevice connected. Nothing where a
QDevice does not help: one there already, an odd node count, no QNetd access, another pause.

The fake is the one of tests/test_corp_redesigned_updates_ui.py with the QNetd routes of
tests/test_qnetd_ui.py. MK Dec 2026
"""
import copy
import os

import pytest

import test_corp_redesigned_updates_ui as U
from test_corp_redesigned_guard_ui import _GuardApp
from test_corp_redesigned_updates_ui import _need, _poll, _run, _tab, QUORUM_DETAILS
from test_corp_redesigned_updates_ui import browser  # noqa: F401  (the module's Chromium and Firefox)
from test_qnetd_ui import _QnetdServer, _host

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATUS = '/api/clusters/c1/updates/status'
BUTTON = '[data-cr-upd-act="qdevice"]'
NO_QDEVICE = dict(QUORUM_DETAILS, qdevice={'present': False, 'connected': False, 'not_connected': []})


class _QdevUpdServer(U._UpdServer, _QnetdServer):
    """The updates fake of the redesign with the QNetd hosts, the plan and the node count."""


@pytest.fixture
def held(browser):  # noqa: F811
    apps = []

    def _open(details=NO_QDEVICE, reason='quorum', **kw):
        kw.setdefault('hosts', [_host(attached=False)])
        run = _run(status='paused', paused_reason=reason, paused_details=copy.deepcopy(details),
                   current_step='paused_quorum' if reason == 'quorum' else 'paused')
        app = _GuardApp(browser['chromium'], _QdevUpdServer(layout=U.LAYOUT, run=run, **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def test_the_redesign_shows_the_classic_component():
    src = _read('web', 'src', 'cr_updates.js')
    assert 'quorumExtra={<QdeviceQuorumButton cr clusterId={cid} clusterName={clusterLabel(c)}' in src
    assert "{r.status === 'paused' && reason === 'quorum' && quorumExtra}" in src
    # one component for both, its gates unchanged: the QNetd access, no QDevice, an even count
    modal = _read('web', 'src', 'node_modals.js')
    body = modal[modal.index('function QdeviceQuorumButton('):modal.index('function QdeviceBulkDialog(')]
    assert 'const access = useQnetdAccess();' in body
    assert "held.qdevice.present === false" in body and 'nodes % 2 === 0' in body
    assert 'data-testid="rolling-qdevice-setup"' in body


def test_runtime_a_run_held_for_its_quorum_offers_set_up_qdevice(held):
    app = held()
    page = _tab(app)
    _need(page, '[data-cr-upd-paused="quorum"]', 'the quorum pause is shown')
    button = page.locator(BUTTON)
    button.wait_for(timeout=8000)
    assert button.inner_text().strip() == 'Set up QDevice'
    assert page.locator('[data-cr-upd-act="anyway"]').count() == 1
    # the classic button of Modern is not what is drawn here
    assert page.locator('[data-testid="rolling-qdevice-setup"]').count() == 0
    reads = app.server.calls.count(('GET', STATUS))
    button.click()
    dialog = page.locator('[data-qdev-setup="c1"]')
    dialog.wait_for(timeout=5000)
    dialog.get_by_role('button', name='Close').last.click()
    # closed, the run is read again: with the QDevice connected Continue goes on by itself
    _poll(app, lambda: app.server.calls.count(('GET', STATUS)) > reads, seconds=4)
    assert app.errors == []


@pytest.mark.parametrize('case', ['has-qdevice', 'odd', 'no-access', 'other-pause'])
def test_runtime_no_button_where_a_qdevice_does_not_help(held, case):
    kw = {}
    if case == 'has-qdevice':
        kw['details'] = QUORUM_DETAILS
    elif case == 'odd':
        kw['node_counts'] = {'c1': 3}
    elif case == 'no-access':
        kw['hosts_status'] = 403
    else:
        kw['reason'] = 'interrupted'
        kw['details'] = {'node': 'pve2', 'phase': 'updating', 'message': ''}
    app = held(**kw)
    page = _tab(app)
    _need(page, '[data-cr-upd-paused]', 'the pause is shown')
    page.wait_for_timeout(1500)
    assert page.locator(BUTTON).count() == 0
    assert app.errors == []
