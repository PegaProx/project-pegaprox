"""The guest agent privileges of a Windows guest's ESXi migration, in the UI (#1445).

MK Dec 2026 - PVE 9 refuses agent/file-read and agent/exec to a role with VM.GuestAgent.Audit
only, and the two-stage boot ended on SATA after a 20 min wait. The connection check names the
new need (esxiWindows) with its own words, and the review of a migration with a Windows guest
says whether the API user of the target holds them. Runtime tests drive the built bundle in
headless Chromium against the fake server of tests/test_ha_ui.py; they skip where Playwright is
not installed.
"""
import os
import re

import pytest

from test_ha_ui import CLUSTER, _read, browser, open_app  # noqa: F401 (fixtures)
from test_connection_check_ui import PATH, REPORT
from test_v2p_windows_prep_ui import OWN_WIZARD, WIN_DRY, _review, _dry, wizard_win  # noqa: F401 (fixture)
from test_esxi_mapping_verify import _pick_target

SHOTS = os.environ.get('PEGAPROX_SHOTS', '')
KEYS = ['connCheckFeatEsxiWindows', 'capabFeatEsxiWindows', 'v2pReviewAgentPrivs', 'v2pReviewAgentPrivsOk',
        'v2pReviewAgentPrivsMissing', 'v2pReviewAgentPrivsUnread']
WIN_NEEDS = [{'privs': ['VM.GuestAgent.FileRead', 'VM.GuestAgent.Unrestricted', 'VM.Monitor'], 'path': '/vms',
              'features': ['esxiWindows'], 'partial': False},
             {'privs': ['VM.GuestAgent.Unrestricted', 'VM.Monitor'], 'path': '/vms', 'features': ['esxiWindows'],
              'partial': False}]


def _shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name), full_page=False)


@pytest.mark.parametrize('key', KEYS)
def test_each_new_key_is_in_every_language_once(key):
    tr = _read('web', 'src', 'translations.js')
    assert len(re.findall(rf'^\s*{key}:', tr, re.M)) == 10, key
    assert chr(0x2014) not in ''.join(re.findall(rf'^\s*{key}:.*$', tr, re.M))


def test_the_placeholders_survive_translation():
    tr = _read('web', 'src', 'translations.js')
    for value in re.findall(r"^\s*v2pReviewAgentPrivsMissing: '(.*)',$", tr, re.M):
        assert '{privs}' in value and '{path}' in value, value


def test_the_bundle_carries_it():
    html = _read('web', 'index.html')
    assert 'data-v2p-review-agent-privs' in html and 'connCheckFeatEsxiWindows' in html


# -- runtime -----------------------------------------------------------------------------------

def test_runtime_the_connection_check_names_the_windows_preparation(open_app):
    priv = next(i for i in REPORT['items'] if i['kind'] == 'privileges')
    report = dict(REPORT, items=[dict(i, missing=WIN_NEEDS) if i is priv else i for i in REPORT['items']])
    app = open_app(role='standalone', layout='modern', clusters=[CLUSTER], extra={('POST', PATH): (200, report)})
    page = app.page
    page.locator('button[title="Check connection"]').first.click()
    page.locator('[data-conn-check="c1"]').wait_for(timeout=3000)
    page.locator('[data-conn-check] button', has_text='Run check').click()
    page.locator('[data-check-item="privileges"]').wait_for(timeout=5000)
    text = page.locator('[data-check-item="privileges"]').inner_text()
    assert 'VM.GuestAgent.FileRead / VM.GuestAgent.Unrestricted / VM.Monitor' in text, text
    assert 'Windows guests of an ESXi migration: automatic preparation and two-stage boot' in text, text
    assert 'esxiWindows' not in text
    page.locator('[data-check-item="privileges"]').scroll_into_view_if_needed()
    _shot(page, '1445_conncheck_privileges.png')
    assert not app.errors, app.errors


def _to_review(app, page):
    page.locator('[data-v2p-win]').wait_for(timeout=5000)
    _pick_target(page)
    page.locator('input[placeholder="ESXi password"]').fill('pw')
    _review(page)
    page.locator('[data-v2p-review-winprep]').wait_for(timeout=5000)


@pytest.mark.parametrize('layout', ['modern', pytest.param('corporate-redesigned', marks=pytest.mark.skip(reason=OWN_WIZARD))])
def test_runtime_the_review_says_what_the_api_user_lacks(wizard_win, layout):
    dry = dict(WIN_DRY, agent_privileges={'checked': True, 'error': '', 'missing': [
        {'privs': m['privs'], 'path': m['path'], 'partial': False} for m in WIN_NEEDS]})
    app, page = wizard_win(dry=dry, layout=layout)
    _to_review(app, page)
    line = page.locator('[data-v2p-review-agent-privs]')
    assert line.get_attribute('data-v2p-review-agent-privs') == 'missing'
    assert line.inner_text() == ('Guest agent privileges of the API user: missing VM.GuestAgent.FileRead, '
                                 'VM.GuestAgent.Unrestricted on /vms (Proxmox VE 8: VM.Monitor), the boot disk '
                                 'would stay on SATA'), line.inner_text()
    assert 'text-yellow-300' in line.locator('span').first.get_attribute('class')
    page.locator('[data-v2p-review-winprep]').scroll_into_view_if_needed()
    _shot(page, f'1445_review_missing_{layout}.png')
    assert _dry(app), 'the review was a dry run'
    assert not app.errors, app.errors


def test_runtime_the_review_with_the_privileges_or_without_a_read(wizard_win):
    app, page = wizard_win(dry=dict(WIN_DRY, agent_privileges={'checked': True, 'missing': [], 'error': ''}))
    _to_review(app, page)
    line = page.locator('[data-v2p-review-agent-privs]')
    assert line.get_attribute('data-v2p-review-agent-privs') == 'ok'
    assert line.inner_text() == 'Guest agent privileges of the API user: present'
    app2, page2 = wizard_win(dry=dict(WIN_DRY, agent_privileges={'checked': False, 'missing': [],
                                                                 'error': 'HTTP 500'}))
    _to_review(app2, page2)
    assert page2.locator('[data-v2p-review-agent-privs]').inner_text() == \
        'Guest agent privileges of the API user: could not be read (HTTP 500)'
    # a server without the field shows nothing for it
    app3, page3 = wizard_win()
    _to_review(app3, page3)
    assert page3.locator('[data-v2p-review-agent-privs]').count() == 0
    assert not (app.errors or app2.errors or app3.errors)
