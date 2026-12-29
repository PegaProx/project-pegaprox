"""What the administration pages of an Incus cluster do with a read that is not the one on screen yet, and with an
answer of a rotation that does not say what became of it (#542, phase 4b).

- The profiles and the settings and limits of a project are those of the read made for the project picked: while the
  read of the next project is on its way the page offers nothing of the one before (a Delete of its row would go to
  the next project, an editor would write the one before with its ETag), and a dialog asked for the project before
  closes when the project changes. A refresh of the same project keeps its rows on screen (counterproof).
- A settings write whose answer was lost before it changed anything is reread with the ETag it had: once that read
  came the editor starts over from it; while it is on its way, or when it failed, nothing is offered (counterproof).
- A rotation of the client certificate whose answer was lost waits for a check that started after that: one already
  under way may have read the certificate from before. A 502 or 503 with rotated false and signs_in null (the server
  could not read whether the old certificate still signs in, api/incus_cluster_api.py) is as unknown as a lost
  answer; a refusal that says whether it signs in stays one that may be sent again (counterproof).
- The validity date of a rotation's answer (not_after) is the new certificate's and stands beside it.

The built bundle in headless Chromium against the fake of tests/_incus_ui4b_admin.py (PEGAPROX_B7A_BUNDLE serves
another build: the one before this change fails them). LW Dec 2026
"""
import copy
import re

import pytest

from _incus_ui4b import say4b
from _incus_ui4b_admin import PROFILES, ROTATED, dialog, open_app, writes  # noqa: F401
from test_ha_ui import CLUSTER, browser  # noqa: F401
from test_incus_cluster_views_ui import INCUS, _wait
from test_incus_profiles_ui import _profiles
from test_incus_project_admin_ui import _detail, _projects, _reads
from test_incus_rotate_identity_ui import ROTATE, _check, _checks, _open, _rotations, _run


class _Hold:
    """The requests of one method to the URLs rx matches, held back until let go: a read still on its way."""

    def __init__(self, page, rx, method='GET'):
        self.page, self.rx, self.method, self.on, self.held = page, re.compile(rx), method, True, []
        page.route(self.rx, self._handle)

    def _handle(self, route):
        if self.on and route.request.method == self.method:
            self.held.append(route)
        else:
            route.fallback()

    def release(self):
        self.on = False
        held, self.held = self.held, []
        for route in held:
            route.fallback()
        self.page.unroute(self.rx, self._handle)


# --- the read on screen is the one of the project picked -----------------------------------------------------------

# lab has a spare of its own, unused as the one of default: a Delete of the wrong one would go through
TWO_SPARES = copy.deepcopy(PROFILES)
TWO_SPARES['lab']['spare'] = {'description': 'spare of lab', 'config': {}, 'devices': {}, 'used_by': []}
PROFILE_ACTIONS = '[data-incus-prf-edit], [data-incus-prf-rename], [data-incus-prf-delete], [data-incus-prf-new]'


def _rows(root):
    return root.locator('[data-incus-prf]').evaluate_all('rs => rs.map(r => r.getAttribute("data-incus-prf"))')


def test_runtime_the_profiles_of_the_project_before_are_not_offered_while_the_next_one_is_read(open_app):
    app = open_app(layout='modern', profiles=TWO_SPARES)
    page, root = _profiles(app)
    assert _rows(root) == ['default', 'spare', 'web']
    hold = _Hold(page, r'.*/api/clusters/i1/incus/profiles\?project=lab$')
    root.locator('[data-incus-adm-project]').select_option('lab')
    assert _wait(page, lambda: hold.held)
    page.wait_for_timeout(300)
    # the rows of default and their buttons are gone while lab is read
    assert _rows(root) == [], _rows(root)
    assert root.locator(PROFILE_ACTIONS).count() == 0
    hold.release()
    root.locator('[data-incus-prf="quiet"]').wait_for(timeout=5000)
    assert _rows(root) == ['default', 'quiet', 'spare']
    assert root.locator('[data-incus-prf-delete="spare"]').count() == 1
    assert not writes(app, 'DELETE', '/incus/profiles/spare')
    assert not app.errors, app.errors


def test_runtime_a_refresh_of_the_same_project_keeps_its_rows_on_screen(open_app):
    """Counterproof: the read of the project on screen again, its rows stay while it is on its way."""
    app = open_app(layout='modern', profiles=TWO_SPARES)
    page, root = _profiles(app)
    hold = _Hold(page, r'.*/api/clusters/i1/incus/profiles\?project=default$')
    root.locator('[data-incus-prf-refresh]').click()
    assert _wait(page, lambda: hold.held)
    assert root.get_attribute('data-incus-profiles') == 'loading'
    assert _rows(root) == ['default', 'spare', 'web']
    assert root.locator('[data-incus-prf-delete="spare"]').count() == 1
    hold.release()
    assert _wait(page, lambda: root.get_attribute('data-incus-profiles') == 'ok')
    assert not app.errors, app.errors


def test_runtime_the_settings_and_limits_of_the_project_before_are_not_offered_while_the_next_one_is_read(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app, project='lab')
    assert _detail(root, 'lab').locator('[data-incus-lim="lab"]').count() == 1
    hold = _Hold(page, r'.*/api/clusters/i1/incus/projects/tenant-a$')
    root.locator('[data-incus-adm-project]').select_option('tenant-a')
    assert _wait(page, lambda: hold.held)
    page.wait_for_timeout(300)
    gone = root.locator('[data-incus-pja-detail], [data-incus-pja-settings], [data-incus-lim], [data-incus-pja-save], '
                        '[data-incus-pja-rename], [data-incus-pja-delete]')
    assert gone.count() == 0, root.inner_text()
    hold.release()
    _detail(root, 'tenant-a').locator('[data-incus-lim="tenant-a"]').wait_for(timeout=5000)
    assert root.locator('[data-incus-lim="lab"]').count() == 0
    assert not writes(app, 'PUT', '/incus/projects/lab') and not writes(app, 'PUT', '/incus/projects/lab/limits')
    assert not app.errors, app.errors


def test_runtime_a_dialog_of_the_project_before_closes_when_the_project_changes(open_app):
    """A delete whose answer was lost took the project away: the list read again picks default, and the dialog asked
    for lab does not stay open over default."""
    app = open_app(layout='modern', lose=[('DELETE', r'/incus/projects/lab$')])
    page, root = _projects(app, project='lab')
    _detail(root, 'lab').locator('[data-incus-pja-delete]').click()
    dlg = dialog(page, 'pja-delete')
    dlg.locator('[data-incus-pja-field="confirm"]').fill('lab')
    dlg.locator('[data-incus-pja-delete-go]').click()
    assert _wait(page, lambda: root.locator('[data-incus-adm-project]').input_value() == 'default', 10)
    _detail(root, 'default').wait_for(timeout=8000)
    page.wait_for_timeout(300)
    assert dialog(page, 'pja-delete').count() == 0
    assert root.locator('[data-incus-pja-note="warning"]').count() == 1
    # one delete, of lab: none went to default
    assert [(m, p) for m, p, _q, _b in app.server.writes if p.startswith('/incus/projects')] == [('DELETE', '/incus/projects/lab')]
    assert not app.errors, app.errors


# --- a write lost before it changed anything --------------------------------------------------------------------------

def _lose_settings_write(page):
    """PUT .../incus/projects/lab aborted before the server got it, the GETs of lab held while hold['on'] is set."""
    hold = {'on': True, 'held': []}

    def handle(route):
        if route.request.method == 'PUT':
            return route.abort('connectionreset')
        if hold['on'] and route.request.method == 'GET':
            return hold['held'].append(route)
        return route.fallback()
    rx = re.compile(r'.*/api/clusters/i1/incus/projects/lab$')
    page.route(rx, handle)
    return hold, lambda: page.unroute(rx, handle)


def _send_lost(page, root):
    st = _detail(root, 'lab').locator('[data-incus-pja-settings="lab"]')
    st.locator('[data-incus-pja-desc]').fill('Lab 2')
    st.locator('[data-incus-pja-save]').click()
    st.locator('[data-incus-pja-fail="unknown"]').wait_for(timeout=8000)
    return st


def test_runtime_a_settings_write_lost_before_it_changed_anything_is_editable_again_once_the_reread_came(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app, project='lab')
    hold, unroute = _lose_settings_write(page)
    st = _send_lost(page, root)
    assert _wait(page, lambda: hold['held'])
    # while the reread is on its way nothing is offered again
    assert st.locator('[data-incus-pja-save]').is_disabled() and st.locator('[data-incus-pja-desc]').is_disabled()
    assert not writes(app, 'PUT', '/incus/projects/lab')
    reads = len(_reads(app, 'lab'))
    hold['on'] = False
    for route in hold['held']:
        route.fallback()
    assert _wait(page, lambda: len(_reads(app, 'lab')) > reads)
    # the same ETag as before: the editor starts over from the read that came
    assert _wait(page, lambda: st.locator('[data-incus-pja-fail]').count() == 0), st.inner_text()
    assert st.locator('[data-incus-pja-desc]').input_value() == 'Lab'
    assert not st.locator('[data-incus-pja-desc]').is_disabled()
    unroute()
    st.locator('[data-incus-pja-desc]').fill('Lab 2')
    st.locator('[data-incus-pja-save]').click()
    assert _wait(page, lambda: app.server.projects['lab']['description'] == 'Lab 2')
    assert len(writes(app, 'PUT', '/incus/projects/lab')) == 1
    assert not app.errors, app.errors


def test_runtime_a_reread_that_failed_after_a_lost_write_offers_no_editor(open_app):
    """Counterproof: the reread did not come (503): the page says so and has no editor to send from."""
    app = open_app(layout='modern')
    page, root = _projects(app, project='lab')
    hold, unroute = _lose_settings_write(page)
    _send_lost(page, root)
    assert _wait(page, lambda: hold['held'])
    hold['on'] = False
    for route in hold['held']:
        route.fulfill(status=503, body='{"error": "The projects of this cluster were not read yet", "code": "INCUS_UNREAD"}',
                      headers={'Content-Type': 'application/json'})
    root.locator('[data-incus-unread="project"]').wait_for(timeout=5000)
    assert root.locator('[data-incus-pja-settings], [data-incus-pja-save]').count() == 0
    unroute()
    assert not writes(app, 'PUT', '/incus/projects/lab')


# --- the outcome of a rotation ------------------------------------------------------------------------------------

def test_runtime_a_check_already_under_way_when_the_rotation_answer_was_lost_does_not_unlock_it(open_app):
    app = open_app(layout='modern', clusters=[CLUSTER, INCUS], lose=[('POST', ROTATE)])
    page, dlg = _check(app)
    _run(app, dlg)
    hold = _Hold(page, r'.*/api/clusters/i1/incus/check$')
    dlg.locator('button', has_text='Run').first.click()
    assert _wait(page, lambda: hold.held)
    rot = _open(dlg)
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    rot.locator('[data-incus-rot-go]').click()
    rot.locator('[data-incus-rot-out="unknown"]').wait_for(timeout=8000)
    # the check that started before comes now: it may have read the certificate from before the rotation
    checks = len(_checks(app))
    hold.release()
    assert _wait(page, lambda: len(_checks(app)) > checks)
    page.wait_for_timeout(500)
    assert rot.locator('[data-incus-rot-out="unknown"]').count() == 1
    assert rot.locator('[data-incus-rot-go]').is_disabled()
    # one started now tells
    _run(app, dlg)
    assert _wait(page, lambda: rot.locator('[data-incus-rot-out="unknown"]').count() == 0)
    assert not rot.locator('[data-incus-rot-go]').is_disabled()
    assert len(_rotations(app)) == 1
    assert not app.errors, app.errors


SIGN_IN_UNREAD = ('The certificate was not rotated: Incus did not answer. PegaProx could not confirm that it still signs '
                  'in with the old certificate; it tries the new one when it connects again, and if the cluster stays '
                  'offline, re-configure it with a new trust token')


@pytest.mark.parametrize('status,code', [(503, 'INCUS_TIMEOUT'), (502, 'INCUS_API_ERROR')])
def test_runtime_a_rotation_the_server_could_not_read_the_sign_in_of_is_unknown(open_app, status, code):
    body = {'error': SIGN_IN_UNREAD, 'code': code, 'rotated': False, 'signs_in': None}
    app = open_app(layout='modern', clusters=[CLUSTER, INCUS], rotate=(status, body))
    page, dlg = _check(app)
    _run(app, dlg)
    rot = _open(dlg)
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    rot.locator('[data-incus-rot-go]').click()
    out = rot.locator('[data-incus-rot-out="unknown"]')
    out.wait_for(timeout=5000)
    assert SIGN_IN_UNREAD in out.inner_text(), out.inner_text()
    assert out.locator('[data-incus-rot-signs-in="null"]').inner_text().strip() == say4b('incusRotSignsUnknown')
    assert rot.locator('[data-incus-rot-out="refused"]').count() == 0
    go = rot.locator('[data-incus-rot-go]')
    assert go.is_disabled()
    go.click(force=True)
    page.wait_for_timeout(400)
    assert len(_rotations(app)) == 1
    # a check started after it lets a rotation be asked again
    _run(app, dlg)
    assert _wait(page, lambda: rot.locator('[data-incus-rot-out="unknown"]').count() == 0)
    assert not go.is_disabled()
    assert not app.errors, app.errors


def test_runtime_a_rotation_refused_with_the_sign_in_known_may_be_asked_again(open_app):
    """Counterproof: signs_in false is an answer: refused, and the same rotation may go again."""
    body = {'error': 'The certificate was not rotated: Incus did not take the new certificate. PegaProx could not sign '
                     'in with the old one either', 'code': 'INCUS_UNTRUSTED', 'rotated': False, 'signs_in': False}
    app = open_app(layout='modern', clusters=[CLUSTER, INCUS], rotate=(502, body))
    page, dlg = _check(app)
    _run(app, dlg)
    rot = _open(dlg)
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    rot.locator('[data-incus-rot-go]').click()
    out = rot.locator('[data-incus-rot-out="refused"]')
    out.wait_for(timeout=5000)
    assert out.locator('[data-incus-rot-signs-in="false"]').count() == 1
    assert rot.locator('[data-incus-rot-out="unknown"]').count() == 0
    assert not rot.locator('[data-incus-rot-go]').is_disabled()
    rot.locator('[data-incus-rot-go]').click()
    assert _wait(page, lambda: len(_rotations(app)) == 2)
    assert not app.errors, app.errors


@pytest.mark.parametrize('not_after', [ROTATED['not_after'], None], ids=['dated', 'undated'])
def test_runtime_the_validity_of_the_new_certificate_stands_beside_it(open_app, not_after):
    app = open_app(layout='modern', clusters=[CLUSTER, INCUS], rotate=(200, dict(ROTATED, not_after=not_after)))
    page, dlg = _check(app)
    _run(app, dlg)
    rot = _open(dlg)
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    rot.locator('[data-incus-rot-go]').click()
    out = rot.locator('[data-incus-rot-out="done"]')
    out.wait_for(timeout=5000)
    lines = [x.strip() for x in out.locator(':scope > div').all_inner_texts()]
    new = next(x for x in lines if ROTATED['fingerprint'][:16] in x)
    old = next(x for x in lines if ROTATED['old_fingerprint'][:16] in x)
    valid = say4b('validUntil')
    assert valid not in old and '2036' not in old, old
    if not_after:
        assert valid in new and '2036' in new, new
    else:
        assert valid not in out.inner_text()
    assert not app.errors, app.errors
