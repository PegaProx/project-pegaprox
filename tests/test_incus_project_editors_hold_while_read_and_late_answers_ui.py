"""What the settings and limits of an Incus project offer while a read of the same project is on its way, and what a
write answer does that comes after another project was picked (#542, phase 4b).

- A refresh keeps the project on screen, and each read that comes starts its editors over: while it is on its way
  nothing can be typed or sent, since what was typed would go with that start over. Once it came they take input
  again (counterproof).
- A settings or limits write of a project answers after the next project was picked and read: the answer is that
  project's, so it neither notes anything on the page nor reads the project before again (which took the page back to
  "loading" for good). The same for a rename or a delete of a profile whose project was changed while it was on its
  way. A write of the project still on screen notes and rereads it (counterproof).
- A settings or limits write of the same project from before a refresh, done, lost, or applied with its answer lost,
  is noted but reads nothing (and a lost one says so): the editor started over from the refresh, and what was typed
  into it since stays; its ETag is that of the refresh, so it is refused as stale when the old write landed.

The built bundle in headless Chromium against the fake of tests/_incus_ui4b_admin.py (PEGAPROX_B7A_BUNDLE serves
another build: the one before this change fails them). LW Dec 2026
"""

import pytest

from _incus_ui4b_admin import asked, dialog, open_app, writes  # noqa: F401
from test_ha_ui import CLUSTER, browser  # noqa: F401
from test_incus_cluster_views_ui import _wait
from test_incus_profiles_ui import _profiles
from test_incus_project_admin_ui import _detail, _projects, _reads
from test_incus_reads_bound_to_their_project_and_rotation_outcomes_ui import _Hold

EDITABLE = ('[data-incus-pja-desc], [data-incus-pja-feature], [data-incus-lim-input], [data-incus-lim-unit], '
            '[data-incus-lim-newkey], [data-incus-lim-add]')


def _open_ones(root):
    return root.locator(EDITABLE).evaluate_all('es => es.filter(e => !e.disabled).map(e => e.outerHTML.slice(0, 80))')


# --- a read of the same project on its way ----------------------------------------------------------------------------

def test_runtime_the_editors_take_no_input_while_a_read_of_their_project_is_on_its_way(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app, project='lab')
    det = _detail(root, 'lab')
    st, lim = det.locator('[data-incus-pja-settings="lab"]'), det.locator('[data-incus-lim="lab"]')
    lim.wait_for(timeout=5000)
    assert _open_ones(det), 'nothing editable before the refresh'
    hold = _Hold(page, r'.*/api/clusters/i1/incus/projects/lab$')
    root.locator('[data-incus-pja-refresh]').click()
    assert _wait(page, lambda: hold.held)
    page.wait_for_timeout(200)
    # the project stays on screen, and nothing of it takes input or sends
    assert det.get_attribute('data-incus-read-state') == 'loading'
    assert _open_ones(det) == [], _open_ones(det)
    assert st.locator('[data-incus-pja-save]').is_disabled() and lim.locator('[data-incus-lim-save]').is_disabled()
    hold.release()
    assert _wait(page, lambda: det.get_attribute('data-incus-read-state') == 'ok')
    # counterproof: the read came, and what is typed now stays and is sent
    assert _open_ones(det)
    st.locator('[data-incus-pja-desc]').fill('Lab 3')
    st.locator('[data-incus-pja-save]').click()
    assert _wait(page, lambda: app.server.projects['lab']['description'] == 'Lab 3')
    assert not app.errors, app.errors


# --- a write that answers after another project was picked --------------------------------------------------------

def _settings_write(det):
    st = det.locator('[data-incus-pja-settings="lab"]')
    st.locator('[data-incus-pja-desc]').fill('Lab 2')
    st.locator('[data-incus-pja-save]').click()


def _limits_write(det):
    lim = det.locator('[data-incus-lim="lab"]')
    lim.locator('[data-incus-lim-input="limits.instances"]').fill('7')
    lim.locator('[data-incus-lim-save]').click()


@pytest.mark.parametrize('editor', ['settings', 'limits'])
@pytest.mark.parametrize('answer', ['done', 'lost'])
def test_runtime_a_write_answering_after_the_next_project_was_read_leaves_that_project_on_screen(open_app, editor, answer):
    app = open_app(layout='modern')
    page, root = _projects(app, project='lab')
    det = _detail(root, 'lab')
    det.locator('[data-incus-lim="lab"]').wait_for(timeout=5000)
    tail = r'/limits' if editor == 'limits' else ''
    put = _Hold(page, rf'.*/api/clusters/i1/incus/projects/lab{tail}$', method='PUT')
    (_limits_write if editor == 'limits' else _settings_write)(det)
    assert _wait(page, lambda: put.held)
    root.locator('[data-incus-adm-project]').select_option('tenant-a')
    _detail(root, 'tenant-a').locator('[data-incus-lim="tenant-a"]').wait_for(timeout=5000)
    reads = len(_reads(app, 'lab'))
    if answer == 'done':
        put.release()
        path = '/incus/projects/lab' + tail
        assert _wait(page, lambda: writes(app, 'PUT', path))
    else:
        put.on = False
        for route in put.held:
            route.abort('connectionreset')
        page.unroute(put.rx, put._handle)
    page.wait_for_timeout(800)
    # tenant-a stays, nothing of lab's write is noted on it and lab is not read again
    assert _detail(root, 'tenant-a').get_attribute('data-incus-read-state') == 'ok'
    assert root.locator('[data-incus-pja-detail]').count() == 1
    assert root.locator('[data-incus-pja-note]').count() == 0, root.inner_text()
    assert len(_reads(app, 'lab')) == reads
    assert not app.errors, app.errors


# what each editor writes, where the server keeps it, and the hooks of its save
_EDITORS = {
    'settings': dict(tail='', box='[data-incus-pja-settings="lab"]', field='[data-incus-pja-desc]',
                     save='[data-incus-pja-save]', fail='pja-fail', old='Lab', sent='Lab 2', typed='Lab 9',
                     held=lambda app: app.server.projects['lab']['description']),
    'limits': dict(tail='/limits', box='[data-incus-lim="lab"]', field='[data-incus-lim-input="limits.instances"]',
                   save='[data-incus-lim-save]', fail='lim-fail', old=None, sent='7', typed='9',
                   held=lambda app: app.server.projects['lab']['config'].get('limits.instances')),
}


@pytest.mark.parametrize('editor', ['settings', 'limits'])
@pytest.mark.parametrize('answer', ['done', 'lost', 'applied but lost'])
def test_runtime_a_write_from_before_a_refresh_notes_its_answer_and_keeps_what_was_typed_since(open_app, editor, answer):
    """A write is on its way, a refresh of lab comes and starts the editor over, and something new is typed into
    it. The old write's answer is noted, but it reads nothing: what was typed stays, and it goes with the ETag of
    the refresh, which the server checks. Done, or applied by the server with its answer lost on the way back: the
    old write changed lab, so the new one is refused as stale. Lost before the server got it: lab is as the refresh
    read it, so the new one goes. A lost answer says that nothing is read again."""
    e = _EDITORS[editor]
    app = open_app(layout='modern')
    page, root = _projects(app, project='lab')
    det = _detail(root, 'lab')
    box = det.locator(e['box'])
    box.wait_for(timeout=5000)
    put = _Hold(page, rf'.*/api/clusters/i1/incus/projects/lab{e["tail"]}$', method='PUT')
    box.locator(e['field']).fill(e['sent'])
    box.locator(e['save']).click()
    assert _wait(page, lambda: put.held)
    reads = len(_reads(app, 'lab'))
    root.locator('[data-incus-pja-refresh]').click()
    assert _wait(page, lambda: len(_reads(app, 'lab')) > reads)
    assert _wait(page, lambda: det.get_attribute('data-incus-read-state') == 'ok')
    assert _wait(page, lambda: not box.locator(e['field']).is_disabled())
    box.locator(e['field']).fill(e['typed'])
    reads = len(_reads(app, 'lab'))
    if answer == 'lost':
        put.on = False
        for route in put.held:
            route.abort('connectionreset')
        page.unroute(put.rx, put._handle)
    else:
        if answer == 'applied but lost':
            # the server gets it and applies it; its answer never comes back
            app.server.lose.append(('PUT', rf'/incus/projects/lab{e["tail"]}$'))
        put.release()
    if answer == 'done':
        root.locator('[data-incus-pja-note="success"]').wait_for(timeout=5000)
    else:
        note = root.locator('[data-incus-pja-note="warning"]')
        note.wait_for(timeout=5000)
        words = note.inner_text()
        assert 'nothing is read again' in words and 'reads it again' not in words, words
        app.server.lose.clear()     # the send of what was typed gets its answer
    landed = answer != 'lost'
    assert e['held'](app) == (e['sent'] if landed else e['old'])
    page.wait_for_timeout(800)
    assert len(_reads(app, 'lab')) == reads
    assert box.locator(e['field']).input_value() == e['typed']
    assert not box.locator(e['save']).is_disabled()
    box.locator(e['save']).click()
    if landed:
        box.locator(f'[data-incus-{e["fail"]}="stale"]').wait_for(timeout=5000)
        assert e['held'](app) == e['sent']
    else:
        assert _wait(page, lambda: e['held'](app) == e['typed'])
        assert box.locator(f'[data-incus-{e["fail"]}]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_write_of_the_project_on_screen_is_noted_and_reread(open_app):
    """Counterproof: no other project was picked, so the answer is the page's: noted, and lab read again."""
    app = open_app(layout='modern')
    page, root = _projects(app, project='lab')
    det = _detail(root, 'lab')
    det.locator('[data-incus-lim="lab"]').wait_for(timeout=5000)
    reads = len(_reads(app, 'lab'))
    _settings_write(det)
    root.locator('[data-incus-pja-note="success"]').wait_for(timeout=5000)
    assert _wait(page, lambda: len(_reads(app, 'lab')) > reads)
    assert _wait(page, lambda: det.get_attribute('data-incus-read-state') == 'ok')
    assert not app.errors, app.errors


def test_runtime_a_profile_delete_answering_after_the_project_changed_leaves_the_next_one_on_screen(open_app):
    app = open_app(layout='modern')
    page, root = _profiles(app)
    gone = _Hold(page, r'.*/api/clusters/i1/incus/profiles/spare(\?.*)?$', method='DELETE')
    root.locator('[data-incus-prf-delete="spare"]').click()
    dialog(page, 'prf-delete').locator('[data-incus-prf-delete-go]').click()
    assert _wait(page, lambda: gone.held)
    # the dialog is over the page; the pick behind it is what a list of projects read again can change as well
    root.locator('[data-incus-adm-project]').select_option('lab', force=True)
    root.locator('[data-incus-prf="quiet"]').wait_for(timeout=5000)
    assert dialog(page, 'prf-delete').count() == 0
    lists = len(asked(app, 'GET', '/incus/profiles'))
    gone.release()
    assert _wait(page, lambda: writes(app, 'DELETE', '/incus/profiles/spare'))
    page.wait_for_timeout(800)
    assert root.get_attribute('data-incus-profiles') == 'ok'
    assert root.locator('[data-incus-prf="quiet"]').count() == 1
    assert root.locator('[data-incus-prf-note]').count() == 0, root.inner_text()
    assert len(asked(app, 'GET', '/incus/profiles')) == lists
    assert not app.errors, app.errors


def test_runtime_a_profile_delete_of_the_project_on_screen_is_noted_and_reread(open_app):
    """Counterproof: the project did not change: the answer is noted and the list read again."""
    app = open_app(layout='modern')
    page, root = _profiles(app)
    lists = len(asked(app, 'GET', '/incus/profiles'))
    root.locator('[data-incus-prf-delete="spare"]').click()
    dialog(page, 'prf-delete').locator('[data-incus-prf-delete-go]').click()
    root.locator('[data-incus-prf-note]').wait_for(timeout=5000)
    assert _wait(page, lambda: len(asked(app, 'GET', '/incus/profiles')) > lists)
    assert _wait(page, lambda: root.locator('[data-incus-prf="spare"]').count() == 0)
    assert not app.errors, app.errors
