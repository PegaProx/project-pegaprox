"""The profiles and projects pages of an Incus cluster say what the server answers (#542, phase 4b).

- The limits that are a size (limits.memory, limits.disk) show in MiB or GiB, what is set and what the guests use
  (Incus counts that in bytes), and are typed as a number with its unit: 1.5 GiB goes as 1536MiB, the size shown typed
  in another unit is no change, and a number that is no whole MiB is not sent. A count limit keeps its plain field
  (counterproof).
- A count is said as one or as many: one guest uses the profile, one thing uses the project, one grant names it;
  two of them in the plural (counterproof).
- The answer of a profile change: applied_to_all null means some guests or projects could not be read, so whether
  every guest took it is not known, never "no" and never "yes"; the keys, devices and the description it changed
  (changed_keys, changed_devices, description_changed) are named. An answer with applied_to_all true says none of it
  (counterproof).
- A project write refused while the project is being made, renamed or deleted (409 INCUS_PROJECT_BUSY) has its
  headline before the server's sentence; a refusal without a headline of its own keeps the sentence alone.

The built bundle in headless Chromium against the fake of tests/_incus_ui4b_admin.py (PEGAPROX_B7A_BUNDLE serves
another build: the one before this change fails them). LW Dec 2026
"""
import copy

import pytest

from _incus_ui4b import say4b
from _incus_ui4b_admin import PROFILES, PROJECTS, dialog, open_app, pj_etag, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _wait
from test_incus_profiles_ui import _edit, _profiles
from test_incus_project_admin_ui import _detail, _projects

GIB, MIB = 1024 ** 3, 1024 ** 2


def _lim(root, project='tenant-a'):
    return _detail(root, project).locator(f'[data-incus-lim="{project}"]')


def _cells(lim, key):
    row = lim.locator(f'[data-incus-lim-key="{key}"] td')
    return row.nth(1).inner_text().strip(), row.nth(2).inner_text().strip()


def _sent(app, project='tenant-a'):
    return [b for _p, _q, b in writes(app, 'PUT', f'/incus/projects/{project}/limits')]


# --- the sizes of the limits --------------------------------------------------------------------------------------

def test_runtime_memory_is_shown_and_typed_in_mib_or_gib(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app, project='tenant-a')
    lim = _lim(root)
    # what is set (4GiB) and what the guests use (512 MiB in bytes, the read of 3b)
    assert _wait(page, lambda: _cells(lim, 'limits.memory') == ('4 GiB', '512 MiB')), _cells(lim, 'limits.memory')
    num = lim.locator('[data-incus-lim-input="limits.memory"]')
    unit = lim.locator('[data-incus-lim-unit="limits.memory"]')
    assert (num.input_value(), unit.input_value()) == ('4', 'GiB')
    assert unit.locator('option').evaluate_all('os => os.map(o => o.value)') == ['MiB', 'GiB']
    # the same size in another unit is no change
    unit.select_option('MiB')
    num.fill('4096')
    assert lim.locator('[data-incus-lim-save]').is_disabled()
    # a number that is no whole MiB is not sent
    unit.select_option('GiB')
    num.fill('0.1')
    bad = lim.locator('[data-incus-lim-badsize="limits.memory"]')
    bad.wait_for(timeout=3000)
    assert bad.inner_text().strip() == say4b('incusLimSizeBad').replace('{keys}', 'limits.memory')
    assert lim.locator('[data-incus-lim-save]').is_disabled()
    # 1.5 GiB goes as whole MiB, a disk limit with its unit
    num.fill('1.5')
    assert lim.locator('[data-incus-lim-badsize]').count() == 0
    lim.locator('[data-incus-lim-input="limits.disk"]').fill('20')
    lim.locator('[data-incus-lim-save]').click()
    assert _wait(page, lambda: _sent(app))
    assert _sent(app) == [{'etag': pj_etag(PROJECTS['tenant-a']), 'confirm_restricted': False,
                           'limits': {'limits.memory': '1536MiB', 'limits.disk': '20GiB'}}], _sent(app)
    assert app.server.projects['tenant-a']['config']['limits.memory'] == '1536MiB'
    assert not app.errors, app.errors


def test_runtime_a_size_set_in_bytes_or_in_mb_is_read_as_a_size(open_app):
    """Incus keeps what was written: 2147483648 is 2 GiB, 1536MB is shown in MiB and typed as MiB."""
    projects = copy.deepcopy(PROJECTS)
    projects['tenant-a']['config'].update({'limits.memory': '2147483648', 'limits.disk': '1536MiB'})
    app = open_app(layout='modern', projects=projects)
    page, root = _projects(app, project='tenant-a')
    lim = _lim(root)
    assert _wait(page, lambda: _cells(lim, 'limits.memory')[0] == '2 GiB'), _cells(lim, 'limits.memory')
    assert _cells(lim, 'limits.disk')[0] == '1536 MiB'
    assert lim.locator('[data-incus-lim-input="limits.disk"]').input_value() == '1536'
    assert lim.locator('[data-incus-lim-unit="limits.disk"]').input_value() == 'MiB'
    # nothing typed, nothing to send
    assert lim.locator('[data-incus-lim-save]').is_disabled()
    assert not app.errors, app.errors


def test_runtime_a_count_limit_keeps_its_plain_field(open_app):
    """Counterproof: limits.instances is no size: one field, no unit, the usage as a number."""
    app = open_app(layout='modern')
    page, root = _projects(app, project='tenant-a')
    lim = _lim(root)
    assert _wait(page, lambda: _cells(lim, 'limits.instances') == ('2', '1')), _cells(lim, 'limits.instances')
    assert lim.locator('[data-incus-lim-unit="limits.instances"]').count() == 0
    assert lim.locator('[data-incus-lim-input="limits.instances"]').get_attribute('type') is None
    assert not app.errors, app.errors


# --- one or many --------------------------------------------------------------------------------------------------

def _projects_with(**rows):
    out = copy.deepcopy(PROJECTS)
    for name, (used, grants) in rows.items():
        out[name] = {'description': name, 'config': dict(PROJECTS['lab']['config']), 'used_by': used, 'grants': grants}
    return out


@pytest.mark.parametrize('project,used,grants,key', [
    ('one', 1, 0, 'incusPjaNotEmptyOne'), ('two', 2, 0, 'incusPjaNotEmpty'),
    ('granted1', 0, 1, 'incusPjaGrantedOne'), ('granted2', 0, 2, 'incusPjaGranted')])
def test_runtime_what_keeps_a_project_is_counted_in_words(open_app, project, used, grants, key):
    app = open_app(layout='modern', projects=_projects_with(**{project: (used, grants)}))
    page, root = _projects(app, project=project)
    why = _detail(root, project).locator('[data-incus-pja-why]')
    why.wait_for(timeout=5000)
    assert why.inner_text().strip() == say4b(key).replace('{n}', str(used or grants))
    assert '1 things' not in why.inner_text() and '1 grants' not in why.inner_text()
    assert not app.errors, app.errors


def _one_user():
    out = copy.deepcopy(PROFILES)
    out['default']['solo'] = {'description': 'one guest', 'config': {'limits.cpu': '1'}, 'devices': {},
                              'used_by': ['default/web1']}
    return out


def test_runtime_one_guest_of_a_profile_is_one(open_app):
    app = open_app(layout='modern', profiles=_one_user())
    page, root = _profiles(app)
    assert root.locator('[data-incus-prf-delete="solo"]').get_attribute('title') == say4b('incusPrfInUseOne')
    assert root.locator('[data-incus-prf-delete="web"]').get_attribute('title') == say4b('incusPrfInUse').replace('{n}', '2')
    dlg = _edit(page, root, 'solo')
    dlg.locator('[data-incus-prf-value="limits.cpu"]').fill('2')
    dlg.locator('[data-incus-prf-save]').click()
    ask = dlg.locator('[data-incus-prf-ask-used="1"]')
    ask.wait_for(timeout=3000)
    assert ask.inner_text().strip() == say4b('incusPrfAskUsedOne')
    assert not app.errors, app.errors


def test_the_counts_of_the_4b_views_have_a_word_for_one():
    from _incus_ui4b import _read
    src = _read('web', 'src', 'incus_admin.js')
    for one, many in (('incusPrfInUseOne', 'incusPrfInUse'), ('incusPrfAskUsedOne', 'incusPrfAskUsed'),
                      ('incusPjaNotEmptyOne', 'incusPjaNotEmpty'), ('incusPjaGrantedOne', 'incusPjaGranted'),
                      ('incusCveCountFindingsOne', 'incusCveCountFindings'), ('incusCveCountUncheckedOne', 'incusCveCountUnchecked')):
        assert f"'{one}', '{many}')" in src, one
        assert '{n}' not in say4b(one) and '{n}' in say4b(many), (one, many)
        assert not say4b(one).startswith('1 ') or not say4b(one).split()[1].endswith('s'), say4b(one)
    # no count of these views is put into a plural key alone any more
    for many in ('incusPrfInUse', 'incusPrfAskUsed', 'incusPjaNotEmpty', 'incusPjaGranted'):
        assert f"incusT(t, '{many}'" not in src, many


# --- the answer of a profile change -------------------------------------------------------------------------------

def _change_spare(app, answer):
    page, root = _profiles(app)
    if answer is not None:
        app.server.answers[('PUT', r'/incus/profiles/spare$')] = answer
    dlg = _edit(page, root, 'spare')
    dlg.locator('[data-incus-prf-value="limits.cpu"]').fill('2')
    dlg.locator('[data-incus-prf-field="description"]').fill('spare tier')
    dlg.locator('[data-incus-prf-save]').click()
    note = root.locator('[data-incus-prf-note]')
    note.wait_for(timeout=6000)
    return page, root, note


def test_runtime_a_change_whose_reach_is_not_known_says_so_and_names_what_changed(open_app):
    app = open_app(layout='modern')
    done = {'success': True, 'name': 'spare', 'project': 'default', 'asked': 'default', 'action': 'updated',
            'etag': 'e' * 64, 'used_by': 1, 'applied_to_all': None, 'read_back': True,
            'changed_keys': ['limits.cpu'], 'changed_devices': ['eth1'], 'description_changed': True,
            'warnings': ['Incus did not answer: whether every guest that uses the profile took the change is not known'],
            'message': 'Profile spare of project default changed (Incus did not answer clearly; read back); whether '
                       'every guest took it is not known'}
    page, root, note = _change_spare(app, (200, done))
    assert note.get_attribute('data-incus-prf-note') == 'warning'
    assert note.locator('[data-incus-prf-applied-unknown]').inner_text().strip() == say4b('incusPrfAppliedUnknown')
    # null is neither "not every guest took it" nor "every guest did"
    assert note.locator('[data-incus-prf-partly]').count() == 0
    assert note.locator('[data-incus-prf-changed-keys]').inner_text().strip() == say4b('incusPrfChangedKeys').replace('{keys}', 'limits.cpu')
    assert note.locator('[data-incus-prf-changed-devices]').inner_text().strip() == \
        say4b('incusPrfChangedDevices').replace('{devices}', 'eth1')
    assert note.locator('[data-incus-prf-changed-desc]').inner_text().strip() == say4b('incusPrfChangedDesc')
    assert done['message'] in note.inner_text()
    assert not app.errors, app.errors


def test_runtime_a_change_every_guest_took_says_none_of_it(open_app):
    """Counterproof: applied_to_all true and no names of what changed: a success, no line about the guests."""
    app = open_app(layout='modern')
    page, root, note = _change_spare(app, None)
    assert note.get_attribute('data-incus-prf-note') == 'success'
    assert note.locator('[data-incus-prf-applied-unknown], [data-incus-prf-partly], [data-incus-prf-changed]').count() == 0
    assert not app.errors, app.errors


# --- a project that is busy ---------------------------------------------------------------------------------------

@pytest.mark.parametrize('code,head', [('INCUS_PROJECT_BUSY', 'apiErrIncusProjectBusy'), ('INCUS_PROJECT_EXISTS', None)])
def test_runtime_a_busy_project_says_its_headline_before_the_server_sentence(open_app, code, head):
    said = 'Project tenant-c is being made, renamed or deleted, or the outcome of such a write is not known yet'
    app = open_app(layout='modern', answers={('POST', r'^/incus/projects$'): (409, {'error': said, 'code': code})})
    page, root = _projects(app)
    root.locator('[data-incus-pja-new]').click()
    dlg = dialog(page, 'pja-create')
    dlg.locator('[data-incus-pja-field="name"]').fill('tenant-c')
    dlg.locator('[data-incus-pja-create]').click()
    fail = dlg.locator('[data-incus-pja-fail="refused"]')
    fail.wait_for(timeout=5000)
    assert fail.inner_text().strip() == (f'{say4b(head)}: {said}' if head else said), fail.inner_text()
    assert 'tenant-c' not in app.server.projects
    assert not app.errors, app.errors
