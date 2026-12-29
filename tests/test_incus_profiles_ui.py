"""The profiles of an Incus cluster in the web UI (#542, phase 4b).

The cluster tab "Profiles & projects" of Modern and Corporate Redesigned, and the Profiles page of Cloud, list the
profiles of a project (GET .../incus/profiles?project=), masked as the server sends them. A project without profiles
of its own uses those of default, and the page says so. Whoever the server says may change them (may_edit) makes,
changes, renames and deletes them:
- a change reads the profile first and sends only the difference, with the ETag of that read; a profile changed in
  between is refused (409 INCUS_CHANGED, Incus' 412) and the page says so and reads it again, it never writes over it;
- a profile that guests use, and a write that lands in the profiles of default, ask before anything is sent, and so
  does the server when it sees users the page did not (409 INCUS_PROFILE_CONFIRM);
- a write whose answer is lost, or that the server could not read back (504), is unknown: the page reads the list
  again and offers no second send of the same change;
- default is never renamed or deleted, a profile in use is not deleted, a masked value never goes back.
A Proxmox VE cluster has none of it (counterproof), and neither has an Incus cluster whose gate lacks the flag.

The built bundle in headless Chromium against the fake of tests/_incus_ui4b_admin.py. LW Dec 2026
"""
import pytest

from _incus_ui3a import say3a
from _incus_ui4b_admin import PROFILES, asked, dialog, etag, open_app, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait

PUT_SPARE = r'/incus/profiles/spare$'


def _profiles(app, layout='modern', cluster='Lab'):
    page = app.page
    if layout == 'modern':
        _modern_cluster(app, cluster)
        page.locator('button', has_text=say3a('incusAdmTab')).first.click()
    elif layout == 'cr':
        page.locator('.corp-tree-item', has_text=cluster).first.click()
        page.locator('[data-cr-tab="incus-admin"]').first.click()
    else:
        page.locator('.cloud-shell').first.wait_for(timeout=10000)
        page.locator('.cloud-nav-item', has_text=say3a('incusPrfTitle')).first.click()
    root = page.locator('[data-incus-profiles]').first
    root.wait_for(timeout=8000)
    root.locator('[data-incus-prf="default"]').wait_for(timeout=8000)
    assert root.get_attribute('data-incus-profiles') == 'ok'
    return page, root


def _edit(page, root, name):
    root.locator(f'[data-incus-prf-edit="{name}"]').click()
    dlg = dialog(page, 'prf-edit')
    dlg.locator('[data-incus-prf-save]').wait_for(timeout=5000)
    dlg.locator('[data-incus-prf-field="description"]').wait_for(timeout=5000)
    return dlg


def _gets(app, name=None):
    return asked(app, 'GET', '/incus/profiles' + (f'/{name}' if name else ''))


def _lists(app):
    return [c for c in app.server.calls if c == ('GET', '/api/clusters/i1/incus/profiles')]


def test_runtime_modern_a_used_profile_is_changed_with_the_etag_of_its_read_after_the_confirm(open_app):
    app = open_app(layout='modern')
    page, root = _profiles(app)
    assert [r.get_attribute('data-incus-prf') for r in root.locator('[data-incus-prf]').all()] == ['default', 'spare', 'web']
    assert root.locator('[data-incus-prf="web"]').get_attribute('data-incus-prf-used') == '2'
    # default is changed but never renamed or deleted; one in use is not deleted
    assert root.locator('[data-incus-prf-edit="default"]').count() == 1
    assert root.locator('[data-incus-prf-rename="default"], [data-incus-prf-delete="default"]').count() == 0
    assert root.locator('[data-incus-prf-delete="web"]').is_disabled()
    assert not root.locator('[data-incus-prf-delete="spare"]').is_disabled()
    # the detail is masked as the server sent it
    root.locator('[data-incus-prf-open="default"]').click()
    assert '***' in root.locator('[data-incus-prf-detail="default"] [data-incus-prf-kv="user.secret"]').inner_text()

    dlg = _edit(page, root, 'web')
    assert _gets(app, 'web')
    dlg.locator('[data-incus-prf-value="limits.cpu"]').fill('4')
    dlg.locator('[data-incus-prf-unset="boot.autostart"]').click()
    dlg.locator('[data-incus-prf-add-key]').click()
    row = dlg.locator('[data-incus-prf-key=""]').last
    row.locator('[data-incus-prf-newkey]').fill('limits.processes')
    row.locator('[data-incus-prf-value]').fill('500')
    # the device with a masked source can go, not be edited
    assert dlg.locator('[data-incus-prf-devtext="data"]').get_attribute('readonly') is not None
    dlg.locator('[data-incus-prf-save]').click()
    ask = dlg.locator('[data-incus-prf-ask]')
    ask.wait_for(timeout=3000)
    assert ask.locator('[data-incus-prf-ask-used="2"]').count() == 1
    assert ask.locator('[data-incus-prf-ask-lands]').count() == 0
    # nothing went before the confirm
    assert not writes(app, 'PUT', '/incus/profiles/web')
    ask.locator('[data-incus-prf-ask-go]').click()
    assert _wait(page, lambda: writes(app, 'PUT', '/incus/profiles/web'))
    sent = [b for _p, _q, b in writes(app, 'PUT', '/incus/profiles/web')]
    # the difference to the read on screen, with its ETag; the masked device stays out of it
    assert sent == [{'project': 'default', 'etag': etag(PROFILES['default']['web']),
                     'config': {'limits.cpu': '4', 'limits.processes': '500'}, 'delete': ['boot.autostart'],
                     'devices': {}, 'delete_devices': [], 'confirm_used': True}], sent
    assert _wait(page, lambda: dialog(page, 'prf-edit').count() == 0)
    assert root.locator('[data-incus-prf-note="success"]').count() == 1
    assert app.server.profiles['default']['web']['config'] == {'limits.cpu': '4', 'limits.processes': '500'}
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_profile_changed_in_between_is_said_and_read_again_never_written_over(open_app):
    app = open_app(layout='modern')
    page, root = _profiles(app)
    dlg = _edit(page, root, 'spare')
    assert dlg.locator('[data-incus-prf-value="limits.cpu"]').input_value() == '1'
    # someone else changes it after the editor read it
    app.server.profiles['default']['spare']['config']['limits.cpu'] = '3'
    dlg.locator('[data-incus-prf-value="limits.cpu"]').fill('2')
    dlg.locator('[data-incus-prf-save]').click()
    fail = dlg.locator('[data-incus-prf-fail="stale"]')
    fail.wait_for(timeout=5000)
    assert say3a('incusAdmStale') in fail.inner_text()
    assert dlg.locator('[data-incus-prf-save]').is_disabled()
    assert len(writes(app, 'PUT', '/incus/profiles/spare')) == 1
    assert app.server.profiles['default']['spare']['config']['limits.cpu'] == '3'
    # read again: what it holds now, and a change on it goes with the new ETag
    reads = len(_gets(app, 'spare'))
    fail.locator('[data-incus-adm-reread="prf"]').click()
    assert _wait(page, lambda: len(_gets(app, 'spare')) > reads)
    assert _wait(page, lambda: dlg.locator('[data-incus-prf-value="limits.cpu"]').input_value() == '3')
    dlg.locator('[data-incus-prf-value="limits.cpu"]').fill('2')
    dlg.locator('[data-incus-prf-save]').click()
    assert _wait(page, lambda: dialog(page, 'prf-edit').count() == 0)
    second = writes(app, 'PUT', '/incus/profiles/spare')[-1][2]
    assert second['etag'] == etag(dict(PROFILES['default']['spare'], config={'limits.cpu': '3'}))
    assert app.server.profiles['default']['spare']['config']['limits.cpu'] == '2'
    assert not app.errors, app.errors


def test_runtime_a_write_of_a_project_without_profiles_names_default_and_asks(open_app):
    """tenant-a has features.profiles false: its profiles are those of default, the page says so, and a new profile
    there asks before it is sent to the project asked (the server writes it into default)."""
    app = open_app(layout='modern')
    page, root = _profiles(app)
    root.locator('[data-incus-adm-project]').select_option('tenant-a')
    shared = root.locator('[data-incus-prf-shared="default"]')
    shared.wait_for(timeout=5000)
    root.locator('[data-incus-prf-new]').click()
    dlg = dialog(page, 'prf-edit')
    dlg.locator('[data-incus-prf-field="name"]').fill('tenant-web')
    dlg.locator('[data-incus-prf-add-key]').click()
    row = dlg.locator('[data-incus-prf-key=""]').last
    row.locator('[data-incus-prf-newkey]').fill('limits.cpu')
    row.locator('[data-incus-prf-value]').fill('1')
    dlg.locator('[data-incus-prf-add-dev]').click()
    dlg.locator('[data-incus-prf-newdev]').fill('eth1')
    dlg.locator('[data-incus-prf-devtext=""]').fill('type=nic\nnetwork=incusbr1')
    dlg.locator('[data-incus-prf-save]').click()
    ask = dlg.locator('[data-incus-prf-ask]')
    ask.wait_for(timeout=3000)
    assert ask.locator('[data-incus-prf-ask-lands="default"]').count() == 1
    assert not writes(app, 'POST', '/incus/profiles')
    ask.locator('[data-incus-prf-ask-go]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/incus/profiles'))
    assert [b for _p, _q, b in writes(app, 'POST', '/incus/profiles')] == [
        {'project': 'tenant-a', 'name': 'tenant-web', 'description': '', 'config': {'limits.cpu': '1'},
         'devices': {'eth1': {'type': 'nic', 'network': 'incusbr1'}}, 'confirm_used': True}]
    assert 'tenant-web' in app.server.profiles['default']
    assert _wait(page, lambda: root.locator('[data-incus-prf="tenant-web"]').count() == 1)
    assert not app.errors, app.errors


def test_runtime_users_the_page_did_not_know_of_are_asked_with_the_servers_numbers(open_app):
    app = open_app(layout='modern')
    page, root = _profiles(app)
    dlg = _edit(page, root, 'spare')
    # a guest took the profile after the read: used_by is no part of the ETag
    app.server.profiles['default']['spare']['used_by'] = ['default/vm1']
    dlg.locator('[data-incus-prf-field="description"]').fill('for the spare guests')
    dlg.locator('[data-incus-prf-save]').click()
    ask = dlg.locator('[data-incus-prf-ask]')
    ask.wait_for(timeout=5000)
    assert ask.locator('[data-incus-prf-ask-used="1"]').count() == 1
    first = writes(app, 'PUT', '/incus/profiles/spare')
    assert [b['confirm_used'] for _p, _q, b in first] == [False]
    assert app.server.profiles['default']['spare']['description'] == ''
    ask.locator('[data-incus-prf-ask-go]').click()
    assert _wait(page, lambda: dialog(page, 'prf-edit').count() == 0)
    assert [b['confirm_used'] for _p, _q, b in writes(app, 'PUT', '/incus/profiles/spare')] == [False, True]
    assert app.server.profiles['default']['spare']['description'] == 'for the spare guests'
    assert not app.errors, app.errors


@pytest.mark.parametrize('how', ['lost', '504'])
def test_runtime_a_change_whose_answer_did_not_come_is_unknown_and_not_sent_again(open_app, how):
    kw = {'lose': [('PUT', PUT_SPARE)]} if how == 'lost' else \
        {'answers': {('PUT', PUT_SPARE): (504, {'error': 'Incus did not answer and the profile could not be read back',
                                                'code': 'INCUS_PROFILE_UNKNOWN'})}}
    app = open_app(layout='modern', **kw)
    page, root = _profiles(app)
    lists = len(_lists(app))
    dlg = _edit(page, root, 'spare')
    dlg.locator('[data-incus-prf-value="limits.cpu"]').fill('6')
    dlg.locator('[data-incus-prf-save]').click()
    fail = dlg.locator('[data-incus-prf-fail="unknown"]')
    fail.wait_for(timeout=8000)
    assert say3a('incusAdmUnknown') in fail.inner_text()
    # no second send of the same change: Save stays off, the page reads the list again instead
    assert dlg.locator('[data-incus-prf-save]').is_disabled()
    dlg.locator('[data-incus-prf-save]').click(force=True)
    page.wait_for_timeout(400)
    assert len(writes(app, 'PUT', '/incus/profiles/spare')) == 1
    assert _wait(page, lambda: len(_lists(app)) > lists)
    assert root.locator('[data-incus-prf-note="warning"]').count() == 1
    assert root.locator('[data-incus-prf-note="success"]').count() == 0
    # what was confirmed is what the list read says: the lost write landed, the 504 one did not
    root_cpu = '6' if how == 'lost' else '1'
    assert app.server.profiles['default']['spare']['config']['limits.cpu'] == root_cpu
    assert not app.errors, app.errors


def test_runtime_a_change_the_server_read_back_as_before_may_be_sent_once_more(open_app):
    """504 INCUS_PROFILE_LOST: Incus did not answer, the read back shows the profile as before. Nothing happened, the
    page says the server's words and the same change may go again."""
    lost = (504, {'error': 'Incus did not answer, and the profile reads as before: the update did not happen. It was not '
                           'sent again; try once more', 'code': 'INCUS_PROFILE_LOST'})
    app = open_app(layout='modern', answers={('PUT', PUT_SPARE): lost})
    page, root = _profiles(app)
    dlg = _edit(page, root, 'spare')
    dlg.locator('[data-incus-prf-value="limits.cpu"]').fill('5')
    dlg.locator('[data-incus-prf-save]').click()
    fail = dlg.locator('[data-incus-prf-fail="refused"]')
    fail.wait_for(timeout=5000)
    assert 'did not happen' in fail.inner_text()
    assert dlg.locator('[data-incus-prf-fail="unknown"]').count() == 0
    app.server.answers.clear()
    assert not dlg.locator('[data-incus-prf-save]').is_disabled()
    dlg.locator('[data-incus-prf-save]').click()
    assert _wait(page, lambda: dialog(page, 'prf-edit').count() == 0)
    assert len(writes(app, 'PUT', '/incus/profiles/spare')) == 2
    assert app.server.profiles['default']['spare']['config']['limits.cpu'] == '5'
    assert not app.errors, app.errors


def test_runtime_rename_of_a_used_profile_asks_and_delete_names_where_it_lands(open_app):
    app = open_app(layout='modern')
    page, root = _profiles(app)
    root.locator('[data-incus-prf-rename="web"]').click()
    dlg = dialog(page, 'prf-rename')
    dlg.locator('[data-incus-prf-field="new_name"]').fill('frontend')
    dlg.locator('[data-incus-prf-rename-go]').click()
    dlg.locator('[data-incus-prf-ask-used="2"]').wait_for(timeout=3000)
    assert not writes(app, 'POST', '/rename')
    dlg.locator('[data-incus-prf-ask-go]').click()
    assert _wait(page, lambda: root.locator('[data-incus-prf="frontend"]').count() == 1)
    assert [b for _p, _q, b in writes(app, 'POST', '/incus/profiles/web/rename')] == [
        {'project': 'default', 'new_name': 'frontend', 'confirm_used': True}]

    # in its own project an unused one goes with the press of Delete
    root.locator('[data-incus-prf-delete="spare"]').click()
    dlg = dialog(page, 'prf-delete')
    assert dlg.locator('[data-incus-prf-delete-lands]').count() == 0
    dlg.locator('[data-incus-prf-delete-go]').click()
    assert _wait(page, lambda: root.locator('[data-incus-prf="spare"]').count() == 0)
    assert [q for _p, q, _b in writes(app, 'DELETE', '/incus/profiles/spare')] == [{'project': 'default'}]

    # from tenant-a it is a profile of default: the dialog says so, and the press is the confirm
    app.server.profiles['default']['old'] = {'description': '', 'config': {}, 'devices': {}, 'used_by': []}
    root.locator('[data-incus-adm-project]').select_option('tenant-a')
    root.locator('[data-incus-prf-shared="default"]').wait_for(timeout=5000)
    root.locator('[data-incus-prf-delete="old"]').wait_for(timeout=5000)
    root.locator('[data-incus-prf-delete="old"]').click()
    dlg = dialog(page, 'prf-delete')
    dlg.locator('[data-incus-prf-delete-lands="default"]').wait_for(timeout=3000)
    dlg.locator('[data-incus-prf-delete-go]').click()
    assert _wait(page, lambda: 'old' not in app.server.profiles['default'])
    assert [q for _p, q, _b in writes(app, 'DELETE', '/incus/profiles/old')] == [{'project': 'tenant-a', 'confirm_used': '1'}]
    assert not app.errors, app.errors


def test_runtime_a_change_not_every_guest_took_is_saved_and_says_so(open_app):
    text = 'The following instances failed to update (profile change still saved): - Project: default, Instance: web1: boom'
    app = open_app(layout='modern', partly=text)
    page, root = _profiles(app)
    dlg = _edit(page, root, 'spare')
    dlg.locator('[data-incus-prf-value="limits.cpu"]').fill('2')
    dlg.locator('[data-incus-prf-save]').click()
    note = root.locator('[data-incus-prf-note="warning"]')
    note.wait_for(timeout=5000)
    assert note.locator('[data-incus-prf-partly]').count() == 1
    assert note.locator('[data-incus-prf-warning]').inner_text() == text
    assert not app.errors, app.errors


def test_runtime_one_who_may_not_change_them_reads_them(open_app):
    app = open_app(layout='modern', admin=False)
    page, root = _profiles(app)
    assert root.locator('[data-incus-prf-new], [data-incus-prf-edit], [data-incus-prf-rename], [data-incus-prf-delete]').count() == 0
    # the projects page is an administrator's: one page, no strip
    assert page.locator('[data-incus-admin-page]').count() == 0
    assert not asked(app, 'GET', '/incus/projects/')
    root.locator('[data-incus-prf-open="web"]').click()
    assert root.locator('[data-incus-prf-detail="web"] [data-incus-prf-kv="limits.cpu"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_profiles_that_were_not_read_are_no_empty_list(open_app):
    answers = {('GET', r'^/incus/profiles$'): (503, {'error': 'The profiles of project default were not read yet',
                                                    'code': 'INCUS_UNREAD'})}
    app = open_app(layout='modern', answers=answers)
    page = app.page
    _modern_cluster(app)
    page.locator('button', has_text=say3a('incusAdmTab')).first.click()
    box = page.locator('[data-incus-unread="profiles"]')
    box.wait_for(timeout=8000)
    assert 'were not read yet' in box.inner_text()
    assert page.locator('[data-incus-prf-none]').count() == 0
    app.server.answers.clear()
    box.locator('[data-incus-retry]').click()
    page.locator('[data-incus-prf="default"]').wait_for(timeout=5000)
    assert not app.errors, app.errors


@pytest.mark.parametrize('projects', ['unread', 'none'])
def test_runtime_no_project_to_read_the_profiles_of_is_said_not_loaded_forever(open_app, projects):
    """The project list did not answer (the pick says so) or names no project (a tenant without a grant here):
    the page asks no profiles and draws no endless "loading"."""
    answer = (503, {'error': 'The projects of this cluster were not read yet', 'code': 'INCUS_UNREAD'}) \
        if projects == 'unread' else (200, [])
    app = open_app(layout='modern', answers={('GET', r'^/pools$'): answer})
    page = app.page
    _modern_cluster(app)
    page.locator('button', has_text=say3a('incusAdmTab')).first.click()
    root = page.locator('[data-incus-profiles]').first
    root.wait_for(timeout=8000)
    if projects == 'unread':
        root.locator('[data-incus-unread="adm-projects"]').wait_for(timeout=8000)
        assert root.locator('[data-incus-prf-noproject]').count() == 0
    else:
        root.locator('[data-incus-prf-noproject]').wait_for(timeout=8000)
        assert say3a('incusProjNone') in root.inner_text()
    page.wait_for_timeout(300)
    assert say3a('loading') not in root.inner_text()
    assert not _gets(app)
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_the_profiles_and_a_change(open_app):
    app = open_app(layout='corporate-redesigned')
    page, root = _profiles(app, layout='cr')
    # with the projects page beside it, in the kit's strip
    assert page.locator('[data-cr-tabs="incus-admin"] [data-incus-admin-page]').evaluate_all(
        'bs => bs.map(b => b.getAttribute("data-incus-admin-page"))') == ['profiles', 'projects']
    dlg = _edit(page, root, 'spare')
    dlg.locator('[data-incus-prf-field="description"]').fill('kept')
    dlg.locator('[data-incus-prf-save]').click()
    assert _wait(page, lambda: dialog(page, 'prf-edit').count() == 0)
    assert writes(app, 'PUT', '/incus/profiles/spare')[0][2]['description'] == 'kept'
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_cloud_the_profiles_page_and_a_new_profile(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page, root = _profiles(app, layout='cloud')
    root.locator('[data-incus-adm-project]').select_option('lab')
    root.locator('[data-incus-prf="quiet"]').wait_for(timeout=5000)
    assert root.locator('[data-incus-prf-shared]').count() == 0
    root.locator('[data-incus-prf-new]').click()
    dlg = dialog(page, 'prf-edit')
    dlg.locator('[data-incus-prf-field="name"]').fill('batch')
    dlg.locator('[data-incus-prf-save]').click()
    # lab has profiles of its own: nothing to ask
    assert _wait(page, lambda: root.locator('[data-incus-prf="batch"]').count() == 1)
    assert [b['project'] for _p, _q, b in writes(app, 'POST', '/incus/profiles')] == ['lab']
    assert 'batch' in app.server.profiles['lab']
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned', 'cloud'])
def test_runtime_a_proxmox_cluster_and_a_gate_without_the_flags_have_no_profiles(open_app, layout):
    """Counterproof: the PVE cluster of the same page gets no tab and no page, and an Incus cluster whose gate does
    not serve the profiles and projects either; neither asks a route of them."""
    from test_ha_ui import CLUSTER, VM
    from test_incus_cluster_views_ui import INCUS
    for drop, clusters, name in (((), [CLUSTER], 'Testi'), (('profiles', 'projectAdmin'), [INCUS], 'Lab')):
        app = open_app(layout=layout, drop=drop, clusters=clusters + ([] if layout == 'cloud' else [INCUS if name == 'Testi' else CLUSTER]),
                       resources=[VM])
        page = app.page
        if layout == 'cloud':
            page.locator('.cloud-shell').first.wait_for(timeout=10000)
            nav = {x.strip() for x in page.locator('.cloud-nav-item').all_inner_texts()}
            assert say3a('incusPrfTitle') not in nav and say3a('incusPjaTitle') not in nav, nav
            assert 'Virtual Machines' in nav
        elif layout == 'modern':
            page.get_by_text(name, exact=True).first.click()
            page.locator('button', has_text='Resources').first.wait_for(timeout=8000)
            page.wait_for_timeout(400)
            assert page.locator('button', has_text=say3a('incusAdmTab')).count() == 0
            assert page.locator('button', has_text='Datacenter').count() >= 1
        else:
            page.locator('.corp-tree-item', has_text=name).first.click()
            page.locator('[data-cr-tab="settings"]').first.wait_for(timeout=8000)
            assert page.locator('[data-cr-tab="incus-admin"]').count() == 0
        page.wait_for_timeout(300)
        assert not [c for c in app.server.calls if '/incus/profiles' in c[1] or '/incus/projects/' in c[1]], app.server.calls
        assert not app.errors, app.errors
