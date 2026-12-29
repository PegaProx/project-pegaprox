"""The projects of an Incus cluster and their limits in the web UI (#542, phase 4b).

The Projects page of the cluster tab "Profiles & projects" (Modern, Corporate Redesigned) and of Cloud is an
administrator's. A new project gets the preset of the server (images, profiles and networks from default, volumes
and buckets its own), which the dialog names; the body is its name and description only. A project is renamed and
deleted only while it is empty and no grant names it, never with force, and the delete wants the name typed. The
description, the features and the limits of a project go with the ETag of its read on screen, only what differs:
- the limits Incus takes only once every guest has them come first, and a write it refuses for guests that lack
  one lists those guests first;
- a restricted key asks once more (confirm_restricted), with what restricted=true needs;
- a write changed in between (409 INCUS_CHANGED) is said and read again, one whose answer is lost is unknown and is
  not sent again; the project is read again.
The Proxmox VE cluster has none of it (tests/test_incus_profiles_ui.py holds the counterproof of the tab), and an
Incus cluster whose gate lacks the flag shows the profiles alone. The phase 3b grant tab keeps its read-only limits
(tests/test_incus_projects_ui.py).

The built bundle in headless Chromium against the fake of tests/_incus_ui4b_admin.py. LW Dec 2026
"""
from _incus_ui3a import say3a
from _incus_ui4b_admin import PROJECTS, asked, dialog, open_app, pj_etag, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait


def _projects(app, layout='modern', project='default'):
    page = app.page
    if layout == 'modern':
        _modern_cluster(app)
        page.locator('button', has_text=say3a('incusAdmTab')).first.click()
        page.locator('[data-incus-admin-page="projects"]').click()
    elif layout == 'cr':
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('[data-cr-tab="incus-admin"]').first.click()
        page.locator('[data-incus-admin-page="projects"]').click()
    else:
        page.locator('.cloud-shell').first.wait_for(timeout=10000)
        page.locator('.cloud-nav-item', has_text=say3a('incusPjaTitle')).first.click()
    root = page.locator('[data-incus-projects]').first
    root.wait_for(timeout=8000)
    if project != 'default':
        root.locator('[data-incus-adm-project]').select_option(project)
    root.locator(f'[data-incus-pja-detail="{project}"]').wait_for(timeout=8000)
    return page, root


def _detail(root, project):
    return root.locator(f'[data-incus-pja-detail="{project}"]')


def _reads(app, project):
    return [c for c in app.server.calls if c == ('GET', f'/api/clusters/i1/incus/projects/{project}')]


def test_runtime_modern_a_new_project_gets_the_preset_and_only_its_name_and_description_are_sent(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app)
    root.locator('[data-incus-pja-new]').click()
    dlg = dialog(page, 'pja-create')
    dlg.locator('[data-incus-pja-preset]').wait_for(timeout=3000)
    assert dlg.locator('[data-incus-pja-preset-key]').evaluate_all('ks => ks.map(k => k.textContent)') == [
        'features.images = false', 'features.profiles = false', 'features.storage.volumes = true',
        'features.storage.buckets = true', 'features.networks = false']
    assert dlg.locator('[data-incus-pja-create]').is_disabled()
    dlg.locator('[data-incus-pja-field="name"]').fill('tenant-c')
    dlg.locator('[data-incus-pja-field="description"]').fill('Tenant C')
    dlg.locator('[data-incus-pja-create]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/incus/projects'))
    assert [b for _p, _q, b in writes(app, 'POST', '/incus/projects')] == [{'name': 'tenant-c', 'description': 'Tenant C'}]
    # it is picked and read: the features the server gave it
    det = _detail(root, 'tenant-c')
    det.wait_for(timeout=8000)
    assert root.locator('[data-incus-adm-project]').input_value() == 'tenant-c'
    assert det.locator('[data-incus-pja-feature="features.storage.volumes"]').is_checked()
    assert not det.locator('[data-incus-pja-feature="features.profiles"]').is_checked()
    assert root.locator('[data-incus-pja-note="success"]').count() == 1
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_rename_and_delete_only_an_empty_project_without_grants_and_never_with_force(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app)
    # default is never renamed or deleted
    assert _detail(root, 'default').locator('[data-incus-pja-rename], [data-incus-pja-delete]').count() == 0
    # tenant-a has guests and a grant: both off, and why
    root.locator('[data-incus-adm-project]').select_option('tenant-a')
    det = _detail(root, 'tenant-a')
    det.wait_for(timeout=5000)
    assert det.locator('[data-incus-pja-rename]').is_disabled() and det.locator('[data-incus-pja-delete]').is_disabled()
    assert det.locator('[data-incus-pja-why]').count() == 1
    assert det.locator('[data-incus-pja-fact="grants"]').inner_text().endswith('1')

    root.locator('[data-incus-adm-project]').select_option('lab')
    det = _detail(root, 'lab')
    det.wait_for(timeout=5000)
    det.locator('[data-incus-pja-rename]').click()
    dlg = dialog(page, 'pja-rename')
    dlg.locator('[data-incus-pja-field="new_name"]').fill('lab2')
    dlg.locator('[data-incus-pja-rename-go]').click()
    det = _detail(root, 'lab2')
    det.wait_for(timeout=8000)
    assert [b for _p, _q, b in writes(app, 'POST', '/incus/projects/lab/rename')] == [{'new_name': 'lab2'}]

    det.locator('[data-incus-pja-delete]').click()
    dlg = dialog(page, 'pja-delete')
    go = dlg.locator('[data-incus-pja-delete-go]')
    assert go.is_disabled()
    dlg.locator('[data-incus-pja-field="confirm"]').fill('lab')
    assert go.is_disabled()
    dlg.locator('[data-incus-pja-field="confirm"]').fill('lab2')
    go.click()
    assert _wait(page, lambda: 'lab2' not in app.server.projects)
    sent = writes(app, 'DELETE', '/incus/projects/lab2')
    # no force, no body: an empty project goes alone
    assert [(q, b) for _p, q, b in sent] == [({}, {})], sent
    assert _wait(page, lambda: root.locator('[data-incus-adm-project]').input_value() == 'default')
    assert not app.errors, app.errors


def test_runtime_a_refusal_of_the_server_is_said_with_its_words(open_app):
    """The page read lab as empty; a guest came since. Incus refuses, and the page says the server's sentence."""
    app = open_app(layout='modern')
    page, root = _projects(app, project='lab')
    app.server.projects['lab']['used_by'] = 1
    _detail(root, 'lab').locator('[data-incus-pja-delete]').click()
    dlg = dialog(page, 'pja-delete')
    dlg.locator('[data-incus-pja-field="confirm"]').fill('lab')
    dlg.locator('[data-incus-pja-delete-go]').click()
    fail = dlg.locator('[data-incus-pja-fail="refused"]')
    fail.wait_for(timeout=5000)
    assert 'Only empty projects can be removed.' in fail.inner_text()
    assert 'lab' in app.server.projects
    assert not app.errors, app.errors


def test_runtime_the_limits_editor_has_the_guest_keys_first_and_sends_what_differs_with_the_etag(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app, project='tenant-a')
    lim = _detail(root, 'tenant-a').locator('[data-incus-lim="tenant-a"]')
    keys = lim.locator('[data-incus-lim-key]').evaluate_all('rs => rs.map(r => r.getAttribute("data-incus-lim-key"))')
    assert keys[:8] == ['limits.cpu', 'limits.memory', 'limits.processes', 'limits.disk', 'limits.instances',
                        'limits.containers', 'limits.virtual-machines', 'limits.networks'], keys
    assert lim.locator('[data-incus-lim-guest]').count() == 4
    # what the guests use, from the read of 3b
    assert _wait(page, lambda: lim.locator('[data-incus-lim-key="limits.instances"] td').nth(2).inner_text() == '1')
    assert lim.locator('[data-incus-lim-save]').is_disabled()
    lim.locator('[data-incus-lim-input="limits.instances"]').fill('3')
    lim.locator('[data-incus-lim-input="limits.memory"]').fill('')
    lim.locator('[data-incus-lim-newkey]').fill('limits.disk.pool.local')
    lim.locator('[data-incus-lim-add]').click()
    lim.locator('[data-incus-lim-input="limits.disk.pool.local"]').fill('20GiB')
    lim.locator('[data-incus-lim-save]').click()
    assert _wait(page, lambda: writes(app, 'PUT', '/incus/projects/tenant-a/limits'))
    assert [b for _p, _q, b in writes(app, 'PUT', '/incus/projects/tenant-a/limits')] == [
        {'etag': pj_etag(PROJECTS['tenant-a']), 'confirm_restricted': False,
         'limits': {'limits.instances': '3', 'limits.memory': None, 'limits.disk.pool.local': '20GiB'}}]
    # done: the project read again shows what Incus keeps now
    assert _wait(page, lambda: _detail(root, 'tenant-a').locator('[data-incus-lim-key="limits.instances"] td').nth(1).inner_text() == '3')
    assert root.locator('[data-incus-pja-note="success"]').count() == 1
    assert 'limits.memory' not in app.server.projects['tenant-a']['config']
    assert not app.errors, app.errors


def test_runtime_the_usage_of_the_project_before_is_not_shown_for_the_next(open_app):
    """What the guests use is read per project: while the read of the next one is on its way, the usage shown is
    '-', not that of the project picked before."""
    app = open_app(layout='modern')
    page, root = _projects(app, project='tenant-a')
    used = lambda lim: lim.locator('[data-incus-lim-key="limits.instances"] td').nth(2).inner_text()  # noqa: E731
    lim = _detail(root, 'tenant-a').locator('[data-incus-lim="tenant-a"]')
    assert _wait(page, lambda: used(lim) == '1')
    app.server.park('GET', r'/incus/projects/lab/limits$')
    root.locator('[data-incus-adm-project]').select_option('lab')
    lim = _detail(root, 'lab').locator('[data-incus-lim="lab"]')
    lim.wait_for(timeout=5000)
    assert _wait(page, lambda: app.server.parked)
    assert used(lim) == '-'
    app.server.let_go((200, {'project': 'lab', 'limits': {'cpu': 8}, 'usage': {'instances': 0, 'cpu': 0}}))
    assert _wait(page, lambda: used(lim) == '0')
    assert not app.errors, app.errors


def test_runtime_a_limit_the_guests_lack_lists_them_before_the_editor(open_app):
    missing = [{'name': 'web1', 'key': 'limits.cpu'}, {'name': 'db1', 'key': 'limits.cpu'}]
    app = open_app(layout='modern', missing={'limits.cpu': missing}, missing_cut=3)
    page, root = _projects(app, project='tenant-a')
    lim = _detail(root, 'tenant-a').locator('[data-incus-lim="tenant-a"]')
    lim.locator('[data-incus-lim-input="limits.cpu"]').fill('4')
    lim.locator('[data-incus-lim-save]').click()
    box = lim.locator('[data-incus-lim-missing="2"]')
    box.wait_for(timeout=5000)
    assert box.locator('[data-incus-lim-missing-row]').evaluate_all('rs => rs.map(r => r.getAttribute("data-incus-lim-missing-row"))') == [
        'web1:limits.cpu', 'db1:limits.cpu']
    # and how many more the server left out
    assert box.locator('[data-incus-lim-missing-cut="3"]').count() == 1
    # first: above the table of the limits
    assert lim.evaluate('l => { const m = l.querySelector("[data-incus-lim-missing]"), t = l.querySelector("table");'
                        ' return !!(m.compareDocumentPosition(t) & Node.DOCUMENT_POSITION_FOLLOWING); }')
    assert lim.locator('[data-incus-lim-fail="refused"]').count() == 1
    assert 'limits.cpu' not in app.server.projects['tenant-a']['config']
    assert not app.errors, app.errors


def test_runtime_a_restricted_key_asks_once_more(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app, project='tenant-a')
    lim = _detail(root, 'tenant-a').locator('[data-incus-lim="tenant-a"]')
    lim.locator('[data-incus-lim-newkey]').fill('restricted')
    lim.locator('[data-incus-lim-add]').click()
    lim.locator('[data-incus-lim-input="restricted"]').fill('true')
    lim.locator('[data-incus-lim-save]').click()
    ask = lim.locator('[data-incus-lim-ask="restricted"]')
    ask.wait_for(timeout=3000)
    # tenant-a has no profiles of its own: what restricted=true needs is said
    assert ask.locator('[data-incus-lim-ask-profiles]').count() == 1
    assert lim.locator('[data-incus-lim-save]').is_disabled()
    assert not writes(app, 'PUT', '/limits')
    ask.locator('[data-incus-lim-ask-go]').click()
    assert _wait(page, lambda: writes(app, 'PUT', '/limits'))
    body = writes(app, 'PUT', '/incus/projects/tenant-a/limits')[0][2]
    assert body['limits'] == {'restricted': 'true'} and body['confirm_restricted'] is True
    assert _wait(page, lambda: app.server.projects['tenant-a']['config'].get('restricted') == 'true')
    assert not app.errors, app.errors


def test_runtime_a_limit_write_changed_in_between_or_lost_is_never_sent_twice(open_app):
    app = open_app(layout='modern', lose=[('PUT', r'/incus/projects/lab/limits$')])
    page, root = _projects(app, project='tenant-a')
    lim = _detail(root, 'tenant-a').locator('[data-incus-lim="tenant-a"]')
    # changed by someone else after the read
    app.server.projects['tenant-a']['config']['limits.instances'] = '5'
    lim.locator('[data-incus-lim-input="limits.instances"]').fill('3')
    lim.locator('[data-incus-lim-save]').click()
    fail = lim.locator('[data-incus-lim-fail="stale"]')
    fail.wait_for(timeout=5000)
    assert say3a('incusAdmStale') in fail.inner_text()
    assert lim.locator('[data-incus-lim-save]').is_disabled()
    assert app.server.projects['tenant-a']['config']['limits.instances'] == '5'
    reads = len(_reads(app, 'tenant-a'))
    fail.locator('[data-incus-adm-reread="lim"]').click()
    assert _wait(page, lambda: len(_reads(app, 'tenant-a')) > reads)
    lim = _detail(root, 'tenant-a').locator('[data-incus-lim="tenant-a"]')
    assert _wait(page, lambda: lim.locator('[data-incus-lim-input="limits.instances"]').input_value() == '5')

    # lab: the answer of its write is lost
    root.locator('[data-incus-adm-project]').select_option('lab')
    lim = _detail(root, 'lab').locator('[data-incus-lim="lab"]')
    lim.wait_for(timeout=5000)
    reads = len(_reads(app, 'lab'))
    lim.locator('[data-incus-lim-input="limits.cpu"]').fill('16')
    lim.locator('[data-incus-lim-save]').click()
    assert _wait(page, lambda: root.locator('[data-incus-pja-note="warning"]').count() == 1)
    assert say3a('incusAdmUnknown') in root.locator('[data-incus-pja-note="warning"]').inner_text()
    # read again, not sent again
    assert _wait(page, lambda: len(_reads(app, 'lab')) > reads)
    page.wait_for_timeout(400)
    assert len(writes(app, 'PUT', '/incus/projects/lab/limits')) == 1
    assert root.locator('[data-incus-pja-note="success"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_settings_of_a_project_go_with_its_etag_and_default_keeps_its_features(open_app):
    app = open_app(layout='modern')
    page, root = _projects(app)
    det = _detail(root, 'default')
    boxes = det.locator('[data-incus-pja-feature]')
    assert boxes.count() >= 5 and all(boxes.nth(i).is_disabled() for i in range(boxes.count()))
    root.locator('[data-incus-adm-project]').select_option('lab')
    det = _detail(root, 'lab')
    det.wait_for(timeout=5000)
    det.locator('[data-incus-pja-desc]').fill('Lab of the ops team')
    det.locator('[data-incus-pja-feature="features.images"]').check()
    det.locator('[data-incus-pja-save]').click()
    assert _wait(page, lambda: writes(app, 'PUT', '/incus/projects/lab'))
    assert [b for _p, _q, b in writes(app, 'PUT', '/incus/projects/lab')] == [
        {'etag': pj_etag(PROJECTS['lab']), 'description': 'Lab of the ops team', 'features': {'features.images': True}}]
    assert _wait(page, lambda: app.server.projects['lab']['config']['features.images'] == 'true')
    assert not app.errors, app.errors


def test_runtime_a_project_that_was_not_read_is_said(open_app):
    answers = {('GET', r'^/incus/projects/default$'): (503, {'error': 'The projects of this cluster were not read yet',
                                                            'code': 'INCUS_UNREAD'})}
    app = open_app(layout='modern', answers=answers)
    page = app.page
    _modern_cluster(app)
    page.locator('button', has_text=say3a('incusAdmTab')).first.click()
    page.locator('[data-incus-admin-page="projects"]').click()
    box = page.locator('[data-incus-unread="project"]')
    box.wait_for(timeout=8000)
    assert 'were not read yet' in box.inner_text()
    assert page.locator('[data-incus-lim]').count() == 0
    app.server.answers.clear()
    box.locator('[data-incus-retry]').click()
    page.locator('[data-incus-pja-detail="default"]').wait_for(timeout=5000)
    assert not app.errors, app.errors


def test_runtime_an_admin_the_server_refuses_as_limited_gets_no_new_project_button(open_app):
    """An admin limited to a tenant or to clusters is no admin of the projects (D14): the read is refused with the
    server's words (a 403 without Incus' code) and no write is offered. A 403 of Incus itself (a certificate
    restricted to projects) is no such refusal and keeps the button."""
    said = 'Managing the projects of an Incus cluster is for accounts that are not limited to a tenant or to specific clusters'
    app = open_app(layout='modern', answers={('GET', r'^/incus/projects/default$'): (403, {'error': said})})
    page = app.page
    _modern_cluster(app)
    page.locator('button', has_text=say3a('incusAdmTab')).first.click()
    page.locator('[data-incus-admin-page="projects"]').click()
    box = page.locator('[data-incus-unread="project"]')
    box.wait_for(timeout=8000)
    assert said in box.inner_text()
    page.wait_for_timeout(300)
    assert page.locator('[data-incus-pja-new], [data-incus-pja-rename], [data-incus-pja-delete]').count() == 0
    assert not app.server.writes

    other = open_app(layout='modern', answers={('GET', r'^/incus/projects/default$'): (
        403, {'error': 'Certificate is restricted', 'code': 'INCUS_RESTRICTED'})})
    page = other.page
    _modern_cluster(other)
    page.locator('button', has_text=say3a('incusAdmTab')).first.click()
    page.locator('[data-incus-admin-page="projects"]').click()
    page.locator('[data-incus-unread="project"]').wait_for(timeout=8000)
    assert page.locator('[data-incus-pja-new]').count() == 1
    assert not app.errors and not other.errors, (app.errors, other.errors)


def test_runtime_a_cluster_whose_projects_list_names_none_says_so(open_app):
    app = open_app(layout='modern', answers={('GET', r'^/pools$'): (200, [])})
    page = app.page
    _modern_cluster(app)
    page.locator('button', has_text=say3a('incusAdmTab')).first.click()
    page.locator('[data-incus-admin-page="projects"]').click()
    page.locator('[data-incus-pja-none]').wait_for(timeout=8000)
    assert say3a('incusProjNone') in page.locator('[data-incus-projects]').first.inner_text()
    assert not [c for c in app.server.calls if c[1].startswith('/api/clusters/i1/incus/projects/')]
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_a_project_made_there(open_app):
    app = open_app(layout='corporate-redesigned')
    page, root = _projects(app, layout='cr')
    root.locator('[data-incus-pja-new]').click()
    dlg = dialog(page, 'pja-create')
    dlg.locator('[data-incus-pja-field="name"]').fill('tenant-d')
    dlg.locator('[data-incus-pja-create]').click()
    _detail(root, 'tenant-d').wait_for(timeout=8000)
    assert [b['name'] for _p, _q, b in writes(app, 'POST', '/incus/projects')] == ['tenant-d']
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_cloud_the_limits_of_a_project(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page, root = _projects(app, layout='cloud', project='lab')
    lim = _detail(root, 'lab').locator('[data-incus-lim="lab"]')
    lim.locator('[data-incus-lim-input="limits.cpu"]').fill('')
    lim.locator('[data-incus-lim-save]').click()
    assert _wait(page, lambda: 'limits.cpu' not in app.server.projects['lab']['config'])
    assert writes(app, 'PUT', '/incus/projects/lab/limits')[0][2]['limits'] == {'limits.cpu': None}
    assert not app.errors, app.errors


def test_runtime_a_gate_without_the_project_flag_shows_the_profiles_alone(open_app):
    """Counterproof of the flag: the tab stays for the profiles, the projects page and its reads are gone."""
    app = open_app(layout='modern', drop=('projectAdmin',))
    page = app.page
    _modern_cluster(app)
    page.locator('button', has_text=say3a('incusAdmTab')).first.click()
    page.locator('[data-incus-profiles]').first.wait_for(timeout=8000)
    assert page.locator('[data-incus-admin-page]').count() == 0
    assert page.locator('[data-incus-projects]').count() == 0
    page.wait_for_timeout(300)
    assert not asked(app, 'GET', '/incus/projects/')
    assert not app.errors, app.errors
