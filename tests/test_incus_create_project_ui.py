"""The project of a new Incus guest in the create wizard (#542, phase 3b, B5).

A certificate restricted to projects that leave out default pulled a catalogue image into the first
project it may use while the wizard named no project, so the create went to default and Incus
refused it. Now the wizard reads GET .../incus/projects (core/incus_projects.py create_projects: the
projects the caller may make guests in, whose images each takes, whether the caller may pull into
it, and the one taken when none is named), offers a picker only where there is more than one, lists
the local images the picked project takes, and sends that project with the pull and with the
create. A project without images of its own takes those of default and offers no pull to a caller
who may not pull there. A list that was not read is said and then no project is sent, as before; an
empty list makes no guest. A refusal of the project by the server leads back to the Source step.
Modern, Corporate Redesigned and Cloud draw the same hooks (useIncusCreate); the Proxmox VE wizard of
the same page asks no project of Incus (counterproof).

The built bundle in headless Chromium against the wizard fake of tests/test_incus_create_wizard_ui.py
with the projects answered here; the pure helpers run in node. LW Dec 2026
"""
import json

import pytest

from test_ha_ui import VM, _App, browser  # noqa: F401
from test_incus_cluster_views_ui import INCUS
from test_incus_create_wizard_ui import (FP_CT, FP_PULLED, IMAGES, LAYOUTS, _S7Server, _all, _block, _clean, _img, _next,
                                         _node, _open_wizard, _q, _run, _wait, url_adapter)  # noqa: F401

FP_A = 'e5' * 32
IMAGES_3B = IMAGES + [_img(FP_A, 'debian/13', 'lxc', project='tenant-a', description='the image of tenant-a')]
PROJECTS = {'projects': [{'name': 'default', 'images': 'default', 'pull': True},
                         {'name': 'tenant-a', 'images': 'tenant-a', 'pull': True},
                         {'name': 'tenant-b', 'images': 'default', 'pull': False}], 'default': 'default'}


class _ProjServer(_S7Server):
    """The wizard fake with GET .../incus/projects answered: projects is a body or (status, body)."""

    def __init__(self, projects=None, **kw):
        kw.setdefault('images', IMAGES_3B)
        super().__init__(**kw)
        self.projects = PROJECTS if projects is None else projects

    def _incus(self, method, sub, body):
        if method == 'GET' and sub == '/incus/projects':
            return self.projects if isinstance(self.projects, tuple) else (200, self.projects)
        return super()._incus(method, sub, body)


@pytest.fixture
def open_app(browser, url_adapter):
    apps = []

    def _open(**kw):
        kw.setdefault('resources', [VM])
        if kw.get('layout') == 'cloud':
            kw.setdefault('clusters', [INCUS])
        app = _App(browser, _ProjServer(adapter=url_adapter, **kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _images(page):
    rows = _all(page, '[data-incus-cw-image]')
    return sorted(rows.evaluate_all('els => els.map(e => e.dataset.incusCwImage)'))


def _projects_read(app):
    return [p for _m, p in app.server.calls if p == '/api/clusters/i1/incus/projects']


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_picked_project_lists_its_images_and_takes_the_guest(open_app, layout):
    app = open_app(layout=layout)
    page = _open_wizard(app, layout)
    pick = _q(page, '[data-incus-cw-project]')
    pick.wait_for(timeout=8000)
    assert pick.evaluate('e => [...e.options].map(o => o.value)') == ['default', 'tenant-a', 'tenant-b']
    assert pick.input_value() == 'default'
    assert _wait(page, lambda: _images(page) == sorted([FP_CT, 'd4' * 32]))
    pick.select_option('tenant-a')
    assert _wait(page, lambda: _images(page) == [FP_A]), _images(page)
    _all(page, f'[data-incus-cw-image="{FP_A}"]').click()
    _next(page)
    _q(page, '[data-incus-cw-field="name"]').fill('web-a')
    _next(page)
    _next(page)
    assert _q(page, '[data-incus-cw-sum="project"]').inner_text().strip() == 'tenant-a'
    _run(page, app)
    node, kind, body = app.server.created[-1]
    assert body['project'] == 'tenant-a' and body['image'] == FP_A and body['name'] == 'web-a', body
    assert len(_projects_read(app)) == 1
    _clean(app)


def test_runtime_a_project_without_images_of_its_own_lists_those_of_default_and_offers_no_pull(open_app):
    app = open_app(layout='modern')
    page = _open_wizard(app, 'modern')
    pick = _q(page, '[data-incus-cw-project]')
    pick.wait_for(timeout=8000)
    assert _q(page, '[data-incus-cw-src="catalog"]').count() == 1
    _q(page, '[data-incus-cw-src="catalog"]').click()
    pick.select_option('tenant-b')
    # back on the local images, those of default, and no catalogue to pull from into tenant-b
    assert _wait(page, lambda: _q(page, '[data-incus-cw-src="local"]').get_attribute('aria-selected') == 'true')
    assert _all(page, '[data-incus-cw-src="catalog"]').count() == 0
    assert _q(page, '[data-incus-cw-no-pull="tenant-b"]').count() == 1
    assert _wait(page, lambda: _images(page) == sorted([FP_CT, 'd4' * 32]))
    _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    _q(page, '[data-incus-cw-field="name"]').fill('web-b')
    _next(page)
    _next(page)
    _run(page, app)
    assert app.server.created[-1][2]['project'] == 'tenant-b'
    _clean(app)


def test_runtime_a_catalogue_image_is_pulled_into_the_project_the_guest_goes_to(open_app):
    app = open_app(layout='modern', polls=2)
    page = _open_wizard(app, 'modern', 'VM')
    _q(page, '[data-incus-cw-project]').select_option('tenant-a')
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').first.wait_for(timeout=8000)
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').click()
    _next(page)
    _q(page, '[data-incus-cw-field="name"]').fill('vm-a')
    _next(page)
    _next(page)
    _run(page, app)
    assert page.locator('[data-incus-cw-run="done"]').count() == 1, app.server.calls[-8:]
    assert app.server.pulled == [{'remote': 'images', 'alias': 'debian/13/cloud', 'type': 'virtual-machine', 'project': 'tenant-a'}]
    body = app.server.created[-1][2]
    assert body['project'] == 'tenant-a' and body['image'] == FP_PULLED, body
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_one_project_takes_no_picker(open_app, layout):
    one = {'projects': [{'name': 'tenant-a', 'images': 'tenant-a', 'pull': True}], 'default': 'tenant-a'}
    app = open_app(layout=layout, projects=one)
    page = _open_wizard(app, layout)
    _q(page, '[data-incus-cw-project-one]').wait_for(timeout=8000)
    assert _q(page, '[data-incus-cw-project-one]').get_attribute('data-incus-cw-project-one') == 'tenant-a'
    assert _all(page, '[data-incus-cw-project]').count() == 0
    assert _wait(page, lambda: _images(page) == [FP_A])
    _all(page, f'[data-incus-cw-image="{FP_A}"]').click()
    _next(page)
    _q(page, '[data-incus-cw-field="name"]').fill('web-a')
    _next(page)
    _next(page)
    _run(page, app)
    assert app.server.created[-1][2]['project'] == 'tenant-a'


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_with_two_grants_and_no_default_the_caller_picks_one(open_app, layout):
    """The project to pick is said under the picker in every layout (Corporate Redesigned
    drew only the picker, and Next did nothing visible)."""
    two = {'projects': [{'name': 'tenant-a', 'images': 'tenant-a', 'pull': True},
                        {'name': 'tenant-b', 'images': 'default', 'pull': False}], 'default': None}
    app = open_app(layout=layout, projects=two)
    page = _open_wizard(app, layout)
    pick = _q(page, '[data-incus-cw-project]')
    pick.wait_for(timeout=8000)
    assert pick.input_value() == ''
    # no image before a project is picked: which ones a create may take depends on it
    page.wait_for_timeout(500)
    assert _all(page, '[data-incus-cw-image]').count() == 0
    _next(page)
    assert _all(page, '[data-incus-cw-error="project"]').count() == 1
    assert _q(page, '[data-incus-cw-error="project"]').inner_text().strip()
    assert _q(page, '[data-incus-cw-body]').get_attribute('data-incus-cw-body') == 'source'
    pick.select_option('tenant-a')
    assert _wait(page, lambda: _images(page) == [FP_A])


def test_runtime_projects_that_were_not_read_are_said_and_no_project_is_sent(open_app):
    app = open_app(layout='modern', projects=(503, {'error': 'The projects of this cluster were not read yet'}))
    page = _open_wizard(app, 'modern')
    note = _q(page, '[data-incus-cw-unread="projects"]')
    note.wait_for(timeout=8000)
    assert 'were not read yet' in note.inner_text()
    assert _all(page, '[data-incus-cw-project]').count() == 0
    # the images of default, as before
    assert _wait(page, lambda: _images(page) == sorted([FP_CT, 'd4' * 32]))
    _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    _q(page, '[data-incus-cw-field="name"]').fill('web-2')
    _next(page)
    _next(page)
    assert _all(page, '[data-incus-cw-sum="project"]').count() == 0
    _run(page, app)
    assert 'project' not in app.server.created[-1][2]


def test_runtime_no_project_to_make_a_guest_in_makes_none(open_app):
    app = open_app(layout='modern', projects={'projects': [], 'default': None})
    page = _open_wizard(app, 'modern')
    _q(page, '[data-incus-cw-error="project"]').wait_for(timeout=8000)
    _wait(page, lambda: _all(page, '[data-incus-cw-image]').count() > 0)
    if _all(page, f'[data-incus-cw-image="{FP_CT}"]').count():
        _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    assert _q(page, '[data-incus-cw-body]').get_attribute('data-incus-cw-body') == 'source'
    assert not app.server.created


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_project_the_server_refuses_leads_back_to_the_source_step(open_app, layout):
    why = 'You make guests only in a project you hold a grant on with vm.create or pool.admin, not in tenant-a'
    app = open_app(layout=layout, create=(403, {'error': why, 'code': 'INCUS_PROJECT_NOT_GRANTED', 'field': 'project'}))
    page = _open_wizard(app, layout)
    _q(page, '[data-incus-cw-project]').select_option('tenant-a')
    assert _wait(page, lambda: _images(page) == [FP_A])
    _all(page, f'[data-incus-cw-image="{FP_A}"]').click()
    _next(page)
    _q(page, '[data-incus-cw-field="name"]').fill('web-a')
    _next(page)
    _next(page)
    _run(page, app)
    assert why in page.locator('[data-incus-cw-failed]').inner_text()
    page.locator('[data-incus-cw-edit]').click()
    assert _wait(page, lambda: _q(page, '[data-incus-cw-body]').get_attribute('data-incus-cw-body') == 'source')
    assert why in _q(page, '[data-incus-cw-error="project"]').inner_text()


def test_runtime_the_proxmox_wizard_asks_no_project_of_incus(open_app):
    """Counterproof: the PVE create dialog of the same page reads none of the projects of Incus."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi', exact=True).first.click()
    page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button', has_text='Create new Container').first.click()
    page.wait_for_timeout(1500)
    assert page.locator('[data-incus-cw]').count() == 0
    assert not [c for c in app.server.calls if '/incus/projects' in c[1]], app.server.calls


# -- the pure helpers -----------------------------------------------------------------------------

def _pure(expr):
    head = "const API_URL = '/api'; const PegaProxApiErrors = { said: (b, f) => (b && b.error) || f };\n"
    return _node(head + _block() + _helpers() + '\nprocess.stdout.write(JSON.stringify(' + expr + '));')


def _helpers():
    from test_incus_create_wizard_ui import _src
    src = _src('create_modals.js')
    start = src.index('        // LW Dec 2026 - phase 3b: the projects of a GET .../incus/projects answer')
    return src[start:src.index('        // the project of the guest in the Source step, the same in every layout')]


def test_the_projects_of_an_answer_default_first_and_what_each_takes():
    rows = [{'name': 'tenant-b', 'images': 'default', 'pull': False}, None, 'junk', {'name': 'default'},
            {'name': 'tenant-a', 'images': 'tenant-a'}, {'name': 'tenant-a', 'images': 'x'}, {'images': 'y'}]
    out = _pure(f'incusCwProjects({json.dumps(rows)})')
    assert out == [{'name': 'default', 'images': 'default', 'pull': True},
                   {'name': 'tenant-a', 'images': 'tenant-a', 'pull': True},
                   {'name': 'tenant-b', 'images': 'default', 'pull': False}]
    assert _pure('[incusCwProjects(null), incusCwProjects({})]') == [[], []]


def test_the_images_of_a_project_are_those_of_its_image_store():
    out = _pure(f'[incusProjectImages({json.dumps(IMAGES_3B)}, "lxc", "tenant-a").map(i => i.fingerprint), '
                f'incusProjectImages({json.dumps(IMAGES_3B)}, "lxc", "default").map(i => i.fingerprint), '
                f'incusProjectImages({json.dumps(IMAGES_3B)}, "qemu", "tenant-a"), incusProjectImages(null, "lxc", "default")]')
    assert out[0] == [FP_A]
    assert sorted(out[1]) == sorted([FP_CT, 'd4' * 32])
    assert out[2] == [] and out[3] == []
