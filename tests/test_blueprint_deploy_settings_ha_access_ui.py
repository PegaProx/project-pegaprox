"""What the test of the blueprints in the ticket still missed (#1220), in the browser.

The blueprint editor keeps HA (on/off, max restart, max relocate, an HA group) and which settings a
deploy may not change. The deploy dialog of Corporate Redesigned, Modern and Cloud shows the blueprint's
settings folded under "Settings for this VM": what is changed there goes to the server as the body keys of
the blueprint, only those, and what the blueprint locks is shown and cannot be changed. "High
availability" and "Access" fold the same way and read the cluster's HA groups, its pools and the accounts
only once they are opened. A start needs vm.start, a pool pool.assign, a grant admin.users, and a grant
offers no level beyond what the account holds. A custom image of the library is edited in place, in
the redesign's table and on the cards of Modern and Cloud.

Runtime tests drive the built bundle in headless Chromium against the blueprint fake of
tests/test_corp_redesigned_blueprints_ui.py. The counterproof runs this file against the bundle of
1.6.0: PEGAPROX_CR_BUNDLE=<path to index.html>.
LW Dec 2026
"""
import copy
import json
import re

import pytest

from test_corp_redesigned_blueprints_ui import (  # noqa: F401 (browser is a fixture)
    BUNDLE, DONE, RUNNING, WEB, WIN, _BpServer, _bp, _count, _deploy, _need, _new, _no_errors, _page, _wait, browser)
from test_corp_redesigned_guard_ui import _GuardApp
from test_corp_redesigned_images_ui import _ImgServer, _page as _img_page, _img_row
from test_blueprints_modern_cloud_ui import _MdServer, _page as _md_page

POOLS = [{'poolid': 'team', 'comment': ''}, {'poolid': 'dept/web', 'comment': ''}]
USERS = [{'username': 'admin', 'display_name': 'Admin', 'enabled': True},
         {'username': 'ann', 'display_name': 'Ann Ops', 'enabled': True},
         {'username': 'bob', 'display_name': 'bob', 'enabled': True},
         {'username': 'gone', 'display_name': 'gone', 'enabled': False}]
HA_GROUPS = [{'group': 'prod', 'nodes': 'pve1,pve2'}, {'group': 'lab', 'nodes': 'pve2'}]
# PVE 9 lists its node affinity rules there
HA_RULES = [{'group': 'prod', '_pve_rule_id': 'prod'}]
LOCKED = _bp('b7', 'locked-web', locked=['cores', 'nics', 'ha'], ha_enabled=True, ha_max_restart=3, ha_max_relocate=2,
             ha_group='prod')
OPERATE = ['vm.view', 'vm.console', 'vm.start', 'vm.stop', 'vm.restart']
DEP = '/api/blueprints/{}/deploy'


def _reads(ha=None):
    return {('GET', '/api/clusters/c1/pools'): (200, POOLS), ('GET', '/api/users'): (200, USERS),
            ('GET', '/api/clusters/c1/proxmox-ha/groups'): (200, HA_GROUPS if ha is None else ha)}


class _Srv(_BpServer):
    """The blueprint fake with the reads of HA and access, and a deploy answer that says whether it
    goes into HA and to accounts, as the server's does"""

    def __init__(self, ha=None, **kw):
        extra = dict(kw.pop('extra', {}) or {})
        extra.update(_reads(ha))
        super().__init__(extra=extra, **kw)

    def bp_route(self, method, path, body, url):
        out = super().bp_route(method, path, body, url)
        m = re.fullmatch(r'/api/blueprints/([^/]+)/deploy', path)
        if m and out and out[0] == 202:
            bp = next(b for b in self.bps if b['id'] == m.group(1))
            out[1].update(ha=bool(body.get('ha_enabled', bp.get('ha_enabled'))), access='access' in body,
                          pool=body.get('pool', ''), changed=[])
        return out


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(layout='corporate-redesigned', viewport=(1600, 1000), server=None, **kw):
        if server is None:
            server = _Srv(bundle=BUNDLE, layout=layout, blueprints=kw.pop('blueprints', None) or [copy.deepcopy(WEB), copy.deepcopy(LOCKED),
                                                                                              copy.deepcopy(WIN)], **kw)
        app = _GuardApp(browser, server, viewport=viewport)
        app.layout = layout
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _sent(app, bid):
    return app.server.bodies[DEP.format(bid)][-1]


def _go(page):
    page.locator('[data-cr-bp-deploy-go]').click()


def _fold(page, which, attr='data-cr-bp-more'):
    page.locator(f'[{attr}="{which}"] > summary').click()


# --- the editor --------------------------------------------------------------------------------

def test_runtime_the_editor_keeps_ha_and_what_a_deploy_may_not_change(open_app):
    app = open_app()
    page = _page(app)
    _new(page)
    page.locator('[data-cr-bp-input="name"]').fill('ha-web')
    page.locator('[data-cr-bp-input="template_id"]').select_option('debian-13')
    # the HA numbers show once HA is on
    assert page.locator('[data-cr-bp-input="ha_max_restart"]').count() == 0
    page.locator('[data-cr-bp-input="ha_enabled"]').check()
    page.locator('[data-cr-bp-input="ha_max_restart"]').fill('11')
    page.locator('[data-cr-bp-input="ha_group"]').fill('prod group')
    page.locator('[data-cr-bp-editor-save]').click()
    page.wait_for_timeout(300)
    assert ('POST', '/api/blueprints') not in app.server.calls
    bad = page.evaluate("""() => [...document.querySelectorAll('[data-cr-bp-editor] [data-cr-nc-field]')]
        .filter(f => f.querySelector('[data-cr-nc-hint="error"]')).map(f => f.dataset.crNcField).sort()""")
    assert bad == ['bp-ha_group', 'bp-ha_max_restart'], bad
    page.locator('[data-cr-bp-input="ha_max_restart"]').fill('3')
    page.locator('[data-cr-bp-input="ha_max_relocate"]').fill('0')
    page.locator('[data-cr-bp-input="ha_group"]').fill('prod')
    for k in ('ha', 'cores', 'nics'):
        page.locator(f'[data-cr-bp-lock="{k}"]').check()
    page.locator('[data-cr-bp-editor-save]').click()
    assert _wait(page, lambda: ('POST', '/api/blueprints') in app.server.calls)
    body = app.server.bodies['/api/blueprints'][-1]
    assert (body['ha_enabled'], body['ha_max_restart'], body['ha_max_relocate'], body['ha_group']) == (True, 3, 0, 'prod')
    # in the order the server lists them, whatever order they were ticked in
    assert body['locked'] == ['cores', 'nics', 'ha']
    _no_errors(app)


def test_runtime_edit_shows_the_ha_and_the_locks_of_a_blueprint(open_app):
    app = open_app()
    page = _page(app)
    page.locator('[data-cr-bp-edit="b7"]').click()
    _need(page, '[data-cr-bp-editor="b7"]', 'Edit opens the editor')
    assert page.locator('[data-cr-bp-input="ha_enabled"]').is_checked()
    assert page.locator('[data-cr-bp-input="ha_max_restart"]').input_value() == '3'
    assert page.locator('[data-cr-bp-input="ha_group"]').input_value() == 'prod'
    ticked = page.evaluate("() => [...document.querySelectorAll('[data-cr-bp-lock] input, input[data-cr-bp-lock]')].filter(i => i.checked).map(i => i.dataset.crBpLock || i.closest('[data-cr-bp-lock]').dataset.crBpLock)")
    assert sorted(ticked) == ['cores', 'ha', 'nics'], ticked
    page.locator('[data-cr-bp-lock="cores"]').uncheck()
    page.locator('[data-cr-bp-editor-save]').click()
    assert _wait(page, lambda: ('PUT', '/api/blueprints/b7') in app.server.calls)
    assert app.server.bodies['/api/blueprints/b7'][-1]['locked'] == ['nics', 'ha']


def test_runtime_a_windows_blueprint_offers_no_lock_of_what_windows_does_not_read(open_app):
    page = _page(open_app())
    _new(page)
    page.locator('[data-cr-bp-source="template"]').click()
    page.locator('[data-cr-bp-input="os"]').select_option('windows')
    locks = page.evaluate("() => [...document.querySelectorAll('[data-cr-bp-lock]')].map(e => e.dataset.crBpLock)")
    assert 'ciuser' not in locks and 'sshkeys' not in locks and 'searchdomain' not in locks and 'ciupgrade' not in locks
    assert {'cores', 'memory', 'nics', 'ip_mode', 'ha'} <= set(locks)


# --- what a deploy changes -----------------------------------------------------------------------

def test_runtime_a_deploy_sends_what_was_changed_and_nothing_else(open_app):
    app = open_app(progress=[DONE])
    page = _page(app)
    _deploy(page, 'b1')
    # folded: nothing of it is drawn until it is opened
    assert page.locator('[data-cr-bp-ov="cores"]').count() == 0
    _fold(page, 'set')
    assert page.locator('[data-cr-bp-ov="cores"]').input_value() == '2'
    assert page.locator('[data-cr-bp-ov="memory"]').input_value() == '2'
    page.locator('[data-cr-bp-ov="memory"]').fill('4')
    page.locator('[data-cr-bp-ov-nic-vlan="0"]').fill('30')
    page.locator('[data-cr-bp-ov="tags"]').fill('web, blue')
    assert page.locator('[data-cr-bp-changed]').get_attribute('data-cr-bp-changed') == '3'
    summary = page.locator('[data-cr-bp-summary]').inner_text()
    assert '2 vCPU · 4 GB · 20 GB' in summary and 'net0 vmbr0 VLAN 30' in summary
    page.locator('[data-cr-bp-dep="password"]').fill('s3cret')
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    assert _sent(app, 'b1') == {'cluster_id': 'c1', 'node': 'pve1', 'storage': 'local-lvm', 'name': 'web-small', 'start': True,
                                'vmid': 105, 'cipassword': 's3cret', 'memory': 4096, 'tags': ['web', 'blue'],
                                'nics': [{'bridge': 'vmbr0', 'vlan': 30, 'model': 'virtio', 'firewall': True}]}
    _no_errors(app)


def test_runtime_what_the_blueprint_locks_is_shown_and_not_sent(open_app):
    app = open_app()
    page = _page(app)
    _deploy(page, 'b7')
    _fold(page, 'set')
    cores = page.locator('[data-cr-bp-ov="cores"]')
    assert cores.is_disabled() and cores.input_value() == '2'
    assert 'Locked by the blueprint' in page.locator('[data-cr-nc-field="bpov-cores"]').inner_text()
    assert page.locator('[data-cr-bp-ov-nic-bridge="0"]').is_disabled()
    assert page.locator('[data-cr-bp-ov-nic-add]').count() == 0
    # memory is the deploy's
    assert page.locator('[data-cr-bp-ov="memory"]').is_enabled()
    _fold(page, 'ha')
    ha = page.locator('[data-cr-bp-ov="ha_enabled"]')
    assert ha.is_checked() and ha.is_disabled() and page.locator('[data-cr-bp-ov="ha_max_restart"]').is_disabled()
    page.locator('[data-cr-bp-dep="password"]').fill('pw')
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b7')) in app.server.calls)
    body = _sent(app, 'b7')
    assert not {'cores', 'nics', 'ha_enabled', 'ha_max_restart', 'ha_group'} & set(body), body


def test_runtime_a_deploy_that_switches_to_a_static_address_asks_for_it(open_app):
    app = open_app(progress=[DONE])
    page = _page(app)
    _deploy(page, 'b1')
    assert page.locator('[data-cr-bp-dep="ip"]').count() == 0
    _fold(page, 'set')
    page.locator('[data-cr-bp-ov="ip_mode"]').select_option('static')
    page.locator('[data-cr-bp-dep="ip"]').fill('10.0.0.5/24')
    page.locator('[data-cr-bp-dep="gw"]').fill('10.0.0.1')
    assert 'IP: Static' in page.locator('[data-cr-bp-summary]').inner_text()
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    body = _sent(app, 'b1')
    assert body['ip_mode'] == 'static' and body['ipconfig0'] == 'ip=10.0.0.5/24,gw=10.0.0.1'


def test_runtime_ha_reads_the_groups_of_the_cluster_when_it_opens(open_app):
    app = open_app(progress=[DONE])
    page = _page(app)
    _deploy(page, 'b1')
    page.wait_for_timeout(300)
    assert _count(app, 'GET', '/api/clusters/c1/proxmox-ha/groups') == 0
    _fold(page, 'ha')
    page.locator('[data-cr-bp-ov="ha_enabled"]').check()
    assert _wait(page, lambda: page.locator('#cr-bpov-ha-groups option').count() == 2)
    assert page.evaluate("() => [...document.querySelectorAll('#cr-bpov-ha-groups option')].map(o => o.value)") == ['lab', 'prod']
    page.locator('[data-cr-bp-ov="ha_group"]').fill('prod')
    page.locator('[data-cr-bp-ov="ha_max_restart"]').fill('2')
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    body = _sent(app, 'b1')
    assert (body['ha_enabled'], body['ha_group'], body['ha_max_restart']) == (True, 'prod', 2) and 'ha_max_relocate' not in body
    assert _count(app, 'GET', '/api/clusters/c1/proxmox-ha/groups') == 1
    # HA starts the VM: the progress has an HA step and no start of its own
    _need(page, '[data-cr-bp-progress="d1"]', 'the progress view opens')
    steps = page.evaluate("() => [...document.querySelectorAll('[data-cr-bp-step]')].map(s => s.dataset.crBpStep)")
    assert 'ha' in steps and 'start' not in steps and 'access' not in steps, steps


def test_runtime_a_cluster_with_ha_rules_says_it_takes_no_group(open_app):
    app = open_app(ha=HA_RULES)
    page = _page(app)
    _deploy(page, 'b1')
    _fold(page, 'ha')
    page.locator('[data-cr-bp-ov="ha_enabled"]').check()
    hint = page.locator('[data-cr-nc-field="bpov-ha_group"] [data-cr-nc-hint]')
    assert _wait(page, lambda: 'rules' in hint.inner_text()), hint.inner_text()


ACCESS_USER = ['cluster.view', 'vm.view', 'vm.create', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'pool.assign', 'admin.users']


def test_runtime_access_reads_pools_and_accounts_when_it_opens_and_grants_no_more_than_held(open_app):
    app = open_app(admin=False, permissions=ACCESS_USER, progress=[RUNNING])
    page = _page(app)
    _deploy(page, 'b1')
    page.wait_for_timeout(300)
    assert _count(app, 'GET', '/api/clusters/c1/pools') == 0 and _count(app, 'GET', '/api/users') == 0
    _fold(page, 'access')
    pool = page.locator('[data-cr-bp-dep="pool"]')
    assert _wait(page, lambda: pool.locator('option').count() == 3)
    pool.select_option('team')
    _need(page, '[data-cr-bp-acc-user="ann"]', 'the accounts are listed')
    # a disabled account gets nothing
    assert page.locator('[data-cr-bp-acc-user="gone"]').count() == 0
    page.locator('[data-cr-bp-acc-user="ann"]').check()
    level = page.locator('[data-cr-bp-dep="level"]')
    off = page.evaluate("() => [...document.querySelectorAll('[data-cr-bp-dep=\"level\"] option')].filter(o => o.disabled).map(o => o.value)")
    # full control hands out snapshots, migrate, clone, config and backup, which this account does not hold
    assert off == ['full'], off
    assert level.input_value() == 'operate'
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    body = _sent(app, 'b1')
    assert body['pool'] == 'team' and body['access'] == {'users': ['ann'], 'permissions': OPERATE, 'inherit_role': False}
    assert _count(app, 'GET', '/api/clusters/c1/pools') == 1 and _count(app, 'GET', '/api/users') == 1
    _need(page, '[data-cr-bp-progress="d1"]', 'the progress view opens')
    steps = page.evaluate("() => [...document.querySelectorAll('[data-cr-bp-step]')].map(s => s.dataset.crBpStep)")
    assert 'access' in steps and 'start' in steps, steps


def test_runtime_without_the_permissions_there_is_no_start_no_pool_and_no_grant(open_app):
    app = open_app(admin=False, permissions=['cluster.view', 'vm.view', 'vm.create'])
    page = _page(app)
    _deploy(page, 'b1')
    start = page.locator('[data-cr-bp-dep="start"]')
    assert start.is_disabled() and not start.is_checked()
    assert 'vm.start' in page.locator('[data-cr-bp-nostart]').inner_text()
    _fold(page, 'access')
    assert 'pool.assign' in page.locator('[data-cr-bp-acc-noperm]').inner_text()
    page.wait_for_timeout(300)
    assert _count(app, 'GET', '/api/clusters/c1/pools') == 0 and _count(app, 'GET', '/api/users') == 0
    page.locator('[data-cr-bp-dep="password"]').fill('pw')
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    assert _sent(app, 'b1')['start'] is False


HA_OPEN = _bp('b8', 'ha-open', ha_enabled=True)
NO_HA = ['cluster.view', 'vm.view', 'vm.create', 'vm.start']


@pytest.mark.parametrize('bid,mark,says,not_says', [
    # the lock leaves no switching HA off: the account is told it cannot deploy this one at all
    ('b7', 'locked', 'this account cannot deploy it', 'Switch HA off'),
    ('b8', '', 'Switch HA off', 'cannot deploy'),
])
def test_runtime_without_ha_config_the_ha_fold_says_what_the_account_can_do(open_app, bid, mark, says, not_says):
    app = open_app(admin=False, permissions=NO_HA,
                   blueprints=[copy.deepcopy(WEB), copy.deepcopy(LOCKED), copy.deepcopy(HA_OPEN)])
    page = _page(app)
    _deploy(page, bid)
    _fold(page, 'ha')
    note = page.locator('[data-cr-bp-ha-noperm]')
    note.wait_for(timeout=4000)
    assert note.get_attribute('data-cr-bp-ha-noperm') == mark
    text = note.inner_text()
    assert 'ha.config' in text and says in text and not_says not in text, text
    assert page.locator('[data-cr-bp-ov="ha_enabled"]').is_disabled() is (bid == 'b7')
    _no_errors(app)


def test_runtime_a_refused_setting_opens_its_fold_and_says_why_on_top(open_app):
    app = open_app(refuse=(400, {'error': 'the blueprint locks memory: a deploy takes it as the blueprint has it', 'field': 'memory'}))
    page = _page(app)
    _deploy(page, 'b1')
    page.locator('[data-cr-bp-dep="password"]').fill('pw')
    _go(page)
    page.locator('[data-cr-upd-note="bp-deploy"]').wait_for(timeout=4000)
    assert 'locks memory' in page.locator('[data-cr-upd-note="bp-deploy"]').inner_text()
    field = page.locator('[data-cr-nc-field="bpov-memory"] [data-cr-nc-hint="error"]')
    field.wait_for(timeout=4000)
    assert 'locks memory' in field.inner_text()


# --- Modern and Cloud ----------------------------------------------------------------------------

class _MdSrv(_MdServer):
    def __init__(self, **kw):
        extra = dict(kw.pop('extra', {}) or {})
        extra.update(_reads())
        super().__init__(extra=extra, **kw)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_modern_and_cloud_keep_ha_and_locks_and_deploy_with_changes(open_app, layout):
    server = _MdSrv(bundle=BUNDLE, layout=layout, blueprints=[copy.deepcopy(WEB), copy.deepcopy(LOCKED)], progress=[DONE])
    app = open_app(layout=layout, server=server)
    page = _md_page(app)
    page.locator('[data-bp-new]').click()
    _need(page, '[data-bp-editor="new"]', 'New opens the editor')
    page.locator('[data-bp-input="name"]').fill('ha-web')
    page.locator('[data-bp-input="template_id"]').select_option('debian-13')
    page.locator('[data-bp-input="ha_enabled"]').check()
    page.locator('[data-bp-input="ha_max_relocate"]').fill('2')
    page.locator('[data-bp-lock="memory"]').check()
    page.locator('[data-bp-editor-save]').click()
    assert _wait(page, lambda: ('POST', '/api/blueprints') in app.server.calls)
    body = app.server.bodies['/api/blueprints'][-1]
    assert (body['ha_enabled'], body['ha_max_relocate'], body['locked']) == (True, 2, ['memory'])
    assert _wait(page, lambda: page.locator('[data-bp-editor]').count() == 0)
    # a deploy of the locked one: the cores are shown and not offered, the memory is
    page.locator('[data-bp-deploy="b7"]').click()
    _need(page, '[data-bp-deploy-form="b7"]', 'Deploy opens the dialog')
    page.locator('[data-bp-dep="storage"] option[value="local-lvm"]').wait_for(state='attached', timeout=4000)
    _fold(page, 'set', 'data-bp-more')
    assert page.locator('[data-bp-ov="cores"]').is_disabled()
    page.locator('[data-bp-ov="memory"]').fill('8')
    assert _count(app, 'GET', '/api/users') == 0
    _fold(page, 'access', 'data-bp-more')
    _need(page, '[data-bp-acc-user="ann"]', 'the accounts are listed once Access opens')
    page.locator('[data-bp-acc-user="ann"]').check()
    page.locator('[data-bp-dep="level"]').select_option('view')
    page.locator('[data-bp-dep="password"]').fill('pw')
    page.locator('[data-bp-deploy-go]').click()
    assert _wait(page, lambda: ('POST', DEP.format('b7')) in app.server.calls)
    body = _sent(app, 'b7')
    assert body['memory'] == 8192 and 'cores' not in body
    assert body['access'] == {'users': ['ann'], 'permissions': ['vm.view', 'vm.console'], 'inherit_role': False}
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_modern_and_cloud_tell_an_account_without_ha_config_a_locked_ha_blueprint_is_not_theirs(open_app, layout):
    server = _MdSrv(bundle=BUNDLE, layout=layout, blueprints=[copy.deepcopy(WEB), copy.deepcopy(LOCKED)],
                    admin=False, permissions=NO_HA)
    app = open_app(layout=layout, server=server)
    page = _md_page(app)
    page.locator('[data-bp-deploy="b7"]').click()
    _need(page, '[data-bp-deploy-form="b7"]', 'Deploy opens the dialog')
    _fold(page, 'ha', 'data-bp-more')
    note = page.locator('[data-bp-ha-noperm]')
    note.wait_for(timeout=4000)
    assert note.get_attribute('data-bp-ha-noperm') == 'locked'
    text = note.inner_text()
    assert 'ha.config' in text and 'cannot deploy' in text and 'Switch HA off' not in text, text
    _no_errors(app)


# --- a custom image, edited ----------------------------------------------------------------------

class _ImgEdit(_ImgServer):
    """The library fake that takes the edit of a custom image"""

    def img_route(self, method, path, body, url):
        m = re.fullmatch(r'/api/templates/custom/([^/]+)', path)
        if m and method == 'PUT':
            img = next(i for i in self.images if i['id'] == m.group(1))
            img.update(body, tags=list(body.get('tags') or []) + ['custom'])
            return 200, {'template': img, 'url_changed': True, 'in_use': {'blueprints': 1, 'templates': 1}}
        return super().img_route(method, path, body, url)


def test_runtime_the_redesign_edits_a_custom_image_in_place(open_app):
    app = open_app(server=_ImgEdit(bundle=BUNDLE, layout='corporate-redesigned'))
    page = _img_page(app)
    edit = page.locator('[data-cr-img-edit="c0ffee12"]')
    assert edit.count() == 1 and page.locator('[data-cr-img-edit="debian-13"]').count() == 0
    edit.click()
    _need(page, '[data-cr-img-add-form="c0ffee12"]', 'Edit opens the dialog filled with the image')
    assert page.locator('[data-cr-img-a="name"]').input_value() == 'Company Ubuntu'
    assert page.locator('[data-cr-img-a="image_url"]').input_value() == 'https://mirror.example/company.qcow2'
    # the custom tag is the library's, not one to edit
    assert page.locator('[data-cr-img-a="tags"]').input_value() == 'internal'
    assert page.locator('[data-cr-img-edit-moved]').count() == 0
    page.locator('[data-cr-img-a="image_url"]').fill('https://mirror.example/company-2.qcow2')
    assert 'stay on their clusters' in page.locator('[data-cr-img-edit-moved]').inner_text()
    page.locator('[data-cr-img-a="sha256"]').fill('abc')
    page.locator('[data-cr-img-add-go]').click()
    page.wait_for_timeout(300)
    assert ('PUT', '/api/templates/custom/c0ffee12') not in app.server.calls
    assert 'SHA-256' in page.locator('[data-cr-nc-field="img-sha256"] [data-cr-nc-hint="error"]').inner_text()
    page.locator('[data-cr-img-a="sha256"]').fill('A' * 64)
    page.locator('[data-cr-img-add-go]').click()
    assert _wait(page, lambda: ('PUT', '/api/templates/custom/c0ffee12') in app.server.calls)
    body = app.server.bodies['/api/templates/custom/c0ffee12'][-1]
    assert body['image_url'] == 'https://mirror.example/company-2.qcow2' and body['sha256'] == 'A' * 64
    assert body['tags'] == ['internal'] and body['name'] == 'Company Ubuntu'
    # and the URL and checksum as the dialog read them: the server holds a stale form against them
    assert body['was'] == {'image_url': 'https://mirror.example/company.qcow2', 'sha256': ''}
    assert _wait(page, lambda: page.locator('[data-cr-img-add-form]').count() == 0)
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_modern_and_cloud_edit_a_custom_image_on_its_card(open_app, layout):
    server = _ImgEdit(bundle=BUNDLE, layout=layout)
    app = open_app(layout=layout, server=server)
    page = _md_page(app)
    edit = page.locator('[data-tpl-edit="c0ffee12"]')
    edit.wait_for(timeout=8000)
    edit.click()
    _need(page, '[data-tpl-add="c0ffee12"]', 'Edit opens the add dialog with the image')
    assert 'Edit the custom image Company Ubuntu' in page.locator('[data-tpl-add="c0ffee12"] h3').inner_text()
    page.locator('[data-tpl-sha256]').fill('b' * 64)
    page.locator('[data-tpl-add-go]').click()
    assert _wait(page, lambda: ('PUT', '/api/templates/custom/c0ffee12') in app.server.calls)
    body = app.server.bodies['/api/templates/custom/c0ffee12'][-1]
    assert body['sha256'] == 'b' * 64 and body['name'] == 'Company Ubuntu' and body['tags'] == ['internal']
    assert body['was'] == {'image_url': body['image_url'], 'sha256': ''}
    assert _wait(page, lambda: page.locator('[data-tpl-add]').count() == 0)


# --- what the review of the deploy dialogs found ----------------------------------------------------

def test_runtime_without_ha_config_ha_cannot_be_switched_on(open_app):
    app = open_app(admin=False, permissions=NO_HA)
    page = _page(app)
    _deploy(page, 'b1')
    _fold(page, 'ha')
    # the blueprint leaves HA off: switching it on would only end in the server's 403
    assert page.locator('[data-cr-bp-ov="ha_enabled"]').is_disabled()
    assert not page.locator('[data-cr-bp-ov="ha_enabled"]').is_checked()
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_modern_and_cloud_offer_no_ha_switch_without_ha_config(open_app, layout):
    server = _MdSrv(bundle=BUNDLE, layout=layout, blueprints=[copy.deepcopy(WEB), copy.deepcopy(HA_OPEN)],
                    admin=False, permissions=NO_HA)
    app = open_app(layout=layout, server=server)
    page = _md_page(app)
    for bid, off in (('b1', True), ('b8', False)):
        page.locator(f'[data-bp-deploy="{bid}"]').click()
        _need(page, f'[data-bp-deploy-form="{bid}"]', 'Deploy opens the dialog')
        _fold(page, 'ha', 'data-bp-more')
        # on where the blueprint has it on: switching it off is the way out
        assert page.locator('[data-bp-ov="ha_enabled"]').is_disabled() is off, bid
        page.locator('[data-bp-deploy-cancel]').click()
        assert _wait(page, lambda: page.locator('[data-bp-deploy-form]').count() == 0)
    _no_errors(app)


def test_runtime_an_ha_group_typed_and_left_with_ha_off_is_not_sent(open_app):
    app = open_app()
    page = _page(app)
    # the editor: HA on, a group the server would refuse, HA off again
    _new(page)
    page.locator('[data-cr-bp-input="name"]').fill('no-ha')
    page.locator('[data-cr-bp-input="template_id"]').select_option('debian-13')
    page.locator('[data-cr-bp-input="ha_enabled"]').check()
    page.locator('[data-cr-bp-input="ha_group"]').fill('prod group')
    page.locator('[data-cr-bp-input="ha_enabled"]').uncheck()
    page.locator('[data-cr-bp-editor-save]').click()
    assert _wait(page, lambda: ('POST', '/api/blueprints') in app.server.calls)
    body = app.server.bodies['/api/blueprints'][-1]
    assert (body['ha_enabled'], body['ha_group']) == (False, '')
    assert _wait(page, lambda: page.locator('[data-cr-bp-editor]').count() == 0)
    # the deploy dialog the same way
    _deploy(page, 'b1')
    _fold(page, 'ha')
    page.locator('[data-cr-bp-ov="ha_enabled"]').check()
    page.locator('[data-cr-bp-ov="ha_group"]').fill('prod group')
    page.locator('[data-cr-bp-ov="ha_enabled"]').uncheck()
    page.locator('[data-cr-bp-dep="password"]').fill('pw')
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    sent = _sent(app, 'b1')
    assert 'ha_group' not in sent and 'ha_enabled' not in sent, sent
    _no_errors(app)


def test_runtime_the_access_level_starts_at_one_the_account_may_hand_out(open_app):
    # admin.users and the view permissions, not start, stop or restart: Operate is beyond it
    app = open_app(admin=False, permissions=['cluster.view', 'vm.view', 'vm.console', 'vm.create', 'admin.users'])
    page = _page(app)
    _deploy(page, 'b1')
    _fold(page, 'access')
    _need(page, '[data-cr-bp-acc-user="ann"]', 'the accounts are listed')
    page.locator('[data-cr-bp-acc-user="ann"]').check()
    level = page.locator('[data-cr-bp-dep="level"]')
    assert level.input_value() == 'view'
    off = page.evaluate("() => [...document.querySelectorAll('[data-cr-bp-dep=\"level\"] option')].filter(o => o.disabled).map(o => o.value)")
    assert sorted(off) == ['full', 'operate'], off
    page.locator('[data-cr-bp-dep="password"]').fill('pw')
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    assert _sent(app, 'b1')['access'] == {'users': ['ann'], 'permissions': ['vm.view', 'vm.console'], 'inherit_role': False}
    _no_errors(app)


def test_runtime_the_folds_of_the_deploy_dialog_show_whether_they_are_open(open_app):
    app = open_app()
    page = _page(app)
    _deploy(page, 'b1')
    mark = """(id) => { const s = document.querySelector(`[data-cr-bp-more="${id}"] > summary`);
        const st = getComputedStyle(s, '::before'); return [st.content, st.transform]; }"""
    closed = page.evaluate(mark, 'set')
    assert closed[0] not in ('none', 'normal', ''), closed
    _fold(page, 'set')
    page.wait_for_timeout(250)
    opened = page.evaluate(mark, 'set')
    assert opened[1] != closed[1], (closed, opened)
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_modern_and_cloud_folds_show_whether_they_are_open(open_app, layout):
    server = _MdSrv(bundle=BUNDLE, layout=layout, blueprints=[copy.deepcopy(WEB)])
    app = open_app(layout=layout, server=server)
    page = _md_page(app)
    page.locator('[data-bp-deploy="b1"]').click()
    _need(page, '[data-bp-deploy-form="b1"]', 'Deploy opens the dialog')
    mark = page.locator('[data-bp-more="set"] [data-bp-more-mark] svg')
    assert mark.count() == 1 and 'rotate-90' not in (mark.get_attribute('class') or '')
    _fold(page, 'set', 'data-bp-more')
    assert _wait(page, lambda: 'rotate-90' in (mark.get_attribute('class') or ''))
    _no_errors(app)


MASKED = 'https://****@192.0.2.10/company.qcow2'


def _masked_images():
    from test_corp_redesigned_images_ui import IMAGES
    out = copy.deepcopy(IMAGES)
    out[3]['image_url'] = MASKED
    return out


def test_runtime_the_redesign_asks_for_the_whole_url_when_a_hidden_login_would_stay(open_app):
    app = open_app(server=_ImgEdit(bundle=BUNDLE, layout='corporate-redesigned', images=_masked_images()))
    page = _img_page(app)
    page.locator('[data-cr-img-edit="c0ffee12"]').click()
    _need(page, '[data-cr-img-add-form="c0ffee12"]', 'Edit opens the dialog filled with the image')
    url = page.locator('[data-cr-img-a="image_url"]')
    assert url.input_value() == MASKED
    url.fill(MASKED.replace('company.qcow2', 'company-2.qcow2'))
    page.locator('[data-cr-img-add-go]').click()
    page.wait_for_timeout(300)
    assert ('PUT', '/api/templates/custom/c0ffee12') not in app.server.calls
    assert '****' in page.locator('[data-cr-nc-field="img-image_url"] [data-cr-nc-hint="error"]').inner_text()
    # the URL as it was keeps the stored login: that save goes through
    url.fill(MASKED)
    page.locator('[data-cr-img-a="name"]').fill('Company Ubuntu LTS')
    page.locator('[data-cr-img-add-go]').click()
    assert _wait(page, lambda: ('PUT', '/api/templates/custom/c0ffee12') in app.server.calls)
    sent = app.server.bodies['/api/templates/custom/c0ffee12'][-1]
    assert sent['image_url'] == MASKED and sent['was']['image_url'] == MASKED
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_modern_and_cloud_ask_for_the_whole_url_when_a_hidden_login_would_stay(open_app, layout):
    app = open_app(layout=layout, server=_ImgEdit(bundle=BUNDLE, layout=layout, images=_masked_images()))
    page = _md_page(app)
    edit = page.locator('[data-tpl-edit="c0ffee12"]')
    edit.wait_for(timeout=8000)
    edit.click()
    _need(page, '[data-tpl-add="c0ffee12"]', 'Edit opens the add dialog with the image')
    url = page.locator('[data-tpl-add="c0ffee12"] input[type="url"]')
    assert url.input_value() == MASKED
    url.fill(MASKED.replace('company.qcow2', 'company-2.qcow2'))
    page.locator('[data-tpl-add-go]').click()
    page.wait_for_timeout(300)
    assert ('PUT', '/api/templates/custom/c0ffee12') not in app.server.calls
    assert _wait(page, lambda: page.get_by_text('The login of this URL is hidden as ****').count() > 0)
    assert page.locator('[data-tpl-add="c0ffee12"]').count() == 1
    _no_errors(app)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_the_image_dialog_of_modern_and_cloud_is_a_dialog(open_app, layout):
    app = open_app(layout=layout, server=_ImgEdit(bundle=BUNDLE, layout=layout))
    page = _md_page(app)
    edit = page.locator('[data-tpl-edit="c0ffee12"]')
    edit.wait_for(timeout=8000)
    edit.focus()
    edit.click()
    _need(page, '[data-tpl-add="c0ffee12"]', 'Edit opens the add dialog with the image')
    dialog = page.locator('[data-tpl-add="c0ffee12"]')
    assert dialog.get_attribute('role') == 'dialog' and dialog.get_attribute('aria-modal') == 'true'
    title = page.evaluate("() => document.getElementById(document.querySelector('[data-tpl-add]').getAttribute('aria-labelledby')).innerText")
    assert 'Company Ubuntu' in title
    # the checksum field has its label
    assert page.evaluate("() => document.querySelector('[data-tpl-sha256]').labels.length") == 1
    page.locator('[data-tpl-sha256]').click()
    page.keyboard.press('Escape')
    assert _wait(page, lambda: page.locator('[data-tpl-add]').count() == 0)
    # and the focus is back on the button that opened it
    assert _wait(page, lambda: page.evaluate("() => document.activeElement && document.activeElement.dataset.tplEdit") == 'c0ffee12')
    assert ('PUT', '/api/templates/custom/c0ffee12') not in app.server.calls
    _no_errors(app)


def test_runtime_the_progress_lists_the_steps_the_deploy_takes(open_app):
    # LW Dec 2026 - a VM that stays stopped has no start step, and a pool without accounts is the
    # access step from the start, as the job puts the VM into it there (#1220)
    app = open_app(progress=[RUNNING])
    page = _page(app)
    _deploy(page, 'b1')
    start = page.locator('[data-cr-bp-dep="start"]')
    if start.is_checked():
        start.uncheck()
    _fold(page, 'access')
    pool = page.locator('[data-cr-bp-dep="pool"]')
    assert _wait(page, lambda: pool.locator('option').count() == 3)
    pool.select_option('team')
    page.locator('[data-cr-bp-dep="password"]').fill('pw')
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    body = _sent(app, 'b1')
    assert body['start'] is False and body['pool'] == 'team' and 'access' not in body, body
    _need(page, '[data-cr-bp-progress="d1"]', 'the progress view opens')
    steps = page.evaluate("() => [...document.querySelectorAll('[data-cr-bp-step]')].map(s => s.dataset.crBpStep)")
    assert 'start' not in steps and 'access' in steps, steps
    _no_errors(app)


MANY = [{'username': f'u{i:02d}', 'display_name': f'u{i:02d}', 'enabled': True} for i in range(52)]


def _pick_many(page, attr):
    for i in range(50):
        page.locator(f'[{attr}="u{i:02d}"]').check()


def test_runtime_a_deploy_hands_the_vm_to_no_more_accounts_than_the_server_takes(open_app):
    app = open_app(progress=[RUNNING])
    app.server.extra[('GET', '/api/users')] = (200, MANY)
    page = _page(app)
    _deploy(page, 'b1')
    _fold(page, 'access')
    _need(page, '[data-cr-bp-acc-user="u51"]', 'the accounts are listed')
    _pick_many(page, 'data-cr-bp-acc-user')
    # 50 picked: the server would refuse the 51st, so it cannot be ticked
    assert page.locator('[data-cr-bp-acc-user="u50"]').is_disabled() and page.locator('[data-cr-bp-acc-user="u51"]').is_disabled()
    assert not page.locator('[data-cr-bp-acc-user="u00"]').is_disabled()
    assert '50' in page.locator('[data-cr-bp-acc-max]').inner_text()
    page.locator('[data-cr-bp-acc-user="u00"]').uncheck()
    assert page.locator('[data-cr-bp-acc-max]').count() == 0 and not page.locator('[data-cr-bp-acc-user="u50"]').is_disabled()
    page.locator('[data-cr-bp-acc-user="u50"]').check()
    page.locator('[data-cr-bp-dep="password"]').fill('pw')
    _go(page)
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    users = _sent(app, 'b1')['access']['users']
    assert len(users) == 50 and 'u00' not in users and 'u50' in users
    _no_errors(app)


def test_runtime_modern_picks_no_more_accounts_than_the_server_takes(open_app):
    server = _MdSrv(bundle=BUNDLE, layout='modern', blueprints=[copy.deepcopy(WEB)])
    server.extra[('GET', '/api/users')] = (200, MANY)
    app = open_app(layout='modern', server=server)
    page = _md_page(app)
    page.locator('[data-bp-deploy="b1"]').click()
    _need(page, '[data-bp-deploy-form="b1"]', 'Deploy opens the dialog')
    _fold(page, 'access', 'data-bp-more')
    _need(page, '[data-bp-acc-user="u51"]', 'the accounts are listed')
    _pick_many(page, 'data-bp-acc-user')
    assert page.locator('[data-bp-acc-user="u51"]').is_disabled() and not page.locator('[data-bp-acc-user="u00"]').is_disabled()
    assert '50' in page.locator('[data-bp-acc-max]').inner_text()
    _no_errors(app)
