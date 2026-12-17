"""Create new VM of Corporate Redesigned starts from a blueprint picked right there (#1220).

"From a blueprint" in General led to the Blueprints page, and the VM was made in another dialog. Now it
opens a list of the blueprints the account sees (read when it opens), and the one picked fills the wizard:
the steps of a blueprint deploy onto this cluster (where to, hardware, network, Cloud-Init, HA and
access, confirm) with the node, VM ID and name the wizard had, what the blueprint locks shown and not
offered, a step that does not pass kept open, and a refusal of the server back at the step of its field.
Deploy sends what was changed to the blueprint deploy route and shows its progress. "Empty VM instead"
goes back to the wizard as it was.

Runtime tests drive the built bundle in headless Chromium against the wizard fake of
tests/_cr_create_rig.py with the blueprint routes of tests/test_corp_redesigned_blueprints_ui.py.
LW Dec 2026
"""
import copy
import json
import re
from urllib.parse import urlsplit

import pytest

from _create_wizard_rig import NODE
from _cr_create_rig import DIALOG, WIZ, CrApp, CrWizardServer, browser, field, open_cr  # noqa: F401
from test_corp_redesigned_blueprints_ui import (DONE, GONE, NET, PVE_TEMPLATES, RUNNING, VNETS, WEB, _BpServer, _bp,
                                                _need, _wait)
from test_ha_ui import CLUSTER
from _create_wizard_rig import VM

LOCKED = _bp('b7', 'locked-web', locked=['cores', 'ha'], ha_enabled=True, ha_max_restart=3, description='Front end, HA')
DEP = '/api/blueprints/{}/deploy'


class _WizBp(CrWizardServer):
    """The wizard fake with the blueprint routes and the reads a blueprint deploy makes on pve1"""

    bp_route = _BpServer.bp_route

    def __init__(self, blueprints=None, refuse=None, progress=None, **kw):
        super().__init__(**kw)
        self.bps = copy.deepcopy([WEB, LOCKED, GONE] if blueprints is None else blueprints)
        self.progress = list(progress or [])
        self.prog_reads = []
        self.deploy_status = 202
        self.refuse = refuse
        self.warnings = None
        self.pve_templates = copy.deepcopy(PVE_TEMPLATES)
        self.recent = []
        self.extra.update({
            ('GET', f'{NODE}/network'): (200, NET),
            ('GET', '/api/clusters/c1/datacenter/sdn/vnets'): (200, VNETS),
            ('GET', '/api/clusters/c1/users'): (200, []),
            ('GET', '/api/users'): (200, [{'username': 'ann', 'display_name': 'Ann', 'enabled': True}]),
            ('GET', '/api/clusters/c1/proxmox-ha/groups'): (200, [{'group': 'prod'}]),
        })

    def handle(self, route):
        req = route.request
        path = urlsplit(req.url).path
        if path.startswith('/api/blueprints') or re.fullmatch(r'/api/clusters/c1/blueprints/[^/]+/template', path):
            self.calls.append((req.method, path))
            self.urls.append(req.url)
            body = json.loads(req.post_data) if req.post_data else {}
            if req.method != 'GET':
                self.bodies.setdefault(path, []).append(body)
            out = self.bp_route(req.method, path, body, req.url)
            if out is not None:
                return route.fulfill(status=out[0], body=json.dumps(out[1]), headers={'Content-Type': 'application/json'})
        return super().handle(route)


@pytest.fixture
def wiz(browser):  # noqa: F811
    apps = []

    def _open(**kw):
        kw.setdefault('role', 'standalone')
        server = _WizBp(layout='corporate-redesigned', clusters=[CLUSTER], metrics={}, resources=[VM], **kw)
        app = CrApp(browser, server)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _pick(app, bid='b1'):
    page = open_cr(app)
    field(page, 'name').fill('front-01')
    page.locator(f'{DIALOG} [data-cr-cw-blueprints]').click()
    _need(page, f'[data-cr-cw-bp-pick="{bid}"]', 'the picker lists the blueprints')
    page.locator(f'[data-cr-cw-bp-pick="{bid}"]').click()
    _need(page, f'{DIALOG} [data-cr-cw-bp="{bid}"]', 'the wizard takes the steps of the blueprint')
    page.locator(f'{DIALOG} [data-cr-bp-dep="storage"] option[value="local-lvm"]').wait_for(state='attached', timeout=8000)
    return page


def _step(page):
    return page.locator(f'{DIALOG} [data-cr-cw-step]').get_attribute('data-cr-cw-step')


def _next(page):
    page.locator(f'{DIALOG} [data-cr-cw-next]').click()
    page.wait_for_timeout(150)


def _to(page, sid):
    for _ in range(6):
        if _step(page) == sid:
            return
        _next(page)
    assert _step(page) == sid


def test_runtime_the_picker_reads_the_blueprints_when_it_opens(wiz):
    app = wiz()
    page = open_cr(app)
    page.wait_for_timeout(300)
    assert app.server.calls.count(('GET', '/api/blueprints')) == 0
    page.locator(f'{DIALOG} [data-cr-cw-blueprints]').click()
    _need(page, '[data-cr-cw-bp-pick="b1"]', 'the picker lists the blueprints')
    assert app.server.calls.count(('GET', '/api/blueprints')) == 1
    rows = page.evaluate("() => [...document.querySelectorAll('[data-cr-cw-bp-pick]')].map(b => [b.dataset.crCwBpPick, b.disabled])")
    # by name, and one whose image left the library cannot be picked
    assert rows == [['b7', False], ['b4', True], ['b1', False]], rows
    assert '2 vCPU · 2 GB · 20 GB' in page.locator('[data-cr-cw-bp-pick="b1"]').inner_text()
    # closed and opened again: no second read
    page.locator(f'{DIALOG} [data-cr-cw-blueprints]').click()
    page.locator(f'{DIALOG} [data-cr-cw-blueprints]').click()
    page.wait_for_timeout(200)
    assert app.server.calls.count(('GET', '/api/blueprints')) == 1


def test_runtime_a_picked_blueprint_fills_the_steps_and_deploys_what_was_changed(wiz):
    app = wiz(progress=[RUNNING, DONE])
    page = _pick(app)
    labels = page.evaluate("() => [...document.querySelectorAll('[data-cr-upd-dialog=\"create-qemu\"] [data-cr-step]')].map(s => s.textContent.trim())")
    assert [re.sub(r'^\d+\s*', '', x) for x in labels] == ['General', 'Hardware', 'Network', 'Cloud-Init', 'HA and access', 'Confirm'], labels
    # what the wizard had: its node, its VM ID, the name typed before the pick
    assert page.locator(f'{DIALOG} [data-cr-bp-dep="node"]').input_value() == 'pve1'
    assert page.locator(f'{DIALOG} [data-cr-bp-dep="vmid"]').input_value() == '105'
    assert page.locator(f'{DIALOG} [data-cr-bp-dep="name"]').input_value() == 'front-01'
    assert page.locator(f'{DIALOG} [data-cr-cw-bp-picked="b1"]').count() == 1
    _next(page)
    assert _step(page) == 'hardware'
    assert page.locator(f'{DIALOG} [data-cr-bp-ov="cores"]').input_value() == '2'
    page.locator(f'{DIALOG} [data-cr-bp-ov="cores"]').fill('4')
    _next(page)
    assert _step(page) == 'network' and page.locator(f'{DIALOG} [data-cr-bp-ov-nic-bridge="0"]').input_value() == 'vmbr0'
    _next(page)
    assert _step(page) == 'cloudinit' and page.locator(f'{DIALOG} [data-cr-bp-ov="ciuser"]').input_value() == 'debian'
    page.locator(f'{DIALOG} [data-cr-bp-dep="password"]').fill('s3cret')
    _next(page)
    assert _step(page) == 'access'
    _next(page)
    assert _step(page) == 'confirm'
    tiles = page.evaluate("() => Object.fromEntries([...document.querySelectorAll('[data-cr-cw-bp-summary] [data-cr-cw-tile]')].map(t => [t.dataset.crCwTile, t.querySelector('strong').textContent]))")
    assert tiles['hw'] == '4 vCPU · 2 GB · 20 GB' and tiles['vmid'] == '105' and tiles['node'] == 'pve1', tiles
    assert page.locator('[data-cr-cw-bp-changed]').get_attribute('data-cr-cw-bp-changed') == 'cores'
    page.locator(f'{DIALOG} [data-cr-cw-bp-deploy]').click()
    assert _wait(page, lambda: ('POST', DEP.format('b1')) in app.server.calls)
    assert app.server.bodies[DEP.format('b1')][-1] == {'cluster_id': 'c1', 'node': 'pve1', 'storage': 'local-lvm', 'name': 'front-01',
                                                       'start': True, 'vmid': 105, 'cipassword': 's3cret', 'cores': 4}
    _need(page, f'{DIALOG} [data-cr-bp-progress="d1"]', 'the wizard shows the progress of the deploy')
    # nothing went to the create route
    assert not app.server.bodies.get(f'{NODE}/qemu')


def test_runtime_a_step_that_does_not_pass_stays_open(wiz):
    app = wiz()
    page = _pick(app)
    _next(page)
    page.locator(f'{DIALOG} [data-cr-bp-ov="cores"]').fill('0')
    _next(page)
    assert _step(page) == 'hardware'
    assert page.locator(f'{DIALOG} [data-cr-nc-field="bpov-cores"] [data-cr-nc-hint="error"]').count() == 1
    assert 'Fix the 1 marked' in page.locator(f'{DIALOG} [data-cr-cw-why]').inner_text()
    # fixed, it passes
    page.locator(f'{DIALOG} [data-cr-bp-ov="cores"]').fill('3')
    _next(page)
    assert _step(page) == 'network'


def test_runtime_what_the_blueprint_locks_is_shown_and_not_offered(wiz):
    app = wiz()
    page = _pick(app, 'b7')
    assert 'CPU' in page.locator('[data-cr-cw-bp-locks]').inner_text() or 'Cores' in page.locator('[data-cr-cw-bp-locks]').inner_text()
    _to(page, 'hardware')
    assert page.locator(f'{DIALOG} [data-cr-bp-ov="cores"]').is_disabled()
    assert page.locator(f'{DIALOG} [data-cr-bp-ov="memory"]').is_enabled()
    _to(page, 'access')
    assert page.locator(f'{DIALOG} [data-cr-bp-ov="ha_enabled"]').is_checked()
    assert page.locator(f'{DIALOG} [data-cr-bp-ov="ha_enabled"]').is_disabled()


def test_runtime_empty_vm_instead_goes_back_to_the_wizard_as_it_was(wiz):
    app = wiz()
    page = _pick(app)
    page.locator(f'{DIALOG} [data-cr-cw-bp-leave]').click()
    _need(page, f'{DIALOG} [data-cr-cw="qemu"]', 'the wizard of an empty VM is back')
    assert field(page, 'name').input_value() == 'front-01'
    assert page.locator(f'{DIALOG} [data-cr-cw-step]').get_attribute('data-cr-cw-step') == 'general'


def test_runtime_a_refusal_of_the_server_opens_the_step_of_its_field(wiz):
    app = wiz(refuse=(400, {'error': 'memory must be a whole number from 64 to 4194304', 'field': 'memory'}))
    page = _pick(app)
    _to(page, 'cloudinit')
    page.locator(f'{DIALOG} [data-cr-bp-dep="password"]').fill('pw')
    _to(page, 'confirm')
    page.locator(f'{DIALOG} [data-cr-cw-bp-deploy]').click()
    assert _wait(page, lambda: _step(page) == 'hardware')
    hint = page.locator(f'{DIALOG} [data-cr-nc-field="bpov-memory"] [data-cr-nc-hint="error"]')
    hint.wait_for(timeout=4000)
    assert 'whole number' in hint.inner_text()


def test_runtime_a_blueprint_of_the_picker_is_a_button_in_a_list(wiz):
    app = wiz()
    page = open_cr(app)
    page.locator(f'{DIALOG} [data-cr-cw-blueprints]').click()
    _need(page, '[data-cr-cw-bp-pick="b1"]', 'the picker lists the blueprints')
    got = page.evaluate("""() => { const b = document.querySelector('[data-cr-cw-bp-pick="b1"]');
        return [b.tagName, b.getAttribute('role'), b.parentElement.getAttribute('role'),
                b.parentElement.parentElement.getAttribute('role')]; }""")
    # a screen reader hears a button, inside an item of the list
    assert got == ['BUTTON', None, 'listitem', 'list'], got
    assert page.get_by_role('button', name=re.compile('web-small')).count() == 1
    # the row still fills its cell
    w = page.evaluate("""() => { const b = document.querySelector('[data-cr-cw-bp-pick="b1"]');
        return [b.getBoundingClientRect().width, b.parentElement.getBoundingClientRect().width]; }""")
    assert abs(w[0] - w[1]) < 1, w
