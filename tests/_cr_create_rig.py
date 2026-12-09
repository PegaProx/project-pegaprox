"""The create wizard of Corporate Redesigned (web/src/cr_create.js) in headless Chromium, against the
fake server of tests/_create_wizard_rig.py with the reads that wizard makes as well: the node status
rows, the hardware options, the light pool list, the cluster's tags, the check of a typed VM ID,
the images of an import storage, the container templates of a template storage and the preview of
the create.

The preview answers what the server would: the parameters come from the very functions the create
routes build them with (pegaprox.core.manager.vm_create_params, ct_create_params), a refused body is
the 400 with its field, and a container's root password comes back as the server hides it. Nothing
binds a port: every request is answered through page.route. MK Dec 2026
"""
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from _create_wizard_rig import NODE, OTHER_ISO, STORAGES, TEMPLATE, VIRTIO_ISO, WizardServer, browser  # noqa: F401
from test_ha_ui import BASE, CLUSTER

from pegaprox.core.manager import CreateRefused, ct_create_params, vm_create_params

DASHES = (chr(0x2014), chr(0x2013))
DIALOG = '[data-cr-upd-dialog="create-qemu"]'
CT_DIALOG = '[data-cr-upd-dialog="create-lxc"]'
# the one wizard that is open, of either kind
WIZ = '[data-cr-upd-dialog^="create-"]'
IMAGE = 'local:import/debian-13-generic-amd64.qcow2'
IMAGES = [
    {'volid': IMAGE, 'format': 'qcow2', 'size': 3 * 1024 ** 3, 'content': 'import'},
    {'volid': 'local:import/win-disk.vmdk', 'format': 'vmdk', 'size': 40 * 1024 ** 3, 'content': 'import'},
    # an OVA needs an extraction storage, the wizard never offers it
    {'volid': 'local:import/appliance.ova', 'format': 'ova', 'size': 5 * 1024 ** 3, 'content': 'import'},
]
# the node's storages, local with the import content as well, and a second one with templates
CR_STORAGES = [dict(s, content=s['content'] + ',import') if s['storage'] == 'local' else dict(s) for s in STORAGES] + [
    dict(STORAGES[2], storage='tpl-nfs', content='vztmpl')]
# the container templates of the template storages (PVE's names: the architecture before .tar)
ARM_TEMPLATE = 'local:vztmpl/debian-13-standard_13.1-2_arm64.tar.zst'
TEMPLATES = [
    {'volid': TEMPLATE, 'format': 'tzst', 'size': 126 * 1024 ** 2, 'content': 'vztmpl'},
    {'volid': 'local:vztmpl/alpine-3.22-default_20250617_amd64.tar.xz', 'format': 'txz', 'size': 3 * 1024 ** 2, 'content': 'vztmpl'},
    {'volid': ARM_TEMPLATE, 'format': 'tzst', 'size': 120 * 1024 ** 2, 'content': 'vztmpl'},
    # no architecture in the name: shown on every node
    {'volid': 'local:vztmpl/custom-rootfs.tar.gz', 'format': 'tgz', 'size': 2 * 1024 ** 3, 'content': 'vztmpl'},
    {'volid': 'tpl-nfs:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst', 'format': 'tzst', 'size': 140 * 1024 ** 2, 'content': 'vztmpl'},
]
NODES_STATUS = [
    {'node': 'pve1', 'status': 'online', 'cpu_percent': 3, 'mem_percent': 20, 'mem_total': 64 * 1024 ** 3, 'cpus': 16, 'arch': 'amd64'},
    {'node': 'pve2', 'status': 'offline', 'cpu_percent': 0, 'mem_percent': 0, 'mem_total': 32 * 1024 ** 3, 'cpus': 8, 'arch': 'amd64'},
]
HARDWARE = {
    'cpu_types': ['host', 'max', 'kvm64', 'qemu64', 'x86-64-v2', 'x86-64-v2-AES', 'x86-64-v3', 'x86-64-v4', 'EPYC', 'Skylake-Server'],
    'machine_types': [{'value': '', 'label': 'Default'}, {'value': 'q35', 'label': 'q35 (Latest)'},
                      {'value': 'pc-q35-10.1', 'label': 'q35 10.1'}, {'value': 'i440fx', 'label': 'i440fx (Latest)'},
                      {'value': 'pc-i440fx-10.1', 'label': 'i440fx 10.1'}],
    'scsi_controllers': [{'value': v} for v in ('virtio-scsi-pci', 'virtio-scsi-single', 'lsi', 'lsi53c810', 'megasas', 'pvscsi')],
}
POOLS = [{'poolid': 'prod', 'comment': ''}, {'poolid': 'team/web', 'comment': 'web'}]
TAGS = [{'name': 'web', 'count': 2}, {'name': 'db', 'count': 1}]


class CrWizardServer(WizardServer):
    """taken: VM IDs the ID check calls used. preview: (status, body) that replaces the answer the
    server's own parameter builder gives."""

    def __init__(self, taken=(), preview=None, nodes_status=None, images=None, templates=None, **kw):
        kw.setdefault('storages', CR_STORAGES)
        super().__init__(**kw)
        self.taken = set(taken)
        self.preview = preview
        self.images = IMAGES if images is None else images
        self.templates = TEMPLATES if templates is None else templates
        self.extra.update({
            ('GET', '/api/clusters/c1/nodes-status'): (200, NODES_STATUS if nodes_status is None else nodes_status),
            ('GET', '/api/clusters/c1/hardware-options'): (200, HARDWARE),
            ('GET', '/api/clusters/c1/pools'): (200, POOLS),
            ('GET', '/api/clusters/c1/tags'): (200, TAGS),
        })

    def _json(self, route, status, data):
        return route.fulfill(status=status, body=json.dumps(data), headers={'Content-Type': 'application/json'})

    def handle(self, route):
        req = route.request
        parts = urlsplit(req.url)
        query = parse_qs(parts.query)
        if req.method == 'GET' and parts.path == f'{NODE}/nextid' and 'vmid' in query:
            self.calls.append(('GET', parts.path))
            self.urls.append(req.url)
            vmid = int(query['vmid'][0])
            free = vmid not in self.taken
            return self._json(route, 200, {'vmid': vmid, 'free': free, 'in_range': True, 'range': None,
                                           'reason': '' if free else f'VM ID {vmid} is in use on this cluster'})
        m = re.fullmatch(rf'{NODE}/storage/([^/]+)/content', parts.path)
        if req.method == 'GET' and m:
            self.calls.append(('GET', parts.path))
            self.urls.append(req.url)
            listed = self.templates if (query.get('content') or [''])[0] == 'vztmpl' else self.images
            rows = [r for r in listed if r['volid'].startswith(f'{m.group(1)}:')]
            return self._json(route, 200, rows)
        kind = re.fullmatch(rf'{NODE}/(qemu|lxc)/preview', parts.path)
        if req.method == 'POST' and kind:
            body = json.loads(req.post_data or '{}')
            self.calls.append(('POST', parts.path))
            self.bodies.setdefault(parts.path, []).append(body)
            if self.preview:
                return self._json(route, *self.preview)
            build = vm_create_params if kind.group(1) == 'qemu' else ct_create_params
            try:
                params = dict(build(body, body.get('vmid') or 100))
            except CreateRefused as e:
                return self._json(route, 400, e.body())
            hidden = []
            if 'password' in params:
                params['password'] = '***'
                hidden.append('password')
            how = 'param' if body.get('ha_enabled') and not body.get('ha_group') else ('post' if body.get('ha_enabled') else None)
            if how == 'param':
                params['ha-managed'] = 1
            return self._json(route, 200, {'params': params, 'hidden': hidden, 'ha': {'how': how, 'group': body.get('ha_group') or ''},
                                           'root': {'needed': None, 'via': None}, 'quota': None, 'warnings': []})
        return super().handle(route)


class CrApp:
    """_App of test_ha_ui at a viewport of choice, with the redesign's light or dark theme set before
    the first paint."""

    def __init__(self, browser, server, viewport=(1600, 1000), light=False):  # noqa: F811
        self.server = server
        self.ctx = browser.new_context(viewport={'width': viewport[0], 'height': viewport[1]})
        seed = {'pegaprox-shortcuts-hint-shown': '1', 'corp-theme': 'light' if light else 'dark'}
        self.ctx.add_init_script("""(() => { try {
            for (const u of ['admin', 'viewer']) localStorage.setItem('pegaprox_sponsor_v2:' + u, String(Date.now() + 1e10));
            const seed = %s;
            for (const k of Object.keys(seed)) localStorage.setItem(k, seed[k]);
        } catch (e) {} })();""" % json.dumps(seed))
        self.page = self.ctx.new_page()
        self.errors = []
        self.page.on('pageerror', lambda e: self.errors.append(f'pageerror: {e}'))
        self.page.on('console', self._console)
        self.page.route('**/*', server.handle)
        self.page.goto(BASE + '/', wait_until='load')
        self.page.wait_for_function(
            '() => document.querySelector("header") || document.querySelector(".cloud-shell")', timeout=30000)
        self.page.wait_for_timeout(500)

    def _console(self, msg):
        if msg.type == 'error' and 'Failed to load resource' not in msg.text and 'net::ERR' not in msg.text:
            self.errors.append(f'console: {msg.text[:300]}')


@pytest.fixture
def cr_app(browser):  # noqa: F811
    apps = []

    def _open(layout='corporate-redesigned', viewport=(1600, 1000), light=False, **kw):
        kw.setdefault('role', 'standalone')
        from _create_wizard_rig import VM
        server = CrWizardServer(layout=layout, clusters=[CLUSTER], metrics={}, resources=[VM], **kw)
        app = CrApp(browser, server, viewport=viewport, light=light)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def open_cr(app, kind='VM'):
    """Create new VM (or Container) from the Resources tab of Testi, until the node's storages are in."""
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.wait_for_timeout(500)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button', has_text=f'Create new {kind}').first.click()
    page.locator(DIALOG if kind == 'VM' else CT_DIALOG).wait_for(timeout=8000)
    page.wait_for_function("""() => {
        const d = document.querySelector('[data-cr-cw]');
        const why = document.querySelector('[data-cr-cw-why]');
        return d && why && !/Reading/.test(why.textContent) && document.querySelector('[data-cr-cw-field="vmid"]').value;
    }""", timeout=8000)
    return page


def field(page, name):
    return page.locator(f'{WIZ} [data-cr-cw-field="{name}"]').first


def error_of(page, name):
    return page.locator(f'{WIZ} [data-cr-cw-error="{name}"]')


def next_step(page, times=1):
    for _ in range(times):
        page.locator(f'{WIZ} [data-cr-cw-next]').click()
        page.wait_for_timeout(200)


def step_id(page):
    return page.locator(f'{WIZ} [data-cr-cw-step]').get_attribute('data-cr-cw-step')


def to_step(page, sid):
    """Next until the step is open (each one passes with the defaults)."""
    for _ in range(9):
        if step_id(page) == sid:
            return
        next_step(page)
    assert step_id(page) == sid


def wait_preview(page, state='ok'):
    page.locator(f'{WIZ} [data-cr-cw-preview="{state}"]').wait_for(timeout=8000)


def kv(page):
    """The Confirm rows: {PVE key: value as shown}"""
    return page.locator(f'{WIZ} [data-cr-cw-kv]').evaluate_all(
        'rows => Object.fromEntries(rows.map(r => [r.dataset.crCwKv, r.querySelector("dd").textContent]))')


def previews(app, kind='qemu'):
    return app.server.bodies.get(f'{NODE}/{kind}/preview', [])


def created(app, kind='qemu'):
    return [b for b in app.server.bodies.get(f'{NODE}/{kind}', []) if b]


def no_hscroll(page):
    """[page scrollWidth, innerWidth, dialog body scrollWidth, its clientWidth]"""
    return page.evaluate("""() => {
        const b = document.querySelector('[data-cr-upd-dialog^="create-"] .cr-sb-dbody');
        return [document.scrollingElement.scrollWidth, window.innerWidth, b.scrollWidth, b.clientWidth];
    }""")
