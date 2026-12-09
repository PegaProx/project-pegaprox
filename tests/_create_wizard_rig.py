"""The Create VM / Create Container wizard in headless Chromium, against the fake server of
tests/test_ha_ui.py with the node reads the wizard makes on pve1.

The node storage list answers as the server does: the whole list without ?content=, and with
?content=images|rootdir|iso only the storages that are enabled, active and hold that content
(pegaprox.core.manager.storage_takes / storage_usable). Every row carries the formats PVE
reports for its type with format=1. MK Dec 2026
"""
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from test_ha_ui import CLUSTER, _App, _FakeServer, browser  # noqa: F401

NODE = '/api/clusters/c1/nodes/pve1'
TEMPLATE = 'local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst'
VIRTIO_ISO = 'local:iso/virtio-win-0.1.271.iso'
OTHER_ISO = 'local:iso/debian-13.2.0-amd64-netinst.iso'
VM = {'vmid': 100, 'name': 'web01', 'type': 'qemu', 'status': 'stopped', 'node': 'pve1',
      'cpu': 0, 'cpu_percent': 0, 'maxcpu': 2, 'mem': 0, 'maxmem': 4294967296,
      'mem_percent': 0, 'disk': 0, 'maxdisk': 34359738368, 'uptime': 0}

_DIR = {'supported': ['qcow2', 'raw', 'subvol', 'vmdk'], 'default': 'raw'}
_NET = {'supported': ['qcow2', 'raw', 'vmdk'], 'default': 'raw'}
_RAW = {'supported': ['raw'], 'default': 'raw'}
_ZFS = {'supported': ['raw', 'subvol'], 'default': 'raw'}
_SIZE = {'avail': 10 ** 11, 'total': 2 * 10 ** 11, 'used': 10 ** 11}
# what PVE lists on a node, with format=1
STORAGES = [
    dict(_SIZE, storage='local', type='dir', content='iso,vztmpl,backup', active=1, enabled=1, formats=_DIR),
    dict(_SIZE, storage='local-lvm', type='lvmthin', content='rootdir,images', active=1, enabled=1, formats=_RAW),
    dict(_SIZE, storage='nfs-vm', type='nfs', content='images', active=1, enabled=1, formats=_NET),
    dict(_SIZE, storage='ct-dir', type='dir', content='rootdir', active=1, enabled=1, formats=_DIR),
    dict(_SIZE, storage='tank', type='zfspool', content='images,rootdir', active=1, enabled=1, formats=_ZFS),
    dict(_SIZE, storage='pbs-wui', type='pbs', content='backup', active=1, enabled=1, formats=_RAW),
    dict(_SIZE, storage='proxmox', type='iscsi', content='images', active=1, enabled=1, formats=_RAW,
         select_existing=1),
    dict(_SIZE, storage='old-nfs', type='nfs', content='images,rootdir', active=0, enabled=1, formats=_NET),
]
_CONTENT_OF = {'images': ('images', 'vm-vol'), 'rootdir': ('rootdir', 'ct-vol')}


def storages_for(content, rows=None):
    rows = STORAGES if rows is None else rows
    if not content:
        return [dict(r) for r in rows]
    want = set(_CONTENT_OF.get(content, (content,)))
    return [dict(r) for r in rows
            if r.get('enabled') not in (0, '0') and r.get('active') not in (0, '0')
            and want & {c.strip() for c in r['content'].split(',')}]


class WizardServer(_FakeServer):
    """The fake server with the reads of the create wizard on node pve1. created: the answer of
    the create POST, (status, body), for both kinds."""

    def __init__(self, storages=None, isos=None, created=None, ha_groups=None, **kw):
        super().__init__(**kw)
        self.storages = STORAGES if storages is None else storages
        isos = [VIRTIO_ISO, OTHER_ISO] if isos is None else isos
        created = created or (200, {'success': True, 'vmid': 105})
        self.extra.update({
            ('GET', '/api/clusters/c1/nodes'): (200, [{'node': 'pve1', 'status': 'online'}]),
            ('GET', f'{NODE}/networks'): (200, [{'iface': 'vmbr0', 'type': 'bridge', 'source': 'local'}]),
            ('GET', f'{NODE}/templates'): (200, [{'volid': TEMPLATE, 'name': 'debian-12-standard', 'type': 'lxc'}]),
            ('GET', f'{NODE}/isos'): (200, [{'volid': v} for v in isos]),
            ('GET', f'{NODE}/nextid'): (200, {'vmid': 105}),
            ('POST', f'{NODE}/qemu'): created,
            ('POST', f'{NODE}/lxc'): created,
        })
        if ha_groups is not None:
            self.extra[('GET', '/api/clusters/c1/proxmox-ha/groups')] = ha_groups

    def handle(self, route):
        req = route.request
        parts = urlsplit(req.url)
        if req.method == 'GET' and parts.path == f'{NODE}/storage':
            self.calls.append(('GET', parts.path))
            self.urls.append(req.url)
            content = (parse_qs(parts.query).get('content') or [''])[0]
            return route.fulfill(status=200, body=json.dumps(storages_for(content, self.storages)),
                                 headers={'Content-Type': 'application/json'})
        return super().handle(route)


@pytest.fixture
def open_app(browser):  # noqa: F811
    apps = []

    def _open(layout='modern', **kw):
        kw.setdefault('role', 'standalone')
        app = _App(browser, WizardServer(layout=layout, clusters=[CLUSTER], metrics={}, resources=[VM], **kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def open_wizard(app, layout, kind='VM'):
    """Opens Create new VM or Create new Container on Testi from the Resources tab."""
    page = app.page
    if layout == 'modern':
        page.get_by_text('Testi').first.click()
    else:
        page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.wait_for_timeout(500)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button', has_text=f'Create new {kind}').first.click()
    page.locator(f'input[placeholder="{"my-virtual-machine" if kind == "VM" else "my-container"}"]').wait_for(timeout=8000)
    # the node's storage list is in
    page.wait_for_function('() => !document.body.innerText.includes("Loading storage list")', timeout=8000)
    return page


def step(page, label='Next', times=1):
    for _ in range(times):
        page.locator('button', has_text=re.compile(rf'^\s*{label}\s*$')).last.click()
        page.wait_for_timeout(150)


def create_button(page):
    """The wizard's own Create, right after its Back (the dashboard has buttons of that name too)."""
    return page.locator('button', has_text=re.compile(r'^\s*Back\s*$')).last.locator(
        'xpath=following-sibling::button[1]')


def select_of(scope, value):
    """The first select in scope that has an option of this value."""
    page = getattr(scope, 'page', scope)
    return scope.locator('select').filter(has=page.locator(f'option[value="{value}"]')).first


def options(select):
    return select.locator('option').evaluate_all('os => os.map(o => o.value)')


def card(page, title_re):
    """A disk or mount point card by its heading."""
    return page.locator('div.p-4', has=page.locator('h4', has_text=re.compile(title_re))).last


def sent(app, kind='qemu'):
    return [b for b in app.server.bodies.get(f'{NODE}/{kind}', []) if b]
