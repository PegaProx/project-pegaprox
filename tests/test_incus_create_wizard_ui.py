"""The create wizard of an Incus cluster (#542, phase 2): create_modals.js useIncusCreate and
IncusCreateModal (Modern and Cloud), cr_create.js CrIncusCreateGuest (Corporate Redesigned).

A guest comes from a local image of the cluster, from the catalogue of an image remote (the Incus
server pulls it first, as a task of its own, and the guest is made from the local image the pull
left, by its fingerprint), or, a VM, empty with an ISO volume to boot. Incus places it unless a member
is picked. The run follows each task and shows the progress its log names. A list that was not read
shows '-' and why, never "none"; a catalogue kept from before says how old it is. A refusal of the
create leads back to the field it is about. The Proxmox VE cluster of the same page keeps its own
wizard (the counterproof that the selectors see what they should).

The fake answers the Incus cluster only on the routes the gate serves for it: those of phase 1
(INCUS_ENDPOINTS) and of the features of the UI (constants.js INCUS_FEATURES), each request matched
to its endpoint through the url_map of the real app. A view that asks another route is caught.
The pure helpers run in node. LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess
import time

import pytest

from _incus_ui2 import say
from pegaprox.core import incus_routes
from test_ha_ui import BASE, CLUSTER, VM, _App, _classes, browser  # noqa: F401
from test_incus_cluster_views_ui import DASHBOARD_READS, GIB, INCUS, NOW, STATUS_MAP, _IncusServer, _member

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# no em or en dash, and the vendor names that no label carries (say ESXi), spelled out of their code points
DASHES = (chr(0x2014), chr(0x2013))
VENDORS = (''.join(map(chr, (118, 109, 119, 97, 114, 101))), ''.join(map(chr, (118, 99, 101, 110, 116, 101, 114))))
FP_CT = 'a1' * 32
FP_VM = 'b2' * 32
FP_PULLED = 'c3' * 32
PULL_UPID = '11111111-2222-4333-8444-555555555555'
CREATE_UPID = '66666666-7777-4888-9999-aaaaaaaaaaaa'
OTHER_PULL = '99999999-8888-4777-8666-555555555555'


def _img(fp, alias, kind, **kw):
    """A row of GET .../nodes/<n>/templates (core/incus_images.py get_templates)."""
    itype = 'virtual-machine' if kind == 'qemu' else 'container'
    row = {'type': kind, 'image_type': itype, 'image': alias, 'template': alias, 'name': alias, 'fingerprint': fp,
           'aliases': [alias], 'description': f'{alias} amd64', 'os': alias.split('/')[0].title(), 'release': alias.split('/')[-1],
           'variant': 'default', 'architecture': 'x86_64', 'size': 98765432, 'project': 'default', 'cached': False,
           'cloud': False, 'held_by': ['incus-1'], 'offline': [], 'usable': True, 'why': None}
    row.update(kw)
    return row


IMAGES = [_img(FP_CT, 'debian/13', 'lxc'), _img(FP_VM, 'alpine/3.22', 'qemu'),
          _img('d4' * 32, 'old/1', 'lxc', usable=False, why='held only by incus-3, which is offline')]
STORAGE = [{'storage': 'local', 'type': 'dir', 'content': 'images,rootdir,iso', 'total': 24 * GIB, 'used': 6 * GIB,
            'avail': 18 * GIB, 'active': 1, 'enabled': 1, 'shared': False, 'formats': {'supported': ['raw'], 'default': 'raw'}}]
NETWORKS = [{'iface': 'incusbr0', 'name': 'incusbr0', 'type': 'bridge', 'managed': True, 'active': True, 'status': 'Created',
             'cidr': '10.61.0.1/24', 'cidr6': '', 'nat': True, 'user_may_join': True, 'confined_may_join': True},
            {'iface': 'incusbr1', 'name': 'incusbr1', 'type': 'bridge', 'managed': True, 'active': True, 'status': 'Created',
             'cidr': '10.62.0.1/24', 'cidr6': '', 'nat': False, 'user_may_join': True, 'confined_may_join': True}]
ISOS = [{'volid': 'local/alpine-virt.iso', 'iso': 'local/alpine-virt.iso', 'name': 'alpine-virt.iso', 'storage': 'local',
         'size': 60 * 1024 * 1024, 'project': 'default', 'node': 'incus-1', 'content': 'iso', 'format': 'iso'}]
REMOTES = {'remotes': [{'name': 'images', 'url': 'https://images.linuxcontainers.org', 'allow_private': False,
                        'fetched_at': NOW - 120, 'age': 120, 'stale': False, 'error': None}]}


def _cat(alias, itype, os_, release):
    return {'alias': alias, 'aliases': [alias], 'os': os_, 'release': release, 'variant': 'cloud', 'arch': 'amd64',
            'architecture': 'x86_64', 'type': itype, 'size': 123456789, 'version': '20261220_05:24'}


CATALOG = [_cat('debian/13/cloud', 'container', 'Debian', 'trixie'), _cat('debian/13/cloud', 'virtual-machine', 'Debian', 'trixie'),
           _cat('ubuntu/noble', 'container', 'Ubuntu', 'noble'), _cat('alpine/3.22', 'virtual-machine', 'Alpine', '3.22')]


def _constants_features():
    src = open(os.path.join(ROOT, 'web', 'src', 'constants.js'), encoding='utf-8').read()
    block = src[src.index('const INCUS_FEATURES = {'):src.index('const incusCan')]
    return set(re.findall(r"'([a-z_]+\.[A-Za-z_]+)'", block))


# what the gate lets through for an Incus cluster: phase 1, and what the features of the UI need
GATE = set(incus_routes.INCUS_ENDPOINTS) | _constants_features()


@pytest.fixture(scope='module')
def url_adapter(_integration_app):
    return _integration_app.url_map.bind('pegaprox.test')


class _S7Server(_IncusServer):
    """The fake of the Incus views with the routes of the create wizard and of the pools and networks.
    Every request to the Incus cluster is matched to its endpoint: one the gate does not serve is
    kept in ungated, whatever the fake answers."""

    def __init__(self, adapter=None, images=None, templates=None, catalog=None, remotes=None, pull=None, create=None,
                 task_end=None, polls=2, storage=None, networks=None, isos=None, pulls_lag=0, task_refused=False, **kw):
        super().__init__(**kw)
        self.adapter = adapter
        self.images = IMAGES if images is None else images
        self.templates = templates          # (status, body) instead of the image list
        self.catalog = catalog              # (status, body) or a dict merged into the answer
        self.remotes = REMOTES if remotes is None else remotes
        self.pull = pull                    # (status, body) of POST .../catalog/pull
        self.create = create                # (status, body) of the create POST
        self.task_end = task_end or {}      # upid -> exitstatus once it stopped
        self.polls = polls                  # status reads before a task stops
        self.storage = STORAGE if storage is None else storage
        self.net_rows = NETWORKS if networks is None else networks
        self.isos = ISOS if isos is None else isos
        self.status_reads = {}
        # reads of the pull list after the end of a pull that still show it running, without a fingerprint
        self.pulls_lag = pulls_lag
        # the task reads refused as node.view refuses them to an account without it
        self.task_refused = task_refused
        self.pull_list_reads = 0
        self.ungated = []
        self.pulled = []
        self.created = []

    def _endpoint(self, method, path):
        try:
            return self.adapter.match(path, method=method)[0]
        except Exception as e:
            return f'no route: {type(e).__name__}'

    def _status(self, upid):
        n = self.status_reads[upid] = self.status_reads.get(upid, 0) + 1
        if n < self.polls:
            return {'status': 'running', 'type': 'download' if upid in (PULL_UPID, OTHER_PULL) else 'create', 'upid': upid}
        return {'status': 'stopped', 'exitstatus': self.task_end.get(upid, 'OK'), 'upid': upid}

    def _incus(self, method, sub, body):
        if method == 'GET':
            if sub == '/nodes-status':
                return 200, [{'node': n, 'status': m['status'], 'cpu_percent': m['cpu_percent'], 'mem_percent': m['mem_percent'],
                              'mem_total': m['mem_total'], 'cpus': 4, 'arch': 'amd64'} for n, m in self.status_map.items()]
            m = re.fullmatch(r'/nodes/([^/]+)/(templates|storage|networks|isos)', sub)
            if m and m.group(1) in self.status_map:
                what = m.group(2)
                if what == 'templates':
                    return self.templates or (200, self.images)
                return 200, {'storage': self.storage, 'networks': self.net_rows, 'isos': self.isos}[what]
            m = re.fullmatch(r'/nodes/([^/]+)/tasks/([0-9a-f-]+)/(status|log)', sub)
            if m:
                upid = m.group(2)
                if self.task_refused:
                    return 403, {'error': 'Permission denied: node.view'}
                if m.group(3) == 'status':
                    return 200, self._status(upid)
                what = 'Downloading image' if upid in (PULL_UPID, OTHER_PULL) else 'Creating instance'
                prog = 'rootfs: 45% (12.30MB/s)' if upid in (PULL_UPID, OTHER_PULL) else 'create_instance_from_image_unpack: 80%'
                lines = [what, f'Incus operation {upid} on incus-1', f'Progress: {prog}']
                return 200, {'log': '\n'.join(lines), 'lines': lines}
            if sub == '/incus/catalog/remotes':
                return 200, self.remotes
            if sub == '/incus/catalog':
                if isinstance(self.catalog, tuple):
                    return self.catalog
                return 200, self._catalog_answer()
            if sub == '/incus/catalog/pulls':
                self.pull_list_reads += 1
                done = (self.status_reads.get(PULL_UPID, 0) >= self.polls or self.status_reads.get(OTHER_PULL, 0) >= self.polls
                        or self.task_refused) and self.pull_list_reads > self.pulls_lag
                return 200, {'pulls': [{'upid': u, 'remote': 'images', 'alias': 'debian/13/cloud', 'type': 'virtual-machine',
                                        'state': 'OK' if done else 'running', 'fingerprint': FP_PULLED if done else None}
                                       for u in (OTHER_PULL, PULL_UPID)]}
        if method == 'POST':
            if sub == '/incus/catalog/pull':
                self.pulled.append(body)
                if self.pull:
                    return self.pull
                return 200, {'success': True, 'task': PULL_UPID, 'node': 'incus-1',
                             'data': {'upid': PULL_UPID, 'node': 'incus-1', 'remote': body.get('remote'), 'alias': body.get('alias'),
                                      'type': body.get('type'), 'project': 'default'}}
            m = re.fullmatch(r'/nodes/([^/]+)/(qemu|lxc)', sub)
            if m:
                self.created.append((m.group(1), m.group(2), body))
                if self.create:
                    return self.create
                return 200, {'success': True, 'task': CREATE_UPID, 'data': CREATE_UPID, 'vmid': None, 'name': body.get('name'),
                             'project': 'default', 'node': 'incus-2', 'message': 'Create started', 'warnings': []}
        return super()._incus(method, sub, body)

    def _catalog_answer(self):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(self.urls[-1]).query)
        words = (q.get('q') or [''])[0].lower().split()
        itype = (q.get('type') or [''])[0]
        rows = [r for r in CATALOG if (not itype or r['type'] == itype)
                and all(any(w in str(r[k]).lower() for k in ('alias', 'os', 'release')) for w in words)]
        out = {'remote': 'images', 'url': 'https://images.linuxcontainers.org', 'fetched_at': NOW - 120, 'age': 120,
               'stale': False, 'stale_reason': None, 'arches': ['x86_64'], 'total': len(rows), 'truncated': False, 'images': rows}
        if isinstance(self.catalog, dict):
            out.update(self.catalog)
        return out

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if req.url.startswith(BASE) and re.fullmatch(r'/api/clusters/i1/.+', path) \
                and path[len('/api/clusters/i1/'):] not in DASHBOARD_READS:
            ep = self._endpoint(req.method, path)
            if ep not in GATE:
                self.ungated.append((req.method, path, ep))
        return super().handle(route)


ONLINE = {n: _member(n, roles=('database',)) for n in ('incus-1', 'incus-2', 'incus-3')}


@pytest.fixture
def open_app(browser, url_adapter):
    apps = []

    def _open(**kw):
        kw.setdefault('resources', [VM])
        # the Cloud shell starts on the first cluster: there only the Incus one
        if kw.get('layout') == 'cloud':
            kw.setdefault('clusters', [INCUS])
        app = _App(browser, _S7Server(adapter=url_adapter, **kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _wait(page, cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        page.wait_for_timeout(100)
    return cond()


W = '[data-incus-cw]'
# the dialog of the wizard: Modern and Cloud draw it as data-incus-cw, Corporate Redesigned in the kit's dialog
DLG = ('[data-incus-cw]', '[data-cr-upd-dialog="create-incus"]')


def _open_wizard(app, layout, kind='Container'):
    page = app.page
    if layout == 'cloud':
        page.locator('.cloud-shell').first.wait_for(timeout=10000)
        page.locator('.cloud-nav-item', has_text='Virtual Machines' if kind == 'VM' else 'Containers').first.click()
        page.get_by_text('vm1' if kind == 'VM' else 'web1', exact=True).first.wait_for(timeout=8000)
        page.locator('.cloud-page-header-actions button', has_text=f'New {kind}').first.click()
    else:
        if layout == 'modern':
            page.get_by_text('Lab', exact=True).first.click()
        else:
            page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.get_by_text('incus-1').first.wait_for(timeout=8000)
        page.locator('button', has_text='Resources').first.click()
        page.locator('button', has_text=f'Create new {kind}').first.click()
    _all(page, '[data-incus-cw-body]').first.wait_for(timeout=8000)
    return page


def _all(page, sel):
    return page.locator(', '.join(f'{d} {sel}' for d in DLG))


def _q(page, sel):
    return _all(page, sel).first


def _next(page):
    _q(page, '[data-incus-cw-next]').click()
    page.wait_for_timeout(150)


def _fill_resources(page, name='web-2'):
    _q(page, '[data-incus-cw-field="name"]').fill(name)


def _run(page, app):
    _q(page, '[data-incus-cw-create]').click()
    assert _wait(page, lambda: page.locator('[data-incus-cw-run="done"], [data-incus-cw-run="failed"]').count() > 0, 20), \
        (app.server.calls[-10:], app.errors)


def _clean(app):
    assert not app.server.ungated, '\n'.join(sorted({str(x) for x in app.server.ungated}))
    # LW Dec 2026 - phase 3b: the projects of a create (GET .../incus/projects) are not answered here, so the wizard
    # sends none, as before; test_incus_create_project_ui.py answers them
    assert not [(m, p) for m, p in app.server.refused if p[len('/api/clusters/i1/'):] not in DASHBOARD_READS | {'incus/projects'}], \
        app.server.refused
    assert not app.errors, app.errors


LAYOUTS = ['modern', 'corporate-redesigned', 'cloud']


# -- the runs ----------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_container_from_a_local_image(open_app, layout):
    app = open_app(layout=layout)
    page = _open_wizard(app, layout)
    assert _q(page, '[data-incus-cw-kind="lxc"]').get_attribute('aria-checked') == 'true'
    rows = _all(page, '[data-incus-cw-image]')
    _wait(page, lambda: rows.count() == 2)
    # the container images only, the one no online member holds offered but not taken
    assert sorted(rows.evaluate_all('els => els.map(e => e.dataset.incusCwImage)')) == sorted([FP_CT, 'd4' * 32])
    assert _all(page, f'[data-incus-cw-image="{"d4" * 32}"]').is_disabled()
    _next(page)
    assert _q(page, '[data-incus-cw-error="image"]').count() == 1
    _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    # the name follows the alias, Incus places the guest, the pool and the network of the default profile
    assert _q(page, '[data-incus-cw-field="name"]').input_value() == 'debian-13'
    _q(page, '[data-incus-cw-field="name"]').fill('web-2')
    _q(page, '[data-incus-cw-field="cores"]').fill('2')
    _q(page, '[data-incus-cw-field="network"]').select_option('incusbr1')
    _next(page)
    _q(page, '[data-incus-cw-field="cloudinit_user_data"]').fill('#cloud-config\npackages: [htop]\n')
    # the switch of the kit draws its track over the input
    _q(page, '[data-incus-cw-field="start"]').check(force=True)
    assert _q(page, '[data-incus-cw-field="start"]').is_checked()
    _next(page)
    assert _q(page, '[data-incus-cw-sum="image"]').inner_text().strip() == 'debian/13'
    assert _q(page, '[data-incus-cw-sum="image"]').get_attribute('data-value') == FP_CT
    _run(page, app)
    assert page.locator('[data-incus-cw-run="done"]').count() == 1, app.server.created
    node, kind, body = app.server.created[-1]
    assert (node, kind) == ('incus-1', 'lxc')
    assert body == {'name': 'web-2', 'cores': 2, 'memory': 512, 'disk_size': 10, 'placement': 'auto', 'network': 'incusbr1',
                    'install': 'image', 'image': FP_CT, 'cloudinit_user_data': '#cloud-config\npackages: [htop]\n', 'start': True}
    assert app.server.pulled == []
    # the progress the task log names, then the end of the task
    assert app.server.status_reads.get(CREATE_UPID, 0) >= 2
    assert ('GET', f'/api/clusters/i1/nodes/incus-2/tasks/{CREATE_UPID}/status') in app.server.calls
    _clean(app)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_vm_from_the_catalogue_is_pulled_then_made_from_the_image_it_left(open_app, layout):
    app = open_app(layout=layout, polls=3)
    page = _open_wizard(app, layout, 'VM')
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat]').first.wait_for(timeout=8000)
    _q(page, '[data-incus-cw-q]').fill('debian 13')
    assert _wait(page, lambda: _all(page, '[data-incus-cw-cat]').count() == 1)
    asked = [u for u in app.server.urls if '/incus/catalog?' in u]
    assert 'remote=images' in asked[0] and 'type=virtual-machine' in asked[0]
    assert any('q=debian+13' in u or 'q=debian%2013' in u for u in asked), asked
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').click()
    _next(page)
    _fill_resources(page, 'vm-2')
    _q(page, '[data-incus-cw-field="placement"]').select_option('incus-2')
    _next(page)
    _next(page)
    assert _q(page, '[data-incus-cw-sum="image"]').get_attribute('data-value') == 'images:debian/13/cloud'
    _q(page, '[data-incus-cw-create]').click()
    # the pull first, with its own progress
    _all(page, '[data-incus-cw-progress="pull"]').wait_for(timeout=10000)
    assert 'rootfs: 45%' in _q(page, '[data-incus-cw-progress="pull"]').inner_text()
    assert _wait(page, lambda: page.locator('[data-incus-cw-run="done"], [data-incus-cw-run="failed"]').count() > 0, 25)
    assert page.locator('[data-incus-cw-run="done"]').count() == 1, (app.server.created, app.server.calls[-8:])
    assert app.server.pulled == [{'remote': 'images', 'alias': 'debian/13/cloud', 'type': 'virtual-machine'}]
    node, kind, body = app.server.created[-1]
    assert (node, kind) == ('incus-2', 'qemu')
    assert body['image'] == FP_PULLED and body['install'] == 'image' and body['placement'] == 'incus-2'
    calls = [p for _m, p in app.server.calls]
    assert calls.index('/api/clusters/i1/incus/catalog/pull') < calls.index('/api/clusters/i1/incus/catalog/pulls') \
        < calls.index('/api/clusters/i1/nodes/incus-2/qemu')
    _clean(app)


def test_runtime_a_pull_of_the_same_image_on_its_way_is_followed_not_sent_twice(open_app):
    app = open_app(layout='modern', pull=(409, {'error': 'A pull of debian/13/cloud runs already', 'code': 'INCUS_PULL_RUNNING',
                                               'task': OTHER_PULL}))
    page = _open_wizard(app, 'modern', 'VM')
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').click()
    _next(page)
    _fill_resources(page, 'vm-3')
    _next(page)
    _next(page)
    _run(page, app)
    assert page.locator('[data-incus-cw-run="done"]').count() == 1
    assert len(app.server.pulled) == 1
    assert app.server.status_reads.get(OTHER_PULL, 0) >= 2 and PULL_UPID not in app.server.status_reads
    assert app.server.created[-1][2]['image'] == FP_PULLED
    assert page.locator('[data-incus-cw-joined]').count() == 1
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_vm_that_boots_an_iso_volume(open_app, layout):
    app = open_app(layout=layout)
    page = _open_wizard(app, layout, 'VM')
    _q(page, '[data-incus-cw-src="iso"]').click()
    _q(page, '[data-incus-cw-iso]').select_option('local/alpine-virt.iso')
    _next(page)
    _fill_resources(page, 'inst-1')
    _next(page)
    _next(page)
    _run(page, app)
    body = app.server.created[-1][2]
    assert body['install'] == 'iso' and body['iso'] == 'local/alpine-virt.iso' and 'image' not in body
    # a container boots no ISO: the source is gone with the type
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_refused_create_leads_back_to_the_field(open_app, layout):
    app = open_app(layout=layout, create=(400, {'error': 'The name of a guest is a host name', 'code': 'INVALID_CREATE', 'field': 'name'}))
    page = _open_wizard(app, layout)
    _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    _fill_resources(page, 'web-9')
    _next(page)
    _next(page)
    _run(page, app)
    assert 'The name of a guest is a host name' in _q(page, '[data-incus-cw-failed]').inner_text()
    _q(page, '[data-incus-cw-edit]').click()
    _q(page, '[data-incus-cw-error="name"]').wait_for(timeout=3000)
    assert _q(page, '[data-incus-cw-body]').get_attribute('data-incus-cw-body') == 'resources'
    assert _q(page, '[data-incus-cw-field="name"]').input_value() == 'web-9'
    _clean(app)


def test_runtime_the_fingerprint_is_read_again_while_the_row_of_the_pull_is_not_final(open_app):
    """The end of the task and the fingerprint in the row of the pull are two steps on the server: a row
    still running after the task stopped is read again, not taken for a pull that left no image."""
    app = open_app(layout='modern', pulls_lag=2)
    page = _open_wizard(app, 'modern', 'VM')
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').click()
    _next(page)
    _fill_resources(page, 'vm-5')
    _next(page)
    _next(page)
    _run(page, app)
    assert page.locator('[data-incus-cw-run="done"]').count() == 1, app.server.calls[-6:]
    assert app.server.pull_list_reads == 3 and app.server.created[-1][2]['image'] == FP_PULLED
    _clean(app)


def test_runtime_new_vm_of_a_member_starts_on_that_member(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='incus-2').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.corp-ctx-item', has_text='New VM').first.click()
    _all(page, '[data-incus-cw-body]').first.wait_for(timeout=8000)
    _all(page, f'[data-incus-cw-image="{FP_VM}"]').click()
    _next(page)
    assert _q(page, '[data-incus-cw-field="placement"]').input_value() == 'incus-2'
    _clean(app)


def test_runtime_a_failed_pull_says_why_and_creates_nothing(open_app):
    app = open_app(layout='corporate-redesigned', task_end={PULL_UPID: 'Failed getting image: no space left on device'})
    page = _open_wizard(app, 'corporate-redesigned', 'VM')
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat="alpine/3.22"]').click()
    _next(page)
    _fill_resources(page, 'vm-4')
    _next(page)
    _next(page)
    _run(page, app)
    assert 'no space left on device' in _q(page, '[data-incus-cw-failed]').inner_text()
    assert _all(page, '[data-incus-cw-task="pull"][data-state="failed"]').count() == 1
    assert app.server.created == []
    _clean(app)


# -- what the run takes from the answers of the server ----------------------------------------------

def _catalog_vm(app, layout, name):
    page = _open_wizard(app, layout, 'VM')
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').click()
    _next(page)
    _fill_resources(page, name)
    _next(page)
    _next(page)
    return page


AT_ONCE = {'success': True, 'task': None, 'node': 'incus-1',
           'data': {'upid': None, 'node': 'incus-1', 'remote': 'images', 'alias': 'debian/13/cloud', 'type': 'virtual-machine',
                    'project': 'default'}}


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_pull_answered_at_once_goes_on_with_the_image_it_names(open_app, layout):
    answer = json.loads(json.dumps(AT_ONCE))
    answer['data']['fingerprint'] = FP_PULLED
    app = open_app(layout=layout, pull=(200, answer))
    page = _catalog_vm(app, layout, 'vm-6')
    _run(page, app)
    assert page.locator('[data-incus-cw-run="done"]').count() == 1, (app.server.created, app.server.calls[-6:])
    assert app.server.created[-1][2]['image'] == FP_PULLED
    assert PULL_UPID not in app.server.status_reads and app.server.pull_list_reads == 0
    assert _all(page, '[data-incus-cw-task="pull"][data-state="ok"]').count() == 1
    _clean(app)


def test_runtime_a_pull_answered_at_once_without_its_image_sends_to_the_local_list(open_app):
    app = open_app(layout='modern', pull=(200, AT_ONCE))
    page = _catalog_vm(app, 'modern', 'vm-7')
    reads = app.server.calls.count(('GET', '/api/clusters/i1/nodes/incus-1/templates'))
    _run(page, app)
    assert app.server.created == []
    assert _q(page, '[data-incus-cw-failed]').inner_text().strip() in say('incusCwPullNoImage')
    # the pull itself went: not said as failed, and the local images are read again to pick it there
    assert _all(page, '[data-incus-cw-task="pull"][data-state="ok"]').count() == 1
    assert _wait(page, lambda: app.server.calls.count(('GET', '/api/clusters/i1/nodes/incus-1/templates')) > reads, 5)
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_what_the_server_warns_of_stays_beside_the_end_of_the_run(open_app, layout):
    warning = 'debian/13 is no cloud image: it may not run cloud-init, and the user data may do nothing'
    app = open_app(layout=layout, create=(200, {'success': True, 'task': CREATE_UPID, 'data': CREATE_UPID, 'vmid': None,
                                                'name': 'web-3', 'project': 'default', 'node': 'incus-2',
                                                'message': 'Create started', 'warnings': [warning]}))
    page = _open_wizard(app, layout)
    _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    _fill_resources(page, 'web-3')
    _next(page)
    _q(page, '[data-incus-cw-field="cloudinit_user_data"]').fill('#cloud-config\n')
    _next(page)
    _run(page, app)
    assert page.locator('[data-incus-cw-run="done"]').count() == 1
    assert warning in _q(page, '[data-incus-cw-warnings]').inner_text()
    _clean(app)


def test_runtime_the_rows_of_a_remote_are_pulled_from_that_remote(open_app):
    """A row picked is the one of the remote whose answer it came in: while the next remote is read,
    the rows of the last one are not offered, and the pull names the remote of the row."""
    remotes = {'remotes': [dict(REMOTES['remotes'][0]), dict(REMOTES['remotes'][0], name='lan', url='https://mirror.lan/ss')]}
    app = open_app(layout='modern', remotes=remotes)
    page = _open_wizard(app, 'modern', 'VM')
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').first.wait_for(timeout=8000)
    held = []
    page.route(re.compile(r'.*/incus/catalog\?.*remote=lan.*'), lambda route: held.append(route))
    _q(page, '[data-incus-cw-remote]').select_option('lan')
    assert _wait(page, lambda: held, 5)
    page.wait_for_timeout(300)
    assert _all(page, '[data-incus-cw-cat]').count() == 0
    held[0].fallback()
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').first.wait_for(timeout=8000)
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').first.click()
    _next(page)
    _fill_resources(page, 'vm-8')
    _next(page)
    _next(page)
    assert _q(page, '[data-incus-cw-sum="image"]').get_attribute('data-value') == 'lan:debian/13/cloud'
    _run(page, app)
    assert app.server.pulled[-1]['remote'] == 'lan'
    _clean(app)


def test_runtime_while_the_image_comes_down_closing_is_said_to_make_no_guest(open_app):
    app = open_app(layout='modern')
    page = _open_wizard(app, 'modern', 'VM')
    held = []
    page.route(re.compile(rf'.*/tasks/{PULL_UPID}/status$'), lambda route: held.append(route))
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').click()
    _next(page)
    _fill_resources(page, 'vm-9')
    _next(page)
    _next(page)
    _q(page, '[data-incus-cw-create]').click()
    assert _wait(page, lambda: held, 5)
    hint = page.locator('[data-incus-cw-run-hint]').first
    hint.wait_for(timeout=3000)
    assert hint.get_attribute('data-incus-cw-run-hint') == 'incusCwRunHintPull'
    assert hint.inner_text().strip() in say('incusCwRunHintPull')
    page.unroute(re.compile(rf'.*/tasks/{PULL_UPID}/status$'))
    for route in held:
        route.fallback()
    assert _wait(page, lambda: page.locator('[data-incus-cw-run="done"]').count() == 1, 25)
    _clean(app)


def test_runtime_a_task_read_that_hangs_ends_the_follow_as_lost(browser, url_adapter):  # noqa: F811
    """A status read that never answers counts as a failed one once it is given up: after five of
    them the run says the task is no longer followed here, it does not wait for ever."""
    app = _App(browser, _S7Server(adapter=url_adapter, resources=[VM]), clock=True)
    try:
        page = app.page
        page.route(re.compile(rf'.*/tasks/{CREATE_UPID}/(status|log)$'), lambda route: None)
        page = _open_wizard(app, 'modern')
        _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
        _next(page)
        _fill_resources(page, 'web-4')
        _next(page)
        _next(page)
        _q(page, '[data-incus-cw-create]').click()
        _all(page, '[data-incus-cw-task="create"][data-state="running"]').first.wait_for(timeout=8000)
        for _ in range(24):
            if _all(page, '[data-incus-cw-task="create"][data-state="unknown"]').count():
                break
            page.clock.run_for(21000)
            page.wait_for_timeout(250)
        assert _all(page, '[data-incus-cw-task="create"][data-state="unknown"]').count() == 1
        assert _q(page, '[data-incus-cw-failed]').inner_text().strip() in say('incusCwTaskLost')
    finally:
        app.ctx.close()


def test_runtime_a_pull_whose_task_is_refused_is_followed_by_its_row_and_the_create_said(open_app):
    """An account that may create but holds no node.view is refused the task reads: the pull is then
    followed by its row of the pull list to its end, past the reads a followed task leaves it, and
    the guest made from the image it left; the create's task, refused as well, is said as taken
    and not seen, not as lost."""
    app = open_app(layout='modern', task_refused=True, pulls_lag=5)
    page = _open_wizard(app, 'modern', 'VM')
    _q(page, '[data-incus-cw-src="catalog"]').click()
    _all(page, '[data-incus-cw-cat]').first.wait_for(timeout=8000)
    _all(page, '[data-incus-cw-cat="debian/13/cloud"]').first.click()
    _next(page)
    _fill_resources(page, 'vm-7')
    _next(page)
    _next(page)
    _q(page, '[data-incus-cw-create]').click()
    assert _wait(page, lambda: page.locator('[data-incus-cw-run="done"], [data-incus-cw-run="failed"]').count() > 0, 30)
    assert app.server.pull_list_reads > 5
    assert len(app.server.created) == 1, app.server.calls[-10:]
    assert app.server.created[-1][2]['image'] == FP_PULLED
    assert _all(page, '[data-incus-cw-task="pull"][data-state="ok"]').count() == 1
    assert _all(page, '[data-incus-cw-task="create"][data-state="unknown"]').count() == 1
    [seen] = say('incusCwTaskNotSeen')
    assert _q(page, '[data-incus-cw-failed]').inner_text().strip() == seen
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_each_field_of_the_wizard_is_named_by_its_label(open_app, layout):
    app = open_app(layout=layout)
    page = _open_wizard(app, layout)
    _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    dlg = _all(page, '[data-incus-cw-body]').first
    for key, field in (('name', 'name'), ('incusCwPlacement', 'placement'), ('cores', 'cores'), ('incusCwMemoryMib', 'memory'),
                       ('incusCwPool', 'storage'), ('network', 'network')):
        [label] = say(key)
        assert dlg.get_by_label(label, exact=True).first.get_attribute('data-incus-cw-field') == field, key
    _fill_resources(page, 'web-5')
    _next(page)
    [user_data] = say('incusCwUserData')
    assert _all(page, '[data-incus-cw-body]').first.get_by_label(user_data, exact=True).get_attribute('data-incus-cw-field') \
        == 'cloudinit_user_data'
    _clean(app)


INCUS2 = dict(INCUS, id='i2', name='Lab2', display_name='Lab2', host='10.0.0.62')


class _TwoLabs(_S7Server):
    """A second Incus cluster, i2 (Lab2), with the members and answers of i1; its requests in calls2."""

    def __init__(self, **kw):
        kw.setdefault('clusters', [CLUSTER, INCUS, INCUS2])
        super().__init__(**kw)
        self.calls2 = []

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        m = re.fullmatch(r'/api/clusters/i2(/.+)', path)
        if not req.url.startswith(BASE) or not m:
            return super().handle(route)
        self.calls2.append((req.method, path))
        self.urls.append(req.url)
        got = self._incus(req.method, m.group(1), json.loads(req.post_data) if req.post_data else {})
        got = got or (400, {'error': 'Not available on an Incus cluster', 'code': 'NOT_ON_INCUS'})
        return route.fulfill(status=got[0], body=json.dumps(got[1]), headers={'Content-Type': 'application/json'})


def test_runtime_a_wizard_open_while_the_cluster_changes_starts_anew(browser, url_adapter):  # noqa: F811
    """The draft of the wizard is the cluster's it was opened on (its image, pool, network, remote): the
    cluster switched with the wizard open (Ctrl+K) starts it again on the new one, which it reads."""
    app = _App(browser, _TwoLabs(adapter=url_adapter, resources=[VM]))
    try:
        page = _open_wizard(app, 'modern')
        _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
        page.keyboard.press('Control+k')
        box = page.locator('.z-\\[100\\] input').first
        box.wait_for(timeout=3000)
        box.fill('Lab2')
        page.wait_for_timeout(400)
        box.press('Enter')
        assert _wait(page, lambda: ('GET', '/api/clusters/i2/nodes/incus-1/templates') in app.server.calls2, 8), app.server.calls2[-8:]
        _all(page, '[data-incus-cw-body]').first.wait_for(timeout=5000)
        # nothing of Lab's draft came along: no image is picked on Lab2
        _next(page)
        assert _q(page, '[data-incus-cw-error="image"]').count() == 1
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


# -- lists that were not read, and the catalogue kept from before --------------------------------

@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_an_unread_list_shows_a_dash_and_why_not_none(open_app, layout):
    app = open_app(layout=layout, templates=(503, {'error': 'Cluster temporarily unreachable: could not read the images of incus-1',
                                                   'code': 'PVE_UNREACHABLE', 'offline': True}),
                   catalog=(503, {'error': 'Cluster temporarily unreachable: could not read the image catalogue of remote images',
                                  'code': 'PVE_UNREACHABLE', 'offline': True, 'reason': 'timed out', 'remote': 'images'}))
    page = _open_wizard(app, layout)
    unread = _q(page, '[data-incus-cw-unread="images"]')
    unread.wait_for(timeout=8000)
    assert unread.inner_text().strip().startswith('-') and 'could not read the images' in unread.inner_text()
    assert _all(page, '[data-incus-cw-empty="images"]').count() == 0
    _q(page, '[data-incus-cw-src="catalog"]').click()
    cat = _q(page, '[data-incus-cw-unread="catalog"]')
    cat.wait_for(timeout=8000)
    assert 'image catalogue' in cat.inner_text() and _all(page, '[data-incus-cw-empty="catalog"]').count() == 0
    _clean(app)


def test_runtime_an_empty_list_says_none_counterproof(open_app):
    app = open_app(layout='modern', images=[])
    page = _open_wizard(app, 'modern')
    _q(page, '[data-incus-cw-empty="images"]').wait_for(timeout=8000)
    # LW Dec 2026 - phase 3b: the projects, which this fake does not answer, are said as not read (see _clean)
    assert _all(page, '[data-incus-cw-unread]:not([data-incus-cw-unread="projects"])').count() == 0
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_catalogue_kept_from_before_says_how_old_it_is(open_app, layout):
    app = open_app(layout=layout, catalog={'stale': True, 'age': 600, 'stale_reason': 'HTTP 502 from images.linuxcontainers.org'})
    page = _open_wizard(app, layout)
    _q(page, '[data-incus-cw-src="catalog"]').click()
    note = _q(page, '[data-incus-cw-stale]')
    note.wait_for(timeout=8000)
    assert note.get_attribute('data-age') == '600' and note.get_attribute('data-why') == 'HTTP 502 from images.linuxcontainers.org'
    assert _all(page, '[data-incus-cw-cat]').count() == 2
    _clean(app)


def test_runtime_the_checks_of_a_step_keep_it(open_app):
    app = open_app(layout='modern')
    page = _open_wizard(app, 'modern')
    _all(page, f'[data-incus-cw-image="{FP_CT}"]').click()
    _next(page)
    for bad in ('1234', '-web', 'web_1', 'a' * 64):
        _q(page, '[data-incus-cw-field="name"]').fill(bad)
        _next(page)
        assert _q(page, '[data-incus-cw-body]').get_attribute('data-incus-cw-body') == 'resources', bad
        assert _q(page, '[data-incus-cw-error="name"]').count() == 1, bad
    _q(page, '[data-incus-cw-field="name"]').fill('web-1')
    _q(page, '[data-incus-cw-field="memory"]').fill('8')
    _next(page)
    assert _q(page, '[data-incus-cw-error="memory"]').count() == 1
    # an offline member is offered, not taken
    assert _all(page, '[data-incus-cw-field="placement"] option[value="incus-3"]').is_disabled()
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_the_proxmox_cluster_keeps_its_own_wizard(open_app, layout):
    """Counterproof: the PVE cluster of the same page opens the Proxmox VE wizard."""
    app = open_app(layout=layout)
    page = app.page
    if layout == 'modern':
        page.get_by_text('Testi', exact=True).first.click()
    else:
        page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.wait_for_timeout(500)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button', has_text='Create new Container').first.click()
    page.wait_for_timeout(1500)
    assert _all(page, '[data-incus-cw-body]').count() == 0
    assert page.locator('[data-cr-cw], input[placeholder="my-container"]').count() >= 1
    assert not app.errors, app.errors


# -- the pure helpers --------------------------------------------------------------------------

def _src(name):
    with open(os.path.join(ROOT, 'web', 'src', name), encoding='utf-8') as fh:
        return fh.read()


def _block():
    src = _src('create_modals.js')
    return src[src.index('        // LW Dec 2026 (#542) - Incus: the create wizard'):src.index('        // the reads and the run of the wizard, for every layout')]


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def _pure(expr):
    head = "const API_URL = '/api'; const PegaProxApiErrors = { said: (b, f) => (b && b.error) || f };\n"
    return _node(head + _block() + '\nprocess.stdout.write(JSON.stringify(' + expr + '));')


def test_the_body_names_the_image_by_fingerprint_and_leaves_out_what_was_not_given():
    f = {'kind': 'lxc', 'pick': {'src': 'local', 'fingerprint': FP_CT}, 'name': ' web-1 ', 'placement': 'auto', 'cores': '2',
         'memory': '512', 'disk': '10', 'storage': '', 'network': '', 'userData': '  ', 'netConfig': '', 'start': False}
    iso = dict(f, kind='qemu', pick={'src': 'iso', 'volid': 'local/a.iso'}, storage='local', network='incusbr0', start=True,
               netConfig='version: 2\n')
    out = _pure(f'[incusCwBody({json.dumps(f)}, null), incusCwBody({json.dumps(f)}, "{FP_PULLED}"), incusCwBody({json.dumps(iso)}, null)]')
    assert out[0] == {'name': 'web-1', 'cores': 2, 'memory': 512, 'disk_size': 10, 'placement': 'auto', 'install': 'image', 'image': FP_CT}
    assert out[1]['image'] == FP_PULLED
    assert out[2] == {'name': 'web-1', 'cores': 2, 'memory': 512, 'disk_size': 10, 'placement': 'auto', 'storage': 'local',
                      'network': 'incusbr0', 'install': 'iso', 'iso': 'local/a.iso', 'cloudinit_network_config': 'version: 2\n',
                      'start': True}


def test_the_checks_are_those_of_the_server():
    base = {'kind': 'lxc', 'pick': {'src': 'local', 'fingerprint': FP_CT, 'type': 'container'}, 'name': 'web-1', 'placement': 'auto',
            'cores': '1', 'memory': '512', 'disk': '10', 'userData': '', 'netConfig': ''}
    cases = {'ok': {}, 'digits': {'name': '1234'}, 'dash': {'name': 'web-'}, 'long': {'name': 'a' * 64}, 'under': {'name': 'web_1'},
             'cores0': {'cores': '0'}, 'mem15': {'memory': '15'}, 'mem16': {'memory': '16'}, 'disk0': {'disk': '0'},
             'off': {'placement': 'incus-3'}, 'on': {'placement': 'incus-1'}, 'ci': {'userData': 'x' * 65537}}
    x = {'members': [{'node': 'incus-1', 'status': 'online'}, {'node': 'incus-3', 'status': 'offline'}]}
    expr = '{' + ','.join(f'"{k}": ["resources","options"].flatMap(s => incusCwCheck(s, {json.dumps(dict(base, **v))}, {json.dumps(x)}).map(e => e.field))'
                          for k, v in cases.items()) + '}'
    got = _pure(expr)
    assert got == {'ok': [], 'digits': ['name'], 'dash': ['name'], 'long': ['name'], 'under': ['name'], 'cores0': ['cores'],
                   'mem15': ['memory'], 'mem16': [], 'disk0': ['disk_size'], 'off': ['placement'], 'on': [],
                   'ci': ['cloudinit_user_data']}
    src = _pure('[incusCwCheck("source", {kind: "qemu", pick: null, src: "local"}, {}), '
                'incusCwCheck("source", {kind: "lxc", pick: {src: "iso", volid: "a/b"}}, {}), '
                'incusCwCheck("source", {kind: "qemu", pick: {src: "local", type: "container"}}, {})]')
    assert [[e['field'] for e in s] for s in src] == [['image'], ['iso'], ['image']]


def test_the_local_images_are_those_of_the_type_and_the_progress_is_the_last_line():
    out = _pure(f'[incusLocalImages({json.dumps(IMAGES)}, "lxc").map(i => [i.fingerprint, i.label, i.usable]), '
                f'incusLocalImages({json.dumps(IMAGES)}, "qemu").map(i => i.fingerprint), incusLocalImages(null, "lxc"), '
                'incusProgressLine({lines: ["a", "Progress: x: 1%", "Progress: x: 2%"]}), incusProgressLine({log: "a\\nb"}), '
                'incusCwSuggest("debian/13/cloud"), incusCwSuggest("13/x")]')
    assert out[0] == [[FP_CT, 'debian/13', True], ['d4' * 32, 'old/1', False]]
    assert out[1] == [FP_VM]
    assert out[2] == []
    assert out[3] == 'x: 2%' and out[4] is None
    assert out[5] == 'debian-13-cloud' and out[6] == 'x'


def test_a_local_image_of_another_project_is_not_offered():
    """The create names no project yet and makes the guest in default, where it looks the image up."""
    rows = [_img(FP_CT, 'debian/13', 'lxc'), _img('e5' * 32, 'tenant/1', 'lxc', project='tenant-a'),
            _img('f6' * 32, 'noproj/1', 'lxc', project=None)]
    assert _pure(f'incusLocalImages({json.dumps(rows)}, "lxc").map(i => i.fingerprint)') == [FP_CT, 'f6' * 32]


def test_an_unread_answer_is_kept_apart_from_an_empty_one():
    t = 'k => k'
    out = _pure(f'[incusReadState({{ok: true, status: 200, data: []}}, {t}), incusReadState({{ok: false, status: 503, error: "x"}}, {t}), '
                f'incusReadState({{ok: false, status: 0, error: ""}}, {t}), incusReadState({{ok: false, status: 403, error: "no"}}, {t})]')
    assert [o['state'] for o in out] == ['ok', 'unread', 'unread', 'error']
    assert out[1]['why'] == 'x' and out[2]['why'] == 'connectionError'


# -- source rules ------------------------------------------------------------------------------

def test_the_wizard_keeps_the_house_rules():
    for name, start, end in (('create_modals.js', '        // LW Dec 2026 (#542) - Incus: the create wizard', None),
                             ('cr_create.js', '        // --- an Incus guest ---', None)):
        src = _src(name)
        part = src[src.index(start):] if end is None else src[src.index(start):src.index(end)]
        assert DASHES[0] not in part and DASHES[1] not in part, name
        assert not any(v in part.lower() for v in VENDORS), name


def test_every_class_of_the_modern_wizard_is_in_the_static_build():
    css = open(os.path.join(ROOT, 'static', 'css', 'tailwind.min.css'), encoding='utf-8').read() \
        + open(os.path.join(ROOT, 'web', 'index.html.original'), encoding='utf-8').read()
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    src = _src('create_modals.js')
    names = _classes(src[src.index('        // LW Dec 2026 (#542) - Incus: the create wizard'):])
    missing = sorted(n for n in names if n not in have)
    assert not missing, missing


def test_the_bundle_was_rebuilt():
    with open(os.path.join(ROOT, 'web', 'index.html'), encoding='utf-8') as fh:
        bundle = fh.read()
    for needle in ('function IncusCreateModal(', 'function CrIncusCreateGuest(', 'function useIncusCreate(', 'INCUS_FEATURES',
                   'data-incus-cw-cat', '/incus/catalog/pull'):
        assert needle in bundle, needle
