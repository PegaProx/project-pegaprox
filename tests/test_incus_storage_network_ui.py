"""The pools, volumes and networks of an Incus cluster in the web UI (#542, phase 2): storage.js
IncusPoolsPanel, IncusPoolCreateDialog and IncusDatastoreTab, networking.js IncusNetworksPanel and
IncusNetworkCreateDialog, in Datacenter > Storage and Networks and the Datastore tab of Modern and
Corporate Redesigned and in the storage and network pages of Cloud.

A pool is made on every member: the dialog offers the drivers PegaProx leads the create of and every
member has (GET .../incus/storage-pools/options), asks a free disk of each member for a driver that
formats one, or a loop file, and none for a directory, and says it formats the disks picked. While a
member is offline nothing goes out. A bridge is made the same way, its addresses auto, none or typed.
What is in a pool is listed per member, an ISO goes up into it as a multipart upload with its length,
a volume no guest uses comes out. A list that was not read shows '-' and why. The Proxmox VE cluster
of the same page keeps its own views (the counterproof).

The fake of test_incus_create_wizard_ui.py: it serves the Incus cluster only on the routes of the
gate, each request matched to its endpoint through the url_map of the real app. LW Dec 2026
"""
import re

import pytest

from _incus_ui2 import say
from test_ha_ui import BASE, CLUSTER, VM, _App, _classes, browser  # noqa: F401
from test_incus_cluster_views_ui import GIB, INCUS, STATUS_MAP, _member
from test_incus_create_wizard_ui import DASHES, ROOT, VENDORS, _S7Server, _wait, url_adapter  # noqa: F401

ALL_ONLINE = {'incus-1': _member('incus-1', roles=('database-leader', 'database')), 'incus-2': _member('incus-2'),
              'incus-3': _member('incus-3')}


def _pool_rows(name, driver, status, members, used=6 * GIB, total=24 * GIB):
    """GET .../datacenter/storage of an Incus cluster (incus_nodes.get_storages): one row a member"""
    return [{'storage': name, 'node': m, 'type': driver, 'total': total, 'used': used, 'avail': total - used,
             'used_fraction': round(used / total, 4), 'status': 'available' if status == 'Created' else 'unknown',
             'active': 1 if status == 'Created' else 0, 'enabled': 1, 'shared': False, 'content': 'images,rootdir,iso',
             'pool_status': status, 'description': ''} for m in members]


POOLS = _pool_rows('local', 'dir', 'Created', ['incus-1', 'incus-2', 'incus-3']) + _pool_rows('fast', 'btrfs', 'Errored', ['incus-1'])
OPTIONS = {'drivers': [{'name': 'dir', 'remote': False, 'guided': True, 'members': ['incus-1', 'incus-2', 'incus-3'], 'missing': []},
                       {'name': 'btrfs', 'remote': False, 'guided': True, 'members': ['incus-1', 'incus-2', 'incus-3'], 'missing': []},
                       {'name': 'zfs', 'remote': False, 'guided': False, 'members': ['incus-1'], 'missing': ['incus-2', 'incus-3']},
                       {'name': 'lvm', 'remote': False, 'guided': True, 'members': ['incus-1', 'incus-2', 'incus-3'], 'missing': []}],
           'clustered': True, 'loop_gb_max': 16384, 'restricted': False}


def _disk(node, name, size=10 * GIB, used=None):
    """A row of GET .../nodes/<n>/disks (incus_storage.get_node_disks)"""
    return {'devpath': f'/dev/{name}', 'name': name, 'node': node, 'size': size, 'model': 'QEMU HARDDISK', 'serial': name,
            'wwn': '', 'vendor': '', 'type': 'hdd', 'rpm': 1, 'used': used, 'partitions': 1 if used == 'partitions' else 0,
            'health': 'UNKNOWN', 'wearout': 'N/A', 'gpt': 0, 'by_id_link': None, 'source': f'/dev/{name}', 'free': used is None}


DISKS = {n: [_disk(n, 'sda', 24 * GIB, 'partitions'), _disk(n, 'sdb')] for n in ('incus-1', 'incus-2', 'incus-3')}
DATASTORES = {'shared': [], 'local': {n: [dict(r, path='', nodes='')] for n, r in
                                      ((r['node'], r) for r in _pool_rows('local', 'dir', 'Created', ['incus-1', 'incus-2']))},
              'nodes': ['incus-1', 'incus-2', 'incus-3'], 'offline_nodes': ['incus-3']}
CONTENT = [{'volid': 'local/alpine-virt.iso', 'name': 'alpine-virt.iso', 'storage': 'local', 'node': 'incus-1', 'project': 'default',
            'volume_type': 'custom', 'content_type': 'iso', 'content': 'iso', 'format': 'iso', 'size': 60 * 1024 * 1024,
            'ctime': None, 'notes': '', 'in_use': False, 'used_by_count': 0, 'vmid': None, 'iso': 'local/alpine-virt.iso'},
           {'volid': 'local/container/web1', 'name': 'web1', 'storage': 'local', 'node': 'incus-1', 'project': 'default',
            'volume_type': 'container', 'content_type': 'filesystem', 'content': 'rootdir', 'format': 'subvol', 'size': None,
            'ctime': None, 'notes': '', 'in_use': True, 'used_by_count': 1, 'vmid': 100, 'type': 'lxc'}]
NETS = {'networks': [{'name': 'incusbr0', 'type': 'bridge', 'managed': True, 'cidr': '10.61.0.1/24', 'address': '10.61.0.1',
                      'cidr6': 'none', 'nat': True, 'status': 'Created', 'active': 1, 'nodes': ['incus-1', 'incus-2', 'incus-3'],
                      'vms': [{'vmid': 100, 'name': 'web1', 'node': 'incus-1', 'status': 'running', 'type': 'lxc', 'iface': None}]},
                     {'name': 'incusbr1', 'type': 'bridge', 'managed': True, 'cidr': '10.62.0.1/24', 'address': '10.62.0.1',
                      'cidr6': 'none', 'nat': False, 'status': 'Created', 'active': 1, 'nodes': ['incus-1', 'incus-2', 'incus-3'], 'vms': []},
                     {'name': 'eth0', 'type': 'bridge', 'managed': False, 'cidr': '', 'address': '', 'cidr6': '', 'nat': False,
                      'status': '', 'active': 1, 'nodes': ['incus-1'], 'vms': []}],
        'storage_assignments': []}


class _StoreServer(_S7Server):
    def __init__(self, pools=None, options=None, disks=None, datastores=None, content=None, nets=None, refuse=None, **kw):
        super().__init__(**kw)
        self.pools = POOLS if pools is None else pools
        self.options = OPTIONS if options is None else options
        self.disks = DISKS if disks is None else disks
        self.datastores = DATASTORES if datastores is None else datastores
        self.content = CONTENT if content is None else content
        self.nets = NETS if nets is None else nets
        self.refuse = dict(refuse or {})      # (method, sub) -> (status, body)
        self.writes = []                      # (method, sub, body)
        self.uploads = []                     # (sub, headers, raw body)

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if req.method == 'POST' and re.fullmatch(r'/api/clusters/i1/datastores/[^/]+/upload', path):
            self.uploads.append((path, req.all_headers(), req.post_data_buffer or b''))
        return super().handle(route)

    def _incus(self, method, sub, body):
        if (method, sub) in self.refuse:
            return self.refuse[(method, sub)]
        if method == 'GET':
            if sub == '/datacenter/storage':
                return 200, self.pools
            if sub == '/incus/storage-pools/options':
                members = [{'name': n, 'status': 'Online' if m['status'] == 'online' else 'Offline', 'online': m['status'] == 'online'}
                           for n, m in self.status_map.items()]
                return 200, dict(self.options, members=members)
            m = re.fullmatch(r'/nodes/([^/]+)/disks', sub)
            if m and m.group(1) in self.disks:
                return 200, self.disks[m.group(1)]
            if sub == '/datastores':
                return 200, self.datastores
            m = re.fullmatch(r'/datastores/([^/]+)/content', sub)
            if m:
                return 200, [c for c in self.content if c['storage'] == m.group(1)]
            if sub == '/networks':
                return 200, self.nets
        if method in ('POST', 'DELETE'):
            known = (re.fullmatch(r'/incus/(storage-pools|networks)(/[^/]+)?', sub)
                     or re.fullmatch(r'/datastores/[^/]+/(content/.+|upload)', sub))
            if known:
                self.writes.append((method, sub, body))
                if sub.endswith('/upload'):
                    return 200, {'success': True, 'message': 'Upload of x.iso done', 'task': None, 'data': None}
                return (201 if method == 'POST' else 200), {'success': True, 'message': 'done', 'data': {}}
        return super()._incus(method, sub, body)


@pytest.fixture
def open_app(browser, url_adapter):  # noqa: F811
    apps = []

    def _open(**kw):
        kw.setdefault('resources', [VM])
        if kw.get('layout') == 'cloud':
            kw.setdefault('clusters', [INCUS])
        app = _App(browser, _StoreServer(adapter=url_adapter, **kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _clean(app):
    from test_incus_cluster_views_ui import DASHBOARD_READS
    assert not app.server.ungated, '\n'.join(sorted({str(x) for x in app.server.ungated}))
    assert not [(m, p) for m, p in app.server.refused if p[len('/api/clusters/i1/'):] not in DASHBOARD_READS], app.server.refused
    assert not app.errors, app.errors


def _cluster(app, layout, name='Lab'):
    page = app.page
    if layout == 'modern':
        page.get_by_text(name, exact=True).first.click()
    else:
        page.locator('.corp-tree-item', has_text=name).first.click()
    page.get_by_text('incus-1' if name == 'Lab' else 'pve1').first.wait_for(timeout=8000)
    return page


def _tab(page, layout, tab):
    if layout == 'modern':
        page.locator('button', has_text=re.compile(rf'^\s*{tab.title()}\s*$')).first.click()
    else:
        page.locator(f'[data-cr-tab="{tab}"]').first.click()


def _dc_section(app, layout, section):
    page = _cluster(app, layout)
    _tab(page, layout, 'datacenter')
    page.locator(f'[data-dc-section="{section}"]').first.click()
    return page


def _cloud(app, nav):
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator(f'[data-cloud-nav="{nav}"]').first.click()
    return page


def _open_pools(app, layout):
    if layout == 'cloud':
        page = _cloud(app, 'storage')
    else:
        page = _dc_section(app, layout, 'incus-pools')
    page.locator('[data-incus-pools="ok"]').first.wait_for(timeout=8000)
    return page


def _open_nets(app, layout):
    if layout == 'cloud':
        page = _cloud(app, 'networks')
    else:
        page = _dc_section(app, layout, 'incus-networks')
    page.locator('[data-incus-networks="ok"]').first.wait_for(timeout=8000)
    return page


LAYOUTS = ['modern', 'corporate-redesigned', 'cloud']


# -- pools ----------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_pools_and_a_directory_pool_on_every_member(open_app, layout):
    app = open_app(layout=layout, status_map=ALL_ONLINE)
    page = _open_pools(app, layout)
    names = page.locator('[data-incus-pool]').evaluate_all('els => els.map(e => e.dataset.incusPool)')
    assert sorted(set(names)) == ['fast', 'local'], names
    page.locator('[data-incus-pool-new]').first.click()
    dlg = page.locator('[data-incus-dialog="pool-create"], [data-cr-upd-dialog="incus-pool-create"]').first
    dlg.wait_for(timeout=5000)
    # zfs is missing on two members: offered greyed, refused
    page.locator('[data-incus-pool-driver="zfs"]').first.wait_for(timeout=5000)
    assert page.locator('[data-incus-pool-driver="zfs"]').first.get_attribute('data-guided') == '0'
    page.locator('[data-incus-pool-field="name"]').first.fill('bulk')
    page.locator('[data-incus-pool-create]').first.click()
    assert _wait(page, lambda: app.server.writes, 5), app.server.calls[-5:]
    assert app.server.writes[-1] == ('POST', '/incus/storage-pools', {'name': 'bulk', 'driver': 'dir',
                                     'members': {'incus-1': {}, 'incus-2': {}, 'incus-3': {}}})
    # no disk list is read for a directory pool
    assert not [p for _m, p in app.server.calls if p.endswith('/disks')]
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_btrfs_pool_takes_a_free_disk_or_a_loop_file_of_each_member_and_says_it_formats(open_app, layout):
    app = open_app(layout=layout, status_map=ALL_ONLINE)
    page = _open_pools(app, layout)
    page.locator('[data-incus-pool-new]').first.click()
    page.locator('[data-incus-pool-driver="btrfs"]').first.click()
    page.locator('[data-incus-pool-field="name"]').first.fill('fast2')
    page.locator('[data-incus-pool-disk="incus-3"]').first.wait_for(timeout=5000)
    # the partitioned disk is not offered; a disk goes by its source (here it has no by-id name)
    opts = page.locator('[data-incus-pool-disk="incus-1"] option').evaluate_all('els => els.map(e => e.value)')
    assert opts == ['', '/dev/sdb', '-loop-'], opts
    page.locator('[data-incus-pool-create]').first.click()
    page.wait_for_timeout(300)
    assert app.server.writes == []
    assert page.locator('[data-incus-error="disk:incus-1"]').count() == 1
    page.locator('[data-incus-pool-disk="incus-1"]').first.select_option('/dev/sdb')
    page.locator('[data-incus-pool-disk="incus-2"]').first.select_option('/dev/sdb')
    page.locator('[data-incus-pool-disk="incus-3"]').first.select_option('-loop-')
    page.locator('[data-incus-pool-field="size"]').first.fill('20')
    page.locator('[data-incus-pool-create]').first.click()
    page.wait_for_timeout(300)
    # a disk picked is formatted: not without the word of the admin
    assert app.server.writes == [] and page.locator('[data-incus-error="wipe"]').count() == 1
    page.locator('[data-incus-pool-field="wipe"]').first.check()
    page.locator('[data-incus-pool-create]').first.click()
    assert _wait(page, lambda: app.server.writes, 5)
    assert app.server.writes[-1] == ('POST', '/incus/storage-pools', {
        'name': 'fast2', 'driver': 'btrfs', 'members': {'incus-1': {'disk': '/dev/sdb'}, 'incus-2': {'disk': '/dev/sdb'}, 'incus-3': {}},
        'size': 20, 'wipe': True})
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_an_offline_member_keeps_the_pool_and_the_network_from_going_out(open_app, layout):
    app = open_app(layout=layout)      # incus-3 is offline
    page = _open_pools(app, layout)
    page.locator('[data-incus-pool-new]').first.click()
    note = page.locator('[data-incus-pool-offline]').first
    note.wait_for(timeout=5000)
    assert note.get_attribute('data-incus-pool-offline') == 'incus-3'
    page.locator('[data-incus-pool-field="name"]').first.fill('bulk')
    assert page.locator('[data-incus-pool-create]').first.is_disabled()
    page.locator('[data-incus-pool-cancel]').first.click()
    page.locator('[data-dc-section="incus-networks"]').first.click()
    page.locator('[data-incus-networks="ok"]').first.wait_for(timeout=8000)
    page.locator('[data-incus-net-new]').first.click()
    page.locator('[data-incus-net-offline]').first.wait_for(timeout=5000)
    assert page.locator('[data-incus-net-create]').first.is_disabled()
    assert app.server.writes == []
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_pool_is_deleted_and_a_refusal_is_shown(open_app, layout):
    app = open_app(layout=layout, refuse={('DELETE', '/incus/storage-pools/local'): (
        409, {'error': 'Storage pool local is in use by 4 instances', 'code': 'INCUS_POOL_IN_USE'})})
    page = _open_pools(app, layout)
    page.locator('[data-incus-pool-delete="local"]').first.click()
    page.locator('[data-incus-confirm-go="pool"]').first.click()
    err = page.locator('[data-incus-confirm-error="pool"]').first
    err.wait_for(timeout=5000)
    assert 'in use by 4 instances' in err.inner_text()
    page.locator('[data-incus-confirm-cancel="pool"]').first.click()
    page.locator('[data-incus-pool-delete="fast"]').first.click()
    page.locator('[data-incus-confirm-go="pool"]').first.click()
    assert _wait(page, lambda: ('DELETE', '/incus/storage-pools/fast', {}) in app.server.writes, 5), app.server.writes
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned', 'cloud'])
def test_runtime_pools_that_were_not_read_show_a_dash_and_why(open_app, layout):
    app = open_app(layout=layout, refuse={('GET', '/datacenter/storage'): (
        503, {'error': 'Cluster temporarily unreachable: could not read the storage pools of this cluster', 'code': 'PVE_UNREACHABLE',
              'offline': True})})
    if layout == 'cloud':
        page = _cloud(app, 'storage')
    else:
        page = _dc_section(app, layout, 'incus-pools')
    unread = page.locator('[data-incus-unread="pools"]').first
    unread.wait_for(timeout=8000)
    assert unread.inner_text().strip().startswith('-') and 'could not read the storage pools' in unread.inner_text()
    assert page.locator('[data-incus-pools-empty]').count() == 0 and page.locator('[data-incus-pool]').count() == 0
    _clean(app)


# -- what is in a pool -------------------------------------------------------------------------

def _open_store(app, layout):
    if layout == 'cloud':
        page = _cloud(app, 'datastores')
    else:
        page = _cluster(app, layout)
        _tab(page, layout, 'datastore')
    page.locator('[data-incus-content="ok"]').first.wait_for(timeout=8000)
    return page


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_volumes_of_a_pool_an_iso_up_and_a_volume_out(open_app, layout):
    app = open_app(layout=layout)
    page = _open_store(app, layout)
    stores = page.locator('[data-incus-store]').evaluate_all('els => els.map(e => e.dataset.incusStore)')
    assert stores == ['local@incus-1', 'local@incus-2'], stores
    vols = page.locator('[data-incus-vol]').evaluate_all('els => els.map(e => e.dataset.incusVol)')
    assert sorted(set(vols)) == ['local/alpine-virt.iso', 'local/container/web1'], vols
    assert ('GET', '/api/clusters/i1/datastores/local/content') in app.server.calls
    assert any(u.endswith('/datastores/local/content?node=incus-1') for u in app.server.urls)
    # a guest's own volume does not come out here
    assert page.locator('[data-incus-vol-delete="local/container/web1"]').count() == 0
    page.locator('[data-incus-iso-file]').first.set_input_files(files=[{'name': 'tiny.iso', 'mimeType': 'application/octet-stream',
                                                                       'buffer': b'\x00' * 4096 + b'CD001'}])
    page.locator('[data-incus-upload="ok"]').first.wait_for(timeout=8000)
    path, headers, raw = app.server.uploads[-1]
    assert path == '/api/clusters/i1/datastores/local/upload'
    # one multipart form from a file: the browser sends it with its length (Chromium sets Content-Length after
    # the interception), never chunked, which the server refuses with 411
    assert 'multipart/form-data' in headers.get('content-type', '') and 'transfer-encoding' not in headers
    assert headers.get('x-requested-with') == 'XMLHttpRequest'
    assert b'name="content"\r\n\r\niso' in raw and b'name="node"\r\n\r\nincus-1' in raw and b'filename="tiny.iso"' in raw
    page.locator('[data-incus-vol-delete="local/alpine-virt.iso"]').first.click()
    page.locator('[data-incus-confirm-go="vol"]').first.click()
    assert _wait(page, lambda: any(w[0] == 'DELETE' for w in app.server.writes), 5), app.server.writes
    assert any(u.endswith('/datastores/local/content/local%2Falpine-virt.iso?node=incus-1') for u in app.server.urls), app.server.urls[-4:]
    page.locator('[data-incus-store="local@incus-2"]').first.click()
    assert _wait(page, lambda: any(u.endswith('/content?node=incus-2') for u in app.server.urls))
    _clean(app)


def test_runtime_a_refused_upload_says_why(open_app):
    app = open_app(layout='modern', refuse={('POST', '/datastores/local/upload'): (
        413, {'error': 'The ISO is larger than the cap of 8 GiB (PEGAPROX_INCUS_ISO_MAX_GB)', 'code': 'INCUS_ISO_TOO_LARGE'})})
    page = _open_store(app, 'modern')
    page.locator('[data-incus-iso-file]').first.set_input_files(files=[{'name': 'big.iso', 'mimeType': 'application/octet-stream',
                                                                       'buffer': b'\x00' * 1024}])
    note = page.locator('[data-incus-upload="failed"]').first
    note.wait_for(timeout=8000)
    assert 'larger than the cap of 8 GiB' in note.inner_text()
    _clean(app)


def test_runtime_pools_of_the_datastore_view_not_read_show_a_dash(open_app):
    app = open_app(layout='corporate-redesigned', refuse={('GET', '/datastores'): (
        502, {'error': 'Could not read the datastores of this cluster: timed out', 'code': 'PVE_READ_FAILED'})})
    page = _cluster(app, 'corporate-redesigned')
    _tab(page, 'corporate-redesigned', 'datastore')
    unread = page.locator('[data-incus-unread="datastores"]').first
    unread.wait_for(timeout=8000)
    assert 'Could not read the datastores' in unread.inner_text() and page.locator('[data-incus-datastores-empty]').count() == 0
    _clean(app)


# -- networks ---------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_networks_and_a_bridge_on_every_member(open_app, layout):
    app = open_app(layout=layout, status_map=ALL_ONLINE)
    page = _open_nets(app, layout)
    names = page.locator('[data-incus-net]').evaluate_all('els => els.map(e => e.dataset.incusNet)')
    assert sorted(set(names)) == ['eth0', 'incusbr0', 'incusbr1'], names
    # a network a guest is on, and a host interface, are not offered to delete
    assert page.locator('[data-incus-net-delete="incusbr0"]').count() == 0 and page.locator('[data-incus-net-delete="eth0"]').count() == 0
    assert page.locator('[data-incus-net-delete="incusbr1"]').count() == 1
    page.locator('[data-incus-net-new]').first.click()
    for bad in ('none', '-br', 'br/0'):
        page.locator('[data-incus-net-field="name"]').first.fill(bad)
        page.locator('[data-incus-net-create]').first.click()
        page.wait_for_timeout(150)
        assert page.locator('[data-incus-error="name"]').count() == 1, bad
    page.locator('[data-incus-net-field="name"]').first.fill('incusbr2')
    page.locator('[data-incus-net-field="v4"]').first.select_option('custom')
    page.locator('[data-incus-net-field="v4Addr"]').first.fill('10.70.0.0')
    page.locator('[data-incus-net-create]').first.click()
    page.wait_for_timeout(150)
    assert page.locator('[data-incus-error="v4"]').count() == 1 and app.server.writes == []
    page.locator('[data-incus-net-field="v4Addr"]').first.fill('10.70.0.1/24')
    page.locator('[data-incus-net-field="nat"]').first.uncheck()
    page.locator('[data-incus-net-field="description"]').first.fill('lab bridge')
    page.locator('[data-incus-net-create]').first.click()
    assert _wait(page, lambda: app.server.writes, 5)
    assert app.server.writes[-1] == ('POST', '/incus/networks', {'name': 'incusbr2', 'description': 'lab bridge', 'config': {
        'ipv4.address': '10.70.0.1/24', 'ipv6.address': 'none', 'ipv4.nat': 'false'}})
    page.locator('[data-incus-net-delete="incusbr1"]').first.click()
    page.locator('[data-incus-confirm-go="net"]').first.click()
    assert _wait(page, lambda: ('DELETE', '/incus/networks/incusbr1', {}) in app.server.writes, 5), app.server.writes
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_networks_that_were_not_read_show_a_dash(open_app, layout):
    app = open_app(layout=layout, refuse={('GET', '/networks'): (
        503, {'error': 'Cluster temporarily unreachable: could not read the networks of this cluster', 'code': 'PVE_UNREACHABLE',
              'offline': True})})
    page = _cloud(app, 'networks') if layout == 'cloud' else _dc_section(app, layout, 'incus-networks')
    unread = page.locator('[data-incus-unread="networks"]').first
    unread.wait_for(timeout=8000)
    assert 'could not read the networks' in unread.inner_text() and page.locator('[data-incus-nets-empty]').count() == 0
    _clean(app)


# -- what stays as it was -------------------------------------------------------------------

@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_the_proxmox_cluster_keeps_its_storage_views(open_app, layout):
    """Counterproof: the PVE cluster of the same page has its datacenter sections and no Incus panel."""
    app = open_app(layout=layout)
    page = _cluster(app, layout, 'Testi')
    _tab(page, layout, 'datacenter')
    page.wait_for_timeout(800)
    sections = page.locator('[data-dc-section]').evaluate_all('els => els.map(e => e.dataset.dcSection)')
    assert {'summary', 'cluster', 'storage', 'sdn'} <= set(sections) and not {'incus-pools', 'incus-networks'} & set(sections), sections
    assert page.locator('[data-incus-pools], [data-incus-networks]').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_sections_of_an_incus_datacenter(open_app):
    app = open_app(layout='corporate-redesigned')
    page = _cluster(app, 'corporate-redesigned')
    _tab(page, 'corporate-redesigned', 'datacenter')
    page.locator('[data-dc-section="incus-pools"]').first.wait_for(timeout=8000)
    sections = page.locator('[data-dc-section]').evaluate_all('els => els.map(e => e.dataset.dcSection)')
    assert sections == ['summary', 'incus-pools', 'incus-networks'], sections
    _clean(app)


# -- the disks a pool takes, and the word that formats them ------------------------------------

BY_ID = '/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi1'


def _by_id_disks(node):
    """sda partitioned, sdb with the by-id name Incus gives it, sdc with none (its kernel name is its source)"""
    return [_disk(node, 'sda', 24 * GIB, 'partitions'), dict(_disk(node, 'sdb'), by_id_link=BY_ID, source=BY_ID),
            _disk(node, 'sdc', 12 * GIB)]


def _btrfs(app, layout, name):
    page = _open_pools(app, layout)
    page.locator('[data-incus-pool-new]').first.click()
    page.locator('[data-incus-pool-driver="btrfs"]').first.click()
    page.locator('[data-incus-pool-field="name"]').first.fill(name)
    page.locator('[data-incus-pool-disk="incus-3"]').first.wait_for(timeout=5000)
    return page


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_disk_is_sent_by_its_stable_name_not_its_kernel_name(open_app, layout):
    """A kernel name (sdb) can be another disk after a reboot; /dev/disk/by-id is the disk itself, and the
    server finds no disk for one that is gone rather than the next one that took its name."""
    app = open_app(layout=layout, status_map=ALL_ONLINE, disks={n: _by_id_disks(n) for n in ALL_ONLINE})
    page = _btrfs(app, layout, 'fast3')
    opts = page.locator('[data-incus-pool-disk="incus-1"] option').evaluate_all('els => els.map(e => e.value)')
    assert opts == ['', BY_ID, '/dev/sdc', '-loop-'], opts
    page.locator('[data-incus-pool-disk="incus-1"]').first.select_option(BY_ID)
    page.locator('[data-incus-pool-disk="incus-2"]').first.select_option('/dev/sdc')
    page.locator('[data-incus-pool-disk="incus-3"]').first.select_option(BY_ID)
    page.locator('[data-incus-pool-field="wipe"]').first.check()
    page.locator('[data-incus-pool-create]').first.click()
    assert _wait(page, lambda: app.server.writes, 5)
    assert app.server.writes[-1][2]['members'] == {'incus-1': {'disk': BY_ID}, 'incus-2': {'disk': '/dev/sdc'},
                                                   'incus-3': {'disk': BY_ID}}
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_another_disk_or_driver_asks_the_word_to_format_again(open_app, layout):
    app = open_app(layout=layout, status_map=ALL_ONLINE, disks={n: _by_id_disks(n) for n in ALL_ONLINE})
    page = _btrfs(app, layout, 'fast5')
    for m in ('incus-1', 'incus-2', 'incus-3'):
        page.locator(f'[data-incus-pool-disk="{m}"]').first.select_option(index=1)
    wipe = page.locator('[data-incus-pool-field="wipe"]').first
    wipe.check()
    # the word was given for these disks: another one for a member is a new question
    page.locator('[data-incus-pool-disk="incus-2"]').first.select_option(index=2)
    assert not wipe.is_checked()
    page.locator('[data-incus-pool-create]').first.click()
    page.wait_for_timeout(300)
    assert app.server.writes == [] and page.locator('[data-incus-error="wipe"]').count() == 1
    wipe.check()
    # and so is another driver, the disks kept
    page.locator('[data-incus-pool-driver="lvm"]').first.click()
    assert not page.locator('[data-incus-pool-field="wipe"]').first.is_checked()
    page.locator('[data-incus-pool-field="wipe"]').first.check()
    page.locator('[data-incus-pool-create]').first.click()
    assert _wait(page, lambda: app.server.writes, 5)
    body = app.server.writes[-1][2]
    assert body['driver'] == 'lvm' and body['wipe'] is True and set(body['members']) == {'incus-1', 'incus-2', 'incus-3'}
    _clean(app)


def test_runtime_a_size_typed_for_a_loop_file_holds_no_pool_of_disks(open_app):
    """The size goes with a loop file only, and its field is gone once no member takes one: a value
    left in it does not keep the pool from going out."""
    app = open_app(layout='modern', status_map=ALL_ONLINE)
    page = _btrfs(app, 'modern', 'fast4')
    page.locator('[data-incus-pool-disk="incus-1"]').first.select_option(index=1)
    page.locator('[data-incus-pool-disk="incus-2"]').first.select_option(index=1)
    page.locator('[data-incus-pool-disk="incus-3"]').first.select_option('-loop-')
    page.locator('[data-incus-pool-field="size"]').first.fill('lots')
    page.locator('[data-incus-pool-disk="incus-3"]').first.select_option(index=1)
    assert page.locator('[data-incus-pool-field="size"]').count() == 0
    page.locator('[data-incus-pool-field="wipe"]').first.check()
    page.locator('[data-incus-pool-create]').first.click()
    assert _wait(page, lambda: app.server.writes, 5), page.locator('[data-incus-error]').all_inner_texts()
    assert 'size' not in app.server.writes[-1][2]
    _clean(app)


def test_runtime_a_pool_named_like_a_property_of_an_object_is_listed(open_app):
    pools = POOLS + _pool_rows('constructor', 'dir', 'Created', ['incus-1', 'incus-2']) + _pool_rows('toString', 'zfs', 'Created', ['incus-1'])
    app = open_app(layout='modern', pools=pools)
    page = _open_pools(app, 'modern')
    names = page.locator('[data-incus-pool]').evaluate_all('els => els.map(e => e.dataset.incusPool)')
    assert sorted(set(names)) == ['constructor', 'fast', 'local', 'toString'], names
    _clean(app)


@pytest.mark.parametrize('what', ['pool', 'net'])
def test_runtime_a_member_back_online_is_read_again_from_its_note(open_app, what):
    app = open_app(layout='modern')      # incus-3 is offline
    page = _open_pools(app, 'modern') if what == 'pool' else _open_nets(app, 'modern')
    page.locator(f'[data-incus-{what}-new]').first.click()
    note = page.locator(f'[data-incus-{what}-offline]').first
    note.wait_for(timeout=5000)
    page.locator(f'[data-incus-{what}-field="name"]').first.fill('bulk2')
    create = page.locator(f'[data-incus-{what}-create]').first
    assert create.is_disabled()
    app.server.status_map = ALL_ONLINE
    note.locator('[data-incus-retry]').click()
    assert _wait(page, lambda: page.locator(f'[data-incus-{what}-offline]').count() == 0, 5)
    assert create.is_enabled()
    _clean(app)


@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_the_dialog_takes_the_focus_keeps_it_and_gives_it_back(open_app, layout):
    app = open_app(layout=layout, status_map=ALL_ONLINE)
    page = _open_pools(app, layout)
    page.locator('[data-incus-pool-new]').first.focus()
    page.keyboard.press('Enter')
    dlg = page.locator('[data-incus-dialog="pool-create"]').first
    dlg.wait_for(timeout=5000)
    inside = '() => !!(document.activeElement && document.activeElement.closest("[data-incus-dialog=\\"pool-create\\"]"))'
    assert _wait(page, lambda: page.evaluate(inside), 3)
    # named by its heading
    assert page.evaluate('''() => { const d = document.querySelector('[data-incus-dialog="pool-create"]');
        const h = document.getElementById(d.getAttribute('aria-labelledby')); return h ? h.innerText.trim() : null; }''') \
        in say('incusPoolCreateTitle')
    for key in ['Tab'] * 14 + ['Shift+Tab'] * 14:
        page.keyboard.press(key)
        assert page.evaluate(inside), key
    page.locator('[data-incus-pool-cancel]').first.click()
    assert _wait(page, lambda: page.evaluate('() => !!(document.activeElement && document.activeElement.hasAttribute("data-incus-pool-new"))'), 3)
    _clean(app)


def test_runtime_each_field_of_the_dialogs_is_named_by_its_label(open_app):
    app = open_app(layout='modern', status_map=ALL_ONLINE)
    page = _btrfs(app, 'modern', '')
    dlg = page.locator('[data-incus-dialog="pool-create"]').first
    [name] = say('name')
    assert dlg.get_by_label(name, exact=True).get_attribute('data-incus-pool-field') == 'name'
    [desc] = say('description')
    assert dlg.get_by_label(desc, exact=True).get_attribute('data-incus-pool-field') == 'description'
    [disk_of] = say('incusPoolDiskOf')
    assert dlg.get_by_label(disk_of.replace('{member}', 'incus-2'), exact=True).get_attribute('data-incus-pool-disk') == 'incus-2'
    # what is wrong with a field describes it
    page.locator('[data-incus-pool-create]').first.click()
    err = dlg.locator('[data-incus-error="name"]').first
    err.wait_for(timeout=3000)
    said = dlg.get_by_label(name, exact=True).get_attribute('aria-describedby') or ''
    assert err.get_attribute('id') in said.split(), said
    page.locator('[data-incus-pool-cancel]').first.click()
    page.locator('[data-dc-section="incus-networks"]').first.click()
    page.locator('[data-incus-networks="ok"]').first.wait_for(timeout=8000)
    page.locator('[data-incus-net-new]').first.click()
    net = page.locator('[data-incus-dialog="net-create"]').first
    net.wait_for(timeout=5000)
    [v4] = say('incusNetV4')
    assert net.get_by_label(v4, exact=True).first.get_attribute('data-incus-net-field') == 'v4'
    _clean(app)


def _said_by(page, el):
    """The texts the ids of an element's aria-describedby name"""
    ids = (el.get_attribute('aria-describedby') or '').split()
    return [page.locator(f'[id="{i}"]').first.inner_text().strip() for i in ids]


def test_runtime_the_driver_choice_and_the_address_controls_are_described_too(open_app):
    """Not one input of its own: the radiogroup of the drivers, and the select of an address with the
    input beside it, are described by the hint and the error of their field as well."""
    app = open_app(layout='modern', status_map=ALL_ONLINE)
    page = _btrfs(app, 'modern', '')
    dlg = page.locator('[data-incus-dialog="pool-create"]').first
    [disk_hint] = say('incusPoolDriverDiskHint')
    assert _said_by(page, dlg.locator('[role="radiogroup"]').first) == [disk_hint]
    page.locator('[data-incus-pool-cancel]').first.click()
    page.locator('[data-dc-section="incus-networks"]').first.click()
    page.locator('[data-incus-networks="ok"]').first.wait_for(timeout=8000)
    page.locator('[data-incus-net-new]').first.click()
    net = page.locator('[data-incus-dialog="net-create"]').first
    net.wait_for(timeout=5000)
    v4 = net.locator('[data-incus-net-field="v4"]').first
    [auto] = say('incusNetAutoHint')
    assert _said_by(page, v4) == [auto]
    net.locator('[data-incus-net-field="name"]').first.fill('incusbr2')
    v4.select_option('custom')
    addr = net.locator('[data-incus-net-field="v4Addr"]').first
    addr.fill('10.70.0.0')
    net.locator('[data-incus-net-create]').first.click()
    err = net.locator('[data-incus-error="v4"]').first
    err.wait_for(timeout=3000)
    said = err.inner_text().strip()
    assert said and _said_by(page, addr) == [said] and _said_by(page, v4) == [said]
    assert addr.get_attribute('aria-invalid') == 'true' and v4.get_attribute('aria-invalid') == 'true'
    _clean(app)


# -- what is listed of a pool, and of which member -----------------------------------------------

def _hold(page, pattern, method):
    """Requests of `method` to a URL matching `pattern` are kept, not answered; the rest goes on to the fake."""
    held = []

    def on(route):
        if route.request.method == method:
            held.append(route)
        else:
            route.fallback()
    page.route(re.compile(pattern), on)
    return held


def test_runtime_the_rows_of_one_member_are_not_shown_under_another(open_app):
    app = open_app(layout='modern')
    page = _open_store(app, 'modern')
    page.locator('[data-incus-vol-delete="local/alpine-virt.iso"]').first.wait_for(timeout=5000)
    held = _hold(page, r'.*/datastores/local/content\?node=incus-2$', 'GET')
    page.locator('[data-incus-store="local@incus-2"]').first.click()
    assert _wait(page, lambda: held, 5)
    # read but not answered yet: what incus-1 has is not offered to delete as incus-2's
    page.wait_for_timeout(300)
    assert page.locator('[data-incus-vol]').count() == 0 and page.locator('[data-incus-vol-delete]').count() == 0
    held[0].fallback()
    page.locator('[data-incus-content="ok"]').first.wait_for(timeout=5000)
    _clean(app)


def test_runtime_an_upload_that_ends_after_the_member_changed_reads_nothing_of_the_old_one(open_app):
    app = open_app(layout='modern')
    page = _open_store(app, 'modern')
    held = _hold(page, r'.*/datastores/local/upload$', 'POST')
    page.locator('[data-incus-iso-file]').first.set_input_files(files=[{'name': 'late.iso', 'mimeType': 'application/octet-stream',
                                                                       'buffer': b'\x00' * 2048}])
    assert _wait(page, lambda: held, 5)
    page.locator('[data-incus-store="local@incus-2"]').first.click()
    assert _wait(page, lambda: any(u.endswith('/content?node=incus-2') for u in app.server.urls), 5)
    page.locator('[data-incus-content="ok"]').first.wait_for(timeout=5000)
    before = [u for u in app.server.urls if u.endswith('/content?node=incus-1')]
    held[0].fallback()
    page.locator('[data-incus-upload="ok"]').first.wait_for(timeout=8000)
    page.wait_for_timeout(800)
    assert [u for u in app.server.urls if u.endswith('/content?node=incus-1')] == before
    assert page.locator('[data-incus-store="local@incus-2"]').first.get_attribute('aria-selected') == 'true'
    _clean(app)


def test_runtime_a_pool_picked_in_the_sidebar_opens_on_its_member(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.evaluate("() => localStorage.setItem('pegaprox-sidebar-view', 'datastores')")
    page.reload(wait_until='load')
    app.wait_for_app()
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    for member in ('incus-2', 'incus-1', 'incus-2'):
        page.locator(f'[data-cr-ds-tree="i1"] [data-cr-ds-node="local@{member}"]').first.click()
        tab = page.locator(f'[data-incus-store="local@{member}"]').first
        tab.wait_for(timeout=8000)
        assert _wait(page, lambda: tab.get_attribute('aria-selected') == 'true', 5), member
    assert any(u.endswith('/content?node=incus-2') for u in app.server.urls)
    _clean(app)


# -- source rules ------------------------------------------------------------------------------

def _part(name, start):
    with open(f'{ROOT}/web/src/{name}', encoding='utf-8') as fh:
        src = fh.read()
    return src[src.index(start):]


def test_the_views_keep_the_house_rules_and_their_classes_are_in_the_build():
    parts = [_part('storage.js', '        // LW Dec 2026 (#542) - Incus: the pools and their volumes'),
             _part('networking.js', '        // LW Dec 2026 (#542) - Incus: the networks of the cluster')]
    for part in parts:
        assert DASHES[0] not in part and DASHES[1] not in part
        assert not any(v in part.lower() for v in VENDORS)
    with open(f'{ROOT}/static/css/tailwind.min.css', encoding='utf-8') as fh:
        css = fh.read()
    with open(f'{ROOT}/web/index.html.original', encoding='utf-8') as fh:
        css += fh.read()
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = set()
    for part in parts:
        names |= _classes(part)
    missing = sorted(n for n in names if n not in have)
    assert not missing, missing


def test_the_bundle_was_rebuilt():
    with open(f'{ROOT}/web/index.html', encoding='utf-8') as fh:
        bundle = fh.read()
    for needle in ('function IncusPoolCreateDialog(', 'function IncusNetworkCreateDialog(', 'function IncusDatastoreTab(',
                   '/incus/storage-pools/options', 'data-incus-pool-disk', 'data-dc-section'):
        assert needle in bundle, needle
