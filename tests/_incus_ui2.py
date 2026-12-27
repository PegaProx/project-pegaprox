"""The fake server of the phase 2 views of an Incus guest and member (#542, S8): what the routes of the
configuration, the devices, the snapshots, the console and the member tabs answer, on top of the
phase 1 fake of test_incus_cluster_views_ui.py (which refuses every other route as the gate does).

Shapes as the manager gives them: GET .../config as IncusGuestsMixin.get_vm_config (incus.local,
incus.from_profiles, disk and NIC rows with local), the writes as the _incus_write arm of the routes
({message, task?} or {error, code} with the manager's status), the snapshot rows of S4 (name,
description, snaptime, vmstate, expires_at), the guest-permissions answer with vm.exec on an Incus
cluster. Every write is kept in .writes as (method, path below /api/clusters/i1, query, body).
LW Dec 2026
"""
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from test_ha_ui import _App, _read
from test_incus_cluster_views_ui import GIB, NOW, _IncusServer, _config

_SEG = r'[^/]+'
GUEST_PERMS = ['vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.config', 'vm.snapshot', 'vm.backup', 'vm.clone',
               'vm.migrate', 'vm.delete']


def say(key):
    """What the page shows for a key: its English text in translations.js, as a set of one (the
    callers test `any(s in text for s in say(k))`). A key that is not there fails here, so a page
    that shows the bare key never passes."""
    src = _read('web', 'src', 'translations.js')
    en = src[src.index('            en: {'):src.index('            zh: {')]
    m = re.search(r"^ {16}%s: '((?:[^'\\]|\\.)*)'," % re.escape(key), en, re.M)
    assert m, f'{key} is not in the English block of web/src/translations.js'
    return {m.group(1).replace("\\'", "'")}


def config2(g):
    """GET .../config of an Incus guest in phase 2: limits.cpu and user.note its own, limits.memory from
    the default profile, the root disk and a data volume its own (a VM: the CD-ROM too), eth0 the profile's."""
    cfg = _config(g)
    vm = g['type'] == 'qemu'
    own = {'limits.cpu': '2', 'user.note': 'from the lab', 'volatile.uuid': g['uuid'], 'image.os': 'Debian'}
    profile = {'limits.memory': '2GiB', 'snapshots.schedule': '@daily'}
    devs_own = {'root': {'type': 'disk', 'pool': 'local', 'path': '/', 'size': '10GiB'},
                'data': dict({'type': 'disk', 'pool': 'local', 'source': 'data1'}, **({} if vm else {'path': '/data'}))}
    if vm:
        devs_own['cdrom'] = {'type': 'disk', 'pool': 'local', 'source': 'alpine-virt'}
    devs_profile = {'eth0': {'type': 'nic', 'network': 'incusbr0', 'name': 'eth0'}}
    disks = [{'id': 'data', 'storage': 'local', 'path': '' if vm else '/data', 'size': '', 'size_bytes': None,
              'volume': 'data1', 'host_path': False, 'boot_priority': '', 'root': False, 'media': 'disk', 'local': True},
             {'id': 'root', 'storage': 'local', 'path': '/', 'size': '10GiB', 'size_bytes': 10 * GIB, 'volume': '',
              'host_path': False, 'boot_priority': '', 'root': True, 'media': 'disk', 'local': True}]
    if vm:
        disks.insert(0, {'id': 'cdrom', 'storage': 'local', 'path': '', 'size': '', 'size_bytes': None,
                         'volume': 'alpine-virt', 'host_path': False, 'boot_priority': '', 'root': False,
                         'media': 'cdrom', 'local': True})
    cfg['disks'] = disks
    cfg['networks'] = [{'id': 'eth0', 'network': 'incusbr0', 'nictype': '', 'parent': '', 'name': 'eth0',
                        'hwaddr': '00:16:3e:aa:bb:cc', 'mtu': '', 'ipv4': '', 'ipv6': '', 'limits_max': '', 'local': False}]
    expanded = dict(profile, **own)
    inc = cfg['incus']
    inc.update(config=dict(own), expanded_config=expanded, devices=dict(devs_own),
               expanded_devices=dict(devs_own, **devs_profile),
               local={'config': dict(own), 'devices': dict(devs_own)},
               from_profiles={'config': sorted(profile), 'devices': ['eth0']})
    cfg['raw'] = dict(own)
    return cfg


SNAPS = [{'name': 'snap0', 'description': 'before the update', 'snaptime': NOW - 7200, 'vmstate': 0, 'expires_at': None},
         {'name': 'snap1', 'description': '', 'snaptime': NOW - 600, 'vmstate': 1, 'expires_at': NOW + 86400 * 14}]
# the rows of the member reads as incus_nodes.get_storages, incus_storage.get_node_disks and get_iso_list
# and incus_network.get_member_networks give them (.../network: managed or not; .../networks, the NIC
# dialogs' get_network_list, has the managed ones only)
POOLS = [{'storage': 'local', 'node': 'incus-1', 'type': 'dir', 'status': 'available', 'pool_status': 'Created',
          'used': 6 * GIB, 'total': 24 * GIB, 'avail': 18 * GIB, 'active': 1, 'enabled': 1, 'shared': False},
         {'storage': 'fast', 'node': 'incus-1', 'type': 'btrfs', 'status': 'available', 'pool_status': 'Created',
          'used': GIB, 'total': 10 * GIB, 'avail': 9 * GIB, 'active': 1, 'enabled': 1, 'shared': False}]
DISKS = [{'devpath': '/dev/sda', 'name': 'sda', 'size': 24 * GIB, 'model': 'QEMU HARDDISK', 'type': 'hdd', 'used': 'partitions',
          'free': False},
         {'devpath': '/dev/sdb', 'name': 'sdb', 'size': 10 * GIB, 'model': 'QEMU HARDDISK', 'type': 'hdd', 'used': None, 'free': True}]
NETS = [{'iface': 'incusbr0', 'name': 'incusbr0', 'type': 'bridge', 'managed': True, 'active': True, 'status': 'Created',
         'cidr': '10.61.0.1/24'},
        {'iface': 'incusbr1', 'name': 'incusbr1', 'type': 'bridge', 'managed': True, 'active': True, 'status': 'Created',
         'cidr': '10.62.0.1/24'},
        {'iface': 'enp1s0', 'name': 'enp1s0', 'type': 'physical', 'managed': False, 'active': True, 'status': '', 'cidr': ''}]
ISOS = [{'volid': 'local:custom/alpine-virt', 'iso': 'local/alpine-virt', 'name': 'alpine-virt', 'storage': 'local',
         'size': 64 * 1024 ** 2},
        {'volid': 'local:custom/debian-13-netinst', 'iso': 'local/debian-13-netinst', 'name': 'debian-13-netinst',
         'storage': 'local', 'size': 700 * 1024 ** 2}]
WRITE_OK = {'message': 'done', 'task': None}


class ByMember:
    """A member read (storage, disks, network, networks, isos in reads=) that answers by the member the request
    names: rows(member) gives the body, or (status, body). MK Dec 2026"""

    def __init__(self, rows):
        self.rows = rows


class Phase2Server(_IncusServer):
    """_IncusServer with the routes of the views let through.

    exec_ok: the guest-permissions answer names vm.exec. reads: {what: (status, body)} for GET
    .../config, .../snapshots and the member reads (storage, disks, network, networks, isos) instead of the
    good answer. answers: {(method, regex on the path below the cluster): (status, body)} for a write."""

    def __init__(self, exec_ok=False, reads=None, answers=None, **kw):
        super().__init__(**kw)
        self.exec_ok = exec_ok
        self.reads = dict(reads or {})
        self.answers = dict(answers or {})
        self.writes = []
        self.snaps = {g['vmid']: [dict(s) for s in SNAPS] for g in self.guests}
        self.extra.setdefault(('POST', '/api/ws/token'), (200, {'token': 'wstok'}))

    def _read_of(self, what, good, member=None):
        got = self.reads.get(what)
        if isinstance(got, ByMember):
            got = got.rows(member)
            got = got if isinstance(got, tuple) else (200, got)
        elif callable(got):
            got = got()
        return got if got is not None else (200, good)

    def _incus(self, method, sub, body):
        url = self.urls[-1] if self.urls else ''
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        if method == 'GET' and sub == '/guest-permissions':
            if 'guest-permissions' in self.reads:
                return self._read_of('guest-permissions', None)
            perms = GUEST_PERMS + (['vm.exec'] if self.exec_ok else [])
            if 'vmid' in query:
                return 200, {'vmid': int(query['vmid']), 'permissions': perms}
            return 200, {'all': perms, 'guests': {}}
        if method == 'GET' and sub == '/tasks' and 'tasks' in self.reads:
            return self._read_of('tasks', None)
        if method == 'GET' and sub == '/nodes-status':
            return 200, [{'node': n, 'status': m['status']} for n, m in self.status_map.items()]
        m = re.fullmatch(rf'/vms/{_SEG}/(qemu|lxc)/(\d+)/(config|snapshots)', sub)
        if method == 'GET' and m:
            g = self._guest(m.group(2))
            if g is None or g['type'] != m.group(1):
                return 404, {'error': f'VM {m.group(2)} not found'}
            if m.group(3) == 'config':
                return self._read_of('config', config2(g))
            return self._read_of('snapshots', self.snaps.get(g['vmid'], []))
        m = re.fullmatch(rf'/nodes/({_SEG})/(storage|disks|network|networks|isos)', sub)
        if method == 'GET' and m and m.group(1) in self.status_map:
            good = {'storage': POOLS, 'disks': DISKS, 'network': NETS, 'networks': [n for n in NETS if n['managed']],
                    'isos': ISOS}[m.group(2)]
            return self._read_of(m.group(2), good, m.group(1))
        if method in ('PUT', 'POST', 'DELETE') and re.match(rf'/vms/{_SEG}/(qemu|lxc)/\d+(/|$)', sub) \
                and not re.fullmatch(rf'/vms/{_SEG}/(qemu|lxc)/\d+/(start|stop|shutdown|reboot|reset|suspend|resume)', sub):
            self.writes.append((method, sub, query, body))
            for (am, rx), got in self.answers.items():
                if am == method and re.search(rx, sub):
                    return got
            return 200, dict(WRITE_OK)
        return super()._incus(method, sub, body)


class Term:
    """The page's terminal socket, played here: the URL it opened, what it sent, and what to send it.
    The mock takes the sockets of documents loaded after it, so the page loads once more."""

    def __init__(self, app, first=('{"status":"connected"}', 'incus-guest login: ')):
        self.sockets = []
        self.first = list(first)
        app.page.route_web_socket(re.compile(r'.*/termwebsocket.*'), self._on)
        app.page.reload(wait_until='load')
        app.wait_for_app()

    def _on(self, ws):
        rec = {'url': ws.url, 'sent': [], 'ws': ws}
        self.sockets.append(rec)
        ws.on_message(lambda m: rec['sent'].append(m))
        for frame in self.first:
            ws.send(frame)

    def query(self, i=-1):
        return {k: v[0] for k, v in parse_qs(urlsplit(self.sockets[i]['url']).query).items()}


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, Phase2Server(**kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()
