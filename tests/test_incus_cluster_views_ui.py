"""An Incus cluster in the views of the web UI (#542, phase 1): its members and instances.

A member opens with Summary, Performance, Tasks and Timeline and says it is an Incus member: no
network, disks, repositories, shell, Ceph or subscription, no node actions in Corporate
Redesigned. Its summary has the Incus version and the member's roles, the CPU named for what it is
(the guests' share of the cores) and no root file system, which Incus does not report. An
instance shows its type, project, profiles and addresses, its power buttons and its load; no
console, configuration, snapshots, migration, clone or delete, and HA stays Proxmox VE's. The
Corporate Redesigned page of updates says that Incus has none of it here, Insights and the hardening
of Automation are not offered (LW Dec 2026), and the Cloud layout keeps its blueprints to Proxmox VE.

The fake server answers the Incus cluster the way the route gate does (pegaprox/core/incus_routes.py):
the routes of the read path and power with the shapes of the Incus manager (incus_nodes.py,
incus_guests.py, incus_metrics.py), every other route of the cluster with 400 NOT_ON_INCUS. A view
that asks one of those anyway is caught by the list of refusals. Runtime tests drive the built
bundle in headless Chromium against the fake server of tests/test_ha_ui.py. LW Dec 2026
"""
import json
import os
import re
import time

import pytest

from test_ha_ui import BASE, CLUSTER, NODE_METRICS, VM, _App, _FakeServer, _blocks, _classes, _read, browser  # noqa: F401


def incus_flag(name):
    """Whether web/src/constants.js lists the Incus feature (phase 4b: hardware, compliance)."""
    src = _read('web', 'src', 'constants.js')
    block = src[src.index('const INCUS_FEATURES = {'):src.index('const incusCan')]
    return re.search(rf'^\s*{re.escape(name)}: \[', block, re.M) is not None


GIB = 1024 ** 3
NOW = int(time.time())
INCUS = dict(CLUSTER, id='i1', name='Lab', display_name='Lab', host='10.0.0.61', cluster_type='incus')
MEMBERS = ('incus-1', 'incus-2', 'incus-3')


def _member(name, cpu=12.5, mem=(3 * GIB, 8 * GIB), online=True, roles=('database',)):
    """One entry of GET .../metrics, as IncusNodesMixin._compose_nodes builds the status map."""
    used, total = mem
    return {'status': 'online' if online else 'offline', 'cpu_percent': cpu if online else 0,
            'mem_percent': round(used / total * 100, 2) if online else 0, 'mem_used': used if online else 0,
            'mem_total': total, 'disk_used': None, 'disk_total': None, 'disk_percent': None,
            'netin': 1200.0 if online else 0, 'netout': 800.0 if online else 0,
            'score': round(cpu + used / total * 100, 2) if online else 0, 'uptime': 86400 if online else 0,
            'loadavg': [0.42, 0.31, 0.2] if online else [],
            'cpuinfo': {'cpus': 4, 'cores': 4, 'sockets': 1, 'model': 'AMD EPYC 7302P'},
            'pveversion': 'Incus 7.0.2', 'kversion': '', 'arch': 'x86_64', 'maintenance_mode': False,
            'maintenance_task': None, 'maintenance_acknowledged': False, 'is_updating': False, 'update_task': None,
            'offline': not online, 'cpu_basis': 'guests', 'incus_status': 'Online' if online else 'Offline',
            'message': 'Fully operational' if online else 'No heartbeat for 40s', 'swap_total': GIB if online else 0,
            'swap_used': 128 * 1024 ** 2 if online else 0, 'roles': list(roles)}


STATUS_MAP = {'incus-1': _member('incus-1', roles=('database-leader', 'database')),
              'incus-2': _member('incus-2', cpu=30.0),
              'incus-3': _member('incus-3', online=False)}


def _guest(vmid, name, kind, node, status, project='default', ips=(), **kw):
    """One row of GET .../resources, as IncusGuestsMixin._compose_guests builds it."""
    running = status in ('running', 'paused')
    row = {'id': f'{kind}/{vmid}', 'vmid': vmid, 'name': name, 'type': kind, 'status': status, 'node': node,
           'cpu': 0.05 if running else 0.0, 'maxcpu': 2, 'mem': 512 * 1024 ** 2 if running else 0, 'maxmem': 2 * GIB,
           'disk': GIB if running else 0, 'maxdisk': 10 * GIB, 'uptime': 7200 if running else 0, 'netin': 1000,
           'netout': 500, 'diskread': 0, 'diskwrite': 0, 'template': 0, 'tags': '', 'lock': '', 'project': project,
           'uuid': f'5f2c{vmid:04d}-0000-4000-8000-00000000{vmid:04d}',
           'incus_status': {'running': 'Running', 'stopped': 'Stopped', 'paused': 'Frozen'}[status],
           'cpu_percent': 5.0 if running else 0, 'mem_percent': 25.0 if running else 0, 'disk_percent': 10.0 if running else 0}
    if ips:
        row['ip'] = ips[0]
        row['ip_addresses'] = list(ips)
    row.update(kw)
    return row


WEB1 = _guest(100, 'web1', 'lxc', 'incus-1', 'running', ips=('10.61.0.10',))
WEB1_A = _guest(101, 'web1', 'lxc', 'incus-2', 'running', project='tenant-a')
VM1 = _guest(102, 'vm1', 'qemu', 'incus-2', 'running')
ALP1 = _guest(103, 'alp1', 'lxc', 'incus-1', 'stopped')
COLD = _guest(104, 'cold1', 'lxc', 'incus-1', 'paused')
GUESTS = [WEB1, WEB1_A, VM1, ALP1, COLD]


def _config(g, profiles=('default',), description=''):
    """GET .../config of an Incus guest (IncusGuestsMixin.get_vm_config)."""
    itype = 'virtual-machine' if g['type'] == 'qemu' else 'container'
    cfg = {'limits.cpu': '2', 'limits.memory': '2GiB', 'volatile.uuid': g['uuid'], 'image.os': 'Debian'}
    return {
        'vmid': g['vmid'], 'node': g['node'], 'type': g['type'], 'name': g['name'], 'project': g['project'], 'uuid': g['uuid'],
        'status': {'status': g['status'], 'incus_status': g['incus_status']},
        'general': {'name': g['name'], 'description': description, 'tags': '', 'hostname': g['name'], 'project': g['project']},
        'hardware': {'cores': 2, 'sockets': 1, 'memory': 2048, 'cpu_limit': '2', 'memory_limit': '2GiB', 'architecture': 'x86_64'},
        'options': {'onboot': 0, 'ostype': 'Debian', 'osrelease': 'trixie', 'protection': 0},
        'disks': [{'id': 'root', 'storage': 'local', 'path': '/', 'size': '10GiB', 'size_bytes': 10 * GIB, 'volume': '',
                   'host_path': False, 'boot_priority': '', 'root': True, 'media': 'disk'}],
        'networks': [{'id': 'eth0', 'network': 'incusbr0', 'nictype': '', 'parent': '', 'name': 'eth0',
                      'hwaddr': '00:16:3e:aa:bb:cc', 'mtu': '', 'ipv4': ''}],
        'unused_disks': [], 'raw': dict(cfg),
        'incus': {'name': g['name'], 'project': g['project'], 'uuid': g['uuid'], 'type': itype, 'location': g['node'],
                  'architecture': 'x86_64', 'profiles': list(profiles), 'description': description,
                  'created_at': '2026-12-20T10:15:00.123456789Z', 'last_used_at': '2026-12-22T08:00:00Z',
                  'ephemeral': False, 'stateful': False, 'config': dict(cfg), 'expanded_config': dict(cfg),
                  'devices': {}, 'expanded_devices': {}},
        'lock': {'locked': False},
    }


def _guest_info(g, ips=('10.61.0.10', 'fd42::10'), agent=True):
    """GET .../guest-info of an Incus guest (IncusGuestsMixin.get_guest_info)."""
    vm = g['type'] == 'qemu'
    if vm and not agent:
        return {'success': True, 'agent_running': False, 'is_lxc': False, 'hostname': None, 'os_pretty_name': None,
                'os_id': None, 'os_version': None, 'os_kernel': None, 'kernel_version': None, 'ip_addresses': [],
                'interfaces': [], 'processes': 0, 'project': g['project'], 'name': g['name'], 'incus_status': 'Running'}
    return {'success': True, 'agent_running': vm, 'is_lxc': not vm, 'hostname': g['name'],
            'os_pretty_name': 'Debian 13', 'os_id': 'debian', 'os_version': '13', 'os_kernel': '6.12.57',
            'kernel_version': '6.12.57', 'ip_addresses': list(ips),
            'interfaces': [{'name': 'eth0', 'mac': '00:16:3e:aa:bb:cc', 'state': 'up', 'host_name': 'veth1',
                            'ips': [{'address': ips[0], 'family': 'ipv4', 'prefix': '24'}]}],
            'processes': 12, 'project': g['project'], 'name': g['name'], 'incus_status': 'Running'}


STAMPS = [NOW - 60 * (69 - i) for i in range(70)]


def _series(base, gaps=()):
    return [None if i in gaps else round(base + (i % 7) * 0.5, 2) for i in range(70)]


def _guest_rrd(g, timeframe='hour'):
    """GET .../rrd/<timeframe> (incus_metrics.guest_rrd)."""
    return {'timeframe': timeframe, 'vmid': g['vmid'], 'node': g['node'], 'type': g['type'], 'timestamps': STAMPS,
            'metrics': {'cpu': _series(4), 'memory': _series(25), 'disk_read': _series(1000), 'disk_write': _series(2000),
                        'net_in': _series(900), 'net_out': _series(400)}}


def _node_rrd(node, timeframe='hour'):
    """GET .../nodes/<n>/rrddata (incus_metrics.node_rrd): no iowait, no root file system."""
    gaps = [None] * 70
    return {'timeframe': timeframe, 'node': node, 'timestamps': STAMPS,
            'metrics': {'cpu': _series(12), 'memory': _series(40), 'swap': _series(10), 'loadavg': _series(0.4),
                        'net_in': _series(1.2), 'net_out': _series(0.8), 'iowait': list(gaps), 'rootfs': list(gaps)}}


def _summary(node):
    """GET .../nodes/<n>/summary (IncusNodesMixin.get_node_summary)."""
    st = STATUS_MAP[node]
    online = st['status'] == 'online'
    return {'node': node, 'status': st['status'], 'uptime': st['uptime'], 'cpu': st['cpu_percent'] / 100, 'cpu_basis': 'guests',
            'cpuinfo': dict(st['cpuinfo']), 'memory': {'total': st['mem_total'], 'used': st['mem_used'],
                                                        'free': st['mem_total'] - st['mem_used']},
            'swap': {'total': st['swap_total'], 'used': st['swap_used'], 'free': st['swap_total'] - st['swap_used']},
            'loadavg': st['loadavg'], 'kversion': '6.12.57+deb13-amd64' if online else '',
            'os': 'Debian GNU/Linux 13' if online else '', 'pveversion': 'Incus 7.0.2', 'incus_version': '7.0.2',
            'incus_status': st['incus_status'], 'message': st['message'], 'roles': list(st['roles']),
            'architecture': 'x86_64', 'processes': 211 if online else 0,
            'storage_pools': [{'pool': 'local', 'used': 6 * GIB, 'total': 24 * GIB}] if online else [],
            'maintenance_mode': False}


TASKS = [{'upid': '0c6cf0f6-1d8f-4a51-9d02-5e1c2b9c1a10', 'type': 'start', 'status': 'OK', 'exitstatus': 'OK',
          'starttime': NOW - 600, 'endtime': NOW - 598, 'user': 'admin', 'id': '100', 'node': 'incus-1'}]
DC_STATUS = {'cluster': {'name': 'Lab', 'quorate': None, 'standalone': False, 'version': 0, 'cluster_type': 'incus'},
             'nodes': {'online': 2, 'offline': 1, 'total': 3},
             'guests': {'vms': {'running': 1, 'stopped': 0, 'total': 1}, 'containers': {'running': 3, 'stopped': 1, 'total': 4}},
             'resources': {'cpu': {'total': 12, 'used': 1.7, 'percent': 14.2},
                           'memory': {'total': 24 * GIB, 'used': 9 * GIB, 'percent': 37.5},
                           'storage': {'total': 48 * GIB, 'used': 12 * GIB, 'percent': 25.0}},
             'cpu_basis': 'guests', 'hardware': None}

# the routes of an Incus cluster the gate lets through (INCUS_ENDPOINTS, plus power and tasks of stage 4)
_SEG = r'[^/]+'
POWER_ACTIONS = ('start', 'stop', 'shutdown', 'reboot', 'reset', 'suspend', 'resume')
_POWER = re.compile(rf'/vms/({_SEG})/(qemu|lxc)/(\d+)/({"|".join(POWER_ACTIONS)})')


class _IncusServer(_FakeServer):
    """The fake of test_ha_ui with an Incus cluster i1 behind the route gate."""

    def __init__(self, guests=None, status_map=None, agent=True, power=None, rules=(), dc_status=None, **kw):
        kw.setdefault('role', 'standalone')
        kw.setdefault('clusters', [CLUSTER, INCUS])
        kw.setdefault('resources', [VM])
        kw.setdefault('metrics', NODE_METRICS)
        super().__init__(**kw)
        self.guests = [dict(g) for g in (GUESTS if guests is None else guests)]
        self.status_map = status_map or STATUS_MAP
        self.agent = agent
        self.power = power          # (status, body) of a power request, None: the Incus manager's success
        # LW Dec 2026 - the alert rules of the cluster (the gate lets them through since 08176649), and the
        # datacenter status when a test needs another one
        self.rules = [dict(r) for r in rules]
        self.dc_status = DC_STATUS if dc_status is None else dc_status
        self.refused = []           # (method, path) answered NOT_ON_INCUS
        self.powered = []           # (method, path, body) of the power requests

    def _guest(self, vmid):
        return next((g for g in self.guests if g['vmid'] == int(vmid)), None)

    def _incus(self, method, sub, body):
        """(status, body) of a route the gate lets through, None for one it refuses."""
        if method == 'GET':
            if sub == '/metrics':
                return 200, self.status_map
            if sub in ('/resources', '/vms'):
                return 200, self.guests
            if sub == '/datacenter/status':
                return 200, self.dc_status
            if sub == '/alerts':
                return 200, {'alerts': self.rules}
            if sub == '/tasks':
                return 200, TASKS
            m = re.fullmatch(rf'/nodes/({_SEG})/(summary|rrddata|tasks|metrics-history)', sub)
            if m and m.group(1) in self.status_map:
                node, what = m.groups()
                if what == 'summary':
                    return 200, _summary(node)
                if what == 'tasks':
                    return 200, [x for x in TASKS if x['node'] == node]
                return 200, _node_rrd(node)
            m = re.fullmatch(rf'/vms/{_SEG}/(qemu|lxc)/(\d+)/(config|guest-info|rrd/\w+)', sub)
            if m:
                g = self._guest(m.group(2))
                if g is None or g['type'] != m.group(1):
                    return 404, {'error': f'VM {m.group(2)} not found'}
                if m.group(3) == 'config':
                    return 200, _config(g)
                if m.group(3) == 'guest-info':
                    return 200, _guest_info(g, agent=self.agent)
                return 200, _guest_rrd(g, m.group(3).split('/')[1])
            m = re.fullmatch(r'/vms/(\d+)/metrics-history', sub)
            if m and self._guest(m.group(1)):
                return 200, _guest_rrd(self._guest(m.group(1)))
            return None
        if method == 'POST':
            m = _POWER.fullmatch(sub)
            if m and self._guest(m.group(3)):
                self.powered.append((method, f'/api/clusters/i1{sub}', body))
                if self.power:
                    return self.power
                return 200, {'message': f'{m.group(4)} successful for VM {m.group(3)}',
                             'data': '7b1f2a3c-4d5e-4f60-8a9b-0c1d2e3f4a5b'}
        return None

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        m = re.fullmatch(r'/api/clusters/i1(/.*)?', path)
        if not req.url.startswith(BASE) or not m or not m.group(1):
            return super().handle(route)
        self.calls.append((req.method, path))
        self.urls.append(req.url)
        try:
            body = json.loads(req.post_data) if req.post_data else {}
        except Exception:
            body = {}
        if req.method != 'GET':
            self.bodies.setdefault(path, []).append(body)
        got = self._incus(req.method, m.group(1), body)
        if got is None:
            self.refused.append((req.method, path))
            got = (400, {'error': 'Not available on an Incus cluster', 'code': 'NOT_ON_INCUS'})
        return route.fulfill(status=got[0], body=json.dumps(got[1]), headers={'Content-Type': 'application/json'})


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, _IncusServer(**kw))
        # the power confirmations (#147) are answered yes
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _wait(page, cond, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        page.wait_for_timeout(100)
    return cond()


def _kv(text):
    """'Label: value' of a fact, whatever the spacing the layout gives its two spans."""
    label, _, value = text.partition(':')
    return f'{label.strip()}: {value.strip()}'


# what the dashboard itself polls for the selected cluster (dashboard.js, ui.js), refused by the gate and taken
# as nothing there: not a read of the member or instance views
DASHBOARD_READS = {'datastores', 'guest-permissions', 'ha/status', 'migrations', 'networks', 'pools', 'vms-backup-status',
                   'active-alerts', 'health', 'insights/forecast'}


def _refused(app):
    """The refusals of the gate a view ran into, by route (the numbers of a path folded)."""
    return sorted({(m, re.sub(r'/\d+(/|$)', r'/N\1', p)) for m, p in app.server.refused
                   if p[len('/api/clusters/i1/'):] not in DASHBOARD_READS})


def _modern_cluster(app, name='Lab'):
    page = app.page
    # exact: the standby banner says "available"
    page.get_by_text(name, exact=True).first.click()
    page.get_by_text('incus-1').first.wait_for(timeout=8000)
    page.wait_for_timeout(300)
    return page


def _modern_guest(app, name):
    """Resources > compact view > the guest: the detail panel of the Modern layout."""
    page = _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.locator('button[title="Compact View"]').first.click()
    page.get_by_text(name, exact=True).first.wait_for(timeout=8000)
    page.get_by_text(name, exact=True).first.click()
    panel = page.locator('[data-vm-detail-panel]')
    panel.wait_for(timeout=8000)
    return panel


def _cr_guest(app, name):
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text=name).first.click()
    page.locator('[data-cr-objhead]').first.wait_for(timeout=10000)
    return page


# -- source ------------------------------------------------------------------------------------

def _src(name):
    return _read('web', 'src', name)


KEYS = ['incusMember', 'incusGuestCpu', 'incusGuestCpuHint', 'incusVersion', 'incusMemberStatus', 'incusArchitecture',
        'incusProcesses', 'incusStoragePools', 'incusNoRootFs', 'incusPerfNotReported',
        'incusUpdatesNa', 'incusHardenNa', 'incusInsightsNa', 'incusInstance', 'incusType', 'incusTypeVm',
        'incusTypeContainer', 'incusProject', 'incusProfiles', 'incusStatusLabel', 'incusCreated', 'incusAgentDown',
        # LW Dec 2026 - one line under a guest and a member, beside the Tech Preview badge (was incusGuestPreview and
        # incusNodePreview, a paragraph each)
        'incusPreviewHa']
VIEW_FILES = ('node_modals.js', 'vm_modals.js', 'vm_config.js', 'cr_perf.js', 'cr_updates.js', 'cr_harden.js',
              'cr_node.js', 'cr_views.js', 'cr_alerts.js', 'cr_reports.js', 'cr_vm.js')


def test_every_key_of_the_views_is_in_english_and_german_once_before_the_pinned_end():
    used = set()
    for name in VIEW_FILES:
        used |= set(re.findall(r"'(incus[A-Z][A-Za-z]*)'", _src(name)))
    # LW Dec 2026 (phase 2) - these views use the keys of phase 2 too, test_incus_ui_view_keys.py holds those
    assert set(KEYS) <= used, sorted(set(KEYS) - used)
    blocks = _blocks()
    for lang in ('en', 'de'):
        lines = blocks[lang].split('\n')
        for key in KEYS:
            found = [i for i, ln in enumerate(lines) if ln.startswith(f'                {key}: ')]
            assert len(found) == 1, (lang, key, found)
            assert found[0] < len(lines) - 100, (lang, key)
            assert '\u2014' not in lines[found[0]] and '\u2013' not in lines[found[0]], (lang, key)
    de = dict(re.findall(r"^                (incus[A-Za-z]+): '(.*)',$", blocks['de'], re.M))
    en = dict(re.findall(r"^                (incus[A-Za-z]+): '(.*)',$", blocks['en'], re.M))
    for key in KEYS:
        assert sorted(re.findall(r'\{\w+\}', en[key])) == sorted(re.findall(r'\{\w+\}', de[key])), key
    assert de['incusPreviewHa'] != en['incusPreviewHa'] and de['incusMember'] == 'Incus-Mitglied'


def test_the_proxmox_only_config_cards_ask_is_pve_cluster():
    cfg = _src('vm_config.js')
    assert 'const pveHere = isPveCluster(crVcCluster || {});' in cfg
    assert 'const crVc = isCorpRedesigned && isQemu && pveHere;' in cfg
    for card in ('<VirtioRngCard', '<VirtiofsCard'):
        assert ('{pveHere && (\n' + ' ' * 56 + card + '\n') in cfg, card
    for gone in ("cluster_type !== 'xcpng' && (", "!['xcpng', 'esxi'].includes("):
        assert gone not in cfg, gone


def test_ha_stays_a_proxmox_card_and_the_incus_guest_drops_the_proxmox_actions():
    src = _src('vm_modals.js')
    assert src.count("const pveHa = (clusterType || 'proxmox') === 'proxmox';") == 2
    assert src.count("const incus = clusterType === 'incus';") == 2
    # no lock read, no console preview, no fsinfo, the summary of an Incus instance in Corporate Redesigned
    assert src.count('if (!incus) fetchLockStatus(() => stale);') == 2
    assert "if (incus) { setConsoleShot(null); return; }" in src
    assert '<CrVmIncusSummary vm={vm}' in src
    # LW Dec 2026 (phase 2, S8) - the snapshots tab where the gate serves the snapshot routes
    assert "offers('snapshots') && { id: 'snapshots', label: t('snapshotsTab')" in src


def test_the_new_code_keeps_the_house_rules():
    for name in VIEW_FILES:
        for line in _src(name).split('\n'):
            if 'incus' in line.lower():
                assert '\u2014' not in line and '\u2013' not in line, (name, line)


def test_classes_are_in_the_css_and_the_bundle_was_rebuilt():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    nm = _src('node_modals.js')
    vm = _src('vm_modals.js')
    blocks = [nm[nm.index('function IncusMemberSummary('):nm.index('// Node Management Modal Component')],
              vm[vm.index('{incus && (\n                        <div className="px-6 pb-2" data-incus-guest-facts'):
                 vm.index('{!incus && (isQemu || vm.type === \'lxc\')')]]
    names = set()
    for b in blocks:
        names |= _classes(b)
    missing = sorted(n for n in names if n not in have)
    assert not missing, missing
    bundle = _read('web', 'index.html')
    for needle in ('function IncusMemberSummary(', 'function CrNodeIncusInfo(', 'function CrVmIncusSummary(',
                   'function incusGuestFacts(', 'CR_PF_INCUS_DROP', 'data-incus-guest-facts', 'NOT_ON_INCUS'):
        assert needle in bundle, needle
    de = json.loads(_read('web', 'i18n', 'de.json'))
    assert de.get('incusMember') == 'Incus-Mitglied' and de.get('incusGuestCpu') == 'Gast-CPU'


# -- Modern ------------------------------------------------------------------------------------

def _node_modal(app, node='incus-1'):
    page = _modern_cluster(app)
    card = page.locator('button[title="Node Configuration"], button[title="Node Konfiguration"]')
    # the node cards in the order of the status map
    names = list(app.server.status_map)
    card.nth(names.index(node)).click()
    page.locator('[data-node-kind]').first.wait_for(timeout=8000)
    return page


def _modal_tabs(page):
    return page.evaluate('''() => {
        const head = document.querySelector('[data-node-kind]');
        const modal = head.closest('.max-w-6xl') || head.closest('.corp-vm-modal');
        return Array.from(modal.querySelectorAll('button')).map(b => (b.innerText || '').trim())
            .filter(x => ['Summary', 'Performance', 'Shell', 'Network', 'System', 'Hardware', 'Disks', 'Repositories',
                          'Tasks', 'Timeline', 'Subscription', 'Ceph', 'Storage'].includes(x));  // Storage: phase 2
    }''')


def test_runtime_modern_an_incus_member_has_four_tabs_and_its_own_summary(open_app):
    app = open_app(layout='modern')
    page = _node_modal(app)
    assert page.locator('[data-node-kind]').first.inner_text().strip() == 'Incus member'
    # LW Dec 2026 (phase 2, S8) - and its storage and networks; phase 3a (A6) its shell over SSH
    # phase 4b: the hardware of a member comes with its flag (test_incus_parity_ui.py)
    hw = ['Hardware'] if incus_flag('hardware') else []
    # LW Dec 2026 - phase 4c: its DNS, hosts and time come with their flag (test_incus_member_system_ui.py)
    sys_ = ['System'] if incus_flag('nodeSystem') else []
    assert _modal_tabs(page) == ['Summary', 'Performance', 'Shell', 'Storage', 'Network', *sys_, *hw, 'Tasks', 'Timeline']
    summary = page.locator('[data-incus-member-summary]')
    summary.wait_for(timeout=5000)
    tiles = {t: summary.locator(f'[data-incus-tile="{t}"]').inner_text() for t in ('status', 'uptime', 'cpu', 'load')}
    assert tiles['status'].endswith('Online') and tiles['uptime'].endswith('1d 0h 0m')
    assert tiles['cpu'] == 'Guest CPU\n12.5%' and tiles['load'].endswith('0.42, 0.31, 0.2')
    assert summary.locator('[data-incus-tile="cpu"]').get_attribute('title').startswith('What the guests on this member use')
    facts = {f: _kv(summary.locator(f'[data-incus-fact="{f}"]').inner_text()) for f in ('version', 'roles', 'os', 'state')}
    assert facts == {'version': 'Incus version: 7.0.2', 'roles': 'Roles: database-leader, database',
                     'os': 'OS: Debian GNU/Linux 13', 'state': 'Member status: Online: Fully operational'}
    assert summary.locator('[data-incus-pool="local"]').inner_text().startswith('local')
    # memory and swap, no root file system: Incus reports none, and the summary says so
    assert summary.locator('[data-incus-usage]').count() == 2
    assert 'Root FS' not in summary.inner_text() and 'Incus reports no root file system of a member.' in summary.inner_text()
    assert 'PVE:' not in summary.inner_text()

    # Performance: no IO wait, no root file system chart; the CPU is the guests'
    page.get_by_role('button', name='Performance', exact=True).last.click()
    page.get_by_text('Memory Usage').first.wait_for(timeout=5000)
    body = page.locator('[data-node-kind]').first.locator('xpath=ancestor::div[contains(@class,"max-w-6xl")]').inner_text()
    assert 'Guest CPU' in body and 'IO Wait' not in body and 'Root FS Usage' not in body and 'Swap Usage' in body
    assert ('GET', '/api/clusters/i1/nodes/incus-1/rrddata') in app.server.calls

    page.get_by_role('button', name='Tasks', exact=True).last.click()
    page.get_by_text('admin - 100').first.wait_for(timeout=5000)
    assert ('GET', '/api/clusters/i1/nodes/incus-1/tasks') in app.server.calls
    page.get_by_role('button', name='Timeline', exact=True).last.click()
    page.wait_for_timeout(500)
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def _modern_dc_summary(app):
    page = _modern_cluster(app)
    page.locator('button', has_text=re.compile(r'^\s*Datacenter\s*$')).first.click()
    page.get_by_text('Lab |', exact=False).first.wait_for(timeout=8000)
    return page


def test_runtime_modern_the_datacenter_summary_has_no_failed_quorum(open_app):
    """LW Dec 2026 - an Incus cluster answers quorate null (no corosync): the classic summary showed a red
    cross and 'Quorate: No'. It says the quorum is not applicable, as Corporate Redesigned does
    (tests/test_incus_views_worded_for_incus_ui.py). Its counts are the guest list's."""
    app = open_app(layout='modern')
    page = _modern_dc_summary(app)
    status = page.locator('[data-dc-quorum="na"]')
    status.wait_for(timeout=5000)
    assert page.get_by_text('Lab | Quorum: Not applicable', exact=True).count() == 1
    assert page.get_by_text('Quorate: No', exact=False).count() == 0
    assert page.locator('[data-dc-guests-unread]').count() == 0
    assert not app.errors, app.errors


def test_runtime_modern_guest_counts_that_were_not_read_are_no_zeros(open_app):
    unread = dict(DC_STATUS, guests={'vms': {'running': 0, 'stopped': 0, 'total': 0},
                                     'containers': {'running': 0, 'stopped': 0, 'total': 0}}, guests_unread=True)
    app = open_app(layout='modern', dc_status=unread)
    page = _modern_dc_summary(app)
    note = page.locator('[data-dc-guests-unread]')
    note.wait_for(timeout=5000)
    assert note.inner_text() == 'Not every guest could be read: no counts are shown until a read succeeds.'
    card = note.locator('xpath=..')
    counts = card.evaluate('''c => Array.from(c.querySelectorAll('.flex.justify-between span:last-child')).map(s => s.textContent)''')
    assert counts == ['-', '-', '-', '-'], counts
    assert not app.errors, app.errors


def test_runtime_modern_a_proxmox_node_keeps_its_tabs(open_app):
    """Counterproof: the PVE node of the same page still has every tab."""
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Testi').first.click()
    page.locator('button[title="Node Configuration"]').first.click()
    page.locator('[data-node-kind="proxmox"]').first.wait_for(timeout=8000)
    tabs = _modal_tabs(page)
    assert tabs[:5] == ['Summary', 'Performance', 'Shell', 'Network', 'System'] and 'Ceph' in tabs
    assert page.locator('[data-node-kind]').first.inner_text().strip() == 'Proxmox Node'
    assert not app.errors, app.errors


def test_runtime_an_offline_member_says_offline(open_app):
    app = open_app(layout='modern')
    page = _modern_cluster(app)
    # Modern draws an offline node as the short card, without its configuration
    assert page.locator('button[title="Node Configuration"]').count() == 2
    app2 = open_app(layout='corporate-redesigned')
    page = _cr_node(app2, 'incus-3')
    health = page.locator('[data-cr-ns]')
    health.wait_for(timeout=8000)
    assert health.get_attribute('data-cr-ns-overall') == 'critical'
    assert health.locator('[data-cr-ns-item="status"]').count() == 1
    info = page.locator('[data-cr-incus-member]')
    info.wait_for(timeout=5000)
    assert 'Offline: No heartbeat for 40s' in info.inner_text()
    assert not _refused(app2), _refused(app2)
    assert not app.errors and not app2.errors, (app.errors, app2.errors)


def test_runtime_modern_an_instance_shows_what_incus_says_and_only_its_power(open_app):
    app = open_app(layout='modern')
    panel = _modern_guest(app, 'vm1')
    facts = panel.locator('[data-incus-guest-facts]')
    facts.wait_for(timeout=5000)
    _wait(app.page, lambda: 'default' in facts.locator('[data-incus-fact="profiles"]').inner_text())
    got = {f: _kv(facts.locator(f'[data-incus-fact="{f}"]').inner_text()) for f in
           ('type', 'project', 'profiles', 'ips', 'member', 'arch', 'state', 'os')}
    assert got == {'type': 'Instance type: Virtual machine', 'project': 'Project: default', 'profiles': 'Profiles: default',
                   'ips': 'IP Address: 10.61.0.10, fd42::10', 'member': 'Incus member: incus-2', 'arch': 'Architecture: x86_64',
                   'state': 'Incus status: Running', 'os': 'Guest Operating System: Debian 13'}, got
    # LW Dec 2026 - the Tech Preview badge and one line of safety (test_incus_views_worded_for_incus_ui.py)
    assert 'Tech Preview' in facts.inner_text() and 'The HA of PegaProx does not run on Incus' in facts.inner_text()
    head = panel.inner_text()
    assert 'Virtual machine' in head and 'QEMU VM' not in head
    labels = [b.strip() for b in panel.locator('button').all_inner_texts()]
    # LW Dec 2026 (phase 2, S8) - its console, configuration, clone and delete are there now, migration and SPICE not.
    # Phase 3a (A6): its move to another member too (test_incus_migrate_ui.py), not one to another cluster
    for gone in ('SPICE', 'Cross-Cluster Migrate'):
        assert not any(x == gone or x.endswith(gone) for x in labels), (gone, labels)
    for kept in ('Shutdown', 'Reboot', 'Suspend', 'Force Stop', 'Force Reset', 'Console', 'Configuration', 'Clone', 'Delete'):
        assert any(x.endswith(kept) for x in labels), (kept, labels)
    # no Proxmox HA card, no lock read, no link into the Proxmox VE web UI
    assert 'Proxmox HA' not in head and panel.locator('button[title="Open in Proxmox"]').count() == 0
    assert not [c for c in app.server.calls if c[1].startswith('/api/clusters/') and c[1].endswith('/lock') or 'proxmox-ha' in c[1]]
    assert ('GET', '/api/clusters/i1/vms/incus-2/qemu/102/config') in app.server.calls
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_modern_a_vm_without_its_agent_says_why_it_has_no_addresses(open_app):
    app = open_app(layout='modern', agent=False)
    panel = _modern_guest(app, 'vm1')
    facts = panel.locator('[data-incus-guest-facts]')
    facts.locator('[data-incus-agent="down"]').wait_for(timeout=5000)
    assert _kv(facts.locator('[data-incus-fact="ips"]').inner_text()) == 'IP Address: -'
    # not the hint of the QEMU guest agent of Proxmox VE
    assert 'QEMU Guest Agent' not in panel.inner_text() and 'qemu-guest-agent' not in panel.inner_text().lower()
    assert not app.errors, app.errors


def test_runtime_modern_a_container_takes_its_addresses_from_the_list_without_guest_info(open_app):
    app = open_app(layout='modern')
    panel = _modern_guest(app, 'alp1')
    facts = panel.locator('[data-incus-guest-facts]')
    facts.wait_for(timeout=5000)
    assert _kv(facts.locator('[data-incus-fact="type"]').inner_text()) == 'Instance type: Container'
    # stopped: no guest-info read, no addresses
    assert not [c for c in app.server.calls if c[1].endswith('/103/guest-info')]
    assert _kv(facts.locator('[data-incus-fact="ips"]').inner_text()) == 'IP Address: -'
    assert [b.strip() for b in panel.locator('[data-incus-power]').all_inner_texts()] == ['Start']
    assert not app.errors, app.errors


def test_runtime_modern_the_badge_and_no_create_entries(open_app):
    app = open_app(layout='modern')
    page = app.page
    page.get_by_text('Lab').first.wait_for(timeout=5000)
    assert page.locator('[data-incus-badge]').inner_text() == 'Incus - Tech Preview'
    _modern_cluster(app)
    page.locator('button', has_text='Resources').first.click()
    page.get_by_text('vm1').first.wait_for(timeout=5000)
    labels = page.evaluate('() => Array.from(document.querySelectorAll("button")).filter(b => b.offsetParent)'
                           '.map(b => (b.innerText || "").trim())')
    # LW Dec 2026 - phase 2: an Incus cluster creates guests in its own wizard (test_incus_create_wizard_ui.py)
    assert 'Create new VM' in labels and 'Create new Container' in labels
    assert not app.errors, app.errors


def test_runtime_modern_it_speaks_german(open_app):
    app = open_app(layout='modern', language='de')
    page = _node_modal(app)
    assert page.locator('[data-node-kind]').first.inner_text().strip() == 'Incus-Mitglied'
    summary = page.locator('[data-incus-member-summary]')
    summary.wait_for(timeout=5000)
    assert summary.locator('[data-incus-tile="cpu"]').inner_text().startswith('Gast-CPU')
    assert 'Incus meldet kein Root-Dateisystem eines Mitglieds.' in summary.inner_text()
    page.keyboard.press('Escape')
    assert not app.errors, app.errors


# -- Corporate Redesigned ----------------------------------------------------------------------

def _cr_node(app, node='incus-1'):
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text=node).first.click()
    page.locator('[data-cr-objhead="node"]').wait_for(timeout=10000)
    return page


def _cr_tabs(page, which):
    return [x.strip() for x in page.locator(f'[data-cr-tabs="{which}"] [role="tab"]').all_inner_texts()]


# LW Dec 2026 - the alert rules of the Incus cluster: one on a member's CPU, one on a guest's memory
INCUS_RULES = [
    {'id': 'ir1', 'name': 'incus-1 CPU', 'metric': 'cpu', 'operator': '>', 'threshold': 20, 'target_type': 'node',
     'target_id': 'incus-1', 'enabled': True, 'severity': 'warning'},
    {'id': 'ir2', 'name': 'vm1 memory', 'metric': 'memory', 'operator': '>', 'threshold': 80, 'target_type': 'vm',
     'target_id': '102', 'enabled': True, 'severity': 'critical'},
]


def _rules_note(page):
    note = page.locator('[data-cr-pf-rules]')
    note.wait_for(timeout=5000)
    _wait(page, lambda: 'Reading' not in note.inner_text())
    return note.inner_text()


def test_runtime_corporate_redesigned_an_incus_member(open_app):
    app = open_app(layout='corporate-redesigned', rules=INCUS_RULES)
    page = _cr_node(app)
    # LW Dec 2026 (phase 2, S8) - and its storage and networks; phase 3a (A6) its journal and shell over SSH
    hw = ['Hardware'] if incus_flag('hardware') else []
    # LW Dec 2026 - phase 4c: its DNS, hosts and time come with their flag (test_incus_member_system_ui.py)
    sys_ = ['System'] if incus_flag('nodeSystem') else []
    assert _cr_tabs(page, 'node') == ['Summary', 'Monitor', 'Storage', 'Network', *sys_, *hw, 'Syslog', 'VMs', 'Shell']
    head = page.locator('[data-cr-objhead="node"]')
    assert head.locator('[data-cr-meta="incus"]').inner_text().endswith('7.0.2')
    assert head.locator('[data-cr-meta="kind"]').inner_text().endswith('Incus member')
    assert head.locator('[data-cr-meta="pve"]').count() == 0
    # the health: the CPU is the guests', no root file system and no hardware, alerts not applicable
    health = page.locator('[data-cr-ns]')
    health.wait_for(timeout=8000)
    cpu = health.locator('[data-cr-stat="ns-cpu"]')
    assert cpu.locator('.cr-stat-label').text_content() == 'Guest CPU'
    assert cpu.get_attribute('title').startswith('What the guests on this member use of its cores.')
    root = health.locator('[data-cr-stat="ns-root"]')
    assert 'Incus reports no root file system of a member.' in root.inner_text()
    assert health.locator('[data-cr-stat="ns-hw"]').count() == 0
    missing = health.locator('[data-cr-ns-missing]')
    assert missing.count() == 0 or 'root' not in (missing.get_attribute('data-cr-ns-missing') or '')
    info = page.locator('[data-cr-incus-member]')
    info.wait_for(timeout=5000)
    text = info.inner_text()
    for needle in ('7.0.2', 'database-leader, database', 'Debian GNU/Linux 13', 'Online: Fully operational', 'AMD EPYC 7302P',
                   'Tech Preview', 'The HA of PegaProx does not run on Incus'):
        assert needle in text, needle
    # no reboot or the Proxmox VE web UI; LW Dec 2026 (phase 3a, A6) - its maintenance and its update
    # (test_incus_maintenance_ui.py) besides the node settings
    page.locator('[data-cr-objhead="node"] button', has_text='Actions').first.click()
    menu = page.locator('.corp-dropdown').first
    menu.wait_for(timeout=3000)
    assert [x.strip() for x in menu.locator('button').all_inner_texts()] == ['Maintenance', 'Update', 'Node Settings']
    page.keyboard.press('Escape')
    assert not [c for c in app.server.calls if c[1].endswith('/nodes/incus-1/ip')]

    # Monitor > Performance: the guests' CPU, no IO wait or root file system, no interface counters
    page.get_by_role('tab', name='Monitor').click()
    perf = page.locator('[data-cr-pf="node"]')
    perf.wait_for(timeout=8000)
    _wait(page, lambda: perf.locator('[data-cr-pf-kpi="cpu"]').count() == 1)
    assert perf.locator('[data-cr-pf-kpi="cpu"] .cr-stat-label').text_content() == 'Guest CPU'
    assert perf.locator('[data-cr-pf-kpi="iowait"]').count() == 0
    charts = page.evaluate('() => Array.from(document.querySelectorAll("[data-cr-pf=node] [data-cr-chart]")).map(c => c.dataset.crChart)')
    assert 'iowait' not in charts and 'rootfs' not in charts and 'cpu' in charts, charts
    assert 'Incus reports no IO wait, no root file system and no pressure stall of a member.' in perf.inner_text()
    assert not [c for c in app.server.calls if c[1].endswith('/netstats')]
    # the alert rules of the cluster are read (the gate lets them through): the member's own one counts
    # LW Dec 2026 - of this member, as the views of an Incus cluster name it
    assert _rules_note(page) == 'Alert rules for CPU or memory that watch this member: 1.'
    assert ('GET', '/api/clusters/i1/alerts') in app.server.calls
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


# LW Dec 2026 - the notes of a member and an instance say when Incus heals: its healing is off by default and is
# switched on in the cluster settings, the HA of PegaProx is named apart, first. That the guests on a remote pool come
# back is said where the healing is set (incusHealDesc)
HEAL_NOTE = ('The HA of PegaProx does not run on Incus', 'healing of Incus is off by default', 'switched on in the cluster settings')


@pytest.mark.parametrize('view', ['modern-guest', 'modern-member', 'cr-guest', 'cr-member'])
def test_runtime_the_preview_notes_say_when_incus_heals(open_app, view):
    app = open_app(layout='modern' if view.startswith('modern') else 'corporate-redesigned')
    if view == 'modern-guest':
        box = _modern_guest(app, 'vm1').locator('[data-incus-guest-facts]')
    elif view == 'modern-member':
        box = _node_modal(app).locator('[data-incus-member-summary]')
    elif view == 'cr-guest':
        box = _cr_guest(app, 'vm1').locator('[data-cr-vm-incus]')
    else:
        box = _cr_node(app).locator('[data-cr-incus-member]')
    box.wait_for(timeout=8000)
    assert _wait(app.page, lambda: 'Tech Preview' in box.inner_text())
    text = box.inner_text()
    assert all(w in text for w in HEAL_NOTE), text
    assert text.index(HEAL_NOTE[0]) < text.index(HEAL_NOTE[1]), text
    # said once
    assert text.count(HEAL_NOTE[0]) == 1, text
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_an_incus_instance(open_app):
    app = open_app(layout='corporate-redesigned', rules=INCUS_RULES)
    page = _cr_guest(app, 'vm1')
    # LW Dec 2026 (phase 2, S8) - and its snapshots; phase 3a (A6) its backups
    assert _cr_tabs(page, 'guest') == ['Summary', 'Monitor', 'Snapshots', 'Backups', 'Timeline']
    head = page.locator('[data-cr-objhead]').first
    assert head.locator('[data-cr-meta="type"]').inner_text().endswith('Virtual machine')
    assert head.locator('[data-cr-meta="project"]').inner_text().endswith('default')
    summary = page.locator('[data-cr-vm-incus]')
    summary.wait_for(timeout=8000)
    facts = summary.locator('[data-cr-vm-incus-facts]')
    _wait(page, lambda: 'default' in facts.locator('[data-cr-incus-fact="profiles"]').inner_text())
    got = {f: facts.locator(f'[data-cr-incus-fact="{f}"] dd').inner_text() for f in ('type', 'project', 'profiles', 'ips', 'member')}
    assert got == {'type': 'Virtual machine', 'project': 'default', 'profiles': 'default',
                   'ips': '10.61.0.10, fd42::10', 'member': 'incus-2'}, got
    # none of the health lines of a Proxmox VE guest, no console tile
    assert page.locator('[data-cr-vm-health]').count() == 0 and page.locator('[data-cr-vm-h="ha"]').count() == 0
    labels = [x.strip() for x in head.locator('button').all_inner_texts()]
    # LW Dec 2026 (phase 2, S8) - its console and configuration, no SPICE
    assert not any(x.endswith('SPICE') for x in labels), labels
    for kept in ('Suspend', 'Console', 'Configure'):
        assert any(x.endswith(kept) for x in labels), (kept, labels)
    head.locator('button', has_text='Actions').first.click()
    menu = page.locator('.corp-dropdown').first
    menu.wait_for(timeout=3000)
    items = [x.strip() for x in menu.locator('button').all_inner_texts()]
    # phase 3a (A6): Migrate is the move to another member, a move to another cluster stays out
    assert 'Cross-Cluster Migrate' not in items and 'Migrate' in items, items
    assert 'Force Stop' in items and 'Force Reset' in items and 'Clone' in items and 'Delete' in items, items
    page.keyboard.press('Escape')
    assert not [c for c in app.server.calls if c[1].startswith('/api/clusters/') and c[1].endswith('/lock') or c[1].endswith('/screenshot')
                or 'proxmox-ha' in c[1] or 'recovery-report' in c[1] or 'migration-preflight' in c[1]]

    page.get_by_role('tab', name='Monitor').click()
    perf = page.locator('[data-cr-pf="guest"]')
    perf.wait_for(timeout=8000)
    assert ('GET', '/api/clusters/i1/vms/incus-2/qemu/102/rrd/hour') in app.server.calls
    assert _rules_note(page) == 'Alert rules for CPU or memory that watch this guest: 1.'
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_a_stopped_incus_guest_reads_no_rules(open_app):
    """Counterproof: a stopped guest draws nothing a rule could apply to, its rules are not read."""
    app = open_app(layout='corporate-redesigned', rules=INCUS_RULES)
    page = _cr_guest(app, 'alp1')
    page.get_by_role('tab', name='Monitor').click()
    page.locator('[data-cr-perf="empty"]').wait_for(timeout=8000)
    page.wait_for_timeout(500)
    assert ('GET', '/api/clusters/i1/alerts') not in app.server.calls
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_a_container_and_the_member_guests(open_app):
    app = open_app(layout='corporate-redesigned')
    page = _cr_guest(app, 'alp1')
    summary = page.locator('[data-cr-vm-incus]')
    summary.wait_for(timeout=8000)
    assert summary.get_attribute('data-cr-vm-summary') == 'ct'
    assert summary.locator('[data-cr-incus-fact="type"] dd').inner_text() == 'Container'
    head = page.locator('[data-cr-objhead]').first
    assert [x.strip() for x in head.locator('[data-incus-power]').all_inner_texts()] == ['Start']
    # a frozen one is resumed, not started
    page.locator('.corp-tree-child', has_text='cold1').first.click()
    page.locator('[data-cr-vm-incus]').wait_for(timeout=8000)
    _wait(page, lambda: page.locator('[data-cr-objhead] [data-incus-power]').count() == 1
          and page.locator('[data-cr-objhead] [data-incus-power]').first.inner_text().strip() == 'Resume')
    assert page.locator('[data-cr-objhead] [data-incus-power]').first.get_attribute('data-incus-power') == 'resume'
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_pages_that_incus_has_none_of(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()

    # Updates: LW Dec 2026 (phase 3a, A6) - the update manager of the members (test_incus_updates_ui.py); this fake
    # of phase 1 serves none of its routes, so the page is only opened here
    page.locator('[data-cr-tab="updates"]').click()
    upd = page.locator('[data-cr-updates]')
    upd.wait_for(timeout=8000)
    assert upd.get_attribute('data-cr-upd-state') == 'incus' and upd.get_attribute('data-cr-upd-kind') == 'incus'

    # Reports: LW Dec 2026 - no Insights, its routes are refused by the gate (test_incus_views_offered_follow_the_gate_*)
    page.locator('[data-cr-tab="reports"]').click()
    page.locator('[data-report-sub]').first.wait_for(timeout=8000)
    subs = page.locator('[data-report-sub]').evaluate_all('bs => bs.map(b => b.getAttribute("data-report-sub"))')
    assert 'insights' not in subs and 'summary' in subs, subs

    # Automation > hardening: no check to run, and why
    page.locator('[data-cr-tab="automation"]').click()
    page.wait_for_timeout(300)
    labels = [x.strip() for x in page.locator('.corp-tab-strip button').all_inner_texts()]
    checks = incus_flag('compliance')
    # LW Dec 2026 - phase 4b: with the compliance flag a member has its read-only check, run on a click only
    # (test_incus_parity_ui.py), under a name of its own; without the flag the sub tab is not offered
    # (incus_admin.js INCUS_VIEWS)
    assert 'Harden PVE Node' not in labels and ('Member check' in labels) == checks, labels
    if checks:
        page.locator('[data-automation-sub="hardening"]').first.click()
        hd = page.locator('[data-cr-harden]')
        hd.wait_for(timeout=8000)
        hd.locator('[data-cr-hd-state="incus-check"]').wait_for(timeout=5000)
        if hd.locator('[data-cr-hd-node]').count():
            hd.locator('[data-cr-hd-node]').select_option('incus-1')
        assert not hd.locator('[data-cr-hd-check-btn]').is_disabled()

    page.wait_for_timeout(500)
    # none of the two asks its routes (the tabs around them read the dashboard's own lists, dashboard.js)
    for part in ('/insights/right-sizing', '/hardening'):
        assert not [c for c in app.server.calls if c[1].startswith('/api/clusters/i1') and part in c[1]], (part, app.server.calls)
    # and the Automation tab no longer asks the scripts of an Incus cluster
    assert not [c for c in app.server.calls if c[1].startswith('/api/clusters/i1') and c[1].endswith('/scripts')]
    assert not app.errors, app.errors


# -- Cloud -------------------------------------------------------------------------------------

@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_cloud_names_the_kind_and_keeps_create_and_blueprints_to_proxmox(open_app, kind):
    clusters = [INCUS] if kind == 'incus' else [CLUSTER]
    app = open_app(layout='cloud', clusters=clusters, resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Virtual Machines').first.click()
    name = 'vm1' if kind == 'incus' else 'web01'
    page.get_by_text(name, exact=True).first.wait_for(timeout=8000)
    page.wait_for_timeout(400)
    # the blueprints and the create button of the VM list are Proxmox VE's (counterproof: the PVE cluster has both)
    assert (page.locator('[data-bp-nav="cloud-vms"]').count() == 1) == (kind == 'proxmox')
    # LW Dec 2026 - phase 2: the create button is there for both, the Incus one opens its own wizard
    assert page.locator('.cloud-btn-primary').count() >= 1
    page.get_by_text('Clusters', exact=True).first.click()
    chip = page.locator('.cloud-cluster-card .cloud-chip-soft').first
    chip.wait_for(timeout=5000)
    assert chip.inner_text().strip() == ('Incus' if kind == 'incus' else 'Proxmox')
    if kind == 'incus':
        assert not _refused(app), _refused(app)
    assert not app.errors, app.errors
