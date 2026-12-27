"""The fake server of the phase 4a views (#542, A7): Hypervisor Migration with an Incus side and Move
Disk of an Incus guest, on top of the phase 3b fake of tests/_incus_ui3b.py (which answers the Incus
cluster i1 as the gate does and keeps the writes under /vms/<node>/<type>/<vmid>/ in .writes).

Clusters: Proxmox VE c1 (node pve1), the Incus cluster i1 of the earlier phases (incus-1..3, incus-3
offline), an XCP-ng pool xcp1 and a second Incus cluster i2 (the standalone incus-4). i2 answers the reads
of a move target (nodes-status, incus/projects, the pools and networks of its member) and refuses every
other route of it as the gate does.

The XHM routes as api/xhm.py answers them: GET /api/xhm/plan with the query kept in .plans (a plan by its
direction and vm_type from PLANS, or what plans= says: a body or (status, body)), POST /api/xhm/migrate
with the body kept in .started (202, migration_id), GET /api/xhm/migrations (the runs of .runs) and its
detail, and POST /api/xhm/migrations/<id>/cancel kept in .cancels. The plans are shaped as the legs give
them: a VM of Proxmox VE as plan_pve_to_incus (core/xhm_incus_vm.py: source {name, vcpus, memory_mb, disks,
networks [{id netN, bridge}]}, firmware, warnings), an Incus VM as plan_incus_to_pve (source with disks
[{id, size}], networks [{id, network}], targets as _get_pve_targets), a container as the plans of
core/xhm_incus_ct.py (source with rootfs or root, cores or cpus, memory_mb or memory_mib; a Proxmox VE
target with template_storages per node), Incus to Incus as plan_incus_to_incus (core/xhm_incus_remote.py:
guest {name, cpus, memory_bytes, root, nics}, blocks, needs [{code, lifted_by, applies_with, backups,
text}], warnings, target, network_map {nic: network or None}). The lists of an Incus target in a plan are
not read: the dialog reads the target cluster itself.

The words of the new keys come from web/src/translations.js once they are merged there; until then the
page shows the key itself, and say3a() gives what the page shows either way. LW Dec 2026
"""
import copy
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from _incus_ui3b import Phase3bServer
from test_ha_ui import BASE, CLUSTER, NODE_METRICS, VM, _App
from test_incus_cluster_views_ui import GIB, GUESTS, INCUS, _guest

XCP = {'id': 'xcp1', 'name': 'pool', 'display_name': 'pool', 'host': '10.0.0.9', 'connected': True,
       'status': 'running', 'cluster_type': 'xcpng', 'type': 'xcpng', 'enabled': True}
INCUS2 = dict(INCUS, id='i2', name='Lab4', display_name='Lab4', host='10.0.0.64')
# the guests of the Proxmox VE cluster: a running VM, a stopped one and a stopped container on pve1
DB01 = dict(VM, vmid=110, name='db01', status='stopped', cpu=0, mem=0, uptime=0)
CT120 = dict(VM, vmid=120, name='ct120', type='lxc', status='stopped', cpu=0, mem=0, uptime=0)
PVE_GUESTS = [VM, DB01, CT120]
# and a stopped VM on the Incus cluster, next to those of the earlier phases (alp1 is a stopped container)
VM2 = _guest(105, 'vm2', 'qemu', 'incus-2', 'stopped')
INCUS_GUESTS = GUESTS + [VM2]
XCP_VM = {'vmid': 7, 'name': 'xvm', 'type': 'qemu', 'status': 'stopped', 'power_state': 'Halted', 'node': 'xcp-host'}

PVE_TARGETS = [{'cluster_id': 'c1', 'cluster_name': 'Testi', 'type': 'proxmox', 'nodes': ['pve1'],
                'storages': {'pve1': ['local-lvm', 'local-zfs']}, 'bridges': {'pve1': ['vmbr0', 'vmbr1']}}]
PLANS = {
    # a VM of Proxmox VE with two NICs on one bridge: each gets a network of its own
    ('pve_to_incus', 'qemu'): {
        'direction': 'pve_to_incus', 'vm_type': 'qemu', 'estimated_seconds': 120,
        'source': {'name': 'db01', 'vcpus': 2, 'memory_mb': 2048, 'memory': 2 * GIB, 'bios': 'seabios', 'ostype': 'l26',
                   'disks': [{'key': 'scsi0', 'name': 'scsi0', 'size': 8 * GIB, 'size_gb': 8.0}],
                   'networks': [{'id': 'net0', 'model': 'virtio', 'mac': 'BC:24:11:00:00:01', 'bridge': 'vmbr0'},
                                {'id': 'net1', 'model': 'virtio', 'mac': 'BC:24:11:00:00:02', 'bridge': 'vmbr0'}]},
        'firmware': {'security.csm': True, 'security.secureboot': False, 'bus': 'virtio-scsi'},
        'targets': [{'cluster_id': 'i1', 'cluster_name': 'Lab', 'type': 'incus'}],
        'warnings': ['The guest boots with BIOS: on Incus it gets security.csm and no secure boot']},
    ('pve_to_incus', 'lxc'): {
        'direction': 'pve_to_incus', 'vm_type': 'lxc', 'estimated_seconds': 60,
        'source': {'vmid': 120, 'node': 'pve1', 'name': 'ct120', 'hostname': 'ct120', 'memory_mb': 512, 'cores': 1,
                   'arch': 'amd64', 'ostype': 'debian', 'unprivileged': True, 'nesting': False,
                   'rootfs': {'storage': 'local-lvm', 'volume': 'vm-120-disk-0', 'size_gb': 4.0},
                   'networks': [{'id': 'net0', 'name': 'eth0', 'bridge': 'vmbr0', 'mac': 'BC:24:11:00:01:20'}],
                   'status': 'stopped'},
        'targets': [{'cluster_id': 'i1', 'cluster_name': 'Lab', 'type': 'incus', 'projects': None, 'pools': None,
                     'members': None, 'networks': None}],
        'warnings': [], 'scratch_free': 20 * GIB},
    ('incus_to_pve', 'lxc'): {
        'direction': 'incus_to_pve', 'vm_type': 'lxc', 'estimated_seconds': 30,
        'source': {'vmid': 103, 'name': 'alp1', 'project': 'default', 'member': 'incus-1', 'cpus': 1, 'memory_mib': 256,
                   'arch': 'x86_64', 'ostype': 'alpine', 'nesting': False, 'root': {'pool': 'local', 'size_bytes': GIB},
                   'networks': [{'id': 'eth0', 'network': 'incusbr0', 'name': 'eth0', 'mac': '00:16:3e:00:01:03'}],
                   'backups': [], 'status': 'stopped'},
        'targets': [{'cluster_id': 'c1', 'cluster_name': 'Testi', 'type': 'proxmox', 'nodes': ['pve1'],
                     'storages': {'pve1': ['local-lvm']}, 'template_storages': {'pve1': ['local', 'nfs-tpl']},
                     'bridges': {'pve1': ['vmbr0', 'vmbr1']}}],
        'warnings': []},
    ('incus_to_pve', 'qemu'): {
        'direction': 'incus_to_pve', 'vm_type': 'qemu', 'estimated_seconds': 90,
        'source': {'name': 'vm2', 'cpus': 2, 'memory_mib': 1024, 'disks': [{'id': 'root', 'size_bytes': 10 * GIB}],
                   'networks': [{'id': 'eth0', 'network': 'incusbr0', 'hwaddr': '00:16:3e:00:00:05'}]},
        'targets': copy.deepcopy(PVE_TARGETS), 'warnings': []},
    ('incus_to_incus', 'lxc'): {
        'direction': 'incus_to_incus', 'vm_type': 'lxc',
        'guest': {'vmid': 103, 'name': 'alp1', 'project': 'default', 'uuid': '5f2c0103-0000-4000-8000-000000000103',
                  'type': 'lxc', 'status': 'Stopped', 'running': False, 'member': 'incus-1', 'arch': 'x86_64', 'cpus': 1,
                  'memory_bytes': 512 * 1024 ** 2, 'root': {'device': 'root', 'pool': 'local', 'size_bytes': GIB},
                  'nics': [{'id': 'eth0', 'network': 'incusbr0', 'nictype': '', 'name': 'eth0', 'hwaddr': '00:16:3e:00:01:03'},
                           {'id': 'eth1', 'network': 'incusbr1', 'nictype': '', 'name': 'eth1', 'hwaddr': '00:16:3e:00:01:13'}],
                  'disks_refused': [], 'devices_refused': [], 'backups': ['backup0'], 'protected': False,
                  'profiles': ['default']},
        'blocks': [],
        'needs': [{'code': 'INCUS_HAS_BACKUPS', 'lifted_by': 'drop_backups', 'applies_with': 'remove_source',
                   'backups': ['backup0'], 'text': 'CT 103 has backups (backup0): they stay with the source, and go once it is removed'}],
        'warnings': [], 'target': {'clustered': False, 'projects': ['default']},
        # a network of the same name on the target: incusbr0 is there, incusbr1 is not
        'network_map': {'eth0': 'incusbr0', 'eth1': None}},
    # the directions of before, as plan_pve_to_xcpng and plan_xcpng_to_pve give them
    ('pve_to_xcpng', None): {
        'direction': 'pve_to_xcpng', 'estimated_seconds': 120,
        'source': {'name': 'db01', 'vcpus': 2, 'memory_mb': 2048, 'memory': 2 * GIB, 'ostype': 'l26', 'bios': 'seabios',
                   'disks': [{'key': 'scsi0', 'name': 'scsi0', 'size': 8 * GIB, 'size_gb': 8.0}],
                   'networks': [{'id': 'net0', 'model': 'virtio', 'mac': 'BC:24:11:00:00:01', 'bridge': 'vmbr0',
                                 'target_model': 'virtio'}]},
        'targets': [{'cluster_id': 'xcp1', 'cluster_name': 'pool', 'type': 'xcpng',
                     'storages': [{'name': 'sr1', 'uuid': 'u1', 'type': 'lvm', 'avail': 100 * GIB, 'total': 200 * GIB}],
                     'networks': [{'name': 'net-a', 'uuid': 'na', 'bridge': 'xenbr0'}]}]},
    ('xcpng_to_pve', None): {
        'direction': 'xcpng_to_pve', 'estimated_seconds': 60,
        'source': {'name': 'xvm', 'vcpus': 1, 'memory_mb': 1024, 'memory': GIB,
                   'disks': [{'id': '0', 'name': 'xvm disk', 'size': 4 * GIB, 'size_gb': 4.0}],
                   'networks': [{'id': '0', 'mac': 'm1', 'network': 'Pool-wide network', 'bridge': 'xenbr0'}]},
        'targets': copy.deepcopy(PVE_TARGETS)},
}
KINDS = {'c1': 'proxmox', 'i1': 'incus', 'i2': 'incus', 'xcp1': 'xcpng'}
DIRECTIONS = {('proxmox', 'incus'): 'pve_to_incus', ('incus', 'proxmox'): 'incus_to_pve', ('incus', 'incus'): 'incus_to_incus',
              ('proxmox', 'xcpng'): 'pve_to_xcpng', ('xcpng', 'proxmox'): 'xcpng_to_pve'}
# the second Incus cluster, a standalone server: one member, one project, a pool and two networks
I2_READS = {'/nodes-status': [{'node': 'incus-4', 'status': 'online'}],
            '/incus/projects': {'projects': [{'name': 'default', 'images': 'default', 'pull': True}], 'default': 'default'},
            '/nodes/incus-4/storage': [{'storage': 'local', 'node': 'incus-4', 'type': 'dir', 'avail': 14 * GIB, 'total': 16 * GIB}],
            '/nodes/incus-4/networks': [{'iface': 'incusbr0', 'name': 'incusbr0', 'type': 'bridge', 'managed': True},
                                        {'iface': 'incusbr9', 'name': 'incusbr9', 'type': 'bridge', 'managed': True}],
            '/resources': [], '/vms': [], '/metrics': {'incus-4': {'status': 'online'}}}


def run(mid, direction, status='running', **kw):
    """One record of GET /api/xhm/migrations, as XHMigrationTask.to_dict gives it."""
    row = {'id': mid, 'direction': direction, 'source_cluster': 'c1', 'source_vmid': '110', 'target_cluster': 'i1',
           'target_node': '', 'target_storage': 'local', 'vm_name': f'guest-{mid}', 'target_vmid': None,
           'phase': 'transfer' if status == 'running' else status, 'status': status, 'progress': 40, 'error': None,
           'started_at': '2026-12-26T10:00:00', 'completed_at': None, 'disk_progress': {}, 'phase_times': {},
           'log': ['Phase: transfer'], 'config': {'start_after': True, 'remove_source': False, 'network_map': {}}}
    if direction in ('pve_to_incus', 'incus_to_pve', 'incus_to_incus'):
        row.update(vm_type='qemu', target_project='default' if direction != 'incus_to_pve' else '', target_member='')
    row.update(kw)
    return row


class Phase4aServer(Phase3bServer):
    """Phase3bServer with the XHM routes and a second Incus cluster.

    plans: {direction or (direction, vm_type): body | (status, body)} over PLANS. runs: the records of GET
    /api/xhm/migrations. i2_reads: {path below /api/clusters/i2: body | (status, body)} over I2_READS.
    cancel: (status, body) of a cancel; start: (status, body) of a start. hold: a regex on the URL, the
    requests it matches wait in .held until release() answers them (an answer that comes late). MK Dec 2026"""

    def __init__(self, plans=None, runs=(), i2_reads=None, cancel=None, start=None, hold=None, **kw):
        kw.setdefault('clusters', [CLUSTER, INCUS, XCP, INCUS2])
        kw.setdefault('resources', PVE_GUESTS)
        kw.setdefault('metrics', NODE_METRICS)
        kw.setdefault('guests', INCUS_GUESTS)
        super().__init__(**kw)
        self.extra.setdefault(('GET', '/api/clusters/xcp1/resources'), (200, [XCP_VM]))
        self.plan_answers = dict(plans or {})
        self.runs = [dict(r) for r in runs]
        self.i2_reads = dict(I2_READS, **(i2_reads or {}))
        self.cancel_answer = cancel
        self.start_answer = start
        self.plans = []        # the query of each plan request
        self.started = []      # the body of each start
        self.cancels = []      # the id of each cancel
        self.i2_seen = []      # (method, path below /api/clusters/i2)
        self.hold = hold
        self.held = []         # the routes that wait for release()
        self._let = []         # the held routes release() answers (kept, so none is taken for another)

    def release(self):
        """Answer the requests that were held, as they would have been answered at once."""
        held, self.held = self.held, []
        for route in held:
            self._let.append(route)
            self.handle(route)

    def _plan(self, q):
        src, tgt = KINDS.get(q.get('source_cluster')), KINDS.get(q.get('target_cluster'))
        direction = DIRECTIONS.get((src, tgt))
        if direction is None:
            return 400, {'error': f'Unsupported migration: {src} -> {tgt}'}
        # as api/xhm.py: a leg with an Incus side is of a VM unless vm_type says otherwise
        vm_type = q.get('vm_type') or ('qemu' if 'incus' in (src, tgt) else None)
        for key in ((direction, vm_type), direction):
            if key in self.plan_answers:
                got = self.plan_answers[key]
                return got if isinstance(got, tuple) else (200, got)
        got = PLANS.get((direction, vm_type)) or PLANS.get((direction, None))
        return (200, copy.deepcopy(got)) if got else (400, {'error': 'no plan', 'code': 'NOT_ON_INCUS'})

    def handle(self, route):
        req = route.request
        if self.hold and not any(r is route for r in self._let) and re.search(self.hold, req.url):
            self.held.append(route)
            return None
        if not req.url.startswith(BASE):
            return super().handle(route)
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        q = {k: v[0] for k, v in parse_qs(urlsplit(req.url).query).items()}

        def answer(got):
            status, data = got
            return route.fulfill(status=status, body=json.dumps(data), headers={'Content-Type': 'application/json'})
        if path.startswith('/api/xhm/'):
            self.calls.append((req.method, path))
            self.urls.append(req.url)
            body = json.loads(req.post_data) if req.post_data else {}
            if req.method == 'GET' and path == '/api/xhm/plan':
                self.plans.append(q)
                return answer(self._plan(q))
            if req.method == 'POST' and path == '/api/xhm/migrate':
                self.started.append(body)
                return answer(self.start_answer or (202, {'migration_id': 'abcd1234', 'message': 'Migration started',
                                                          'task': run('abcd1234', 'pve_to_incus')}))
            if req.method == 'GET' and path == '/api/xhm/migrations':
                return answer((200, self.runs))
            m = re.fullmatch(r'/api/xhm/migrations/([0-9a-f]{8})(/cancel)?', path)
            if m and req.method == 'POST' and m.group(2):
                self.cancels.append(m.group(1))
                return answer(self.cancel_answer or (202, {'message': 'Cancel requested'}))
            if m and req.method == 'GET' and not m.group(2):
                rec = next((r for r in self.runs if r['id'] == m.group(1)), None)
                return answer((200, rec) if rec else (404, {'error': 'Migration not found'}))
            return answer((404, {'error': 'not mocked'}))
        m = re.fullmatch(r'/api/clusters/i2(/.*)', path)
        if m:
            self.calls.append((req.method, path))
            self.urls.append(req.url)
            self.i2_seen.append((req.method, m.group(1)))
            got = self.i2_reads.get(m.group(1)) if req.method == 'GET' else None
            if got is None:
                return answer((400, {'error': 'Not available on an Incus cluster', 'code': 'NOT_ON_INCUS'}))
            return answer(got if isinstance(got, tuple) else (200, got))
        return super().handle(route)


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, Phase4aServer(**kw))
        # the confirmations (a cancel) are answered yes
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()
