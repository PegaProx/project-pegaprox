"""The fake server of the phase 3a views of an Incus cluster (#542, A6): what the routes of a move,
the maintenance of a member, its updates, the backups of a guest, the member shell and its journal
answer, on top of the phase 2 fake of tests/_incus_ui2.py (which refuses every other route as the
gate does, and keeps the writes under /vms/<node>/<type>/<vmid>/ in .writes).

Shapes as the routes of A2-A5 give them (api/vms.py, nodes.py, groups.py, settings.py, schedules.py,
api/incus_backups_api.py): migrate-check with live_ok, blocks [{code, text}] and warnings; a move
answers {success, task, data, warnings?}; maintenance PUT {enable, mode?, skip_evacuation} and
DELETE [?restore_mode=skip]; the backups of a guest as backup_row (core/incus_backups.py) gives
them (name, created_at, expires_at in Unix seconds or None, instance_only, optimized_storage); the
journal as get_node_syslog gives it, plain lines with the newest first; the import takes the raw
file with ?name=&node=[&storage=]. Every request below the cluster is kept in .seen as (method,
path below /api/clusters/i1, query, body), the routes that only read too.

The words of the new keys come from web/src/translations.js once they are merged there; until then
the page shows the key itself, and say3a() gives what the page shows either way.
LW Dec 2026
"""
import copy
import json
import re
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from _incus_ui2 import Phase2Server
from test_ha_ui import _App, _read
from test_incus_cluster_views_ui import NOW, STATUS_MAP

_SEG = r'[^/]+'
CID = 'i1'


def say3a(key):
    """What the page shows for a key: its English text where translations.js has it, else the key
    (the page echoes a key it does not know)."""
    src = _read('web', 'src', 'translations.js')
    en = src[src.index('            en: {'):src.index('            zh: {')]
    m = re.search(r"^ {16}%s: '((?:[^'\\]|\\.)*)'," % re.escape(key), en, re.M)
    return m.group(1).replace("\\'", "'") if m else key


def _iso(ts):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts))


# the backups of a guest as get_backups gives them
BACKUPS = [{'volid': 'backup0', 'name': 'backup0', 'format': 'incus', 'size': None, 'ctime': NOW - 86400,
            'created_at': _iso(NOW - 86400), 'expires_at': NOW + 6 * 86400, 'instance_only': False,
            'optimized_storage': False, 'notes': ''},
           {'volid': 'nightly', 'name': 'nightly', 'format': 'incus', 'size': None, 'ctime': NOW - 3600,
            'created_at': _iso(NOW - 3600), 'expires_at': None, 'instance_only': True,
            'optimized_storage': True, 'notes': ''}]
# the journal as get_node_syslog gives it: plain lines, the newest first
SYSLOG = ['Dec 24 08:00:02 incus-1 incusd[812]: Cluster member is online',
          'Dec 24 08:00:01 incus-1 systemd[1]: Started incus.service']
UPDATES = [{'Package': 'incus', 'OldVersion': '7.0.2-4~bpo13+1', 'Version': '7.0.3-1~bpo13+1', 'Origin': 'Debian Backports'},
           {'Package': 'linux-image-amd64', 'OldVersion': '6.12.57-1', 'Version': '6.12.63-1', 'Origin': 'Debian-Security',
            'Section': 'kernel'}]
MIGRATE_OK = {'success': True, 'task': 'b7c3a1d0-6f2e-4c8a-9e51-0d3f2a6b9c11', 'data': 'b7c3a1d0-6f2e-4c8a-9e51-0d3f2a6b9c11'}
BACKUPS_BLOCK = {'code': 'INCUS_HAS_BACKUPS', 'text': 'Instances with backups cannot be moved'}
NOT_STATEFUL = {'code': 'INCUS_NOT_STATEFUL', 'text': 'Live migration requires migration.stateful to be set to true'}
RUNNING = {'code': 'INCUS_RUNNING', 'text': 'Instance must be stopped for a stateless move to another cluster member'}


def migrate_check(g, target):
    """What the migrate-check of the routes says of a guest: a running VM moves live, a running
    container only with restart, a stopped one as it is."""
    running = g['status'] == 'running'
    vm = g['type'] == 'qemu'
    blocks = [] if not running or vm else [dict(RUNNING)]
    return {'supported': True, 'live_ok': running and vm, 'blocks': blocks, 'warnings': []}


def maint_task(node, status='completed', **kw):
    return dict({'node': node, 'started_at': _iso(NOW - 120), 'total_vms': 2, 'migrated_vms': 2, 'failed_vms': [],
                 'pending_vms': [], 'status': status, 'current_vm': None, 'progress_percent': 100.0, 'error': None,
                 'acknowledged': False, 'note': ''}, **kw)


class Phase3aServer(Phase2Server):
    """Phase2Server with the routes of phase 3a let through.

    checks: {vmid: body | callable(target) -> (status, body) | body} for migrate-check. backups:
    {vmid: rows}; reads['backups' | 'syslog' | 'preview' | 'apt' | 'check'] as in Phase2Server.
    answers: {(method, regex): (status, body)} for any write, the move and the maintenance too."""

    def __init__(self, checks=None, backups=None, syslog=None, status_map=None, **kw):
        super().__init__(status_map=copy.deepcopy(status_map or STATUS_MAP), **kw)
        self.checks = dict(checks or {})
        self.backups = {g['vmid']: [dict(b) for b in (backups if backups is not None else BACKUPS)] for g in self.guests}
        self.syslog = list(SYSLOG if syslog is None else syslog)
        self.seen = []
        self.uploads = []
        self.rolling = None

    def _q(self):
        url = self.urls[-1] if self.urls else ''
        return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}

    def _answer(self, method, sub, good):
        for (am, rx), got in self.answers.items():
            if am == method and re.search(rx, sub):
                return got
        return good

    def _incus(self, method, sub, body):
        query = self._q()
        self.seen.append((method, sub, query, body))
        m = re.fullmatch(rf'/vms/{_SEG}/(qemu|lxc)/(\d+)/(migrate-check|backups)', sub)
        if method == 'GET' and m:
            g = self._guest(m.group(2))
            if g is None or g['type'] != m.group(1):
                return 404, {'error': f'VM {m.group(2)} not found'}
            if m.group(3) == 'backups':
                return self._read_of('backups', self.backups.get(g['vmid'], []))
            got = self.checks.get(g['vmid'])
            if callable(got):
                got = got(query.get('target'))
            if isinstance(got, tuple):
                return got
            return 200, got if got is not None else migrate_check(g, query.get('target'))
        if method == 'POST' and sub == '/vms/bulk-migrate':
            self.writes.append((method, sub, query, body))
            return self._answer(method, sub, (200, {'run': {'id': 'run-1', 'status': 'running'}}))
        if method == 'POST' and re.fullmatch(rf'/vms/{_SEG}/(qemu|lxc)/\d+/migrate', sub):
            self.writes.append((method, sub, query, body))
            return self._answer(method, sub, (200, dict(MIGRATE_OK)))
        m = re.fullmatch(rf'/nodes/({_SEG})/(maintenance|maintenance-preview|maintenance/acknowledge|syslog|ip|update|apt/updates|apt/refresh)', sub)
        if m and m.group(1) in self.status_map:
            node, what = m.groups()
            st = self.status_map[node]
            if what == 'maintenance' and method == 'PUT':
                self.writes.append((method, sub, query, body))
                got = self._answer(method, sub, None)
                if got:
                    return got
                st['maintenance_mode'] = True
                st['maintenance_task'] = maint_task(node)
                return 200, {'message': f'Entering maintenance mode for {node}', 'task': st['maintenance_task'],
                             'skip_evacuation': bool(body.get('skip_evacuation')), 'warning': None}
            if what == 'maintenance' and method == 'DELETE':
                self.writes.append((method, sub, query, body))
                got = self._answer(method, sub, None)
                if got:
                    return got
                st['maintenance_mode'] = False
                st['maintenance_task'] = None
                return 200, {'message': f'Exited maintenance mode for {node}'}
            if what == 'maintenance':
                return 200, {'node': node, 'maintenance_mode': st.get('maintenance_mode', False), 'task': st.get('maintenance_task')}
            if what == 'maintenance/acknowledge':
                self.writes.append((method, sub, query, body))
                return 200, {'success': True}
            if what == 'maintenance-preview':
                return self._read_of('preview', {'ok': True, 'threshold': 90, 'guest_count': 2, 'total_guest_mem': 1024 ** 3,
                                                 'nodes': [], 'over_threshold': [], 'headroom_sufficient': True})
            if what == 'syslog':
                return self._read_of('syslog', self.syslog)
            if what == 'ip':
                return 200, {'ip': f'10.0.0.{61 + list(self.status_map).index(node)}', 'node': node, 'source': 'manager_get_node_ip'}
            if what == 'update':
                if method != 'GET':
                    self.writes.append((method, sub, query, body))
                return self._answer(method, sub, (200, {'success': True, 'status': None} if method == 'GET' else {'success': True}))
            if what == 'apt/updates':
                return self._read_of('apt', UPDATES)
            if what == 'apt/refresh':
                self.writes.append((method, sub, query, body))
                return 200, {'success': True, 'task': None}
        if sub == '/node-progress' and method == 'GET':
            return 200, {'maintenance': {}, 'updating': {}}
        # LW Dec 2026 (phase 3b, B5) - what the balancer card of the settings reads, which the gate serves since 3b
        # (tests/_incus_ui3b.py answers the rest of 3b)
        if method == 'GET' and sub in ('/excluded-nodes', '/excluded-vms'):
            return 200, {'excluded_nodes': []} if sub == '/excluded-nodes' else {'excluded_vms': []}
        if sub == '/updates/check' and method == 'POST':
            self.writes.append((method, sub, query, body))
            nodes = {n: {'success': True, 'count': len(UPDATES), 'updates': [dict(u) for u in UPDATES]}
                     for n, st in self.status_map.items() if st.get('status') == 'online'}
            nodes['incus-3'] = {'success': False, 'count': -1, 'updates': [], 'error': 'the update list was not read'}
            good = {'success': True, 'nodes': nodes,
                    'summary': {'total_nodes': len(nodes), 'nodes_with_updates': len(nodes) - 1, 'nodes_failed': 1,
                                'total_updates': len(UPDATES) * (len(nodes) - 1)}}
            return self._read_of('check', good)
        if sub == '/updates/status' and method == 'GET':
            return 200, {'success': True, 'rolling_update': self.rolling}
        if sub == '/updates/schedule':
            if method == 'GET':
                return 200, {'enabled': False}
            self.writes.append((method, sub, query, body))
            return 200, {'success': True}
        if sub == '/updates/rolling/plan' and method == 'GET':
            return 200, {'supported': False}
        if sub == '/updates/rolling/history' and method == 'GET':
            return 200, {'runs': []}
        if sub == '/updates/rolling' and method == 'POST':
            self.writes.append((method, sub, query, body))
            return self._answer(method, sub, (200, {'success': True}))
        if method == 'GET' and sub == '/nodes':
            # the members as clusters.get_cluster_nodes gives them (incus_nodes.get_nodes)
            return 200, [{'node': n, 'type': 'node', 'status': st.get('status') or 'offline'}
                         for n, st in self.status_map.items()]
        return super()._incus(method, sub, body)

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if req.method == 'GET' and re.fullmatch(rf'/api/clusters/{CID}/incus/vms/\d+/backups/[^/]+/export', path):
            # the tarball as an attachment, or what answers says (a refusal is JSON, as the route's)
            self.calls.append((req.method, path))
            self.urls.append(req.url)
            got = self._answer('GET', path[len(f'/api/clusters/{CID}'):], None)
            if got is not None:
                return route.fulfill(status=got[0], body=json.dumps(got[1]), headers={'Content-Type': 'application/json'})
            return route.fulfill(status=200, body=b'INCUS-FAKE-BACKUP 1\n' + b'x' * 4096,
                                 headers={'Content-Type': 'application/octet-stream',
                                          'Content-Disposition': 'attachment; filename="incus-100-web1-backup0.tar.gz"'})
        if req.method == 'POST' and path == f'/api/clusters/{CID}/incus/backups/upload':
            # a raw body: its length is what the route reads, not JSON
            self.calls.append((req.method, path))
            self.urls.append(req.url)
            q = {k: v[0] for k, v in parse_qs(urlsplit(req.url).query).items()}
            self.uploads.append(dict(q, _type=req.headers.get('content-type', '')))
            got = self._answer('POST', '/incus/backups/upload',
                               (202, {'success': True, 'task': 'c0ffee00-1d8f-4a51-9d02-5e1c2b9c1a10'}))
            return route.fulfill(status=got[0], body=json.dumps(got[1]), headers={'Content-Type': 'application/json'})
        return super().handle(route)


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, Phase3aServer(**kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def writes(app, method, tail):
    """The writes of a method whose path ends with tail: [(path, query, body)]."""
    return [(p, q, b) for m, p, q, b in app.server.writes if m == method and p.endswith(tail)]


def seen(app, method, part):
    return [(p, q) for m, p, q, _b in app.server.seen if m == method and part in p]
