"""The fake server of the phase 3b views of an Incus cluster (#542, B5): what the routes of the
projects, the healing, the balancer and the graphical console answer, on top of the phase 3a fake of
tests/_incus_ui3a.py (which refuses every other route as the gate does).

Shapes as the routes of B2-B4 give them (api/incus_projects_api.py, api/users.py, api/clusters.py,
api/incus_cluster_api.py, api/incus_spice_api.py): the projects a create may go to as
create_projects gives them ({projects: [{name, images, pull}], default}), the projects as pools
({poolid, comment, members, vms}), the limits of a project ({project, limits, usage}, None for no
limit), the healing status as get_ha_status gives it (enabled, healing_threshold,
offline_threshold, remote_pools, nodes, protected_vms, recovery_in_progress), the threshold by PUT
.../incus/healing {healing_threshold, accept_local?}, the PATCH of the balancer settings answered
with updated_fields, and a SPICE session as open_session gives it ({success, session, path,
expires_in, channels}). Every request below the cluster is in
.seen, every write in .writes, as in the fake of 3a.

The SPICE client is not the vendored one here: /static/js/pegaprox-spice.js, the glue of B4 around
spice-html5, is a stub module with its window.PegaproxSpice.open() that opens the socket of the main
channel as spice-html5 does (new WebSocket(address, 'binary')), says a socket closed by the other
end as spice-html5 and the glue do (onerror, then onclose with the code and reason), and keeps what
it was given in window.__spice; real_spice serves the glue and spice-html5 of the checkout instead.

The words of the new keys come from web/src/translations.js once they are merged there; until then
the page shows the key itself, and say3a() gives what the page shows either way.
LW Dec 2026
"""
import copy
import json
import re

import pytest

from _incus_ui3a import Phase3aServer
from test_ha_ui import _App

_SEG = r'[^/]+'
CID = 'i1'
SID = 'Zk3vQ0b9xR2mT7yW1nL5pA8cE4hJ6uD0sF2gK9qV3oI'
SPICE_PATH = '/static/js/pegaprox-spice.js'
SPICE_STUB = r"""
const rec = (window.__spice = window.__spice || { made: [], stopped: 0, cad: 0, opened: 0 });
function open(o) {
    if (!/^\/api\/clusters\/[^/?#]+\/incus\/spice\/[A-Za-z0-9_-]+\/ws$/.test(o.path)) throw new Error('Not the socket of a SPICE console');
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const uri = `${proto}//${location.host}${o.path}`;
    let done = false;
    // the element spice-html5 would draw into: document.getElementById, as display.js finds it
    const el = document.getElementById(o.screenId);
    rec.made.push({ uri, path: o.path, has_screen: !!el, decoy: !!(el && el.closest('[data-decoy-screen]')) });
    const ws = new WebSocket(uri, 'binary');
    ws.binaryType = 'arraybuffer';
    ws.addEventListener('open', () => { rec.opened++; if (o.onsuccess) o.onsuccess(); });
    ws.addEventListener('close', (ev) => {
        if (done) return;
        done = true;
        if (o.onerror) o.onerror({ message: 'Unexpected close while ready' });
        if (o.onclose) o.onclose({ code: ev.code, reason: ev.reason || '' });
    });
    return {
        close() { done = true; rec.stopped++; try { ws.close(); } catch (e) {} },
        ctrlAltDel() { rec.cad++; },
        typeText() {},
        resize() {},
    };
}
window.PegaproxSpice = { open, redact: (s) => s };
"""

CREATE_PROJECTS = {'projects': [{'name': 'default', 'images': 'default', 'pull': True},
                                {'name': 'tenant-a', 'images': 'tenant-a', 'pull': True}], 'default': 'default'}
POOLS = [{'poolid': 'default', 'comment': '', 'members': [], 'member_count': 4, 'vms': 4, 'storage': 0},
         {'poolid': 'tenant-a', 'comment': '', 'members': [], 'member_count': 1, 'vms': 1, 'storage': 0}]
GIVEABLE = ['pool.view', 'vm.start', 'vm.stop', 'vm.restart', 'vm.console', 'vm.config', 'vm.snapshot', 'vm.backup',
            'vm.migrate', 'vm.clone', 'vm.delete', 'pool.admin', 'vm.create']
GRANTS = {'tenant-a': [{'id': 1, 'cluster_id': CID, 'pool_id': 'tenant-a', 'subject_type': 'user', 'subject_id': 'alice',
                        'permissions': ['pool.view', 'vm.start', 'vm.create'], 'created_at': '2026-12-24T10:00:00',
                        'updated_at': '2026-12-24T10:00:00'}]}
LIMITS = {'tenant-a': {'project': 'tenant-a',
                       'limits': {'instances': 2, 'memory': 4 * 1024 ** 3, 'cpu': None, 'disk': None},
                       'usage': {'instances': 1, 'memory': 512 * 1024 ** 2, 'cpu': 2, 'disk': 0}},
          'default': {'project': 'default', 'limits': {'instances': None, 'memory': None}, 'usage': {'instances': 4, 'memory': 0}}}
HA_STATUS = {'enabled': True, 'healing_threshold': 300, 'offline_threshold': 20, 'remote_pools': ['ceph1'],
             'nodes': {'incus-1': {'status': 'online'}, 'incus-2': {'status': 'online'}, 'incus-3': {'status': 'offline'}},
             'protected_vms': [{'vmid': 102, 'name': 'vm1', 'node': 'incus-2', 'type': 'qemu'}],
             'recovery_in_progress': []}
BALANCE_FIELDS = ('enabled', 'auto_migrate', 'dry_run', 'migration_threshold', 'check_interval')


class Phase3bServer(Phase3aServer):
    """Phase3aServer with the routes of phase 3b let through.

    ha: the healing status (a dict, or (status, body) for a refusal). create_projects: the answer of
    GET .../incus/projects as (status, body) or a body. kept: the balancer fields PATCH .../config
    keeps (updated_fields). answers: {(method, regex): (status, body)} for any route of 3b too.
    real_spice: the glue and spice-html5 of the checkout instead of the stub. park(method, regex) keeps
    the requests to a path that matches unanswered (in .parked) until let_go() answers the first of them,
    as the fake would or as (status, body) says: a race of the page is played in its order, no sleep."""

    def __init__(self, ha=None, create_projects=None, pools=None, limits=None, kept=BALANCE_FIELDS, excluded=(),
                 real_spice=False, **kw):
        super().__init__(**kw)
        self.ha = copy.deepcopy(HA_STATUS if ha is None else ha)
        self.create_projects = copy.deepcopy(CREATE_PROJECTS if create_projects is None else create_projects)
        self.pools = copy.deepcopy(POOLS if pools is None else pools)
        self.limits = copy.deepcopy(LIMITS if limits is None else limits)
        self.grants = copy.deepcopy(GRANTS)
        self.kept = set(kept)
        self.excluded = list(excluded)
        self.real_spice = real_spice
        self.static = []
        self.parks = []
        self.parked = []

    def _incus(self, method, sub, body):
        query = self._q()
        if method == 'GET' and sub == '/incus/projects':
            self.seen.append((method, sub, query, body))
            got = self.create_projects
            return got if isinstance(got, tuple) else (200, got)
        if method == 'GET' and sub == '/pools':
            self.seen.append((method, sub, query, body))
            got = self._answer('GET', sub, None)
            if got:
                return got
            if query.get('members') == '0':
                return 200, [{'poolid': p['poolid'], 'comment': p.get('comment', '')} for p in self.pools]
            return 200, self.pools
        m = re.fullmatch(rf'/pools/({_SEG})/permissions(?:/(user|group)/({_SEG}))?', sub)
        if m:
            self.seen.append((method, sub, query, body))
            pool = m.group(1)
            if method == 'GET' and not m.group(2):
                return 200, {'pool_id': pool, 'permissions': self.grants.get(pool, []), 'available_permissions': GIVEABLE}
            if method == 'POST' and not m.group(2):
                self.writes.append((method, sub, query, body))
                rows = [r for r in self.grants.get(pool, []) if not (r['subject_type'] == body.get('subject_type')
                                                                     and r['subject_id'] == body.get('subject_id'))]
                rows.append({'id': len(rows) + 10, 'cluster_id': CID, 'pool_id': pool, 'subject_type': body.get('subject_type'),
                             'subject_id': body.get('subject_id'), 'permissions': list(body.get('permissions') or [])})
                self.grants[pool] = rows
                return 200, {'success': True}
            if method == 'DELETE' and m.group(2):
                self.writes.append((method, sub, query, body))
                self.grants[pool] = [r for r in self.grants.get(pool, [])
                                     if not (r['subject_type'] == m.group(2) and r['subject_id'] == m.group(3))]
                return 200, {'success': True, 'deleted': True}
        if method == 'POST' and sub == '/pools/refresh-cache':
            self.writes.append((method, sub, query, body))
            return 200, {'success': True, 'vms_in_pools': 5, 'message': 'Cache refreshed - 5 VMs found in pools'}
        m = re.fullmatch(rf'/incus/projects/({_SEG})/limits', sub)
        if method == 'GET' and m:
            self.seen.append((method, sub, query, body))
            got = self._answer('GET', sub, None)
            if got:
                return got
            lim = self.limits.get(m.group(1))
            return (200, lim) if lim is not None else (404, {'error': f'This cluster has no project {m.group(1)}',
                                                             'code': 'INCUS_NO_PROJECT'})
        if method == 'GET' and sub in ('/ha/status', '/ha'):
            self.seen.append((method, sub, query, body))
            return self.ha if isinstance(self.ha, tuple) else (200, self.ha)
        if method == 'PUT' and sub == '/incus/healing':
            self.seen.append((method, sub, query, body))
            self.writes.append((method, sub, query, body))
            got = self._answer('PUT', sub, None)
            if got:
                return got
            if isinstance(self.ha, dict):
                self.ha['healing_threshold'] = body.get('healing_threshold')
                self.ha['enabled'] = bool(body.get('healing_threshold'))
            return 200, {'success': True, 'healing_threshold': body.get('healing_threshold')}
        m = re.fullmatch(rf'/excluded-nodes(?:/({_SEG}))?', sub)
        if m:
            self.seen.append((method, sub, query, body))
            if method == 'GET' and not m.group(1):
                got = self._answer('GET', sub, None)
                return got or (200, {'excluded_nodes': list(self.excluded), 'cluster_id': CID})
            if method in ('POST', 'DELETE') and m.group(1):
                self.writes.append((method, sub, query, body))
                node = m.group(1)
                if method == 'POST' and node not in self.excluded:
                    self.excluded.append(node)
                if method == 'DELETE' and node in self.excluded:
                    self.excluded.remove(node)
                return 200, {'success': True, 'excluded_nodes': list(self.excluded)}
        if method == 'GET' and sub == '/excluded-vms':
            return 200, {'excluded_vms': []}
        if method == 'PATCH' and sub == '/config':
            self.seen.append((method, sub, query, body))
            self.writes.append((method, sub, query, body))
            got = self._answer('PATCH', sub, None)
            if got:
                return got
            kept = sorted(k for k in body if k in self.kept)
            return 200, {'message': 'Configuration updated successfully', 'updated_fields': kept}
        if method == 'POST' and sub == '/balance-now':
            self.seen.append((method, sub, query, body))
            self.writes.append((method, sub, query, body))
            return self._answer('POST', sub, (200, {'message': 'Balance check started'}))
        m = re.fullmatch(r'/incus/vms/(\d+)/spice-session', sub)
        if method == 'POST' and m:
            self.seen.append((method, sub, query, body))
            self.writes.append((method, sub, query, body))
            return self._answer('POST', sub, (200, {'success': True, 'session': SID, 'expires_in': 60, 'channels': 12,
                                                    'path': f'/api/clusters/{CID}/incus/spice/{SID}/ws'}))
        return super()._incus(method, sub, body)

    def park(self, method, rx):
        self.parks.append((method, rx))

    def let_go(self, answer=None, keep_parking=False):
        """Answers the first request held: as the fake would, or with answer (status, body)."""
        if not keep_parking:
            self.parks = []
        route = self.parked.pop(0)
        if answer is not None:
            return route.fulfill(status=answer[0], body=json.dumps(answer[1]), headers={'Content-Type': 'application/json'})
        return self._serve(route)

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if path.startswith('/api/') and any(m == req.method and re.search(rx, path) for m, rx in self.parks):
            self.parked.append(route)
            return None
        return self._serve(route)

    def _serve(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if path == SPICE_PATH or path.startswith('/static/js/spice/'):
            self.static.append(path)
            if self.real_spice:
                # the files of the checkout, as the fake of test_ha_ui serves /static
                return super().handle(route)
            if path == SPICE_PATH:
                return route.fulfill(status=200, body=SPICE_STUB, headers={'Content-Type': 'application/javascript'})
            return route.fulfill(status=404, body='')
        return super().handle(route)


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, Phase3bServer(**kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def writes(app, method, tail):
    return [(p, q, b) for m, p, q, b in app.server.writes if m == method and p.endswith(tail)]


def seen(app, method, part):
    return [(p, q) for m, p, q, _b in app.server.seen if m == method and part in p]


def spice(app):
    """What the stub client was given and did: window.__spice"""
    return app.page.evaluate('() => JSON.parse(JSON.stringify(window.__spice || null))')
