"""The fake of tests/test_incus_views_offered_follow_the_gate_*_ui.py: the 4b fake of tests/_incus_ui4b_admin.py with
the gate of the server in front. Every request below a cluster is matched to its endpoint in the url_map of the app;
one of the Incus cluster whose endpoint pegaprox/core/incus_routes.py INCUS_ENDPOINTS does not list is answered 400
NOT_ON_INCUS and kept, whatever the fake would have said. LW Dec 2026
"""
import json
import re

import pytest

from pegaprox.core import incus_routes

from _incus_ui4b_admin import AdminServer, CID
from test_ha_ui import BASE, CLUSTER, VM, _App
from test_incus_cluster_views_ui import INCUS

PVE = CLUSTER['id']
NOT_ON_INCUS = {'error': 'Not available on an Incus cluster', 'code': 'NOT_ON_INCUS'}
REPORT_SUBS = ['summary', 'cve', 'insights', 'costs', 'power', 'topology', 'whatif', 'api-health']
AUTOMATION_SUBS = ['schedules', 'tags', 'alerts', 'affinity', 'scripts', 'snapshots', 'replication', 'templates', 'apps',
                   'hardening']
# what an Incus cluster keeps of them (its flags all there)
INCUS_REPORT_SUBS = ['summary', 'cve', 'costs', 'topology']
INCUS_AUTOMATION_SUBS = ['schedules', 'alerts']
# Corporate Redesigned keeps its hardening tab: the read-only check of a member there (GET .../hardening, served)
CR_INCUS_AUTOMATION_SUBS = ['schedules', 'alerts', 'hardening']
# the Cloud pages of a cluster an Incus cluster does not have, and the pages of no cluster it keeps
CLOUD_HIDDEN = ['apps', 'pools', 'ceph', 'sdn', 'firewall', 'backups', 'replication', 'siterecovery', 'scripts',
                'snapshotpolicies', 'templates', 'mappings', 'monitoring', 'insights', 'power', 'whatif', 'apihealth',
                'changes']
CLOUD_KEPT = ['overview', 'vms', 'containers', 'datastores', 'storage', 'networks', 'topology', 'pbs', 'schedules',
              'alerts', 'clusters', 'nodes', 'ha', 'updates', 'incusprofiles', 'incusprojects', 'costs', 'cve', 'tasks',
              'timeline', 'compliance', 'drift', 'siem', 'plugins']


@pytest.fixture(scope='module')
def url_adapter(_integration_app):
    return _integration_app.url_map.bind('pegaprox.test')


class GateServer(AdminServer):
    """The 4b fake with the gate of the server in front: every request below a cluster is kept in .asked
    (cluster id -> [(method, path, endpoint)]); one of the Incus cluster whose endpoint the gate does not list is
    kept in .refused_by_gate and answered NOT_ON_INCUS."""

    def __init__(self, adapter=None, **kw):
        super().__init__(**kw)
        self.adapter = adapter
        self.asked = {}
        self.refused_by_gate = []

    def endpoint(self, method, path):
        try:
            return self.adapter.match(path, method=method)[0]
        except Exception as e:
            return f'no route: {type(e).__name__}'

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        m = re.fullmatch(r'/api/clusters/([^/]+)(/.*)?', path)
        if req.url.startswith(BASE) and m and m.group(2):
            ep = self.endpoint(req.method, path)
            self.asked.setdefault(m.group(1), []).append((req.method, path, ep))
            if m.group(1) == CID and ep not in incus_routes.INCUS_ENDPOINTS:
                self.refused_by_gate.append((req.method, re.sub(r'/\d+(/|$)', r'/N\1', path), ep))
                self.calls.append((req.method, path))
                self.urls.append(req.url)
                return route.fulfill(status=400, body=json.dumps(NOT_ON_INCUS), headers={'Content-Type': 'application/json'})
        return super().handle(route)

    def paths(self, cid):
        return [p for _m, p, _e in self.asked.get(cid, [])]


# the account picked the Notes column of the guest list of a cluster (on a Proxmox VE cluster, where it has notes)
NOTES_ON = {('GET', '/api/user/list-columns'): (200, {'lists': {'resources': {'all': {'notes': True}}}})}


@pytest.fixture
def open_gate(browser, url_adapter):
    apps = []

    def _open(**kw):
        kw.setdefault('clusters', [CLUSTER, INCUS])
        kw.setdefault('resources', [VM])
        kw.setdefault('extra', dict(NOTES_ON))
        app = _App(browser, GateServer(adapter=url_adapter, **kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _settle(page, ms=700):
    page.wait_for_timeout(ms)


def _attrs(page, attr):
    return page.locator(f'[{attr}]').evaluate_all(f'bs => bs.filter(b => b.offsetParent).map(b => b.getAttribute("{attr}"))')


def _subs(page, attr):
    """Every sub tab of a strip, clicked in turn: their ids"""
    page.locator(f'[{attr}]').first.wait_for(timeout=8000)
    got = _attrs(page, attr)
    for sub in got:
        page.locator(f'[{attr}="{sub}"]').first.click()
        _settle(page)
    return got


# the reads beside the views a Proxmox VE cluster makes and the gate of an Incus cluster refuses
SIDE_READS = ('/vms-backup-status', '/health', '/tags', '/scripts', '/affinity-rules', '/api-latency', '/insights/forecast',
              '/guest-notes')


def _notes(page, tab):
    """The guest list of the cluster as a table, with the Notes column the account picked (NOTES_ON), and notes:
    typed in its search: {columns: the picker's, cells: notes cells, line: what the list says of the search}"""
    page.locator(tab).first.click()
    table = page.locator('[data-resource-table]').first
    table.wait_for(timeout=8000)
    as_list = table.locator('button[title="List View"]')
    if as_list.count():
        as_list.first.click()
    table.locator('[data-col-picker]').first.click()
    menu = page.locator('[data-col-menu]').first
    menu.wait_for(timeout=3000)
    columns = menu.locator('[data-col-toggle]').evaluate_all('ts => ts.map(t => t.getAttribute("data-col-toggle"))')
    page.keyboard.press('Escape')
    _settle(page, 400)
    cells = table.locator('td[data-col="notes"]').count()
    table.locator('input[type="text"]').first.fill('notes: owner')
    line = page.locator('[data-notes-search]').first
    line.wait_for(timeout=3000)
    page.wait_for_function('() => !/Searching/.test((document.querySelector("[data-notes-search]") || {}).innerText || "")',
                           timeout=5000)
    out = {'columns': columns, 'cells': cells, 'line': line.inner_text().strip()}
    table.locator('input[type="text"]').first.fill('')
    _settle(page, 300)
    return out


def _side_reads(app):
    return sorted({p for p in app.server.paths(CID) if p.endswith(SIDE_READS)})


def _gate_clean(app):
    refused = sorted(set(app.server.refused_by_gate))
    assert not refused, refused
    assert not app.errors, app.errors


