"""The cross-cluster EVPN checks of #1154 in the browser.

Run checks in the create form asks for the checks between the nodes beside the ones per
node, with the peers and the vNet MTU of the form, and shows both in one row per node: a
node only the second list knows is still listed, an item that could not be read says ?,
the header counts the nodes ready over both lists, and peers typed after the check say
that it probed other ones. The row of a span shows the check after the apply that the
server kept, runs a new one, shows the peer alerts it switched on and stops them, and the
runbook downloads as Markdown. An account without the SDN rights sees none of it and reads
nothing. Corporate Redesigned and Modern share the view; Cloud has no EVPN page.

Runs the built bundle in headless Chromium against the fake server of tests/test_ha_ui.py
and skips without Playwright. LW Dec 2026
"""
import json
import os
import re

import pytest

from test_ha_ui import CLUSTER, LANGS, VM, _App, _FakeServer, _blocks, _read, browser  # noqa: F401 (browser is a fixture)

REMOTE = dict(CLUSTER, id='c2', name='Remote', display_name='Remote', host='10.0.0.2')
VNET = {'id': 'n1', 'name': 'evpn10', 'alias': '', 'zone': 'z1', 'vni': 10010, 'asn': 65000, 'controller': 'ctl',
        'status': 'applied', 'member_clusters': ['c1', 'c2'],
        'per_cluster_status': {'c1': {'status': 'applied'}, 'c2': {'status': 'applied'}}}
LONG_FIX = ('Raise the MTU of the underlay to 1550 or more on every node and on every link between the sites '
            '(9000 is common), or keep the vNet at 1450: the zone MTU, and the guest NICs with mtu=1 (the bridge MTU)')


def _i(iid, label, status, detail='', fix=''):
    return {'id': iid, 'label': label, 'status': status, 'detail': detail, 'fix_hint': fix}


PREREQ = {
    'checks': [{'cluster_id': 'c1', 'cluster_name': 'Testi', 'node': 'pve1', 'mgmt_ip': '10.0.0.1', 'ip_error': None,
                'items': [_i('pve', 'PVE version (EVPN needs >= 8.0)', 'ok', 'pve-manager/8.4-1'),
                          _i('frr_py', 'FRR python tools (frr-reload)', 'fail', '0', 'apt install frr-pythontools')]}],
    'node_ips': {'c1:pve1': '10.0.0.1'},
    # the second member could not be read per node, its row comes from the underlay list alone
    'errors': [{'cluster_id': 'c2', 'reason': 'timeout'}],
    'summary': {'nodes_checked': 1, 'nodes_ok': 0, 'nodes_with_issues': 1},
}
UNDERLAY = {
    'checks': [
        {'cluster_id': 'c1', 'cluster_name': 'Testi', 'node': 'pve1', 'self': ['10.0.0.1'], 'error': None, 'problems': [],
         'items': [_i('reach', 'Underlay reachability (ping to every peer)', 'ok', '1 of 1 peers answer'),
                   _i('bgp_port', 'TCP 179 (BGP) to every peer', 'fail',
                      'no answer on TCP 179 from Remote/pve3 (10.1.0.3) (dropped on the way)', 'Let TCP 179 through'),
                   _i('vxlan_port', 'UDP 4789 (VXLAN) to every peer', 'ok', '1 of 1 peers let UDP 4789 through'),
                   _i('mtu', 'Underlay MTU for a vNet MTU of 1500', 'fail',
                      'the interface toward Remote/pve3 (10.1.0.3) has a smaller MTU: vmbr0 (1500)', LONG_FIX),
                   _i('firewall', 'PVE firewall lets BGP and VXLAN in', 'unknown', 'host firewall rules: permission denied')]},
        {'cluster_id': 'c2', 'cluster_name': 'Remote', 'node': 'pve3', 'self': ['10.1.0.3'], 'error': None, 'problems': [],
         'items': [_i('reach', 'Underlay reachability (ping to every peer)', 'ok', '1 of 1 peers answer'),
                   _i('bgp_port', 'TCP 179 (BGP) to every peer', 'ok', ''),
                   _i('vxlan_port', 'UDP 4789 (VXLAN) to every peer', 'ok', ''),
                   _i('mtu', 'Underlay MTU for a vNet MTU of 1500', 'ok', ''),
                   _i('firewall', 'PVE firewall lets BGP and VXLAN in', 'ok', 'the datacenter firewall is off')]}],
    'errors': [], 'targets': [{'ip': '10.0.0.1', 'label': 'Testi/pve1'}, {'ip': '10.1.0.3', 'label': 'Remote/pve3'}],
    'targets_capped': False, 'source': 'peers', 'vnet_mtu': 1500,
    'summary': {'nodes_checked': 2, 'nodes_ok': 1, 'nodes_with_issues': 1},
}
VERIFIED = {
    'vnet_id': 'n1', 'name': 'evpn10', 'vni': 10010, 'peers': ['10.0.0.1', '10.1.0.3'], 'status': 'issues',
    'clusters': [
        {'cluster_id': 'c1', 'cluster_name': 'Testi', 'status': 'issues', 'error': None, 'nodes': [
            {'node': 'pve1', 'status': 'issues', 'read': True, 'error': None,
             'items': [_i('bgp', 'BGP sessions (l2vpn evpn) established', 'fail',
                          '0 of 1 established; Remote/pve3 10.1.0.3 is Active', 'vtysh'),
                       _i('vni', 'VNI and the VTEPs learned from the other nodes', 'fail',
                          'local VTEP 10.0.0.1, 0 remote VTEPs learned, none of the peers', 'vtysh')]}]},
        {'cluster_id': 'c2', 'cluster_name': 'Remote', 'status': 'unknown', 'error': 'offline', 'nodes': []}],
    'summary': {'nodes': 1, 'nodes_ok': 0, 'sessions': 1, 'established': 0},
    'checked_at': '2026-12-15T10:00:00', 'checked_by': 'admin',
}
RUNBOOK = '# Cross-cluster EVPN runbook: evpn10\n\n## Values chosen\n'


class _EvpnServer(_FakeServer):
    """The fake of test_ha_ui with the EVPN routes; the check after the apply keeps its
    state as the server does (not checked, checked and watched, watch stopped)."""

    def __init__(self, **kw):
        extra = {('GET', '/api/multi-sdn/vnets'): (200, [VNET]),
                 ('GET', '/api/settings/server'): (200, {'multi_sdn_drift_reconcile': False}),
                 ('POST', '/api/multi-sdn/prerequisites'): (200, PREREQ),
                 ('POST', '/api/multi-sdn/underlay-checks'): (200, UNDERLAY)}
        extra.update(kw.pop('extra', {}))
        super().__init__(extra=extra, **kw)
        self.kept = {'status': 'not_checked', 'clusters': [], 'checked_at': None, 'checked_by': None, 'watch': None}
        # LW Dec 2026 - answers held back until the test lets them go: the checks between the
        # nodes take their time, and a read of the span can be overtaken by a Verify (#1154)
        self.hold = set()
        self.held_back = []
        # (status, body) for the next POSTs of Verify instead of a new check
        self.verify_refused = None

    def let_go(self):
        held, self.held_back = self.held_back, []
        for route, data in held:
            route.fulfill(status=200, body=json.dumps(data), headers={'Content-Type': 'application/json'})

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if (req.method, path) in self.hold:
            self.calls.append((req.method, path))
            if req.method != 'GET':
                self.bodies.setdefault(path, []).append(json.loads(req.post_data or '{}'))
            data = self.extra[(req.method, path)][1] if (req.method, path) in self.extra else dict(self.kept)
            self.held_back.append((route, data))
            return None
        if path in ('/api/multi-sdn/vnets/n1/verify', '/api/multi-sdn/vnets/n1/runbook'):
            self.calls.append((req.method, path))
            if path.endswith('/runbook'):
                return route.fulfill(status=200, body=RUNBOOK, headers={
                    'Content-Type': 'text/markdown', 'Content-Disposition': 'attachment; filename="evpn-evpn10-runbook.md"'})
            if req.method == 'POST' and self.verify_refused:
                status, data = self.verify_refused
                return route.fulfill(status=status, body=json.dumps(data), headers={'Content-Type': 'application/json'})
            if req.method == 'POST':
                self.kept = dict(VERIFIED, watch={'by': 'admin', 'at': '2026-12-15T10:00:00'})
            elif req.method == 'DELETE':
                self.kept = dict(self.kept, watch=None)
            return route.fulfill(status=200, body=json.dumps(self.kept), headers={'Content-Type': 'application/json'})
        return super().handle(route)


def _perms(*drop):
    from pegaprox.utils.rbac import get_user_permissions
    return sorted(p for p in get_user_permissions({'username': 'admin', 'role': 'admin'}) if p not in drop)


@pytest.fixture
def open_evpn(browser):
    apps = []

    def _open(layout, **kw):
        kw.setdefault('permissions', _perms())
        app = _App(browser, _EvpnServer(role='standalone', layout=layout, clusters=[CLUSTER, REMOTE],
                                        resources=[VM], **kw))
        apps.append(app)
        page = app.page
        if layout == 'modern':
            page.locator('button', has_text='Multi-Cluster EVPN').first.click()
        else:
            page.locator('[data-corp-tool="mcevpn"]').click()
        page.get_by_text('evpn10').first.wait_for(timeout=10000)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _bodies(app, path):
    return app.server.bodies.get(path, [])


LAYOUTS = ['corporate-redesigned', 'modern']


@pytest.mark.parametrize('layout', LAYOUTS)
def test_run_checks_shows_both_lists_in_one_row_per_node(open_evpn, layout):
    app = open_evpn(layout)
    page = app.page
    page.locator('button', has_text='Create EVPN vNet').first.click()
    dialog = page.locator('[data-evpn-checks]')
    dialog.wait_for(timeout=5000)
    for name in ('Testi', 'Remote'):
        page.locator('label', has_text=name).locator('input[type="checkbox"]').last.check()
    page.get_by_placeholder('10.0.0.1, 10.0.0.2').fill('10.0.0.1, 10.1.0.3')
    page.get_by_role('button', name='Run checks').click()
    page.locator('[data-evpn-underlay-targets]').wait_for(timeout=5000)

    # both lists asked for at once, the second with the peers and the MTU of the form
    assert _bodies(app, '/api/multi-sdn/prerequisites')[-1] == {'cluster_ids': ['c1', 'c2']}
    assert _bodies(app, '/api/multi-sdn/underlay-checks')[-1] == {
        'cluster_ids': ['c1', 'c2'], 'peers': '10.0.0.1, 10.1.0.3', 'vnet_mtu': 1500}
    assert page.locator('[data-evpn-underlay-targets]').inner_text() == \
        'Probed from every node to 2 addresses (the peer list), for a vNet MTU of 1500.'
    # counted over both lists: pve1 has failures, pve3 is not in the per-node list at all
    assert '(0/2 nodes ready)' in dialog.inner_text()

    dialog.locator('details summary').click()
    pve1 = dialog.locator('[data-evpn-check-node="c1:pve1"]')
    pve1.wait_for(timeout=3000)
    shown = {el.get_attribute('data-evpn-check-item'): el.get_attribute('data-status')
             for el in pve1.locator('[data-evpn-check-item]').all()}
    assert shown == {'frr_py': 'fail', 'bgp_port': 'fail', 'mtu': 'fail', 'firewall': 'unknown'}
    assert pve1.locator('[data-evpn-check-item="firewall"]').inner_text().startswith('?')
    assert '3/7' in pve1.inner_text()
    # a node the per-node list could not read is there from the other list
    pve3 = dialog.locator('[data-evpn-check-node="c2:pve3"]')
    assert pve3.count() == 1 and pve3.locator('[data-evpn-check-item]').count() == 0
    # the long fix hint wraps in the dialog instead of pushing it sideways
    assert page.evaluate('''() => { const d = document.querySelector('[data-evpn-checks]');
        return d.scrollWidth <= d.clientWidth + 1; }''')

    # peers typed after the check are not the ones it probed
    assert page.locator('[data-evpn-underlay-stale]').count() == 0
    page.get_by_placeholder('10.0.0.1, 10.0.0.2').fill('10.0.0.1, 10.1.0.3, 10.2.0.5')
    page.locator('[data-evpn-underlay-stale]').wait_for(timeout=3000)

    # the MTU of the form goes along with the next run, and the run with the new peers and
    # MTU is not stale once it is in (not merely while it runs)
    dialog.locator('input[type="number"]').fill('1450')
    app.server.extra[('POST', '/api/multi-sdn/underlay-checks')] = (200, dict(
        UNDERLAY, vnet_mtu=1450, targets=UNDERLAY['targets'] + [{'ip': '10.2.0.5', 'label': ''}]))
    page.get_by_role('button', name='Run checks').click()
    page.wait_for_function('() => (document.querySelector("[data-evpn-underlay-targets]") || {}).innerText'
                           ' === "Probed from every node to 3 addresses (the peer list), for a vNet MTU of 1450."',
                           timeout=5000)
    assert _bodies(app, '/api/multi-sdn/underlay-checks')[-1]['vnet_mtu'] == 1450
    assert page.locator('[data-evpn-underlay-stale]').count() == 0
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_a_span_shows_its_check_runs_a_new_one_and_stops_the_alerts(open_evpn, layout):
    app = open_evpn(layout)
    page = app.page
    page.get_by_text('evpn10').first.click()
    panel = page.locator('[data-evpn-verify="n1"]')
    panel.wait_for(timeout=5000)
    page.wait_for_function('() => document.querySelector("[data-evpn-watch]")', timeout=5000)
    # what the server kept: nothing yet, read without touching a node
    assert ('GET', '/api/multi-sdn/vnets/n1/verify') in app.server.calls
    assert 'Not checked yet.' in panel.inner_text()
    assert panel.locator('[data-evpn-watch]').get_attribute('data-evpn-watch') == 'off'

    panel.get_by_role('button', name='Verify').click()
    panel.locator('[data-evpn-verify-status="issues"]').wait_for(timeout=5000)
    assert ('POST', '/api/multi-sdn/vnets/n1/verify') in app.server.calls
    text = panel.inner_text()
    assert 'findings' in text
    assert '0 of 1 BGP sessions established, 0 of 1 nodes without findings' in text
    assert 'BGP sessions (l2vpn evpn) established: 0 of 1 established; Remote/pve3 10.1.0.3 is Active' in text
    assert 'Remote' in text and '(offline)' in text
    assert panel.locator('[data-evpn-watch]').get_attribute('data-evpn-watch') == 'on'
    assert 'Peer alerts on since' in panel.locator('[data-evpn-watch]').inner_text()

    page.once('dialog', lambda d: d.accept())
    panel.get_by_role('button', name='Stop').click()
    page.wait_for_function('() => document.querySelector("[data-evpn-watch]").dataset.evpnWatch === "off"', timeout=5000)
    assert ('DELETE', '/api/multi-sdn/vnets/n1/verify') in app.server.calls
    # the check stays after the alerts stop
    assert panel.locator('[data-evpn-verify-status="issues"]').count() == 1

    with page.expect_download() as got:
        panel.get_by_role('button', name='Download runbook').click()
    dl = got.value
    assert dl.suggested_filename == 'evpn-evpn10-runbook.md'
    with open(dl.path(), encoding='utf-8') as fh:
        assert fh.read() == RUNBOOK
    assert not app.errors, app.errors


def test_a_cancelled_stop_keeps_the_alerts(open_evpn):
    app = open_evpn('corporate-redesigned')
    page = app.page
    page.get_by_text('evpn10').first.click()
    panel = page.locator('[data-evpn-verify="n1"]')
    panel.wait_for(timeout=5000)
    panel.get_by_role('button', name='Verify').click()
    panel.locator('[data-evpn-watch="on"]').wait_for(timeout=5000)
    page.once('dialog', lambda d: d.dismiss())
    panel.get_by_role('button', name='Stop').click()
    page.wait_for_timeout(400)
    assert ('DELETE', '/api/multi-sdn/vnets/n1/verify') not in app.server.calls
    assert panel.locator('[data-evpn-watch="on"]').count() == 1


def test_without_the_sdn_rights_there_is_no_check_and_no_read(open_evpn):
    # an operator with everything but sdn.manage (an admin account holds every right)
    app = open_evpn('corporate-redesigned', admin=False, permissions=_perms('sdn.manage'))
    page = app.page
    page.get_by_text('evpn10').first.click()
    page.get_by_text('Read-only view').first.wait_for(timeout=5000)
    assert page.locator('[data-evpn-verify]').count() == 0
    assert not [c for c in app.server.calls if '/verify' in c[1] or '/runbook' in c[1]]
    assert not app.errors, app.errors


# --- LW Dec 2026 - what the review of the first version found (#1154) -------------------

def _form(page, peers='10.0.0.1, 10.1.0.3'):
    page.locator('button', has_text='Create EVPN vNet').first.click()
    dialog = page.locator('[data-evpn-checks]')
    dialog.wait_for(timeout=5000)
    for name in ('Testi', 'Remote'):
        page.locator('label', has_text=name).locator('input[type="checkbox"]').last.check()
    page.get_by_placeholder('10.0.0.1, 10.0.0.2').fill(peers)
    return dialog


def _ok_row(cid, cname, node, ip, **kw):
    return dict({'cluster_id': cid, 'cluster_name': cname, 'node': node, 'self': [ip], 'error': None, 'problems': [],
                 'planned': 1, 'probed': 1,
                 'items': [_i(k, k, 'ok') for k in ('reach', 'bgp_port', 'vxlan_port', 'mtu', 'firewall')]}, **kw)


PREREQ_BOTH = dict(PREREQ, errors=[], checks=[
    {'cluster_id': 'c1', 'cluster_name': 'Testi', 'node': 'pve1', 'mgmt_ip': '10.0.0.1', 'items': [_i('pve', 'PVE', 'ok')]},
    {'cluster_id': 'c2', 'cluster_name': 'Remote', 'node': 'pve3', 'mgmt_ip': '10.1.0.3', 'items': [_i('pve', 'PVE', 'warn')]}])
# pve1 probed one of its two peers before its time ran out: its items are warnings, not a pass
UNDERLAY_PART = dict(UNDERLAY, checks=[
    _ok_row('c1', 'Testi', 'pve1', '10.0.0.1', planned=2, probed=1,
            items=[_i(k, k, 'warn', '1 not probed before the time limit of the node')
                   for k in ('reach', 'bgp_port', 'vxlan_port', 'mtu')] + [_i('firewall', 'fw', 'ok')]),
    _ok_row('c2', 'Remote', 'pve3', '10.1.0.3')])


@pytest.mark.parametrize('layout', LAYOUTS)
def test_a_node_is_ready_only_with_both_lists_in_and_all_its_probes_made(open_evpn, layout):
    app = open_evpn(layout, extra={('POST', '/api/multi-sdn/prerequisites'): (200, PREREQ_BOTH),
                                   ('POST', '/api/multi-sdn/underlay-checks'): (200, UNDERLAY_PART)})
    page = app.page
    dialog = _form(page)
    app.server.hold.add(('POST', '/api/multi-sdn/underlay-checks'))
    page.get_by_role('button', name='Run checks').click()
    # the list per node is in, the one between the nodes not yet: no count until both are.
    # The row comes with the render that took the list, the count would come with it too
    page.locator('[data-evpn-check-node="c1:pve1"]').first.wait_for(state='attached', timeout=5000)
    assert page.locator('[data-evpn-ready]').count() == 0
    app.server.let_go()
    page.locator('[data-evpn-ready]').wait_for(timeout=5000)
    # pve3: both lists, warnings and passes only; pve1: a probe it never made
    assert page.locator('[data-evpn-ready]').inner_text() == '(1/2 nodes ready)'
    assert not app.errors, app.errors


def test_repeated_peers_are_not_other_peers_and_another_mtu_is_stale(open_evpn):
    app = open_evpn('corporate-redesigned')
    page = app.page
    dialog = _form(page, '10.0.0.1, 10.0.0.1, 10.1.0.3')
    page.get_by_role('button', name='Run checks').click()
    # the targets line and the stale note come with the same render
    page.locator('[data-evpn-underlay-targets]').wait_for(timeout=5000)
    # the server took the same peer twice as one: the check probed the peers as typed
    assert page.locator('[data-evpn-underlay-stale]').count() == 0
    # another vNet MTU after the check is not what it probed with
    dialog.locator('input[type="number"]').fill('9000')
    page.locator('[data-evpn-underlay-stale]').wait_for(timeout=3000)
    dialog.locator('input[type="number"]').fill('1500')
    page.wait_for_function('() => !document.querySelector("[data-evpn-underlay-stale]")', timeout=3000)
    # a 0 goes to the server as 0, which refuses it; it never turns into 1500 on the way
    dialog.locator('input[type="number"]').fill('0')
    page.get_by_role('button', name='Run checks').click()
    page.wait_for_function('() => !!document.querySelector("[data-evpn-underlay-targets]")', timeout=5000)
    assert _bodies(app, '/api/multi-sdn/underlay-checks')[-1]['vnet_mtu'] == 0
    assert not app.errors, app.errors


def test_a_read_of_the_span_answered_after_a_verify_does_not_put_the_old_check_back(open_evpn):
    app = open_evpn('corporate-redesigned')
    page = app.page
    app.server.hold.add(('GET', '/api/multi-sdn/vnets/n1/verify'))
    page.get_by_text('evpn10').first.click()
    panel = page.locator('[data-evpn-verify="n1"]')
    panel.wait_for(timeout=5000)
    deadline = 50
    while not app.server.held_back and deadline:
        page.wait_for_timeout(100)
        deadline -= 1
    assert len(app.server.held_back) == 1   # the read of the opened span, with nothing checked yet
    app.server.hold.clear()
    panel.get_by_role('button', name='Verify').click()
    panel.locator('[data-evpn-watch="on"]').wait_for(timeout=5000)
    # the old read comes in now: wait until the page has it whole, and a frame after that,
    # by when the handler that took it has run
    with page.expect_response(lambda r: r.request.method == 'GET'
                              and r.url.endswith('/api/multi-sdn/vnets/n1/verify')) as got:
        app.server.let_go()
    got.value.finished()
    page.evaluate('() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))')
    assert panel.locator('[data-evpn-verify-status="issues"]').count() == 1
    assert panel.locator('[data-evpn-watch="on"]').count() == 1
    assert 'Not checked yet.' not in panel.inner_text()
    assert not app.errors, app.errors


def test_a_span_opened_again_reads_its_check_again(open_evpn):
    app = open_evpn('corporate-redesigned')
    page = app.page
    page.get_by_text('evpn10').first.click()
    panel = page.locator('[data-evpn-verify="n1"]')
    panel.wait_for(timeout=5000)
    panel.get_by_role('button', name='Verify').click()
    panel.locator('[data-evpn-watch="on"]').wait_for(timeout=5000)
    reads = app.server.calls.count(('GET', '/api/multi-sdn/vnets/n1/verify'))
    # another admin stops the alerts meanwhile; closed and opened again, the row says so
    app.server.kept = dict(app.server.kept, watch=None)
    page.get_by_text('evpn10').first.click()
    page.wait_for_function('() => !document.querySelector(\'[data-evpn-verify="n1"]\')', timeout=3000)
    page.get_by_text('evpn10').first.click()
    panel.locator('[data-evpn-watch="off"]').wait_for(timeout=5000)
    assert app.server.calls.count(('GET', '/api/multi-sdn/vnets/n1/verify')) == reads + 1
    # and Refresh reads it as well
    app.server.kept = dict(app.server.kept, watch={'by': 'other', 'at': '2026-12-15T11:00:00'})
    bar = page.locator('button', has_text='Create EVPN vNet').first.locator('xpath=..')
    bar.locator('button', has_text='Refresh').click()
    panel.locator('[data-evpn-watch="on"]').wait_for(timeout=5000)
    assert not app.errors, app.errors


# --- LW Dec 2026 - the ready count and the buttons of a span (#1154) ---------------------

UNDERLAY_BOTH_OK = dict(UNDERLAY, checks=[_ok_row('c1', 'Testi', 'pve1', '10.0.0.1'),
                                          _ok_row('c2', 'Remote', 'pve3', '10.1.0.3')])
# pve1 made every probe it had, but a node without an address was no target of it: its
# items are warnings for that, the number says it
UNDERLAY_LEFT_OUT = dict(UNDERLAY, checks=[
    _ok_row('c1', 'Testi', 'pve1', '10.0.0.1', left_out=1,
            items=[_i(k, k, 'warn', '1 of 1 peers answer; 1 node not probed: no address (Remote/pve4)')
                   for k in ('reach', 'bgp_port', 'vxlan_port', 'mtu')] + [_i('firewall', 'fw', 'ok')]),
    _ok_row('c2', 'Remote', 'pve3', '10.1.0.3')])
PREREQ_ROUTE = ('POST', '/api/multi-sdn/prerequisites')
UNDERLAY_ROUTE = ('POST', '/api/multi-sdn/underlay-checks')


def test_a_node_that_left_a_node_unprobed_is_not_ready(open_evpn):
    app = open_evpn('corporate-redesigned', extra={PREREQ_ROUTE: (200, PREREQ_BOTH),
                                                   UNDERLAY_ROUTE: (200, UNDERLAY_LEFT_OUT)})
    page = app.page
    _form(page)
    page.get_by_role('button', name='Run checks').click()
    page.locator('[data-evpn-ready]').wait_for(timeout=5000)
    assert page.locator('[data-evpn-ready]').inner_text() == '(1/2 nodes ready)'
    assert not app.errors, app.errors


def test_the_ready_count_is_not_shown_over_a_stale_check(open_evpn):
    app = open_evpn('corporate-redesigned', extra={PREREQ_ROUTE: (200, PREREQ_BOTH),
                                                   UNDERLAY_ROUTE: (200, UNDERLAY_BOTH_OK)})
    page = app.page
    dialog = _form(page)
    page.get_by_role('button', name='Run checks').click()
    page.locator('[data-evpn-ready]').wait_for(timeout=5000)
    assert page.locator('[data-evpn-ready]').inner_text() == '(2/2 nodes ready)'
    # another vNet MTU: the count was for the old one; the rows stay to read
    dialog.locator('input[type="number"]').fill('9000')
    page.locator('[data-evpn-underlay-stale]').wait_for(timeout=3000)
    assert page.locator('[data-evpn-ready]').count() == 0
    assert page.locator('[data-evpn-check-node]').count() == 2
    # the MTU it was checked with again: the count is back
    dialog.locator('input[type="number"]').fill('1500')
    page.locator('[data-evpn-ready]').wait_for(timeout=3000)
    assert not app.errors, app.errors


def test_a_new_run_whose_list_per_node_fails_counts_nothing_from_the_last_one(open_evpn):
    app = open_evpn('corporate-redesigned', extra={PREREQ_ROUTE: (200, PREREQ_BOTH),
                                                   UNDERLAY_ROUTE: (200, UNDERLAY_BOTH_OK)})
    page = app.page
    _form(page)
    page.get_by_role('button', name='Run checks').click()
    page.locator('[data-evpn-ready]').wait_for(timeout=5000)
    app.server.extra[PREREQ_ROUTE] = (500, {'error': 'internal error'})
    page.get_by_role('button', name='Run checks').click()
    # both answers are in: the error of the one, the targets of the other
    page.get_by_text('Prerequisites check failed').wait_for(timeout=5000)
    page.locator('[data-evpn-underlay-targets]').wait_for(timeout=5000)
    page.get_by_role('button', name='Run checks').wait_for(timeout=5000)
    assert page.locator('[data-evpn-ready]').count() == 0
    assert not app.errors, app.errors


def test_verify_cannot_start_while_a_stop_of_the_span_is_on_its_way(open_evpn):
    app = open_evpn('corporate-redesigned')
    page = app.page
    page.get_by_text('evpn10').first.click()
    panel = page.locator('[data-evpn-verify="n1"]')
    panel.wait_for(timeout=5000)
    panel.get_by_role('button', name='Verify').click()
    panel.locator('[data-evpn-watch="on"]').wait_for(timeout=5000)
    posts = app.server.calls.count(('POST', '/api/multi-sdn/vnets/n1/verify'))
    # the Stop goes out and its answer is held back; the server has the alerts off by then
    app.server.kept = dict(app.server.kept, watch=None)
    app.server.hold.add(('DELETE', '/api/multi-sdn/vnets/n1/verify'))
    page.once('dialog', lambda d: d.accept())
    panel.get_by_role('button', name='Stop').click()
    deadline = 50
    while not app.server.held_back and deadline:
        page.wait_for_timeout(100)
        deadline -= 1
    assert len(app.server.held_back) == 1
    verify = panel.get_by_role('button', name='Verify')
    assert verify.is_disabled()
    app.server.hold.clear()
    app.server.let_go()
    panel.locator('[data-evpn-watch="off"]').wait_for(timeout=5000)
    assert not verify.is_disabled()
    assert app.server.calls.count(('POST', '/api/multi-sdn/vnets/n1/verify')) == posts
    assert not app.errors, app.errors


def test_a_verify_the_members_changed_under_shows_what_the_server_keeps_now(open_evpn):
    app = open_evpn('corporate-redesigned')
    page = app.page
    page.get_by_text('evpn10').first.click()
    panel = page.locator('[data-evpn-verify="n1"]')
    panel.wait_for(timeout=5000)
    panel.get_by_role('button', name='Verify').click()
    panel.locator('[data-evpn-verify-status="issues"]').wait_for(timeout=5000)
    # a member joins while the next Verify reads: the server keeps no check of the new members
    app.server.kept = {'status': 'not_checked', 'clusters': [], 'checked_at': None, 'checked_by': None,
                       'watch': {'by': 'admin', 'at': '2026-12-15T10:00:00'}}
    app.server.verify_refused = (409, {'error': 'The member clusters of the span changed while it was read'})
    panel.get_by_role('button', name='Verify').click()
    panel.get_by_text('changed while it was read').wait_for(timeout=5000)
    # the check of the old members goes; the alerts stay as the server has them
    page.wait_for_function('() => !document.querySelector("[data-evpn-verify-status]")', timeout=5000)
    assert 'Not checked yet.' in panel.inner_text()
    assert panel.locator('[data-evpn-watch="on"]').count() == 1
    assert not app.errors, app.errors


# --- source ----------------------------------------------------------------------------

KEYS = ['mcevpnUnderlayMtu', 'mcevpnUnderlayMtuHint', 'mcevpnUnderlayHint', 'mcevpnUnderlayChecking',
        'mcevpnUnderlayFailed', 'mcevpnUnderlayTargets', 'mcevpnUnderlayFromPeers', 'mcevpnUnderlayFromNodes',
        'mcevpnUnderlayStale', 'mcevpnVerifyTitle', 'mcevpnVerify', 'mcevpnVerifyChecking', 'mcevpnVerifyFailed',
        'mcevpnVerifyNever', 'mcevpnVerifySummary', 'mcevpnVerifyOk', 'mcevpnVerifyIssues', 'mcevpnVerifyUnknown',
        'mcevpnWatchOn', 'mcevpnWatchOff', 'mcevpnWatchStop', 'mcevpnWatchStopConfirm', 'mcevpnRunbook',
        'mcevpnRunbookFailed']


def _component():
    src = _read('web', 'src', 'vm_modals.js')
    return src[src.index('function MultiClusterEvpnView'):src.index('// MK: Group Overview')]


def test_every_new_key_is_used_by_the_view():
    comp = _component()
    for key in KEYS:
        assert f"t('{key}')" in comp, key


@pytest.mark.parametrize('lang', LANGS)
def test_every_new_key_is_there_once_per_language(lang):
    block = _blocks()[lang]
    for key in KEYS:
        found = re.findall(rf"^ +{key}: '((?:[^'\\]|\\.)*)',$", block, re.M)
        assert len(found) == 1, (lang, key)
        assert not any('‐' <= ch <= '―' or ch == '−' for ch in found[0]), (lang, key)
        # the placeholders stay as they are in English
        en = re.findall(rf"^ +{key}: '((?:[^'\\]|\\.)*)',$", _blocks()['en'], re.M)[0]
        assert sorted(re.findall(r'\{\w+\}', found[0])) == sorted(re.findall(r'\{\w+\}', en)), (lang, key)


def test_the_bundle_carries_the_view():
    bundle = _read('web', 'index.html')
    for marker in ('multi-sdn/underlay-checks', 'data-evpn-verify', '/runbook'):
        assert marker in bundle, marker
    assert os.path.isfile(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'web', 'i18n', 'de.json'))


def test_the_new_toasts_have_a_translated_title():
    comp = _component()
    part = comp[comp.index('const verifySeq'):comp.index('const checkMark')]
    assert "addToast('Error'" not in part and part.count("addToast(t('error')") == 4
