"""The views an Incus cluster keeps say what Incus has, and the shared charts read right (#542).

- The Monitor of a member and of a guest in Corporate Redesigned said "Proxmox VE average per 1 min" under every
  tile and "Proxmox VE RRD" under the charts: Incus has no RRD, PegaProx takes samples of /1.0/metrics itself
  (core/incus_metrics.py), and the lines say so. Its Datacenter said the memory was "as Proxmox VE reports it".
  A Proxmox VE cluster keeps its words.
- The Datacenter summary of Modern showed a status "-", "Quorate: unavailable" and "LXC Container" for an Incus
  cluster: it says the quorum is not applicable, as Corporate Redesigned does, and "Containers".
- Under every guest and member a long grey paragraph said Tech Preview and when Incus heals: a Tech Preview badge
  and one line now, the HA of PegaProx and the healing of Incus in it, once.
- The node shell wrote "Ermittle Node-IP..." into the English page: the line is translated.
- The Load Average chart of a node read "0%" on every tick (a load is no percentage) and the network chart rounded
  small rates to "1 KB/s, 1 KB/s, 0 KB/s": the ticks take the decimals their step needs, on every kind of cluster.
- The badge of an Incus cluster in the Modern sidebar was cut to "Incus - T...".
- Two guests named web1 in two projects read the same in the top consumers: the one outside default has its
  project.

The built bundle in headless Chromium on the fake of tests/_incus_ui4b_admin.py. LW Dec 2026
"""
import json
import re
import shutil
import subprocess

import pytest

from _incus_ui4b_admin import open_app  # noqa: F401
from test_ha_ui import CLUSTER, VM, _read, browser  # noqa: F401
from test_incus_cluster_views_ui import (INCUS, _cr_guest, _cr_node, _guest_rrd, _modern_cluster, _modern_guest, _node_modal,
                                         _node_rrd, _wait)


def _en(key):
    """The English text of a key in web/src/translations.js (either quote)"""
    src = _read('web', 'src', 'translations.js')
    en = src[src.index('            en: {'):src.index('            zh: {')]
    m = re.search(r"""^ {16}%s: (['"])((?:(?!\1)[^\\]|\\.)*)\1,""" % re.escape(key), en, re.M)
    assert m, key
    return m.group(2).replace("\\'", "'").replace('\\"', '"')


PVE_DC = {'cluster': {'name': 'Testi', 'quorate': 1, 'standalone': False, 'version': 3, 'cluster_type': 'proxmox'},
          'nodes': {'online': 1, 'offline': 0, 'total': 1},
          'guests': {'vms': {'running': 1, 'stopped': 0, 'total': 1}, 'containers': {'running': 0, 'stopped': 0, 'total': 0}},
          'resources': {'cpu': {'total': 8, 'used': 0.4, 'percent': 5.0},
                        'memory': {'total': 32 * 1024 ** 3, 'used': 6 * 1024 ** 3, 'percent': 18.8},
                        'storage': {'total': 100 * 1024 ** 3, 'used': 10 * 1024 ** 3, 'percent': 10.0}}}
PVE_GUEST = dict(_guest_rrd(dict(VM, vmid=100, node='pve1', type='qemu')), vmid=100, node='pve1')
PVE_READS = {('GET', '/api/clusters/c1/datacenter/status'): (200, PVE_DC),
             ('GET', '/api/clusters/c1/vms/pve1/qemu/100/rrd/hour'): (200, PVE_GUEST),
             ('GET', '/api/clusters/c1/nodes/pve1/rrddata'): (200, _node_rrd('pve1'))}


def _text(loc):
    return loc.first.inner_text()


# -- Corporate Redesigned: where the figures come from -----------------------------------------------

def _cr_monitor(page):
    page.locator('[data-cr-tab="monitor"]').last.click()
    box = page.locator('[data-cr-pf]').first
    box.wait_for(timeout=10000)
    assert _wait(page, lambda: box.locator('[data-cr-pf-step]').count() > 0, timeout=10.0)
    return box


@pytest.mark.parametrize('what', ['guest', 'member'])
def test_runtime_corporate_redesigned_the_monitor_of_incus_names_no_proxmox(open_app, what):
    app = open_app(layout='corporate-redesigned')
    page = _cr_guest(app, 'vm1') if what == 'guest' else _cr_node(app)
    box = _cr_monitor(page)
    text = box.inner_text()
    assert 'Proxmox' not in text and 'RRD' not in text, text
    # the tiles and the line under the charts name the samples PegaProx took from Incus
    basis = _en('crPfIncusBasis').split('{step}')[0]
    assert basis in text, text
    assert _en('crPfIncusSource').split('{step}')[0] in box.locator('[data-cr-pf-step]').inner_text()
    if what == 'guest':
        tips = box.locator('[data-cr-stat="cpu"], [title]').evaluate_all('es => es.map(e => e.getAttribute("title") || "")')
        assert not [x for x in tips if 'Proxmox' in x], tips
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_a_proxmox_guest_keeps_its_rrd_words(open_app):
    """Counterproof: the guest of the Proxmox VE cluster says Proxmox VE RRD as before."""
    app = open_app(layout='corporate-redesigned', extra=PVE_READS)
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.locator('.corp-tree-child', has_text='web01').first.click()
    page.locator('[data-cr-objhead]').first.wait_for(timeout=10000)
    box = _cr_monitor(page)
    assert _en('crPfSourceRrd').split(',')[0] in box.locator('[data-cr-pf-step]').inner_text()
    assert _en('crPfBasisRrd').split(' {step}')[0] in box.inner_text()


def _cr_datacenter(app, name):
    page = app.page
    page.locator('.corp-tree-item', has_text=name).first.click()
    page.locator('[data-cr-tabs="cluster"] [data-cr-tab="datacenter"]').first.click()
    tile = page.locator('[data-cr-dc-tile="mem"]')
    tile.wait_for(timeout=10000)
    assert _wait(page, lambda: '%' in tile.inner_text(), timeout=8.0), tile.inner_text()
    return tile


def test_runtime_corporate_redesigned_the_datacenter_memory_of_incus_is_what_incus_reports(open_app):
    app = open_app(layout='corporate-redesigned')
    tile = _cr_datacenter(app, 'Lab')
    basis = tile.locator('.cr-dc-basis').inner_text()
    assert 'Proxmox' not in basis and basis.startswith(_en('crDcMemBasisIncus').split(';')[0]), basis
    # the same tile of the Proxmox VE cluster (counterproof)
    pve = open_app(layout='corporate-redesigned', extra=PVE_READS)
    tile = _cr_datacenter(pve, 'Testi')
    assert tile.locator('.cr-dc-basis').inner_text().startswith(_en('crDcMemBasis').split(';')[0])
    assert not app.errors, app.errors


# -- Modern: the Datacenter summary ------------------------------------------------------------------

def _modern_dc(app, name):
    page = app.page
    if name == 'Lab':
        _modern_cluster(app)
    else:
        page.get_by_text(name, exact=True).first.click()
    page.locator('button', has_text=re.compile(r'^\s*Datacenter\s*$')).first.click()
    page.get_by_text(f'{name} |', exact=False).first.wait_for(timeout=8000)
    return page


def test_runtime_modern_the_datacenter_summary_of_incus_says_not_applicable_and_containers(open_app):
    app = open_app(layout='modern')
    page = _modern_dc(app, 'Lab')
    line = page.get_by_text('Lab |', exact=False).first
    assert line.inner_text().strip() == 'Lab | Quorum: Not applicable'
    card = line.locator('xpath=..').inner_text()
    assert 'An Incus cluster has no corosync quorum' in card and 'unavailable' not in card, card
    # no bare "-" where the status was
    assert '-' not in [x.strip() for x in card.split('\n')], card
    assert page.get_by_text('Containers', exact=True).count() >= 1
    assert page.get_by_text('LXC Container', exact=True).count() == 0
    assert not app.errors, app.errors


def test_runtime_modern_the_datacenter_summary_of_proxmox_is_as_before(open_app):
    """Counterproof: a Proxmox VE cluster says Quorate: Yes and LXC Container."""
    app = open_app(layout='modern', extra=PVE_READS)
    page = _modern_dc(app, 'Testi')
    page.get_by_text('Testi | Quorate: Yes', exact=True).first.wait_for(timeout=5000)
    assert page.get_by_text('LXC Container', exact=True).count() == 1
    assert page.locator('[data-dc-quorum="na"]').count() == 0


# -- the Tech Preview line under a guest and a member ------------------------------------------------

@pytest.mark.parametrize('view', ['modern-guest', 'modern-member', 'cr-guest', 'cr-member'])
def test_runtime_the_safety_line_is_said_once_with_the_badge(open_app, view):
    app = open_app(layout='modern' if view.startswith('modern') else 'corporate-redesigned')
    page = app.page
    if view == 'modern-guest':
        _modern_guest(app, 'vm1')
    elif view == 'modern-member':
        _node_modal(app)
    elif view == 'cr-guest':
        _cr_guest(app, 'vm1')
    else:
        _cr_node(app)
    line = _en('incusPreviewHa')
    assert _wait(page, lambda: 'Tech Preview' in page.locator('body').inner_text(), timeout=8.0)
    body = page.locator('body').inner_text()
    assert body.count(line) == 1, body.count(line)
    # the badge stays, beside it: the nearest box around the line that holds the badge is the line or its heading
    near = page.get_by_text(line, exact=False).first.locator(
        'xpath=ancestor-or-self::*[contains(normalize-space(.), "Tech Preview")][1]').inner_text()
    assert len(near) < 300, near
    # and the long paragraph is gone, whatever it said
    assert 'only once its healing is switched on' not in body and 'power actions, load and history' not in body
    assert not app.errors, app.errors


# -- the node shell --------------------------------------------------------------------------------

class _Shell:
    """The shell socket of the page: it asks for the login, as the server does."""

    def __init__(self, app):
        self.sockets = []
        app.page.route_web_socket(re.compile(r'.*/shellws.*'), self._on)
        app.page.reload(wait_until='load')
        app.wait_for_app()

    def _on(self, ws):
        self.sockets.append(ws.url)
        ws.send('{"status":"need_credentials","node":"incus-1","ip":"10.0.0.61"}')


def _terminal_lines(app):
    _Shell(app)
    _node_modal(app)
    page = app.page
    modal = page.locator('div.max-w-6xl:has([data-node-kind])').first
    modal.get_by_role('button', name='Shell', exact=True).first.click()
    rows = page.locator('.xterm-rows')
    rows.first.wait_for(timeout=10000)
    assert _wait(page, lambda: '10.0.0.61' in rows.first.inner_text(), timeout=10.0), rows.first.inner_text()
    return rows.first.inner_text()


def test_runtime_the_node_shell_speaks_the_language_of_the_page(open_app):
    text = _terminal_lines(open_app(layout='modern'))
    assert 'Ermittle' not in text and 'Node-IP' not in text, text
    assert _en('nodeShellIpLookup') in text, text
    assert 'Node IP: 10.0.0.61 (manager_get_node_ip)' in text, text
    # and German where the page is German
    de = _terminal_lines(open_app(layout='modern', language='de'))
    assert 'Ermittle die IP des Nodes...' in de and 'Node-IP: 10.0.0.61' in de, de


# -- the axes of the node charts -------------------------------------------------------------------

def _ticks(page, label):
    """The tick labels of the y axis of the chart with that dataset label"""
    return page.evaluate('''(label) => {
        const c = Object.values(window.Chart.instances).find(ch => ch.data.datasets.some(d => d.label === label));
        return c ? c.scales.y.ticks.map(t => String(t.label)) : null;
    }''', label)


@pytest.mark.parametrize('kind', ['incus', 'proxmox'])
def test_runtime_modern_the_load_and_network_axes_read_right(open_app, kind):
    app = open_app(layout='modern', extra=PVE_READS)
    page = app.page
    if kind == 'incus':
        _node_modal(app)
    else:
        page.get_by_text('Testi', exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
        page.wait_for_timeout(300)
        page.locator('button[title="Node Configuration"]').first.click()
        page.locator('[data-node-kind]').first.wait_for(timeout=8000)
    modal = page.locator('div.max-w-6xl:has([data-node-kind])').first
    modal.get_by_role('button', name='Performance', exact=True).first.click()
    assert _wait(page, lambda: _ticks(page, 'Load Average'), timeout=10.0)
    load = _ticks(page, 'Load Average')
    assert load and not [x for x in load if '%' in x], load
    assert len(set(load)) == len(load), load
    net = _ticks(page, 'Net In')
    assert net and all(x.endswith(' KB/s') for x in net), net
    assert len(set(net)) == len(net), net


def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def test_the_tick_decimals_follow_the_step():
    src = _read('web', 'src', 'ui.js')
    start = src.index('        function chartTickDecimals(')
    fn = src[start:src.index('\n        }\n', start) + 10]
    steps = [10, 1, 0.5, 0.25, 0.2, 0.1, 0.05, 0.001, 0]
    out = _node(fn + f'\nprocess.stdout.write(JSON.stringify({json.dumps(steps)}.map(s => chartTickDecimals([{{value: 0}}, {{value: s}}]))));')
    assert out == [0, 0, 1, 2, 1, 1, 2, 3, 0], out
    assert _node(fn + '\nprocess.stdout.write(JSON.stringify([chartTickDecimals(null), chartTickDecimals([{value: 1}])]));') == [0, 0]
    # an empty unit is no unit, not a percentage
    assert "const unitStr = unit == null ? '%' : unit;" in src


# -- the sidebar badge and two guests of one name -----------------------------------------------------

# whether an element is drawn whole: no box around it that clips (overflow other than visible) cuts it, and it does
# not cut itself
WHOLE = '''b => {
    const r = b.getBoundingClientRect();
    for (let p = b.parentElement; p && p !== document.body; p = p.parentElement) {
        if (getComputedStyle(p).overflowX === 'visible') continue;
        const q = p.getBoundingClientRect();
        if (r.right > q.right + 1 || r.left < q.left - 1) return false;
    }
    return b.scrollWidth <= b.clientWidth + 1;
}'''


def test_runtime_modern_the_incus_badge_is_not_cut(open_app):
    # the name of the lab cluster the badge was cut beside, with the actions of an admin on the card
    lab = dict(INCUS, name='incus-lab', display_name='incus-lab')
    app = open_app(layout='modern', clusters=[CLUSTER, lab])
    badge = app.page.locator('[data-incus-badge]').first
    badge.wait_for(timeout=8000)
    assert badge.inner_text() == 'Incus - Tech Preview'
    assert badge.evaluate(WHOLE), badge.evaluate('b => [b.getBoundingClientRect().right, b.parentElement.getBoundingClientRect().right]')


def test_runtime_corporate_redesigned_two_guests_of_one_name_in_two_projects_differ(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tabs="cluster"] [data-cr-tab="overview"]').first.click()
    names = page.locator('.corp-consumer-name')
    names.first.wait_for(timeout=10000)
    got = set(names.all_inner_texts())
    assert {'web1', 'web1 (tenant-a)'} <= got, got
    # the tree of the cluster says the project of the one outside default
    tree = sorted(' '.join(x.split()) for x in page.locator('.corp-tree-child').all_inner_texts() if 'web1' in x)
    assert tree == ['web1', 'web1 tenant-a'], tree
    assert not app.errors, app.errors
