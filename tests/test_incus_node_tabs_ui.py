"""The Storage and Network tabs of an Incus member in the web UI (#542, phase 2, S8).

A member opens with Storage and Network besides Summary, Performance, Tasks and Timeline (Corporate
Redesigned: Summary, Monitor, Storage, Network, VMs). Storage reads GET .../nodes/<member>/storage
(its pools) and .../disks (its block devices), Network reads .../network (what Incus lists on the member,
the host interfaces it does not manage too; .../networks is the NIC dialogs' list of managed ones); the
rows say what the manager gives (driver, state, usage; device, size, model, whether in use or free;
managed or not, address).
A read that does not come is said with its reason and a retry, and shows no rows: it is no "this
member has no pool". The Proxmox VE node keeps its own tabs (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui2.py. LW Dec 2026
"""
import pytest

from _incus_ui2 import open_app, say  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait, incus_flag


def _node_modal(app, node='incus-1'):
    page = _modern_cluster(app)
    names = list(app.server.status_map)
    page.locator('button[title="Node Configuration"]').nth(names.index(node)).click()
    page.locator('[data-node-kind]').first.wait_for(timeout=8000)
    return page


def _modal_tab(page, label):
    head = page.locator('[data-node-kind]').first
    modal = head.locator('xpath=ancestor::div[contains(@class,"max-w-6xl")]')
    modal.get_by_role('button', name=label, exact=True).click()
    return modal


def _rows(scope, read):
    box = scope.locator(f'[data-incus-member-read="{read}"]')
    return [r.get_attribute('data-incus-row') for r in box.locator('[data-incus-row]').all()]


def test_runtime_modern_the_storage_tab_reads_the_pools_and_disks_of_the_member(open_app):
    app = open_app(layout='modern')
    page = _node_modal(app)
    modal = _modal_tab(page, 'Storage')
    store = modal.locator('[data-incus-member-storage="incus-1"]')
    store.wait_for(timeout=5000)
    assert _wait(page, lambda: _rows(store, 'pools') == ['local', 'fast'] and _rows(store, 'disks') == ['/dev/sda', '/dev/sdb'])
    local = store.locator('[data-incus-member-read="pools"] [data-incus-row="local"]').inner_text()
    # Incus' own word for the state of the pool (pool_status), not the PVE one of the row
    assert 'dir' in local and 'Created' in local and 'available' not in local and '6.0 GB / 24.0 GB' in local, local
    sdb = store.locator('[data-incus-member-read="disks"] [data-incus-row="/dev/sdb"]').inner_text()
    assert '10.0 GB' in sdb and any(x in sdb for x in say('incusDiskFree')), sdb
    assert 'partitions' in store.locator('[data-incus-member-read="disks"] [data-incus-row="/dev/sda"]').inner_text()
    for path in ('/api/clusters/i1/nodes/incus-1/storage', '/api/clusters/i1/nodes/incus-1/disks'):
        assert ('GET', path) in app.server.calls, path
    # none of the Proxmox VE reads of a node
    assert not [c for c in app.server.calls if c[1].endswith(('/disks/lvm', '/disks/zfs', '/network', '/netstats'))]
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_modern_the_network_tab_reads_the_networks_of_the_member(open_app):
    app = open_app(layout='modern')
    page = _node_modal(app, 'incus-2')
    modal = _modal_tab(page, 'Network')
    nets = modal.locator('[data-incus-member-networks="incus-2"]')
    nets.wait_for(timeout=5000)
    assert _wait(page, lambda: _rows(nets, 'networks') == ['incusbr0', 'incusbr1', 'enp1s0'])
    row = nets.locator('[data-incus-row="incusbr0"]').inner_text()
    assert '10.61.0.1/24' in row and 'bridge' in row, row
    assert ('GET', '/api/clusters/i1/nodes/incus-2/network') in app.server.calls
    assert not app.errors, app.errors


def test_runtime_a_read_that_did_not_come_is_said_and_read_again(open_app):
    answers = [(503, {'error': 'The storage pools of incus-1 could not be read'})]
    app = open_app(layout='modern', reads={'storage': lambda: answers[0] if answers else None})
    page = _node_modal(app)
    modal = _modal_tab(page, 'Storage')
    pools = modal.locator('[data-incus-member-read="pools"]')
    err = pools.locator('[data-incus-read-error]')
    err.wait_for(timeout=5000)
    assert 'could not be read' in err.inner_text()
    # no rows and no "no pool": nothing was read
    assert pools.locator('[data-incus-row]').count() == 0 and pools.locator('[data-incus-read-empty]').count() == 0
    answers.clear()
    err.locator('button').click()
    assert _wait(page, lambda: _rows(modal, 'pools') == ['local', 'fast'])
    assert pools.get_attribute('data-incus-read-state') == 'ok'


def test_runtime_an_answer_that_is_no_list_is_no_empty_list(open_app):
    app = open_app(layout='modern', reads={'network': (200, {'unexpected': True})})
    page = _node_modal(app)
    modal = _modal_tab(page, 'Network')
    box = modal.locator('[data-incus-member-read="networks"]')
    box.locator('[data-incus-read-error]').wait_for(timeout=5000)
    assert box.locator('[data-incus-read-empty]').count() == 0


def test_runtime_an_empty_member_says_so(open_app):
    app = open_app(layout='modern', reads={'storage': (200, []), 'disks': (200, [])})
    page = _node_modal(app)
    modal = _modal_tab(page, 'Storage')
    box = modal.locator('[data-incus-member-read="pools"]')
    box.locator('[data-incus-read-empty]').wait_for(timeout=5000)
    assert box.locator('[data-incus-read-empty]').inner_text().strip() in say('incusMemberNoPools')


def test_runtime_corporate_redesigned_the_member_tabs(open_app):
    app = open_app(layout='corporate-redesigned')
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='incus-1').first.click()
    page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
    tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
    # LW Dec 2026 (phase 3a, A6) - and its journal and shell over SSH (test_incus_node_shell_syslog_ui.py)
    # LW Dec 2026 - phase 4b: and its hardware, with the flag (test_incus_parity_ui.py)
    hw = ['incus-hardware'] if incus_flag('hardware') else []
    # LW Dec 2026 - phase 4c: and its DNS, hosts and time, with the flag (test_incus_member_system_ui.py)
    sys_ = ['incus-system'] if incus_flag('nodeSystem') else []
    assert tabs == ['summary', 'monitor', 'incus-storage', 'incus-network', *sys_, *hw, 'incus-syslog', 'vms', 'shell'], tabs
    page.locator('[data-cr-tab="incus-storage"]').click()
    store = page.locator('[data-incus-member-storage="incus-1"]')
    store.wait_for(timeout=8000)
    assert _wait(page, lambda: _rows(store, 'pools') == ['local', 'fast'] or sorted(_rows(store, 'pools')) == ['fast', 'local'])
    assert _wait(page, lambda: sorted(_rows(store, 'disks')) == ['/dev/sda', '/dev/sdb'])
    page.locator('[data-cr-tab="incus-network"]').click()
    nets = page.locator('[data-incus-member-networks="incus-1"]')
    nets.wait_for(timeout=8000)
    assert _wait(page, lambda: sorted(_rows(nets, 'networks')) == ['enp1s0', 'incusbr0', 'incusbr1'])
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_a_failed_read_shows_no_rows(open_app):
    app = open_app(layout='corporate-redesigned', reads={'disks': (502, {'error': 'Incus refused the resources read'})})
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('.corp-tree-child', has_text='incus-1').first.click()
    page.locator('[data-cr-tab="incus-storage"]').first.click()
    box = page.locator('[data-incus-member-read="disks"]')
    box.locator('[data-incus-read-error]').wait_for(timeout=8000)
    assert 'Incus refused the resources read' in box.inner_text()
    assert box.locator('[data-incus-row]').count() == 0
    assert box.get_attribute('data-incus-read-state') == 'error'


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_disk_in_use_by_nothing_seen_is_free_only_on_the_word_of_the_server(open_app, layout):
    """used None is all PegaProx saw of a disk; free is what the server says of it (false where the pool
    sources were not read, a restricted certificate): such a disk is '-', not free."""
    from _incus_ui2 import DISKS
    rows = [dict(DISKS[1]), dict(DISKS[1], devpath='/dev/sdc', name='sdc', free=False)]
    app = open_app(layout=layout, reads={'disks': (200, rows)})
    if layout == 'modern':
        page = _node_modal(app)
        store = _modal_tab(page, 'Storage').locator('[data-incus-member-storage="incus-1"]')
    else:
        page = app.page
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('.corp-tree-child', has_text='incus-1').first.click()
        page.locator('[data-cr-tab="incus-storage"]').first.click()
        store = page.locator('[data-incus-member-storage="incus-1"]')
    store.wait_for(timeout=8000)
    assert _wait(page, lambda: sorted(_rows(store, 'disks')) == ['/dev/sdb', '/dev/sdc'])
    disks = store.locator('[data-incus-member-read="disks"]')
    free = say('incusDiskFree')
    assert any(x in disks.locator('[data-incus-row="/dev/sdb"]').inner_text() for x in free)
    sdc = disks.locator('[data-incus-row="/dev/sdc"]').inner_text()
    assert not any(x in sdc for x in free) and '-' in sdc, sdc
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_proxmox_node_has_no_incus_tabs(open_app, layout):
    """Counterproof: the Proxmox VE node of the same page."""
    app = open_app(layout=layout)
    page = app.page
    if layout == 'modern':
        page.get_by_text('Testi', exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
        page.locator('button[title="Node Configuration"]').first.click()
        page.locator('[data-node-kind]').first.wait_for(timeout=8000)
        page.wait_for_timeout(500)
        assert page.locator('[data-node-kind]').first.get_attribute('data-node-kind') == 'proxmox'
        labels = page.evaluate('() => Array.from(document.querySelectorAll("button")).map(b => (b.innerText || "").trim())')
        assert 'Disks' in labels and 'Repositories' in labels and 'Storage' not in labels, labels
    else:
        page.locator('.corp-tree-item', has_text='Testi').first.click()
        page.locator('.corp-tree-child', has_text='pve1').first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
        assert 'incus-storage' not in tabs and 'configure' in tabs, tabs
    assert page.locator('[data-incus-member-storage], [data-incus-member-networks]').count() == 0


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
@pytest.mark.parametrize('admin', [True, False])
def test_runtime_the_guided_create_of_a_pool_and_a_network_is_offered_to_who_may(open_app, layout, admin):
    """A new pool or network is the cluster's: the dialogs of the datacenter views, for an
    account holding storage.create or node.network; a viewer gets none of them."""
    app = open_app(layout=layout, admin=admin, permissions=[] if admin else ['cluster.view', 'node.view', 'storage.view'])
    page = app.page
    if layout == 'modern':
        page = _node_modal(app)
        scope = _modal_tab(page, 'Storage')
    else:
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('.corp-tree-child', has_text='incus-1').first.click()
        page.locator('[data-cr-tab="incus-storage"]').first.click()
        scope = page
    store = scope.locator('[data-incus-member-storage="incus-1"]')
    store.wait_for(timeout=8000)
    _wait(page, lambda: store.locator('[data-incus-row]').count() > 0)
    button = store.locator('[data-incus-member-create="pool"]')
    assert button.count() == (1 if admin else 0)
    if admin:
        assert button.inner_text().strip() in say('incusPoolCreate')
        button.click()
        page.locator('[data-incus-dialog], [data-incus-pool-create]').first.wait_for(timeout=8000)
    assert not app.errors, app.errors
