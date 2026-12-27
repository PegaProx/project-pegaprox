"""Hypervisor Migration with an Incus side in the web UI (#542, phase 4a).

An admin moves a guest between Proxmox VE and Incus and between two Incus clusters: an Incus cluster is a
source and a target in the dialog (for an admin only, the server refuses anyone else), a container is a
guest that moves only on such a move, and the plan is asked with its type. On an Incus target the dialog
reads the target cluster itself (members, projects, the pools and networks of a member) and sends the
project, the member (or none: Incus places it), the pool and the guest's name there; every NIC gets a
network of its own, keyed by the NIC (two NICs on one bridge are two entries), and the start waits for
all of them. Toward Proxmox VE the NICs map to the bridges of the target node. A refused plan is said in
the dialog with the disks it names, the runs say their direction (each one, ESXi's too), and a running
move with an Incus side is cancelled from its row. Modern and Corporate Redesigned (Cloud has no
Hypervisor Migration view); the directions of before are the counterproof: Proxmox VE to XCP-ng and back
send what they sent, with no Incus field, and list no container.

The built bundle in headless Chromium against the fake of tests/_incus_ui4a.py. LW Dec 2026
"""
import copy
import re

import pytest

from _incus_ui3a import say3a
from _incus_ui4a import PLANS, open_app, run  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _wait


def _open_xhm(app, layout='modern'):
    page = app.page
    if layout == 'modern':
        page.get_by_role('button', name='Hypervisor Migration').first.click()
    else:
        page.get_by_text('Hypervisor Migration').first.click()
    page.locator('label:has-text("Source Cluster") + select').first.wait_for(timeout=10000)
    return page


def _pick(page, label, value):
    page.locator(f'label:has-text("{label}") + select').first.select_option(value)
    page.wait_for_timeout(200)


def _options(locator):
    return locator.locator('option').evaluate_all('opts => opts.map(o => o.value).filter(Boolean)')


def _guest_select(page):
    return page.locator('[data-xhm-source-guest]').first


def _analyze(page):
    page.get_by_role('button', name=re.compile('Analyze')).first.click()


def _start(page):
    return page.locator('[data-xhm-start]').first


def test_runtime_modern_a_pve_vm_to_incus_maps_each_nic_and_sends_its_target(open_app):
    app = open_app(layout='modern')
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'i1')
    _pick(page, 'Source Node', 'pve1')
    _guest_select(page).select_option('110')
    _analyze(page)
    plan = page.locator('[data-xhm-plan="pve_to_incus"]')
    plan.wait_for(timeout=8000)
    assert app.server.plans[-1] == {'source_cluster': 'c1', 'source_vmid': '110', 'target_cluster': 'i1',
                                    'source_node': 'pve1', 'vm_type': 'qemu'}
    assert '→ Incus' in plan.inner_text()
    assert plan.locator('[data-xhm-plan-type="qemu"]').count() == 1
    assert plan.locator('[data-xhm-warning]').count() == 1
    assert 'security.csm=true, security.secureboot=false' in plan.locator('[data-xhm-firmware]').inner_text()
    target = plan.locator('[data-xhm-incus-target="i1"]')
    target.wait_for(timeout=5000)
    _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
    assert _options(target.locator('[data-xhm-incus-project]')) == ['default', 'tenant-a']
    assert target.locator('[data-xhm-incus-project]').input_value() == 'default'
    member = target.locator('[data-xhm-incus-member]')
    assert _options(member) == ['incus-1', 'incus-2', 'incus-3']
    assert member.locator('option[value="incus-3"]').is_disabled()
    assert _options(target.locator('[data-xhm-incus-pool]')) == ['local', 'fast']
    assert target.locator('[data-xhm-incus-name]').input_value() == 'db01'
    # two NICs on one bridge: one row each, keyed by the NIC
    rows = target.locator('[data-xhm-nic]')
    assert rows.evaluate_all('rs => rs.map(r => r.getAttribute("data-xhm-nic"))') == ['0', '1']
    assert _options(rows.nth(0).locator('select')) == ['incusbr0', 'incusbr1']
    # nothing goes before every NIC has a network and a pool is picked
    assert _start(page).is_disabled()
    target.locator('[data-xhm-incus-pool]').select_option('fast')
    rows.nth(0).locator('select').select_option('incusbr0')
    assert _start(page).is_disabled()
    rows.nth(1).locator('select').select_option('incusbr1')
    assert not _start(page).is_disabled()
    # another member: its pools and networks are read there, and the NICs are mapped again (MK Dec 2026)
    member.select_option('incus-2')
    assert _wait(page, lambda: any(p.endswith('/nodes/incus-2/storage') for _m, p, _q, _b in app.server.seen))
    assert [rows.nth(i).locator('select').input_value() for i in (0, 1)] == ['', '']
    assert _start(page).is_disabled()
    rows.nth(0).locator('select').select_option('incusbr0')
    rows.nth(1).locator('select').select_option('incusbr1')
    target.locator('[data-xhm-incus-project]').select_option('tenant-a')
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started == [{
        'source_cluster': 'c1', 'source_node': 'pve1', 'source_vmid': '110', 'target_cluster': 'i1', 'target_node': '',
        'target_storage': 'fast', 'network_map': {'0': 'incusbr0', '1': 'incusbr1'}, 'start_after': True,
        'remove_source': False, 'vm_name': 'db01', 'vm_type': 'qemu', 'target_project': 'tenant-a',
        'target_member': 'incus-2'}]
    assert not app.errors, app.errors


def test_runtime_a_container_is_a_guest_only_on_a_move_with_an_incus_side(open_app):
    app = open_app(layout='modern')
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'xcp1')
    _wait(page, lambda: '110' in _options(_guest_select(page)))
    # toward XCP-ng VMs only, as before
    assert _options(_guest_select(page)) == ['110']
    assert page.locator('[data-xhm-incus-note]').count() == 0
    _pick(page, 'Target Cluster', 'i1')
    assert _options(_guest_select(page)) == ['110', '120']
    assert page.locator('[data-xhm-incus-note]').count() == 1
    _pick(page, 'Source Node', 'pve1')
    _guest_select(page).select_option('120')
    _analyze(page)
    page.locator('[data-xhm-plan="pve_to_incus"]').wait_for(timeout=8000)
    assert app.server.plans[-1]['vm_type'] == 'lxc'
    assert page.locator('[data-xhm-plan-type="lxc"]').count() == 1
    # the rootfs and cores of a container, as plan_pve_ct_to_incus names them
    assert 'rootfs: 4 GB' in page.locator('[data-xhm-plan]').inner_text()
    # the container goes with the Incus side: no guest is left picked, so no plan is asked of XCP-ng for it
    _pick(page, 'Target Cluster', 'xcp1')
    assert _guest_select(page).input_value() == ''
    assert _options(_guest_select(page)) == ['110']
    assert page.locator('[data-xhm-plan]').count() == 0
    assert page.get_by_role('button', name=re.compile('Analyze')).first.is_disabled()
    assert not app.errors, app.errors


def test_runtime_an_incus_vm_to_proxmox_maps_its_nics_to_the_bridges_of_the_node(open_app):
    app = open_app(layout='modern')
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'i1')
    # the Incus source moves to Proxmox VE and to the other Incus cluster, never to XCP-ng
    assert _options(page.locator('label:has-text("Target Cluster") + select').first) == ['c1', 'i2']
    _pick(page, 'Target Cluster', 'c1')
    _wait(page, lambda: '105' in _options(_guest_select(page)))
    # the stopped guests of the Incus cluster, the container among them
    assert _options(_guest_select(page)) == ['103', '105']
    _guest_select(page).select_option('105')
    _analyze(page)
    plan = page.locator('[data-xhm-plan="incus_to_pve"]')
    plan.wait_for(timeout=8000)
    assert app.server.plans[-1] == {'source_cluster': 'i1', 'source_vmid': '105', 'target_cluster': 'c1',
                                    'source_node': 'incus-2', 'vm_type': 'qemu'}
    assert '→ Proxmox' in plan.inner_text()
    # the plan's cpus, memory_mib and size_bytes are shown
    assert '1024 MB' in plan.inner_text() and 'root: 10.0 GB' in plan.inner_text()
    nics = plan.locator('[data-xhm-nic-map]')
    assert nics.locator('[data-xhm-nic]').count() == 1
    # no bridge before the node, and no default one: the NIC is mapped or the move waits
    assert _options(nics.locator('select')) == []
    assert nics.locator('[data-xhm-nic-hint]').count() == 1
    assert 'vmbr0 (default)' not in plan.inner_text()
    _pick(page, 'Target Node', 'pve1')
    _pick(page, 'Target Storage', 'local-zfs')
    assert _options(nics.locator('select')) == ['vmbr0', 'vmbr1']
    assert _start(page).is_disabled()
    nics.locator('select').select_option('vmbr1')
    assert not _start(page).is_disabled()
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started == [{
        'source_cluster': 'i1', 'source_node': 'incus-2', 'source_vmid': '105', 'target_cluster': 'c1',
        'target_node': 'pve1', 'target_storage': 'local-zfs', 'network_map': {'eth0': 'vmbr1'}, 'start_after': True,
        'remove_source': False, 'vm_name': 'vm2', 'vm_type': 'qemu'}]
    assert not app.errors, app.errors


def test_runtime_another_target_node_maps_the_nics_again(open_app):
    plan = dict(PLANS[('incus_to_pve', 'qemu')])
    plan['targets'] = [dict(plan['targets'][0], nodes=['pve1', 'pve2'], storages={'pve1': ['local-lvm'], 'pve2': ['local-lvm']},
                            bridges={'pve1': ['vmbr0', 'vmbr1'], 'pve2': ['vmbr7']})]
    app = open_app(layout='modern', plans={('incus_to_pve', 'qemu'): plan})
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'c1')
    _wait(page, lambda: '105' in _options(_guest_select(page)))
    _guest_select(page).select_option('105')
    _analyze(page)
    nics = page.locator('[data-xhm-nic-map]')
    nics.wait_for(timeout=8000)
    _pick(page, 'Target Node', 'pve1')
    nics.locator('select').select_option('vmbr1')
    _pick(page, 'Target Node', 'pve2')
    # vmbr1 is no bridge of pve2: the NIC is mapped again before the move goes
    assert _options(nics.locator('select')) == ['vmbr7']
    assert nics.locator('select').input_value() == ''
    _pick(page, 'Target Storage', 'local-lvm')
    assert _start(page).is_disabled()
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_a_container_between_two_incus_clusters(open_app):
    app = open_app(layout='corporate-redesigned')
    page = _open_xhm(app, layout='corporate-redesigned')
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'i2')
    _wait(page, lambda: '103' in _options(_guest_select(page)))
    _guest_select(page).select_option('103')
    _analyze(page)
    plan = page.locator('[data-xhm-plan="incus_to_incus"]')
    plan.wait_for(timeout=8000)
    assert app.server.plans[-1]['vm_type'] == 'lxc' and app.server.plans[-1]['source_node'] == 'incus-1'
    target = plan.locator('[data-xhm-incus-target="i2"]')
    target.wait_for(timeout=5000)
    _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
    # the lists of the target cluster, read there
    assert {p for _m, p in app.server.i2_seen} >= {'/nodes-status', '/incus/projects', '/nodes/incus-4/storage',
                                                   '/nodes/incus-4/networks'}
    assert _options(target.locator('[data-xhm-incus-member]')) == ['incus-4']
    assert _options(target.locator('[data-xhm-incus-project]')) == ['default']
    # the guest as plan_incus_to_incus names it: cpus, memory_bytes and its root
    assert '512 MB' in plan.inner_text() and 'root: 1.0 GB' in plan.inner_text()
    target.locator('[data-xhm-incus-pool]').select_option('local')
    rows = target.locator('[data-xhm-nic]')
    assert rows.count() == 2
    # the network of the same name the plan found on the target is picked, the other NIC waits
    assert rows.nth(0).locator('select').input_value() == 'incusbr0'
    assert rows.nth(1).locator('select').input_value() == ''
    rows.nth(1).locator('select').select_option('incusbr9')
    assert not _start(page).is_disabled()
    # its backups go once the source is removed: asked for by name when the source goes
    assert page.locator('[data-xhm-need]').count() == 0
    page.locator('label', has_text='Remove source').locator('input').check()
    need = page.locator('[data-xhm-need="INCUS_HAS_BACKUPS"]')
    need.wait_for(timeout=3000)
    assert need.locator('[data-xhm-need-backup]').all_inner_texts() == ['backup0']
    assert _start(page).is_disabled()
    need.locator('[data-xhm-lift="drop_backups"]').check()
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started == [{
        'source_cluster': 'i1', 'source_node': 'incus-1', 'source_vmid': '103', 'target_cluster': 'i2', 'target_node': '',
        'target_storage': 'local', 'network_map': {'eth0': 'incusbr0', 'eth1': 'incusbr9'}, 'start_after': True,
        'remove_source': True, 'vm_name': 'alp1', 'vm_type': 'lxc', 'target_project': 'default', 'target_member': '',
        'drop_backups': ['backup0']}]
    # the target is only read: the move is the start's
    assert {m for m, _p in app.server.i2_seen} == {'GET'}, app.server.i2_seen
    assert not app.errors, app.errors


def test_runtime_a_running_guest_goes_between_incus_clusters_with_restart_and_a_block_keeps_it(open_app):
    running = dict(PLANS[('incus_to_incus', 'lxc')], needs=[
        {'code': 'XHM_SOURCE_RUNNING', 'lifted_by': 'restart',
         'text': 'CT 100 is running: it moves stopped, with restart it is shut down for the move and started again'}])
    running['guest'] = dict(running['guest'], vmid=100, name='web1', running=True, status='Running', backups=[])
    app = open_app(layout='modern', plans={('incus_to_incus', 'lxc'): running})
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'i2')
    # between two Incus clusters a running guest is offered (a paused one is not)
    _wait(page, lambda: '100' in _options(_guest_select(page)))
    assert _options(_guest_select(page)) == ['100', '101', '102', '103', '105']
    _guest_select(page).select_option('100')
    _analyze(page)
    target = page.locator('[data-xhm-incus-target="i2"]')
    target.wait_for(timeout=8000)
    _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
    target.locator('[data-xhm-incus-pool]').select_option('local')
    target.locator('[data-xhm-nic]').nth(1).locator('select').select_option('incusbr9')
    need = page.locator('[data-xhm-need="XHM_SOURCE_RUNNING"]')
    assert need.count() == 1 and _start(page).is_disabled()
    need.locator('[data-xhm-lift="restart"]').check()
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started[0]['restart'] is True and 'drop_backups' not in app.server.started[0]

    # a block refuses the move whatever is picked
    blocked = dict(running, needs=[], blocks=[{'code': 'XHM_DISKS_REFUSED', 'text': 'CT 100 has disks besides its root disk',
                                               'disks': ['data (a custom volume)']}])
    app.server.plan_answers[('incus_to_incus', 'lxc')] = blocked
    _analyze(page)
    page.locator('[data-xhm-block="XHM_DISKS_REFUSED"]').wait_for(timeout=8000)
    _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
    target.locator('[data-xhm-incus-pool]').select_option('local')
    target.locator('[data-xhm-nic]').nth(1).locator('select').select_option('incusbr9')
    assert _start(page).is_disabled()
    assert not app.errors, app.errors


def test_runtime_a_container_to_proxmox_picks_its_template_storage(open_app):
    app = open_app(layout='modern')
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'c1')
    _wait(page, lambda: '103' in _options(_guest_select(page)))
    _guest_select(page).select_option('103')
    _analyze(page)
    plan = page.locator('[data-xhm-plan="incus_to_pve"]')
    plan.wait_for(timeout=8000)
    assert app.server.plans[-1]['vm_type'] == 'lxc'
    # a container's root and memory_mib, as the plans of containers name them
    assert 'root: 1.0 GB' in plan.inner_text() and '256 MB' in plan.inner_text()
    assert plan.locator('[data-xhm-template]').count() == 0
    _pick(page, 'Target Node', 'pve1')
    _pick(page, 'Target Storage', 'local-lvm')
    tpl = plan.locator('[data-xhm-template] select')
    assert _options(tpl) == ['local', 'nfs-tpl'] and tpl.input_value() == ''
    tpl.select_option('nfs-tpl')
    plan.locator('[data-xhm-nic-map] select').select_option('vmbr0')
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    sent = app.server.started[0]
    assert (sent['vm_type'], sent['template_storage'], sent['network_map'], sent['target_node']) == \
        ('lxc', 'nfs-tpl', {'eth0': 'vmbr0'}, 'pve1')
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_an_incus_nic_goes_by_its_device_name(open_app, layout):
    """The number of netN is a Proxmox VE source's. An Incus NIC is keyed by its device name, which the workers
    take first (MK Dec 2026: by its place, a NIC added or taken away after Analyze got another one's network);
    one named net0 is net0, not NIC 0."""
    plan = dict(PLANS[('incus_to_pve', 'qemu')])
    plan['source'] = dict(plan['source'], networks=[{'id': 'eth1', 'network': 'incusbr0'}, {'id': 'net0', 'network': 'incusbr1'}])
    app = open_app(layout=layout, plans={('incus_to_pve', 'qemu'): plan})
    page = _open_xhm(app, layout=layout)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'c1')
    _wait(page, lambda: '105' in _options(_guest_select(page)))
    _guest_select(page).select_option('105')
    _analyze(page)
    nics = page.locator('[data-xhm-nic-map]')
    nics.wait_for(timeout=8000)
    assert nics.locator('[data-xhm-nic]').evaluate_all('rs => rs.map(r => r.getAttribute("data-xhm-nic"))') == ['eth1', 'net0']
    _pick(page, 'Target Node', 'pve1')
    _pick(page, 'Target Storage', 'local-lvm')
    nics.locator('[data-xhm-nic="eth1"] select').select_option('vmbr0')
    nics.locator('[data-xhm-nic="net0"] select').select_option('vmbr1')
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started[0]['network_map'] == {'eth1': 'vmbr0', 'net0': 'vmbr1'}
    assert not app.errors, app.errors


def test_runtime_lists_of_the_target_that_were_not_read_take_typed_names(open_app):
    gone = (503, {'error': 'The Incus cluster did not answer'})
    app = open_app(layout='modern', i2_reads={'/nodes-status': gone, '/incus/projects': gone})
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'i2')
    _wait(page, lambda: '103' in _options(_guest_select(page)))
    _guest_select(page).select_option('103')
    _analyze(page)
    target = page.locator('[data-xhm-incus-target="i2"]')
    target.wait_for(timeout=8000)
    target.locator('[data-xhm-incus-unread]').wait_for(timeout=5000)
    # said, and typed: no empty list passes for "none"
    for field in ('project', 'member', 'pool'):
        assert target.locator(f'input[data-xhm-incus-{field}]').count() == 1, field
    assert target.locator('[data-xhm-nic] input').count() == 2
    assert target.locator('[data-xhm-incus-project]').input_value() == 'default'
    target.locator('[data-xhm-incus-pool]').fill('local')
    target.locator('[data-xhm-nic] input').nth(0).fill('incusbr0')
    # a name Incus does not take keeps the move back
    target.locator('[data-xhm-nic] input').nth(1).fill('not a network')
    assert _start(page).is_disabled()
    target.locator('[data-xhm-nic] input').nth(1).fill('incusbr9')
    target.locator('[data-xhm-incus-name]').fill('-alp1')
    assert target.locator('[data-xhm-incus-name-bad]').count() == 1
    assert _start(page).is_disabled()
    target.locator('[data-xhm-incus-name]').fill('alp1-copy')
    target.locator('[data-xhm-incus-member]').fill('incus-4')
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    sent = app.server.started[0]
    assert (sent['target_storage'], sent['target_member'], sent['vm_name'], sent['network_map']) == \
        ('local', 'incus-4', 'alp1-copy', {'eth0': 'incusbr0', 'eth1': 'incusbr9'})
    assert not app.errors, app.errors


def test_runtime_a_refused_plan_is_said_in_the_dialog_with_the_disks_it_names(open_app):
    refused = (400, {'error': 'Only the root disk of a guest moves in this release: scsi1, scsi2 are more',
                     'code': 'XHM_DISKS_REFUSED', 'disks': ['scsi1', 'scsi2']})
    app = open_app(layout='modern', plans={'pve_to_incus': refused})
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'i1')
    _pick(page, 'Source Node', 'pve1')
    _guest_select(page).select_option('110')
    _analyze(page)
    box = page.locator('[data-xhm-refused="XHM_DISKS_REFUSED"]')
    box.wait_for(timeout=8000)
    assert refused[1]['error'] in box.inner_text()
    assert box.locator('[data-xhm-refused-disk]').all_inner_texts() == ['scsi1', 'scsi2']
    assert page.locator('[data-xhm-plan]').count() == 0 and _start(page).count() == 0
    # another guest asks again, and the refusal goes
    _guest_select(page).select_option('120')
    assert page.locator('[data-xhm-refused]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_refused_plan_of_before_is_a_toast_as_it_was(open_app):
    """Counterproof: Proxmox VE to XCP-ng keeps its refusal in the toast, the dialog draws nothing of it
    (the locators of before, as above)."""
    app = open_app(layout='modern', plans={'pve_to_xcpng': (400, {'error': 'VM must be stopped'})})
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'xcp1')
    _pick(page, 'Source Node', 'pve1')
    page.locator('label:has-text("Source VM") + select').first.select_option('110')
    _analyze(page)
    page.get_by_text('VM must be stopped').first.wait_for(timeout=8000)
    assert page.locator('[data-xhm-refused]').count() == 0
    assert 'vm_type' not in app.server.plans[-1]


def test_runtime_pve_to_xcpng_and_back_send_what_they_sent(open_app):
    """Counterproof: the directions of before keep their fields, their network map by bridge or network
    name with its defaults, and send no Incus field. Its locators are the ones the dialog had before
    phase 4a, so the same test runs against the bundle of before."""
    app = open_app(layout='modern')
    page = _open_xhm(app)
    vm = page.locator('label:has-text("Source VM") + select').first
    start = page.get_by_role('button', name='Start Migration').first
    _pick(page, 'Source Cluster', 'c1')
    assert 'xcp1' in _options(page.locator('label:has-text("Target Cluster") + select').first)
    _pick(page, 'Target Cluster', 'xcp1')
    _pick(page, 'Source Node', 'pve1')
    assert _options(vm) == ['110']
    vm.select_option('110')
    _analyze(page)
    page.get_by_text('→ XCP-ng').first.wait_for(timeout=8000)
    assert app.server.plans[-1] == {'source_cluster': 'c1', 'source_vmid': '110', 'target_cluster': 'xcp1', 'source_node': 'pve1'}
    assert page.locator('[data-xhm-plan-type], [data-xhm-nic-map], [data-xhm-incus-target], [data-xhm-incus-note]').count() == 0
    _pick(page, 'Target Storage', 'sr1')
    mapping = page.get_by_text('Network Mapping').first
    mapping.locator('xpath=..').locator('select').first.select_option('net-a')
    start.click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started == [{
        'source_cluster': 'c1', 'source_node': 'pve1', 'source_vmid': '110', 'target_cluster': 'xcp1', 'target_node': '',
        'target_storage': 'sr1', 'network_map': {'vmbr0': 'net-a'}, 'start_after': True, 'remove_source': False,
        'vm_name': 'db01'}]

    # and back: XCP-ng to Proxmox VE with the default bridge offered, keyed by the network's name
    page.reload(wait_until='load')
    app.wait_for_app()
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'xcp1')
    assert _options(page.locator('label:has-text("Target Cluster") + select').first) == ['c1']
    _pick(page, 'Target Cluster', 'c1')
    _wait(page, lambda: '7' in _options(vm))
    vm.select_option('7')
    _analyze(page)
    page.get_by_text('→ Proxmox').first.wait_for(timeout=8000)
    assert 'vm_type' not in app.server.plans[-1]
    assert page.get_by_text('vmbr0 (default)').count() == 1
    _pick(page, 'Target Node', 'pve1')
    _pick(page, 'Target Storage', 'local-lvm')
    page.get_by_text('Network Mapping').first.locator('xpath=..').locator('select').first.select_option('vmbr1')
    start.click()
    assert _wait(page, lambda: len(app.server.started) == 2)
    assert app.server.started[1] == {
        'source_cluster': 'xcp1', 'source_node': 'xcp-host', 'source_vmid': '7', 'target_cluster': 'c1', 'target_node': 'pve1',
        'target_storage': 'local-lvm', 'network_map': {'Pool-wide network': 'vmbr1'}, 'start_after': True,
        'remove_source': False, 'vm_name': 'xvm'}
    assert not app.errors, app.errors


def test_runtime_not_an_admin_has_no_incus_side(open_app):
    """Counterproof of the admin rule: an operator who migrates sees Proxmox VE and XCP-ng only."""
    app = open_app(layout='modern', admin=False, permissions=['vm.migrate', 'vm.delete', 'node.view'])
    page = _open_xhm(app)
    assert _options(page.locator('label:has-text("Source Cluster") + select').first) == ['c1', 'xcp1']
    _pick(page, 'Source Cluster', 'c1')
    assert _options(page.locator('label:has-text("Target Cluster") + select').first) == ['xcp1']
    assert page.locator('[data-xhm-incus-note]').count() == 0
    assert not app.server.plans and not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_each_run_says_its_direction_and_an_incus_run_is_cancelled(open_app, layout):
    runs = [run('a0000001', 'pve_to_incus', target_member='incus-2', target_project='tenant-a', target_storage='fast'),
            run('a0000002', 'incus_to_pve', vm_type='lxc', target_node='pve1', target_storage='local-lvm',
                source_cluster='i1', target_cluster='c1'),
            run('a0000003', 'incus_to_incus', status='completed', target_cluster='i2'),
            run('a0000004', 'pve_to_xcpng', target_storage='sr1'),
            run('a0000005', 'xcpng_to_pve', status='failed', target_node='pve1', target_storage='local-lvm'),
            run('a0000006', 'esxi_to_pve', status='completed', target_node='pve1', target_storage='local-lvm'),
            run('a0000007', 'esxi_to_xcpng', status='completed', target_storage='sr1')]
    app = open_app(layout=layout, runs=runs)
    page = _open_xhm(app, layout=layout)
    page.locator('[data-xhm-run="a0000001"]').wait_for(timeout=8000)
    said = {r['id']: page.locator(f'[data-xhm-run="{r["id"]}"] [data-xhm-direction]').inner_text() for r in runs}
    assert said == {'a0000001': 'PVE→Incus', 'a0000002': 'Incus→PVE', 'a0000003': 'Incus→Incus', 'a0000004': 'PVE→XCP',
                    'a0000005': 'XCP→PVE', 'a0000006': 'ESXi→PVE', 'a0000007': 'ESXi→XCP'}
    first = page.locator('[data-xhm-run="a0000001"]')
    assert 'tenant-a · incus-2 · fast' in first.locator('[data-xhm-run-target]').inner_text()
    assert page.locator('[data-xhm-run="a0000002"] [data-xhm-run-ct]').count() == 1
    assert page.locator('[data-xhm-run="a0000002"] [data-xhm-run-target]').count() == 0
    assert '→ pve1/local-lvm' in page.locator('[data-xhm-run="a0000002"]').inner_text()
    # a cancel on the running moves with an Incus side only
    cancels = page.locator('[data-xhm-cancel]').evaluate_all('bs => bs.map(b => b.getAttribute("data-xhm-cancel"))')
    assert cancels == ['a0000001', 'a0000002']
    page.locator('[data-xhm-cancel="a0000002"]').click()
    assert _wait(page, lambda: app.server.cancels == ['a0000002'])
    # the row was not opened by the click (its detail would be read right after)
    page.wait_for_timeout(800)
    assert not [c for c in app.server.calls if c == ('GET', '/api/xhm/migrations/a0000002')]
    assert not app.errors, app.errors


def test_runtime_a_cancel_refused_says_why(open_app):
    app = open_app(layout='modern', runs=[run('a0000001', 'pve_to_incus')],
                   cancel=(409, {'error': 'Migration a0000001 has ended', 'code': 'XHM_ENDED'}))
    page = _open_xhm(app)
    page.locator('[data-xhm-cancel="a0000001"]').click()
    page.get_by_text('Migration a0000001 has ended').first.wait_for(timeout=5000)
    assert app.server.cancels == ['a0000001']
    assert not app.errors, app.errors


def test_runtime_the_description_names_incus_once_an_incus_pair_is_there(open_app):
    app = open_app(layout='modern')
    page = _open_xhm(app)
    assert page.get_by_text(say3a('xhmIncusDesc')).count() >= 1
    assert page.get_by_text(say3a('xhmIncusSourceGuest')).count() == 0
    _pick(page, 'Source Cluster', 'i1')
    assert page.get_by_text(say3a('xhmIncusSourceGuest')).count() == 1


def test_runtime_a_standby_cancels_nothing(open_app):
    """The active acts (#625): on a standby the running move has no Cancel and the plan no Start."""
    app = open_app(layout='modern', role='standby', runs=[run('a0000001', 'pve_to_incus')])
    page = _open_xhm(app)
    page.locator('[data-xhm-run="a0000001"]').wait_for(timeout=8000)
    assert page.locator('[data-xhm-cancel]').count() == 0
    assert not app.server.cancels


def test_runtime_a_size_and_a_memory_an_incus_guest_does_not_set_read_as_a_dash(open_app):
    plan = copy.deepcopy(PLANS[('incus_to_pve', 'lxc')])
    plan['source'].update(memory_mib=None, root={'pool': 'local', 'size_bytes': None})
    vm = copy.deepcopy(PLANS[('incus_to_pve', 'qemu')])
    vm['source']['disks'] = [{'id': 'root', 'pool': 'local', 'size': None, 'size_gb': None}]
    app = open_app(layout='modern', plans={('incus_to_pve', 'lxc'): plan, ('incus_to_pve', 'qemu'): vm})
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'c1')
    for vmid, name, ram in (('103', 'alp1', '-'), ('105', 'vm2', '1024 MB')):
        _wait(page, lambda: vmid in _options(_guest_select(page)))
        _guest_select(page).select_option(vmid)
        _analyze(page)
        shown = page.locator('[data-xhm-plan="incus_to_pve"]')
        shown.wait_for(timeout=8000)
        _wait(page, lambda: name in shown.inner_text())
        text = shown.inner_text()
        assert 'NaN' not in text and 'undefined' not in text and 'null' not in text, text
        assert shown.locator('[data-xhm-plan-disk]').inner_text().strip() == 'root: -'
        # the RAM card: a container without limits.memory has no MB to show
        assert shown.locator('div.grid-cols-4 > div').nth(1).inner_text().split('\n')[0].strip() == ram
    assert not app.errors, app.errors


def _incus1_only(rows, gone):
    """A member read of i1: all of rows on incus-1, the others without the row named gone (MK Dec 2026: by the
    member of the request, no more from the last URL the fake saw)."""
    from _incus_ui2 import ByMember
    return ByMember(lambda member: rows if member == 'incus-1' else
                    [r for r in rows if (r.get('storage') or r.get('iface')) != gone])


def test_runtime_a_pool_the_next_member_does_not_have_is_no_pick_any_more(open_app):
    from _incus_ui2 import POOLS
    app = open_app(layout='modern', reads={'storage': _incus1_only(POOLS, 'fast')})
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'i1')
    _pick(page, 'Source Node', 'pve1')
    _guest_select(page).select_option('110')
    _analyze(page)
    plan = page.locator('[data-xhm-plan="pve_to_incus"]')
    plan.wait_for(timeout=8000)
    target = plan.locator('[data-xhm-incus-target="i1"]')
    _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
    member = target.locator('[data-xhm-incus-member]')
    member.select_option('incus-1')
    _wait(page, lambda: _options(target.locator('[data-xhm-incus-pool]')) == ['local', 'fast'])
    target.locator('[data-xhm-incus-pool]').select_option('fast')
    rows = target.locator('[data-xhm-nic]')
    rows.nth(0).locator('select').select_option('incusbr0')
    rows.nth(1).locator('select').select_option('incusbr1')
    assert not _start(page).is_disabled()
    # incus-2 lists no pool fast: the pick goes, and nothing starts until a pool is picked again
    member.select_option('incus-2')
    _wait(page, lambda: _options(target.locator('[data-xhm-incus-pool]')) == ['local'])
    _wait(page, lambda: target.locator('[data-xhm-incus-pool]').input_value() == '')
    assert _start(page).is_disabled()
    target.locator('[data-xhm-incus-pool]').select_option('local')
    # the networks are the member's too: mapped again
    assert _start(page).is_disabled()
    rows.nth(0).locator('select').select_option('incusbr0')
    rows.nth(1).locator('select').select_option('incusbr1')
    assert not _start(page).is_disabled()
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert (app.server.started[0]['target_storage'], app.server.started[0]['target_member']) == ('local', 'incus-2')
    assert not app.errors, app.errors


# -- MK Dec 2026: what the first review of the dialog found -----------------------------------------------

LAYOUTS = ['modern', 'corporate-redesigned']
GONE = (503, {'error': 'The Incus cluster did not answer'})


def _to_i2_typed(app, layout):
    """Incus to Incus, to i2 with a list of it not read (open_app's i2_reads): its field is typed."""
    page = _open_xhm(app, layout=layout)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'i2')
    _wait(page, lambda: '103' in _options(_guest_select(page)))
    _guest_select(page).select_option('103')
    _analyze(page)
    target = page.locator('[data-xhm-incus-target="i2"]')
    target.wait_for(timeout=8000)
    target.locator('[data-xhm-incus-unread]').wait_for(timeout=5000)
    return page, target


def _pve_vm_to_i1(app, layout):
    page = _open_xhm(app, layout=layout)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'i1')
    _pick(page, 'Source Node', 'pve1')
    _guest_select(page).select_option('110')
    _analyze(page)
    target = page.locator('[data-xhm-incus-target="i1"]')
    target.wait_for(timeout=8000)
    _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
    return page, target


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_typed_member_the_server_refuses_keeps_the_move_back(open_app, layout):
    """valid_member takes no member of digits only and none with '..': the typed name keeps Start off,
    as the server would refuse the start with a 400."""
    app = open_app(layout=layout, i2_reads={'/nodes-status': GONE, '/incus/projects': GONE})
    page, target = _to_i2_typed(app, layout)
    target.locator('[data-xhm-incus-pool]').fill('local')
    target.locator('[data-xhm-nic] input').nth(0).fill('incusbr0')
    target.locator('[data-xhm-nic] input').nth(1).fill('incusbr9')
    member = target.locator('[data-xhm-incus-member]')
    for bad in ('1234', 'incus..4'):
        member.fill(bad)
        assert _start(page).is_disabled(), bad
    member.fill('incus-4')
    assert not _start(page).is_disabled()
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started[0]['target_member'] == 'incus-4'
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_another_member_maps_the_nics_again_and_a_network_it_lacks_is_no_pick(open_app, layout):
    from _incus_ui2 import NETS
    app = open_app(layout=layout, reads={'networks': _incus1_only([n for n in NETS if n['managed']], 'incusbr1')})
    page, target = _pve_vm_to_i1(app, layout)
    member = target.locator('[data-xhm-incus-member]')
    rows = target.locator('[data-xhm-nic]')
    member.select_option('incus-1')
    _wait(page, lambda: _options(rows.nth(1).locator('select')) == ['incusbr0', 'incusbr1'])
    target.locator('[data-xhm-incus-pool]').select_option('local')
    rows.nth(0).locator('select').select_option('incusbr0')
    rows.nth(1).locator('select').select_option('incusbr1')
    assert not _start(page).is_disabled()
    # incus-2 has no incusbr1: the NICs are mapped again, nothing starts with a network it does not list
    member.select_option('incus-2')
    _wait(page, lambda: _options(rows.nth(1).locator('select')) == ['incusbr0'])
    assert [rows.nth(i).locator('select').input_value() for i in (0, 1)] == ['', '']
    assert _start(page).is_disabled()
    rows.nth(0).locator('select').select_option('incusbr0')
    rows.nth(1).locator('select').select_option('incusbr0')
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    sent = app.server.started[0]
    assert (sent['network_map'], sent['target_member']) == ({'0': 'incusbr0', '1': 'incusbr0'}, 'incus-2')
    assert not app.errors, app.errors


def test_runtime_nothing_starts_while_the_lists_of_the_member_picked_are_out(open_app):
    """A guest without a NIC: the pool of the member before stays in its field while the pools of the
    next one are read, and Start takes it only once that list holds it."""
    plan = copy.deepcopy(PLANS[('pve_to_incus', 'qemu')])
    plan['source']['networks'] = []
    app = open_app(layout='modern', plans={('pve_to_incus', 'qemu'): plan})
    page, target = _pve_vm_to_i1(app, 'modern')
    member = target.locator('[data-xhm-incus-member]')
    member.select_option('incus-1')
    _wait(page, lambda: _options(target.locator('[data-xhm-incus-pool]')) == ['local', 'fast'])
    target.locator('[data-xhm-incus-pool]').select_option('local')
    assert not _start(page).is_disabled()
    app.server.hold = r'/nodes/incus-2/storage(\?|$)'
    member.select_option('incus-2')
    assert _wait(page, lambda: app.server.held)
    page.wait_for_timeout(300)
    assert _start(page).is_disabled()
    app.server.release()
    assert _wait(page, lambda: not _start(page).is_disabled())
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert (app.server.started[0]['target_storage'], app.server.started[0]['target_member']) == ('local', 'incus-2')
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_plan_that_comes_back_after_another_guest_was_picked_is_dropped(open_app, layout):
    app = open_app(layout=layout, hold=r'/api/xhm/plan\?')
    page = _open_xhm(app, layout=layout)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'i1')
    _pick(page, 'Source Node', 'pve1')
    _guest_select(page).select_option('110')
    _analyze(page)
    assert _wait(page, lambda: app.server.held)
    # the container while the plan of the VM db01 is out
    _guest_select(page).select_option('120')
    app.server.release()
    assert _wait(page, lambda: app.server.plans)
    page.wait_for_timeout(600)
    assert page.locator('[data-xhm-plan]').count() == 0
    analyze = page.get_by_role('button', name=re.compile('Analyze')).first
    assert not analyze.is_disabled()
    app.server.hold = None
    _analyze(page)
    page.locator('[data-xhm-plan-type="lxc"]').wait_for(timeout=8000)
    assert [q['source_vmid'] for q in app.server.plans] == ['110', '120']
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_each_nic_field_is_named_by_its_nic(open_app, layout):
    app = open_app(layout=layout, i2_reads={'/nodes/incus-4/networks': GONE})
    page, target = _pve_vm_to_i1(app, layout)
    for name, net in (('net0 (vmbr0)', 'incusbr0'), ('net1 (vmbr0)', 'incusbr1')):
        field = page.get_by_role('combobox', name=name, exact=True)
        assert field.count() == 1, name
        field.select_option(net)
    # a network typed where the list was not read
    page.reload(wait_until='load')
    app.wait_for_app()
    page, target = _to_i2_typed(app, layout)
    for name in ('eth0 (incusbr0)', 'eth1 (incusbr1)'):
        assert page.get_by_role('textbox', name=name, exact=True).count() == 1, name
    assert not app.errors, app.errors


def test_runtime_the_incus_note_takes_the_blue_of_the_light_theme(open_app):
    """The note was the pale blue of the dark palette on the white card (text-blue-300/90 has no light
    rule, and the light rule of text-blue-300 loses to the Clarity blue of the corporate layouts)."""
    app = open_app(layout='corporate-redesigned')
    app.page.evaluate("localStorage.setItem('corp-theme', 'light')")
    app.page.reload(wait_until='load')
    app.wait_for_app()
    assert app.page.evaluate('document.body.dataset.corpTheme') == 'light'
    page = _open_xhm(app, layout='corporate-redesigned')
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'i1')
    note = page.locator('[data-xhm-incus-note]')
    note.wait_for(timeout=5000)
    # the dark blue of body[data-corp-theme="light"] .text-blue-300, not the pale one of the dark palette
    assert note.evaluate('e => getComputedStyle(e).color') == 'rgb(37, 99, 235)'
    assert not app.errors, app.errors


def test_the_hints_of_the_view_use_a_blue_the_light_theme_overrides():
    """The ESXi hint had the same 90 % blue no light rule names; both notes have a light rule of their own."""
    from test_ha_ui import _read
    dash = _read('web', 'src', 'dashboard.js')
    start = dash.index('/* NS: Mar 2026 - Cross-Hypervisor Migration view */')
    view = dash[start:dash.index('/* #612', start)]
    assert 'text-blue-300/90' not in view
    assert 'data-xhm-incus-note' in view and 'data-xhm-esxi-hint' in view
    light = _read('web', 'index.html.original')
    rule = re.search(r'\n((?:\s*body[^{]*\[data-xhm-incus-note\][^{]*)+)\{ color: #2563eb !important; \}', light)
    assert rule, 'no light rule of the notes'
    sel = {s.strip() for s in rule.group(1).split(',')}
    # Corporate light and Modern light (MK Dec 2026: Modern's light palette has no data-corp-theme)
    assert sel == {'body[data-corp-theme="light"] [data-xhm-incus-note].text-blue-300',
                   'body[data-corp-theme="light"] [data-xhm-esxi-hint] .text-blue-300',
                   'body.light-theme [data-xhm-incus-note].text-blue-300',
                   'body.light-theme [data-xhm-esxi-hint] .text-blue-300'}, sel


# -- MK Dec 2026: the second review of the dialog --------------------------------------------------------

def _i1_to_i2(app, layout):
    """The container alp1 of i1 to i2, analyzed: the target with its lists read, the pool picked and eth1 mapped."""
    page = _open_xhm(app, layout=layout)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'i2')
    _wait(page, lambda: '103' in _options(_guest_select(page)))
    _guest_select(page).select_option('103')
    _analyze(page)
    target = page.locator('[data-xhm-incus-target="i2"]')
    target.wait_for(timeout=8000)
    _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
    target.locator('[data-xhm-incus-pool]').select_option('local')
    target.locator('[data-xhm-nic]').nth(1).locator('select').select_option('incusbr9')
    return page, target


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_backups_the_start_did_not_name_take_the_place_of_the_plans_and_are_asked_for(open_app, layout):
    """The start of a move whose source goes reads the backups before it answers: one made after the plan (and
    one that expired meanwhile) come back as a 409 with the list Incus holds. The need shows that list in place
    of the plan's, the tick is asked again, and those names go out with it."""
    refused = (409, {'error': 'CT 103 has backups (backup1, backup2), and they go with the source once it is removed',
                     'code': 'INCUS_HAS_BACKUPS', 'backups': ['backup1', 'backup2']})
    app = open_app(layout=layout, start=refused)
    page, target = _i1_to_i2(app, layout)
    page.locator('label', has_text='Remove source').locator('input').check()
    need = page.locator('[data-xhm-need="INCUS_HAS_BACKUPS"]')
    need.wait_for(timeout=3000)
    tick = need.locator('[data-xhm-lift="drop_backups"]')
    tick.check()
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started[0]['drop_backups'] == ['backup0']
    assert _wait(page, lambda: need.locator('[data-xhm-need-backup]').all_inner_texts() == ['backup1', 'backup2'])
    assert refused[1]['error'] in need.inner_text()
    assert not tick.is_checked() and _start(page).is_disabled()
    app.server.start_answer = None
    tick.check()
    _start(page).click()
    assert _wait(page, lambda: len(app.server.started) == 2)
    assert app.server.started[1]['drop_backups'] == ['backup1', 'backup2']
    assert not app.errors, app.errors


def test_runtime_a_backup_made_after_a_plan_without_any_is_asked_for(open_app):
    plan = copy.deepcopy(PLANS[('incus_to_incus', 'lxc')])
    plan['needs'], plan['guest']['backups'] = [], []
    refused = (409, {'error': 'CT 103 has backups (backup9)', 'code': 'INCUS_HAS_BACKUPS', 'backups': ['backup9']})
    app = open_app(layout='modern', plans={('incus_to_incus', 'lxc'): plan}, start=refused)
    page, target = _i1_to_i2(app, 'modern')
    page.locator('label', has_text='Remove source').locator('input').check()
    assert page.locator('[data-xhm-need]').count() == 0
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert 'drop_backups' not in app.server.started[0]
    need = page.locator('[data-xhm-need="INCUS_HAS_BACKUPS"]')
    need.wait_for(timeout=5000)
    assert need.locator('[data-xhm-need-backup]').all_inner_texts() == ['backup9'] and _start(page).is_disabled()
    app.server.start_answer = None
    need.locator('[data-xhm-lift="drop_backups"]').check()
    _start(page).click()
    assert _wait(page, lambda: len(app.server.started) == 2)
    assert app.server.started[1]['drop_backups'] == ['backup9']
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_second_plan_keeps_the_only_project_the_target_lists(open_app, layout):
    only = {'projects': [{'name': 'tenant-a', 'images': 'tenant-a', 'pull': True}], 'default': 'tenant-a'}
    app = open_app(layout=layout, i2_reads={'/incus/projects': only})
    page, target = _i1_to_i2(app, layout)
    assert _options(target.locator('[data-xhm-incus-project]')) == ['tenant-a']
    assert _wait(page, lambda: not _start(page).is_disabled())
    # Analyze again: the plan starts its fields afresh, the project is the one the target lists again
    _analyze(page)
    assert _wait(page, lambda: target.locator('[data-xhm-nic]').nth(1).locator('select').input_value() == '')
    target.locator('[data-xhm-nic]').nth(1).locator('select').select_option('incusbr9')
    assert _wait(page, lambda: not _start(page).is_disabled())
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started[0]['target_project'] == 'tenant-a'
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', LAYOUTS)
@pytest.mark.parametrize('what', ['project', 'pool'])
def test_runtime_a_list_that_came_back_empty_takes_no_typed_name(open_app, layout, what):
    """The server refuses a project or a pool the target does not hold: a list read empty is no list that was
    not read, its field takes nothing and says so (the typed name stays for a list that was not read)."""
    reads = {'/incus/projects': {'projects': [], 'default': 'default'}} if what == 'project' \
        else {'/nodes/incus-4/storage': []}
    app = open_app(layout=layout, i2_reads=reads)
    page = _open_xhm(app, layout=layout)
    _pick(page, 'Source Cluster', 'i1')
    _pick(page, 'Target Cluster', 'i2')
    _wait(page, lambda: '103' in _options(_guest_select(page)))
    _guest_select(page).select_option('103')
    _analyze(page)
    target = page.locator('[data-xhm-incus-target="i2"]')
    target.wait_for(timeout=8000)
    field = target.locator(f'input[data-xhm-incus-{what}]')
    field.wait_for(timeout=5000)
    _wait(page, lambda: target.locator('[data-xhm-nic]').nth(1).locator('select').count() == 1)
    if what == 'project':
        _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
        target.locator('[data-xhm-incus-pool]').select_option('local')
    target.locator('[data-xhm-nic]').nth(1).locator('select').select_option('incusbr9')
    page.wait_for_timeout(300)
    assert field.is_disabled()
    assert target.locator(f'[data-xhm-incus-none="{what}"]').count() == 1
    assert target.locator('[data-xhm-incus-unread]').count() == 0
    assert _start(page).is_disabled()
    assert not app.errors, app.errors


def test_runtime_the_incus_note_takes_the_blue_of_modern_light_too(open_app):
    """Modern's light palette sets body.light-theme and no data-corp-theme; the dark one keeps its blue."""
    app = open_app(layout='modern')
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'i1')
    note = page.locator('[data-xhm-incus-note]')
    note.wait_for(timeout=5000)
    assert note.evaluate('e => getComputedStyle(e).color') == 'rgb(147, 197, 253)'
    # the light palette as the theme picker paints it (the fake's account has no theme of its own)
    page.evaluate("applyTheme('corporateLight')")
    assert page.evaluate("document.body.classList.contains('light-theme') && !document.body.dataset.corpTheme")
    assert note.evaluate('e => getComputedStyle(e).color') == 'rgb(37, 99, 235)'
    page.evaluate("applyTheme('proxmoxDark')")
    assert note.evaluate('e => getComputedStyle(e).color') == 'rgb(147, 197, 253)'
    assert not app.errors, app.errors


def test_runtime_a_pve_container_maps_its_nics_by_the_number_of_their_netn(open_app):
    """The plan names the NICs of a Proxmox VE container net0, net2: the keys that go out are 0 and 2, which the
    container worker takes (the number of netN), as for a VM."""
    plan = copy.deepcopy(PLANS[('pve_to_incus', 'lxc')])
    plan['source']['networks'] = [{'id': 'net0', 'name': 'eth0', 'bridge': 'vmbr0', 'mac': ''},
                                  {'id': 'net2', 'name': 'eth2', 'bridge': 'vmbr1', 'mac': ''}]
    app = open_app(layout='modern', plans={('pve_to_incus', 'lxc'): plan})
    page = _open_xhm(app)
    _pick(page, 'Source Cluster', 'c1')
    _pick(page, 'Target Cluster', 'i1')
    _pick(page, 'Source Node', 'pve1')
    _guest_select(page).select_option('120')
    _analyze(page)
    target = page.locator('[data-xhm-incus-target="i1"]')
    target.wait_for(timeout=8000)
    _wait(page, lambda: target.locator('select[data-xhm-incus-pool] option').count() > 1)
    target.locator('[data-xhm-incus-pool]').select_option('local')
    target.locator('[data-xhm-nic="0"] select').select_option('incusbr0')
    target.locator('[data-xhm-nic="2"] select').select_option('incusbr1')
    _start(page).click()
    assert _wait(page, lambda: app.server.started)
    assert app.server.started[0]['network_map'] == {'0': 'incusbr0', '2': 'incusbr1'}
    assert not app.errors, app.errors
