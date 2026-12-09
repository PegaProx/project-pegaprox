"""The preflight of an OCFS2 domain refuses every setup that would fence nodes, cut o2net or
put data at risk, names the node and the values, and never passes on an answer it could
not read. Missing packages are no refusal: they wait for the admin's consent.

The heartbeat threshold follows the timeouts the paths really run with: o2cb takes a node
for dead after (threshold - 1) x 2 s, and that must outlast what a path failover can hold
I/O for, up to o2cb's 61 (120 s).

MK Nov 2026
"""
import copy

import pytest

from pegaprox.core import ocfs2_eval as E
from _ocfs2_node import CLUSTER, CLUSTER_NODES, DATA, FRESH, HB, LVM_TARGET, bodies, domain, frame, probe
from pegaprox.core import ocfs2_probe as P

NODES = ['node1', 'node2', 'node3']
WWIDS = [DATA] + HB


def run(probes=None, nodes=NODES, cluster_nodes=None, **kw):
    return E.preflight(nodes, probes if probes is not None else domain(**FRESH),
                       cluster_nodes if cluster_nodes is not None else CLUSTER_NODES, **kw)


def codes(res, severity=None):
    return {i['code'] for i in res['items'] if severity is None or i['severity'] == severity}


def by_code(res, code):
    return [i for i in res['items'] if i['code'] == code]


def test_three_fresh_nodes_pass_with_their_warnings():
    res = run(wwids=WWIDS)
    assert res['ok'] is True, [i['message'] for i in res['items'] if i['severity'] == 'refusal']
    # the made-up nodes differ in PVE version and o2net runs over one NIC (vmbr0 on eno1)
    assert {'mixed_pve_versions', 'link0_single_nic'} <= codes(res, 'warning')
    assert {'domain_three_nodes', 'threshold_planned', 'firewall_rule_planned'} <= codes(res, 'info')
    planned = by_code(res, 'threshold_planned')[0]
    assert planned['threshold'] == E.THRESHOLD_FLOOR and planned['budget_s'] == 50
    # 50 s of paths need 26; the plan says it took o2cb's default instead
    assert planned['needed'] == 26 and 'raised from 26' in planned['message']
    assert res['budget']['threshold'] == 31 and res['budget']['dead_time_s'] == 60
    assert res['versions'] == {'node1': '9.2.25', 'node2': '9.3.1', 'node3': '9.2.2'}


def test_the_nodes_of_a_running_domain_pass_for_that_domain_and_refuse_a_new_one():
    probes = domain()
    assert run(probes, cluster_name=CLUSTER, wwids=WWIDS)['ok'] is True
    res = run(probes, wwids=WWIDS)
    assert res['ok'] is False
    assert {'o2cb_cluster_active', 'cluster_conf_other_cluster'} <= codes(res, 'refusal')
    assert by_code(res, 'o2cb_cluster_active')[0]['clusters'] == [CLUSTER]


@pytest.mark.parametrize('names,code', [
    (['node1', 'node2'], 'domain_too_small'),
    (['node1'], 'domain_too_small'),
    ([], 'domain_too_small'),
])
def test_fewer_than_three_nodes_are_refused(names, code):
    assert code in codes(run(nodes=names), 'refusal')


def test_two_nodes_are_refused_with_why_a_split_fences_both():
    # o2cb and Corosync count their quorum apart, and a QDevice votes in Corosync only
    (r,) = by_code(run(nodes=['node1', 'node2']), 'domain_too_small')
    for said in ('fences both sides', 'apart from Corosync', 'lowest o2cb number', 'QDevice', 'HA watchdog',
                 'o2quo fences the other', 'third node'):
        assert said in r['message'], said


def test_more_than_the_limit_is_refused_and_an_even_count_warned():
    assert 'domain_too_large' in codes(run(max_nodes=2), 'refusal')
    probes = domain(**FRESH)
    probes['node4'] = probe(1, hostname='node4', **FRESH)
    nodes = copy.deepcopy(CLUSTER_NODES) + [{'node': 'node4', 'nodeid': '4', 'ring0_addr': '192.0.2.11'}]
    res = run(probes, nodes=NODES + ['node4'], cluster_nodes=nodes)
    assert 'domain_even_size' in codes(res, 'warning')
    assert 'node_listed_twice' in codes(run(nodes=NODES + ['node1']), 'refusal')


def test_a_node_that_could_not_be_read_is_refused_never_passed():
    probes = domain(**FRESH)
    probes['node2'] = P.unreadable('the probe did not finish within 90 s', node='node2')
    res = run(probes)
    assert res['ok'] is False
    item = by_code(res, 'probe_unreadable')[0]
    assert item['node'] == 'node2' and '90 s' in item['message']
    del probes['node2']
    assert 'probe_unreadable' in codes(run(probes), 'refusal')


def test_a_part_of_a_node_that_could_not_be_read_is_refused():
    probes = domain(**FRESH)
    probes['node3'] = P.parse_probe(frame(bodies(3, **FRESH), drop=('configfs',)), full=True)
    res = run(probes)
    assert any(i['code'] == 'probe_part_unreadable' and i['section'] == 'configfs' for i in res['items'])
    assert res['ok'] is False


def test_a_host_name_other_than_the_node_name_is_refused():
    res = run(domain(per_node={2: {'hostname': 'pve-two'}}, **FRESH))
    item = by_code(res, 'hostname_mismatch')[0]
    assert item['node'] == 'node2' and item['hostname'] == 'pve-two' and item['severity'] == 'refusal'


@pytest.mark.parametrize('addr,code', [
    ('node1.example.org', 'link0_not_ipv4'),
    ('2001:db8::11', 'link0_not_ipv4'),
    ('', 'link0_missing'),
    ('192.0.2.99', 'link0_not_on_node'),
])
def test_o2net_needs_the_ipv4_address_of_corosync_link_0_on_the_node(addr, code):
    nodes = copy.deepcopy(CLUSTER_NODES)
    nodes[0]['ring0_addr'] = addr
    res = run(cluster_nodes=nodes)
    assert any(i['code'] == code and i['node'] == 'node1' and i['severity'] == 'refusal' for i in res['items'])


def test_a_node_outside_the_cluster_is_refused():
    res = run(cluster_nodes=CLUSTER_NODES[:2])
    assert any(i['code'] == 'node_not_in_cluster' and i['node'] == 'node3' for i in res['items'])


def test_a_second_corosync_link_and_a_node_id_past_254():
    nodes = copy.deepcopy(CLUSTER_NODES)
    nodes[1]['ring1_addr'] = '198.51.100.12'
    nodes[2]['nodeid'] = '300'
    res = run(cluster_nodes=nodes)
    assert any(i['code'] == 'corosync_second_link' and i['node'] == 'node2' for i in res['items'])
    item = by_code(res, 'o2cb_number_differs')[0]
    assert item['node'] == 'node3' and item['severity'] == 'info' and res['ok'] is True
    nodes[2]['nodeid'] = 'x'
    assert 'nodeid_unreadable' in codes(run(cluster_nodes=nodes), 'refusal')


def test_o2net_over_a_bond_draws_no_single_nic_warning():
    res = run(domain(link_iface='vmbr1', **FRESH))
    assert 'link0_single_nic' not in codes(res)


def test_sysconfig_o2cb_and_a_kernel_without_the_modules():
    res = run(domain(per_node={1: {'sysconfig': True}}, **FRESH))
    assert any(i['code'] == 'sysconfig_o2cb_present' and i['node'] == 'node1' for i in res['items'])
    mods = {'modules': ['running 7.0.14-26-pve', 'kmod 7.0.14-26-pve 1 0']}
    fresh = copy.deepcopy(FRESH)
    fresh['override'].update(mods)
    res = run(domain(**fresh))
    assert 'kernel_module_missing' in codes(res, 'refusal')
    fresh['override']['modules'] = ['running 7.0.14-26-pve', 'kmod 7.0.14-26-pve 1 1', 'kmod 7.1.0-1-pve 0 0']
    res = run(domain(**fresh))
    assert 'newest_kernel_module_missing' in codes(res, 'warning') and res['ok'] is True


def test_missing_packages_wait_for_consent_and_broken_ones_refuse():
    res = run(domain(pkgs={'ocfs2-tools': None, 'sg3-utils': None}, **FRESH))
    item = by_code(res, 'package_install_needed')[0]
    assert item['severity'] == 'info' and item['consent'] == 'package_install'
    assert item['packages'] == ['ocfs2-tools', 'sg3-utils'] and res['ok'] is True
    res = run(domain(pkgs={'ocfs2-tools': 'install reinstreq half-installed'}, **FRESH))
    assert 'package_broken' in codes(res, 'refusal')
    # a held package counts as installed
    res = run(domain(pkgs={'ocfs2-tools': 'hold ok installed'}, **FRESH))
    assert 'package_install_needed' not in codes(res)


def test_extra_iscsi_interface_records_are_refused():
    res = run(domain(per_node={2: {'ifaces': ('pp0', 'pp1')}}, **FRESH))
    item = by_code(res, 'iscsi_extra_iface')[0]
    assert item['node'] == 'node2' and item['ifaces'] == ['pp0', 'pp1'] and item['severity'] == 'refusal'
    assert 'iscsi_extra_iface' not in codes(run(domain(ifaces=('default',), **FRESH)))


def test_a_target_with_two_sessions_whose_luns_are_no_maps_is_refused():
    b = bodies(1, **FRESH)
    b['iscsi_sys'] = [ln for ln in b['iscsi_sys'] if not ln.startswith('ifacedir')] + [
        f'session session4 120 LOGGED_IN default {LVM_TARGET}', 'dev session4 sdz',
        'ifacedir /var/lib/iscsi/ifaces 1', 'ifacedir /etc/iscsi/ifaces 0']
    probes = domain(**FRESH)
    probes['node1'] = P.parse_probe(frame(b), full=True)
    item = by_code(run(probes), 'iscsi_multi_session_without_multipath')[0]
    assert item['target'] == LVM_TARGET and item['devices'] == ['sdh', 'sdz']
    # two sessions that only carry multipath paths are what multipath is for
    assert not by_code(run(), 'iscsi_multi_session_without_multipath')


def test_multipath_managed_by_proxmox_ve_is_allowed_but_reported():
    res = run(domain(managed_by_pve=True, **FRESH), wwids=WWIDS)
    assert 'multipath_managed_by_pve' in codes(res, 'warning') and res['ok'] is True
    assert {i['node'] for i in by_code(res, 'wwid_not_in_pve_allowlist')} == set(NODES)
    probes = domain(managed_by_pve=True, **FRESH)
    for p in probes.values():
        p['mp_extra']['pve_wwids'] = sorted(WWIDS)
    assert not by_code(run(probes, wwids=WWIDS), 'wwid_not_in_pve_allowlist')


def test_proxmox_ve_versions_mixed_old_or_unknown():
    res = run(domain(pve='9.3.1', **FRESH))
    assert 'mixed_pve_versions' not in codes(res)
    res = run(domain(per_node={3: {'pve': '8.4.1'}}, **FRESH))
    assert any(i['code'] == 'pve_version_too_old' and i['node'] == 'node3' for i in res['items'])
    res = run(domain(per_node={3: {'pkgs': {'pve-manager': None}}}, **FRESH))
    assert any(i['code'] == 'pve_version_unknown' and i['node'] == 'node3' for i in res['items'])
    # the API's answer wins over the package
    res = run(domain(per_node={3: {'pkgs': {'pve-manager': None}}}, **FRESH), versions={'node3': '9.2.2'})
    assert 'pve_version_unknown' not in codes(res)


def test_something_else_on_port_7777_is_refused():
    res = run(domain(per_node={1: {'listen': 1}}, **FRESH))
    assert any(i['code'] == 'port_7777_in_use' and i['node'] == 'node1' for i in res['items'])


# --- the threshold budget ------------------------------------------------------------------

def test_the_budget_is_transport_timeout_plus_polling_plus_queueing():
    b = E.effective_budget(domain(), set(WWIDS))
    # iSCSI: NOP-out interval and timeout to notice the silent path, then replacement_timeout
    assert b['known'] and b['budget_s'] == (5 + 5 + 5) + 5 + 6 * 5
    assert b['worst']['transport_s'] == 15 and b['worst']['checks'] == 6 and b['worst']['polling_s'] == 5
    assert 'NOP-out 5 s + 5 s and replacement_timeout 5 s' in b['worst']['transport']
    assert E.threshold_for(40) == 31 and E.threshold_for(80) == 41 and E.threshold_for(81) == 42
    assert E.dead_time(61) == 120


def test_only_the_paths_of_the_chosen_luns_count():
    # the LVM target's session has recovery_tmo 120 but carries no multipath map
    b = E.effective_budget(domain(), set(WWIDS))
    assert all(p['seconds'] != 120 for p in b['parts'])


def test_a_budget_over_the_cap_is_refused_and_names_the_values():
    res = run(domain(per_node={2: {'recovery_tmo': 120}}, **FRESH), wwids=WWIDS)
    item = by_code(res, 'threshold_budget_exceeded')[0]
    assert item['severity'] == 'refusal' and item['node'] == 'node2'
    assert item['budget_s'] == 10 + 120 + 5 + 30 and item['threshold'] == 84
    assert 'replacement_timeout' in item['message'] and '61' in item['message']


def test_fast_io_fail_off_falls_back_to_dev_loss_and_that_refuses():
    probes = domain(**FRESH)
    p = probes['node1']
    p['fc'] = {'state': 'ok', 'error': None, 'available': True, 'rports': {
        'rport-0:0-1': {'port_state': 'Online', 'fast_io_fail_tmo': None, 'dev_loss_tmo': 600, 'devices': ['sdc']}}}
    b = E.effective_budget(probes, {DATA})
    assert b['over_cap'] and b['worst']['transport_s'] == 600 and 'dev_loss_tmo' in b['worst']['transport']


@pytest.mark.parametrize('queueing,why', [('on', 'queues forever'), ('12 sec', 'counts down')])
def test_a_map_that_queues_forever_or_counts_down_leaves_the_budget_unknown(queueing, why):
    res = run(domain(per_node={3: {'queueing': queueing}}, **FRESH), wwids=WWIDS)
    item = by_code(res, 'threshold_budget_unknown')[0]
    assert item['severity'] == 'refusal' and why in item['message']


def test_a_lun_without_a_map_on_a_node_leaves_the_budget_unknown():
    res = run(wwids=WWIDS + ['3600140500000000000000000000fffff'])
    assert by_code(res, 'threshold_budget_unknown')[0]['severity'] == 'refusal'


def test_before_any_lun_is_chosen_the_budget_does_not_refuse():
    res = run(domain(per_node={2: {'recovery_tmo': 120}}, **FRESH))
    assert by_code(res, 'threshold_budget_exceeded')[0]['severity'] == 'warning'
    probes = domain(**FRESH)
    for p in probes.values():
        p['mp_extra'] = {'state': 'absent', 'error': None, 'running': None, 'queueing': {}, 'config': {}, 'pve_wwids': []}
        p['blockdev']['maps'] = {}
    item = by_code(run(probes), 'threshold_budget_unknown')[0]
    assert item['severity'] == 'info'


def test_a_running_domain_whose_paths_now_need_more_gets_a_drift_warning():
    b = E.effective_budget(domain(per_node={1: {'recovery_tmo': 60}}), set(WWIDS))
    assert b['budget_s'] == 105 and b['threshold'] == 54
    items = E.budget_items(b, preflight=False, configured=31)
    assert items[0]['code'] == 'threshold_drift' and items[0]['severity'] == 'warning'
    assert E.budget_items(b, preflight=False, configured=61) == []


def test_a_map_carried_by_neither_iscsi_nor_fc_leaves_the_budget_unknown():
    probes = domain(**FRESH)
    probes['node2']['iscsi_sys']['sessions'] = {}
    b = E.effective_budget(probes, set(WWIDS))
    assert not b['known'] and any('no iSCSI session or FC port' in p for p in b['problems'])


def test_the_firewall_plan_for_a_new_domain_names_no_made_up_ipset():
    item = by_code(run(), 'firewall_rule_planned')[0]
    assert 'pegaprox-ocfs2-<cluster name>' in item['message']
