"""The health of a running OCFS2 domain from one probe per node: critical for what stops or
endangers guests (a datastore not mounted, read-only or hanging, cluster.conf that differs,
failed heartbeat regions, Direct IO errors, a LUN without a path), warnings for what makes
the next failure worse. A node or a part of it that could not be read is unknown, which no
warning hides and no 'ok' covers; a known critical is never hidden behind an unknown. What
the kernel logged before the domain was created is not about it.

The local alloc window, LAWinMoves between two runs, and returning freed space to the array
(fstrim.timer when the LUN takes unmap) are checked here too.

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import (CLUSTER, CLUSTER_NODES, DATA, DATA_UUID, DOMAIN, HB, STORAGES, cluster_fw, domain)

GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}


def check(probes=None, dom=None, **kw):
    kw.setdefault('storages', STORAGES)
    kw.setdefault('cluster_nodes', CLUSTER_NODES)
    return E.health(dom or DOMAIN, probes if probes is not None else domain(**GOOD), **kw)


def codes(res, severity=None):
    return {i['code'] for i in res['items'] if severity is None or i['severity'] == severity}


def test_a_healthy_domain_is_ok():
    res = check()
    assert res['state'] == 'ok', [(i['code'], i['message']) for i in res['items'] if i['severity'] != 'info']
    assert res['unknown'] == []
    assert {'snapshots_internal', 'snapshots_volume_chain', 'storages_share_mount'} <= codes(res, 'info')
    assert res['lawinmoves'] == {n: {DATA_UUID: 0} for n in ('node1', 'node2', 'node3')}


def test_a_node_that_could_not_be_read_is_unknown_never_ok():
    probes = domain(**GOOD)
    probes['node2'] = P.unreadable('no answer within 90 s', node='node2')
    res = check(probes)
    assert res['state'] == 'unknown'
    assert res['unknown'] == [{'node': 'node2', 'what': 'probe', 'why': 'no answer within 90 s'}]
    probes.pop('node2')
    assert check(probes)['state'] == 'unknown'


def test_a_part_that_could_not_be_read_is_unknown_and_a_warning_does_not_hide_it():
    probes = domain(per_node={1: {'pve': '9.2.25'}}, **GOOD)
    probes['node3']['o2hb'] = {**probes['node3']['o2hb'], 'state': 'unknown', 'error': 'cut short'}
    res = check(probes)
    assert 'mixed_pve_versions' in codes(res, 'warning')
    assert res['state'] == 'unknown' and res['unknown'][0]['what'] == 'heartbeat'


def test_a_known_critical_is_not_hidden_behind_an_unknown():
    probes = domain(per_node={1: {'mounted': False}}, **GOOD)
    probes['node2'] = P.unreadable('broken login', node='node2')
    assert check(probes)['state'] == 'critical'
    assert E.summarize([], [{'node': 'n', 'what': 'x', 'why': None}]) == 'unknown'
    assert E.summarize([E.item('x', 'warning', 'w')], []) == 'warning'
    assert E.summarize([], []) == 'ok'


@pytest.mark.parametrize('kw,code', [
    ({'mounted': False}, 'datastore_not_mounted'),
    ({'mount_opts': 'ro,noatime,heartbeat=global,errors=remount-ro,localalloc=4096'}, 'datastore_read_only'),
    ({'check': 'hanging'}, 'datastore_hanging'),
])
def test_a_datastore_not_mounted_read_only_or_hanging_is_critical(kw, code):
    res = check(domain(per_node={2: kw}, **GOOD))
    item = next(i for i in res['items'] if i['code'] == code)
    assert item['severity'] == 'critical' and item['node'] == 'node2' and item['storage'] == 'ocfsdata'
    assert res['state'] == 'critical'


def test_a_mount_check_that_failed_is_unknown_not_mounted():
    res = check(domain(per_node={2: {'check': 'noend'}}, **GOOD))
    assert res['state'] == 'unknown' and res['unknown'][0]['node'] == 'node2'


def test_a_mount_at_a_longer_path_is_not_the_datastore_mounted():
    probes = domain(**GOOD)
    probes['node2']['mounts']['mounts'][0]['target'] = '/mnt/pve/ocfsdata2'
    res = check(probes)
    assert any(i['code'] == 'datastore_not_mounted' and i['node'] == 'node2' for i in res['items'])


def test_another_filesystem_on_the_mountpoint_is_critical():
    probes = domain(**GOOD)
    vols = probes['node3']['fs_state']['volumes']
    vols['E0000000000000000000000000000009'] = vols.pop(DATA_UUID)
    res = check(probes)
    assert any(i['code'] == 'datastore_wrong_device' and i['node'] == 'node3' for i in res['items'])


def test_cluster_conf_differing_between_nodes_is_critical():
    res = check(domain(per_node={3: {'conf_sha': 'f' * 64}}, **GOOD))
    assert 'cluster_conf_differs' in codes(res, 'critical')
    dom = dict(DOMAIN, generation='e' * 64)
    res = check(dom=dom)
    assert 'cluster_conf_drift' in codes(res, 'warning') and 'cluster_conf_differs' not in codes(res)
    probes = domain(**GOOD)
    probes['node1']['cluster_conf'] = {**probes['node1']['cluster_conf'], 'present': False, 'sha256': None}
    assert 'cluster_conf_missing' in codes(check(probes), 'critical')


def test_o2cb_offline_or_in_another_cluster_or_with_another_node_list():
    res = check(domain(per_node={2: {'configfs_clusters': []}}, **GOOD))
    assert any(i['code'] == 'o2cb_not_running' and i['node'] == 'node2' for i in res['items'])
    res = check(domain(per_node={2: {'o2cb_active': 'failed'}}, **GOOD))
    assert 'o2cb_not_running' in codes(res, 'critical')
    res = check(domain(per_node={2: {'configfs_clusters': [CLUSTER, 'ppother00001']}}, **GOOD))
    assert 'o2cb_other_cluster' in codes(res, 'critical')
    probes = domain(**GOOD)
    probes['node3']['configfs']['clusters'][CLUSTER]['nodes']['node3']['ip'] = '192.0.2.99'
    res = check(probes)
    assert 'configfs_nodes_differ' in codes(res, 'critical') and 'node_identity_changed' in codes(res, 'warning')


def test_the_heartbeat_failed_lost_quorum_or_misses_a_region_or_node():
    assert 'heartbeat_region_failed' in codes(check(domain(per_node={1: {'failed': '2'}}, **GOOD)), 'critical')
    assert 'heartbeat_quorum_lost' in codes(check(domain(per_node={1: {'quorum': '0'}}, **GOOD)), 'critical')
    assert 'heartbeat_region_missing' in codes(check(domain(per_node={1: {'live': '0 1'}}, **GOOD)), 'warning')
    res = check(domain(per_node={1: {'livenodes': '1 2'}}, **GOOD))
    item = next(i for i in res['items'] if i['code'] == 'heartbeat_node_missing')
    assert item['numbers'] == [3] and item['node'] == 'node1'


def test_direct_io_failed_in_the_kernel_log_is_critical():
    line = '2026-11-28T22:10:01,0+01:00 (kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5'
    res = check(domain(per_node={2: {'kmsg_extra': [line]}}, **GOOD))
    item = next(i for i in res['items'] if i['code'] == 'kmsg_direct_io_failed')
    assert item['severity'] == 'critical' and 'io_uring' in item['message']
    res = check(domain(per_node={2: {'kmsg_extra': ['2026-11-28T22:10:01,0+01:00 dm-10: attempt to access beyond end of device']}}, **GOOD))
    assert 'kmsg_beyond_end' in codes(res, 'warning')


def test_kernel_lines_from_before_the_domain_was_created_are_not_about_it():
    lines = ['2026-11-28T22:10:01,0+01:00 (kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5',
             '2026-11-28T22:10:02,0+01:00 dm-10: attempt to access beyond end of device',
             '2026-11-28T22:10:03,0+01:00 (mount.ocfs2,4712,1):ocfs2_find_slot:440 ERROR: no free slots available',
             '2026-11-28T22:10:04,0+01:00 OCFS2: ERROR (device dm-10): ocfs2_validate_inode_block: bad inode',
             '2026-11-28T22:10:05,0+01:00 I/O error, dev dm-11, sector 2185 op 0x1:(WRITE) flags 0x800']
    kinds = {'kmsg_direct_io_failed', 'kmsg_beyond_end', 'kmsg_no_free_slots', 'kmsg_ocfs2_error', 'kmsg_dm_io_error'}
    probes = domain(per_node={2: {'kmsg_extra': lines}}, **GOOD)
    # a test cluster on the node logged them at 21:10 UTC, twenty minutes before the domain was made
    assert not kinds & codes(check(probes, dict(DOMAIN, created_at='2026-11-28T21:30:00+00:00')))
    res = check(probes, dict(DOMAIN, created_at='2026-11-28T21:00:00+00:00'))
    assert kinds <= codes(res)
    item = next(i for i in res['items'] if i['code'] == 'kmsg_dm_io_error')
    assert item['count'] == 1 and 'dev dm-11' in item['message']



def test_the_io_uring_probe_of_a_datastore_job_raises_no_alarm():
    probe = '2026-11-28T22:10:01,0+01:00 (qemu-io,596806,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5'
    res = check(domain(per_node={2: {'kmsg_extra': [probe, probe]}}, **GOOD))
    assert not any(i['code'].startswith('kmsg_') for i in res['items'])


def test_paths_degraded_gone_or_a_lun_missing():
    res = check(domain(paths=1, **GOOD))
    # a region LUN has codes of its own: without it the node does not rejoin the domain
    assert {i['wwid'] for i in res['items'] if i['code'] == 'paths_degraded'} == {DATA}
    assert {i['wwid'] for i in res['items'] if i['code'] == 'heartbeat_lun_degraded'} == set(HB)
    probes = domain(**GOOD)
    probes['node1']['multipath']['devices'] = [d for d in probes['node1']['multipath']['devices'] if d['wwid'] != HB[1]]
    assert any(i['code'] == 'heartbeat_lun_missing' and i['wwid'] == HB[1] for i in check(probes)['items'])
    probes = domain(**GOOD)
    next(d for d in probes['node1']['multipath']['devices'] if d['wwid'] == DATA)['active_paths'] = 0
    assert 'paths_failed' in codes(check(probes), 'critical')


def test_mixed_versions_threshold_drift_and_units():
    assert 'mixed_pve_versions' in codes(check(domain(per_node={1: {'pve': '9.2.25'}}, **GOOD)), 'warning')
    res = check(domain(per_node={3: {'threshold': 31}}, **GOOD))
    assert 'threshold_drift' in codes(res, 'warning')
    res = check(domain(per_node={2: {'ocfs2_unit': 'enabled', 'dropins': (1, 0), 'panic': ('0', '0')}}, **GOOD))
    assert {'ocfs2_service_not_masked', 'dropin_missing'} <= codes(res, 'warning')
    # a fence without the panic settings halts the node for good
    assert 'panic_sysctl' in codes(res, 'critical')


def test_paths_that_now_need_a_higher_threshold_draw_a_warning():
    res = check(domain(per_node={2: {'recovery_tmo': 120}}, **GOOD))
    assert 'threshold_budget_exceeded' in codes(res, 'warning')
    res = check(dom=dict(DOMAIN, threshold=31), probes=domain(per_node={2: {'recovery_tmo': 30}, 3: {'threshold': 31},
                                                                         1: {'threshold': 31}}, threshold=31, **GOOD))
    assert 'threshold_drift' in codes(res, 'warning')


def test_the_firewall_rule_is_checked_even_while_the_firewall_is_off():
    res = check(domain(pve='9.3.1'))
    item = next(i for i in res['items'] if i['code'] == 'firewall_rule_missing')
    assert item['enabled'] is False and 'fence every node' in item['message']
    res = check(domain(pve='9.3.1', fw=cluster_fw(ipset=['192.0.2.11', '192.0.2.12'])))
    item = next(i for i in res['items'] if i['code'] == 'firewall_ipset_incomplete')
    assert item['missing'] == ['192.0.2.13']
    res = check(domain(pve='9.3.1', fw=cluster_fw(rule=False, enabled=1)))
    assert 'and the firewall is on' in next(i for i in res['items'] if i['code'] == 'firewall_rule_missing')['message']
    probes = domain(pve='9.3.1')
    for p in probes.values():
        p['cluster_fw'] = {'state': 'unknown', 'error': 'cut short', 'present': None, 'text': '', 'parsed': None}
    assert 'firewall_unknown' in codes(check(probes), 'warning')


def test_a_rule_that_is_switched_off_or_for_another_port_does_not_count():
    fw = cluster_fw(rule=False) + ['[RULES]', f'|IN ACCEPT -source +pegaprox-ocfs2-{CLUSTER} -p tcp -dport 7777',
                                   f'IN ACCEPT -source +pegaprox-ocfs2-{CLUSTER} -p tcp -dport 7000:7700']
    assert 'firewall_rule_missing' in codes(check(domain(pve='9.3.1', fw=fw)))
    fw = cluster_fw(rule=False) + ['[RULES]', f'IN ACCEPT -source +dc/pegaprox-ocfs2-{CLUSTER} -p tcp -dport 22,7770:7790']
    assert 'firewall_rule_missing' not in codes(check(domain(pve='9.3.1', fw=fw)))


def test_the_fill_level():
    # the local alloc windows of the three nodes count (core/ocfs2_fill.py): 12 GiB on 100
    probes = domain(**GOOD)
    for p in probes.values():
        p['mounts']['mounts'][0].update(used_bytes=int(102 * 1024 ** 3 * 0.96 / 1.02), size_bytes=100 * 1024 ** 3)
    item = next(i for i in check(probes)['items'] if i['code'] == 'fill_locked')
    assert item['severity'] == 'critical' and item['percent'] >= 95
    for p in probes.values():
        p['mounts']['mounts'][0].update(used_bytes=70 * 1024 ** 3)
    items = [i for i in check(probes)['items'] if i['code'] in ('fill_level', 'fill_locked')]
    assert len(items) == 1 and items[0]['code'] == 'fill_level' and items[0]['severity'] == 'warning'


def test_a_recovery_in_progress():
    res = check(domain(per_node={1: {'recovery': '3'}}, **GOOD))
    assert 'recovery_running' in codes(res, 'warning')


def test_guest_disks_are_scanned_through_the_api_data():
    guests = [{'node': 'node1', 'vmid': 103, 'type': 'qemu', 'config': {'scsi0': 'ocfsdata:103/vm-103-disk-0.qcow2,size=32G'}}]
    res = check(guests=guests)
    assert res['state'] == 'critical' and 'disk_io_uring' in codes(res, 'critical')


# --- local alloc window -----------------------------------------------------------------------

@pytest.mark.parametrize('size,nodes,slots,want', [
    (100 * 1024 ** 3, 3, None, 4096),        # 100 GiB / 12 = 8533 MB, capped at 4096
    (100 * 1024 ** 3, 8, None, 2048),        # 3200 MB, a power of two below
    (10 * 1024 ** 3, 8, None, 256),          # 320 MB: 256, the kernel's own default
    (1024 ** 3, 8, None, 128),               # too small for 256 on each of 8 slots
    (4 * 1024 ** 5, 3, None, 4096),
    (100 * 1024 ** 3, 8, 16, 2048),
])
def test_the_recommended_local_alloc_window(size, nodes, slots, want):
    assert E.recommended_localalloc_mb(size, nodes, slots) == want
    assert E.localalloc_reserved_bytes(4096, 8) == 32 * 1024 ** 3


def test_a_window_below_the_recommendation_or_throttled():
    probes = domain(per_node={1: {'mount_opts': 'rw,heartbeat=global,localalloc=256', 'la_bits': 256}}, **GOOD)
    items, _m = E.localalloc_items(DOMAIN['datastores'], probes, ['node1', 'node2', 'node3'])
    item = next(i for i in items if i['code'] == 'localalloc_below_recommendation')
    assert item['node'] == 'node1' and item['localalloc_mb'] == 256 and item['recommended_mb'] == 4096
    # without the mount option the window size comes from fs_state
    probes = domain(per_node={2: {'mount_opts': 'rw,heartbeat=global', 'la_bits': 256}}, **GOOD)
    items, _m = E.localalloc_items(DOMAIN['datastores'], probes, ['node1', 'node2', 'node3'])
    assert [i['localalloc_mb'] for i in items if i['code'] == 'localalloc_below_recommendation'] == [256]
    probes = domain(per_node={3: {'la_state': 2}}, **GOOD)
    items, _m = E.localalloc_items(DOMAIN['datastores'], probes, ['node1', 'node2', 'node3'])
    assert any(i['code'] == 'localalloc_throttled' and i['node'] == 'node3' for i in items)
    # debugfs lists it, but the mount never finished (it hangs in its DLM join): nothing to judge
    probes['node3']['mounts']['mounts'] = []
    items, _m = E.localalloc_items(DOMAIN['datastores'], probes, ['node1', 'node2', 'node3'])
    assert not [i for i in items if i['node'] == 'node3']


def test_window_moves_growing_between_two_runs():
    nodes = ['node1', 'node2', 'node3']
    _i, first = E.localalloc_items(DOMAIN['datastores'], domain(la_moves=1, **GOOD), nodes)
    items, second = E.localalloc_items(DOMAIN['datastores'], domain(per_node={2: {'la_moves': 7}}, la_moves=1, **GOOD),
                                       nodes, previous=first)
    item = next(i for i in items if i['code'] == 'localalloc_window_moves')
    assert item['node'] == 'node2' and item['moves'] == 6 and second['node2'][DATA_UUID] == 7
    # after a remount the counter starts again: no alarm
    items, _ = E.localalloc_items(DOMAIN['datastores'], domain(la_moves=0, **GOOD), nodes, previous=second)
    assert not [i for i in items if i['code'] == 'localalloc_window_moves']
    res = check(domain(per_node={2: {'la_moves': 7}}, la_moves=1, **GOOD), previous=first)
    # the whole window of 4096 MB moved: bulk allocation, a note
    assert 'localalloc_window_moves' in codes(res, 'info')


# --- giving freed space back -----------------------------------------------------------------

def test_a_lun_that_takes_unmap_needs_fstrim_on_some_node():
    item = next(i for i in check(domain(fstrim='disabled', **GOOD))['items'] if i['code'] == 'trim_not_scheduled')
    assert item['wwids'] == [DATA] and 'not returned to the array' in item['message']
    assert 'trim_not_scheduled' not in codes(check(domain(fstrim='disabled', per_node={3: {'fstrim': 'enabled'}}, **GOOD)))
    probes = domain(fstrim='disabled', **GOOD)
    for p in probes.values():
        for s in p['blockdev']['maps'][DATA]['slaves']:
            s['provisioning_mode'] = 'full'
    assert 'trim_not_scheduled' not in codes(check(probes))
    assert E.unmap_supported(probes['node1'], DATA) is False
    assert E.unmap_supported(P.unreadable('x'), DATA) is None


def test_a_node_not_read_keeps_the_trim_warning_back():
    probes = domain(fstrim='disabled', **GOOD)
    probes['node3'] = P.unreadable('no answer', node='node3')
    assert E.trim_items(probes, [DATA]) == []


# --- parts that feed a check without being the check ------------------------------------------

def _cut(probes, node, section):
    probes[node][section] = {**probes[node][section], 'state': 'unknown', 'error': 'cut short'}
    return probes


@pytest.mark.parametrize('section', ['mp_extra', 'iscsi_sys', 'fc', 'blockdev'])
def test_path_timeouts_that_could_not_be_read_leave_the_threshold_unknown_not_fine(section):
    probes = domain(per_node={2: {'recovery_tmo': 120}}, **GOOD)
    assert 'threshold_budget_exceeded' in codes(check(probes), 'warning')
    res = check(_cut(probes, 'node3', section))
    assert res['state'] == 'unknown' and ('node3', 'path timeouts') in {(u['node'], u['what']) for u in res['unknown']}
    assert not codes(res) & {'threshold_budget_exceeded', 'threshold_budget_unknown', 'threshold_drift'}


def _no_recovery_tmo(p):
    p['iscsi_sys']['sessions']['session1']['recovery_tmo'] = None


def _queueing_untold(p):
    p['mp_extra']['queueing'].pop(DATA)


def _fc_without_timeouts(p):
    p['fc'] = {**p['fc'], 'rports': {'rport-0:0-1': {'port_state': 'Online', 'fast_io_fail_tmo': None,
                                                     'dev_loss_tmo': None, 'devices': ['sdc']}}}


@pytest.mark.parametrize('spoil,why', [(_no_recovery_tmo, 'recovery_tmo'), (_queueing_untold, 'did not say'),
                                       (_fc_without_timeouts, 'neither fast_io_fail_tmo')])
def test_a_timeout_the_node_did_not_tell_is_unknown_not_a_warning(spoil, why):
    probes = domain(**GOOD)
    spoil(probes['node1'])
    res = check(probes)
    assert res['state'] == 'unknown' and any(u['what'] == 'path timeouts' and why in u['why']
                                             for u in res['unknown'])
    assert 'threshold_budget_unknown' not in codes(res)


def test_a_lun_that_counts_down_is_a_warning_not_silence():
    res = check(domain(per_node={3: {'queueing': '12 sec'}}, **GOOD))
    item = next(i for i in res['items'] if i['code'] == 'threshold_budget_unknown')
    assert item['severity'] == 'warning' and 'counts down' in item['message'] and res['unknown'] == []
    assert res['state'] == 'warning'


def test_a_lun_that_queues_forever_is_critical_and_named_once():
    """No budget covers it, and a node that loses only that LUN never fences: the data path
    part says so as critical, the budget does not repeat it as a warning."""
    res = check(domain(per_node={3: {'queueing': 'on'}}, **GOOD))
    forever = [i for i in res['items'] if i['code'] == 'apd_queue_forever']
    assert [(i['node'], i['severity']) for i in forever] == [('node3', 'critical')]
    assert 'threshold_budget_unknown' not in codes(res) and res['unknown'] == []
    assert res['state'] == 'critical'


def test_an_unread_filesystem_state_is_unknown_and_hides_no_window_moves():
    nodes = ['node1', 'node2', 'node3']
    _i, first = E.localalloc_items(DOMAIN['datastores'], domain(la_moves=1, la_bits=256, **GOOD), nodes)
    probes = domain(la_moves=5, la_bits=256, **GOOD)
    assert 'localalloc_window_moves' in codes(check(probes, previous=first), 'warning')
    for n in nodes:
        _cut(probes, n, 'fs_state')
    res = check(probes, previous=first)
    assert res['state'] == 'unknown'
    assert {(u['node'], u['what']) for u in res['unknown']} == {(n, 'filesystem state of ocfsdata') for n in nodes}


def test_a_mount_debugfs_shows_nothing_of_is_unknown_not_fine():
    probes = domain(**GOOD)
    probes['node2']['fs_state'] = {**probes['node2']['fs_state'], 'debugfs': False, 'volumes': {}}
    res = check(probes)
    assert res['state'] == 'unknown'
    assert [u['why'] for u in res['unknown'] if u['node'] == 'node2'] == ['debugfs shows no state for this mount']


@pytest.mark.parametrize('section,what', [('modules', 'kernel modules'), ('packages', 'Proxmox VE version')])
def test_unread_modules_or_packages_are_unknown(section, what):
    res = check(_cut(domain(**GOOD), 'node2', section))
    assert res['state'] == 'unknown' and ('node2', what) in {(u['node'], u['what']) for u in res['unknown']}


def test_the_versions_of_the_nodes_that_were_read_still_count():
    probes = _cut(domain(per_node={1: {'pve': '9.2.25'}}, **GOOD), 'node3', 'packages')
    assert 'mixed_pve_versions' in codes(check(probes), 'warning')


@pytest.mark.parametrize('kw', [{'mounted': False}, {'check': 'hanging'}, {'check': 'noend'}])
def test_the_fill_level_comes_from_a_node_that_has_the_datastore_mounted(kw):
    probes = domain(per_node={1: kw}, **GOOD)
    for n in ('node2', 'node3'):
        probes[n]['mounts']['mounts'][0].update(used_bytes=97 * 1024 ** 3, size_bytes=100 * 1024 ** 3)
    items = [i for i in check(probes)['items'] if i['code'] in ('fill_level', 'fill_locked')]
    # 97 GiB used and the 12 GiB of windows: past the limit
    assert len(items) == 1 and items[0]['severity'] == 'critical' and items[0]['percent'] == 109.0


def test_a_mount_df_gave_no_size_for_is_an_unknown_fill_level():
    probes = domain(**GOOD)
    probes['node1']['mounts']['mounts'][0].update(size_bytes=0)
    res = check(probes)
    assert res['state'] == 'unknown' and ('node1', 'fill level of ocfsdata') in \
        {(u['node'], u['what']) for u in res['unknown']}


def test_a_domain_running_below_the_floor_but_above_what_its_paths_need_has_no_drift():
    # paths of (5 + 5 NOP-out + 5) + 5 + 6 x 5 = 50 s need 26; PegaProx would plan 31, but 26 holds
    probes = domain(threshold=26, **GOOD)
    res = check(probes, dom=dict(DOMAIN, threshold=26))
    assert 'threshold_drift' not in codes(res)
    res = check(domain(threshold=25, **GOOD), dom=dict(DOMAIN, threshold=25))
    item = next(i for i in res['items'] if i['code'] == 'threshold_drift')
    assert item['threshold'] == 26 and item['configured'] == 25
