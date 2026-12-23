"""What the OCFS2 status and the plans make of the probe, by what each part actually said.

  * an fsck log the probe found but could not read is no count of zero errors: the run is
    not clean, and nothing is mounted on its word
  * one node's df without a size does not keep the next node's from counting
  * a transport timeout gap counts only on a path of a selected LUN
  * a LUN with only a warning stays a candidate
  * a malformed IPSet line makes the firewall part unknown, not the probe; a storage id of 60
    characters keeps its whole file name; a GRUB menu title keeps its spaces as one word
  * GRUB boots next_entry once whatever GRUB_DEFAULT says
  * the provisioned space keeps to its filesystem, warns on the bytes, and shows the volume
    list with the capacity of the status
  * the lock explanation takes a queue only from the node that still masters the lock; a
    slowdown dates from its last crossing; partial lock totals give no mean; an MTU test the
    probe's limit skipped is said as such
  * a guest that lists only disks PegaProx cannot tell is not "virtio-blk only"
  * a backup row of kernel checks with an odd entry is a bad row, not a broken restore

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_fake_watch import look as wlook, of, watch
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_guest_timeouts as G
from pegaprox.core import ocfs2_kernels as K
from pegaprox.core import ocfs2_offline as OFF
from pegaprox.core import ocfs2_probe as P
from pegaprox.core import ocfs2_provision as PV
from pegaprox.core import ocfs2_state as S
from pegaprox.core import ocfs2_steps as T
from pegaprox.core import ocfs2_watch as W
from test_ocfs2_health_never_reads_an_unread_node_as_ok import GOOD, check, codes
from test_ocfs2_lun_candidates_refuse_used_luns_per_node import luns
from test_ocfs2_probe_reads_the_kernel_a_node_boots_next import _boot, node, pytestmark_bash  # noqa: F401
from test_ocfs2_provisioned_space_is_read_at_most_every_fifteen_minutes_and_never_guessed import (
    GIB, NOW, Lists, look as plook, store)

SID = 'ocfsdata'


# --- fsck -------------------------------------------------------------------------------------------

DONE = {'STATE': 'done', 'RC': '0', 'PROBLEMS': '0', 'MODE': 'check', 'OFFLINE_ID': 'h1'}


def test_a_check_whose_log_could_not_be_read_is_not_clean():
    assert E.fsck_verdict(DONE, 'check', 0)[0] is True
    assert E.fsck_verdict(DONE, 'check', None, own_unread=True)[0] is False
    assert E.fsck_verdict(dict(DONE, MODE='repair'), 'repair', None, own_unread=True)[0] is False


def _readable(own):
    conf = {'OFFLINE': 'fsck', 'OFFLINE_ID': 'h1', 'OFFLINE_SINCE': '1700000000', 'FSCK_MODE': 'check',
            'FSCK_NODE': 'node1', 'REMOUNT': '1', 'REENABLE': ''}
    p = {'pp_conf': {'state': 'ok', 'files': {f'{SID}.conf': conf}, 'results': {SID: DONE}, 'own_errors': own},
         'units': {'state': 'ok', 'fsck_known': True, 'fsck_units': {}}}
    return {'node1': p}


def test_the_status_holds_a_datastore_whose_check_log_could_not_be_read_offline():
    off = E.offline_of({'storeid': SID}, _readable({SID: 0}))
    assert off['clean'] is True and off['own_unread'] is False
    off = E.offline_of({'storeid': SID}, _readable({SID: None}))
    assert off['clean'] is False and off['own_unread'] is True
    assert E.offline_view(off)['own_unread'] is True
    # no log at all is what it was before: the result decides
    assert E.offline_of({'storeid': SID}, _readable({}))['clean'] is True


def test_the_fsck_job_says_the_log_could_not_be_read_and_mounts_nothing():
    text = OFF._unclean_text({'kind': 'done', 'rc': 0, 'problems': 0, 'fixed': None, 'own_errors': None,
                              'own_unread': True}, 'check', SID, 'node1')
    assert 'its log could not be read' in text and 'stays offline' in text


def test_the_status_step_tells_an_unread_count_from_none():
    call = T.fsck('status', SID, offline_id='0123456789abcdef')
    head = f'~~pp-ocfs2-step fsck {T.FORMAT}'
    for count, unread in (('-', True), ('0', False)):
        out = '\n'.join([head, 'unit inactive', f'ownerrs {count}', 'noresult', '~~end pp-ocfs2-step fsck ok']) + '\n'
        res = T.parse(call, 0, out)
        assert res['own_unread'] is unread, res


# --- the fill sample -----------------------------------------------------------------------------

def test_a_node_whose_df_gave_no_size_leaves_the_next_nodes_sample_to_count():
    probes = N.domain(**GOOD)
    for n, used in (('node1', None), ('node2', 99)):
        m = next(x for x in probes[n]['mounts']['mounts'] if x['target'] == f'/mnt/pve/{SID}')
        if used is None:
            m['size_bytes'] = None
        else:
            m['used_bytes'] = m['size_bytes'] * used // 100
    res = check(probes)
    # the node without a size is named, and the fill level of the next node counts all the same
    assert [u['node'] for u in res['unknown'] if 'fill level' in u['what']] == ['node1']
    assert [i for i in res['items'] if i.get('storage') == SID and 'fill' in i['code']]


def test_no_node_with_a_size_leaves_the_fill_level_unknown():
    probes = N.domain(**GOOD)
    for n in probes:
        for m in probes[n]['mounts']['mounts']:
            if m['target'] == f'/mnt/pve/{SID}':
                m['size_bytes'] = None
    res = check(probes)
    assert [u for u in res['unknown'] if 'fill level' in u['what']]


# --- the transport budget --------------------------------------------------------------------------

def test_a_timeout_missing_on_a_path_of_another_lun_does_not_make_the_budget_unknown():
    probes = N.domain()
    assert E.effective_budget(probes, [N.DATA])['known'] is True
    for p in probes.values():
        p['iscsi_sys']['sessions']['session2']['recovery_tmo'] = None
    assert E.effective_budget(probes, [N.DATA])['known'] is True
    probes['node1']['iscsi_sys']['sessions']['session1']['recovery_tmo'] = None
    got = E.effective_budget(probes, [N.DATA])
    assert got['known'] is False and any('recovery_tmo of session1' in t for t in got['problems'])


# --- LUN candidates ----------------------------------------------------------------------------------

def test_a_lun_with_only_a_warning_stays_a_candidate():
    from _ocfs2_node import FREE, STORAGES, TARGET
    storages = STORAGES + [{'storage': 'direct', 'type': 'iscsi', 'portal': '192.0.2.50', 'target': TARGET,
                            'content': 'none'}]
    lun = luns(storages=storages)[FREE]
    assert {i['severity'] for i in lun['refusals']} == {'warning'} and lun['eligible'] is True


# --- probe parts ----------------------------------------------------------------------------------------

def test_an_ipset_line_without_its_entry_makes_the_firewall_part_unknown():
    got = P.parse_cluster_fw({'state': 'ok', 'rc': 0, 'lines': ['present', '[IPSET pp_ocfs2]', '!', '10.0.0.1']})
    assert got['state'] == 'unknown' and 'IPSet' in got['error']
    ok = P.parse_cluster_fw({'state': 'ok', 'rc': 0, 'lines': ['present', '[IPSET pp_ocfs2]', '!10.0.0.9']})
    assert ok['state'] == 'ok' and ok['parsed']['ipsets'] == {'pp_ocfs2': ['10.0.0.9']}


def test_a_long_storage_id_keeps_its_whole_file_name():
    sid = 'a' + 'b' * 58 + 'c'
    got = P._kv_files([f'file {sid}.conf', 'kv OFFLINE=fsck', f'file {sid}.state', 'kv RESULT=done'], ('file',))
    assert got[('file', f'{sid}.conf')] == {'OFFLINE': 'fsck'} and got[('file', f'{sid}.state')] == {'RESULT': 'done'}
    trim = P.parse_trim_state({'state': 'ok', 'rc': 0, 'lines': ['dir 1', f'file {sid}.state', 'kv RESULT=done']})
    assert trim['state'] == 'ok' and trim['states'] == {sid: {'RESULT': 'done'}}


@pytestmark_bash
def test_a_grub_default_menu_title_with_spaces_is_read(node):
    title = 'Advanced options for Proxmox VE GNU/Linux>Proxmox VE GNU/Linux, with Linux 7.0.6-2-pve'
    node.f('etc/default/grub', f'GRUB_DEFAULT="{title}"\n')
    b = _boot(node)['boot']
    assert b['state'] == 'ok' and b['grubdefault'] == title.replace(' ', '?')
    assert K.next_boot(b)['kernel'] == '7.0.6-2-pve'


# --- the next boot --------------------------------------------------------------------------------------

def test_a_one_time_entry_boots_next_whatever_grub_default_says():
    boot = {'state': 'ok', 'kernels': {'7.0.14-26-pve': {}, '7.0.6-2-pve': {}}, 'more': False, 'odd': 0,
            'nextpin': None, 'pin': None, 'grubdefault': '0',
            'grubenv': {'saved_entry': None, 'next_entry': 'gnulinux-advanced-x>gnulinux-7.0.6-2-pve-advanced-x'}}
    assert K.next_boot(boot) == {'kernel': '7.0.6-2-pve', 'source': 'grub', 'candidates': ['7.0.6-2-pve']}
    # an entry that cannot be told keeps every kernel a candidate
    boot['grubenv']['next_entry'] = '2>1'
    assert K.next_boot(boot)['kernel'] is None
    # lifting a pin leaves the environment as it is
    boot['grubenv']['next_entry'] = 'gnulinux-advanced-x>gnulinux-7.0.6-2-pve-advanced-x'
    assert K.unpinned(dict(boot, pin='7.0.14-26-pve'))['kernel'] == '7.0.6-2-pve'


# --- provisioned space ----------------------------------------------------------------------------------

def _run(lists, **kw):
    its, unknown, view, carry = PV.items(plook(lists, **kw))
    return its, unknown, view[SID], carry


def test_the_warning_goes_by_the_bytes_not_by_the_rounded_percent():
    # 150.09 % of 100 GiB, warning at 150
    data = {f'/nodes/node1/storage/{SID}/content': [{'volid': f'{SID}:101/vm-101-disk-0.qcow2', 'content': 'images',
                                                     'size': int(150.09 * GIB), 'used': GIB, 'vmid': 101}],
            '/nodes/node1/storage/ocfschain/content': []}
    its, _u, v, _c = _run(Lists(data), warn=150)
    assert v['provisioned_pct'] == 150.0
    assert [i['code'] for i in its] == ['overcommit_high']


def test_a_datastore_made_again_under_its_id_does_not_take_the_old_rows():
    lists = Lists()
    _i, _u, v, carry = _run(lists)
    assert v['provisioned_bytes'] == 190 * GIB and carry[SID]['fs']
    # deleted and made again between two looks: another filesystem, inside the read interval
    other = dict(store(), uuid=N.dashed('E' * 32))
    _i, _u, v, carry2 = _run(Lists({}), carry=carry, now=NOW + 60, datastores=[other])
    assert v['provisioned_bytes'] is None and 'rows' not in carry2[SID]
    # the same filesystem keeps its figures between two reads
    _i, _u, v, _c = _run(Lists({}), carry=carry, now=NOW + 60)
    assert v['provisioned_bytes'] == 190 * GIB


def test_the_volume_list_shows_the_capacity_of_the_status(monkeypatch):
    from pegaprox.background import ocfs2_health as H
    kept = {'at': NOW, 'tried_at': NOW, 'size_bytes': 100 * GIB, 'provisioned_bytes': 150 * GIB, 'allocated_bytes': GIB,
            'volume_count': 1, 'rows': [], 'fs': PV._fs_of(store())}
    shown = PV.figures(kept, NOW, 200 * GIB)
    entry = {'managed': True, 'carry': {PV.KEY: {SID: kept}}, 'views': {PV.KEY: {SID: shown}}}
    monkeypatch.setattr(H, 'status', lambda cid, now=None: {'domains': [
        {'domain': N.CLUSTER, 'managed': True, 'datastores': [{'storeid': SID, 'uuid': store()['uuid']}]}]})
    monkeypatch.setattr(H, 'cached', lambda cid, name: entry)
    got = PV.volumes('cluster_1', SID, now=NOW + 5)
    assert got['provisioned_pct'] == shown['provisioned_pct'] == 75.0


# --- the watch -------------------------------------------------------------------------------------------

def test_a_queue_of_a_node_that_no_longer_masters_the_lock_is_unknown(monkeypatch):
    d = {'name': N.CLUSTER, 'nodes': [{'node': 'node1', 'number': 1}, {'node': 'node2', 'number': 2},
                                      {'node': 'node3', 'number': 3}]}
    ds = {'storeid': SID, 'wwid': N.DATA, 'fs_uuid': N.DATA_UUID}
    monkeypatch.setattr(W, '_datastore', lambda cid, sid: (d, ds))
    lock = N.lock_name('M', 0x1a2b, 0x5e)

    def step(mgr, node, call, opener):
        if call.values['action'] == 'waiters':
            return {'ok': True, 'owners': {lock: 2}, 'queues': {}, 'waiters': [
                {'name': lock, 'age_us': 1_000_000, 'level': 3, 'requested': 5}], 'paths': {}, 'stats': True,
                'lockres': 1, 'waiting': 1}
        # node2 says node3 masters it by now, and shows its own queue
        return {'ok': True, 'owners': {lock: 3}, 'queues': {lock: [{'queue': 'Granted', 'node': 2, 'level': 5}]}}
    monkeypatch.setattr(W, '_run_step', step)
    got = W.explain_locks(object(), 'cluster_1', SID, 'node1')
    assert got['waiters'][0]['master'] == 'node2' and got['waiters'][0]['holders'] is None


def test_a_slowdown_dates_from_its_last_crossing():
    row = {'level': 'slow', 'back': False, 'peak_ms': 40000, 'dead': 120000, 'over': False, 'now_ms': 1000,
           'quorum': True, 'last_hung_at': 1000, 'last_slow_at': 1100}
    slow = {'U': {'node1': dict(row), 'node2': dict(row)}}
    seen = {'U': ['node1', 'node2', 'node3']}
    # node3 started the region at 1050: it ran when the last write slowed, and saw nothing
    got = W._slow_items(slow, seen, {}, {'node3': {'U': 1050}})
    assert sorted(i.get('node') for i in got) == ['node1', 'node2']


def test_lock_totals_of_a_cut_list_give_no_mean_and_no_baseline():
    probes = N.domain(full=False)
    probes['node1']['locks']['volumes'][N.DATA_UUID]['cut'] = True
    before = {W.KEY: {'locks': {'node1': {N.DATA_UUID: {'gets_pr': 18233, 'gets_ex': 40011, 'ns_pr': 4558250000,
                                                        'ns_ex': 30155500000 - 12_000_000_000}}}}}
    its, _u, view, carry = watch(wlook(probes, carry=before))
    assert not of(its, 'lock_mean_slow')
    assert view['locks'][SID]['node1']['mean_ms'] == {'pr': None, 'ex': None}
    assert N.DATA_UUID not in (carry['locks'].get('node1') or {})


def test_an_mtu_test_the_probes_limit_skipped_is_said_as_such():
    ip3 = N.NODES['node3'][0]
    body = [ln for ln in N.bodies(1)['mtu'] if not ((ln.startswith('dst ') or ln.startswith('ping '))
                                                    and ln.split(' ')[1] == ip3)] + ['more']
    its, unknown, _v, _c = watch(wlook(per_node={1: {'override': {'mtu': body}}}))
    got = [i for i in of(its, 'mtu_not_testable') if i['node'] == 'node1']
    assert got and 'did not test the path MTU' in got[0]['message'] and ip3 in got[0]['message']
    assert unknown == []


# --- guest disk timeouts --------------------------------------------------------------------------------

def test_a_guest_with_only_disks_pegaprox_cannot_tell_is_not_checked(monkeypatch):
    monkeypatch.setattr(G, '_exec', lambda *a, **kw: (0, 'scsi sda 30 usb-storage Kingston DataTraveler\nend\n', ''))
    with pytest.raises(G._Skip) as got:
        G._read(object(), '/nodes/node1/qemu/101', 'linux', 0)
    assert got.value.code == 'no_disks'
    monkeypatch.setattr(G, '_exec', lambda *a, **kw: (0, 'virtio vda\nend\n', ''))
    assert G._read(object(), '/nodes/node1/qemu/101', 'linux', 0)[0]['kind'] == 'virtio'


# --- a backup of kernel checks ----------------------------------------------------------------------------

@pytest.mark.parametrize('checks', [[{}], [None], [['boot']], [1]])
def test_an_odd_entry_of_a_kernel_check_is_a_bad_row(checks):
    with pytest.raises(S.Ocfs2StateError):
        S._check_kernel_check({'cluster_id': 'c1', 'kernel': '7.0.6-2-pve', 'node': 'node1', 'result': 'ok',
                               'checks': checks, 'checked_at': '2026-12-01T00:00:00Z'})
