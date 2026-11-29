"""The LUN list offers a LUN for a datastore or a heartbeat only when every domain node sees
it as a multipath map with the same size, vendor and serial, on at least two active paths,
and nothing on any node uses it. Each reason comes per node, with the WWID, so the admin can
go and look. A node or a part of it that could not be read refuses the LUN.

OCFS2 shows once per path and once for its map in mounted.ocfs2: the same UUID on the paths
of one map is one LUN, the same UUID on two WWIDs is a copy of a LUN.

The deep check of one LUN (edges, samples, SCSI-3 registrations) refuses on everything it
found and on everything it could not read.

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import DATA, DATA_UUID, FREE, HB, STORAGES, TARGET, THICK, dm_of, domain, probe

NODES = ['node1', 'node2', 'node3']


def luns(probes=None, **kw):
    kw.setdefault('storages', STORAGES)
    return {lun['wwid']: lun for lun in E.lun_candidates(NODES, probes or domain(), **kw)}


def codes(lun, node=None):
    return {i['code'] for i in lun['refusals'] if node is None or i.get('node') == node}


def test_only_the_empty_lun_is_offered():
    got = luns()
    assert [w for w, lun in got.items() if lun['eligible']] == [FREE]
    free = got[FREE]
    assert free['size_bytes'] == 100 * 1024 ** 3 and free['serial'] == '0000000000d0003'
    assert free['vendor'] == 'EXAMPLE' and free['model'] == 'iSCSI Disk'
    assert free['nodes']['node2'] == {'present': True, 'dm': dm_of(2, FREE), 'size_bytes': 100 * 1024 ** 3,
                                      'active_paths': 2, 'total_paths': 2}


def test_what_uses_the_other_luns_is_named():
    got = luns()
    assert {'lun_has_ocfs2', 'lun_mounted'} <= codes(got[DATA], 'node1')
    assert {'lun_is_lvm_pv', 'lun_in_storage_cfg'} <= codes(got[THICK], 'node2')
    assert any(i['storage'] == 'thick' for i in got[THICK]['refusals'] if i['code'] == 'lun_in_storage_cfg')
    for hb in HB:
        assert 'lun_has_ocfs2' in codes(got[hb])


def test_the_same_uuid_on_the_paths_of_one_map_is_no_clone():
    assert 'lun_ocfs2_clone' not in codes(luns()[DATA])


def test_the_same_uuid_on_two_luns_is_a_clone():
    probes = domain()
    for p in probes.values():
        rows = p['ocfs2_devs']['rows']
        rows.append(dict(rows[0], device='/dev/sdi'))       # a path of FREE carries DATA's OCFS2
    got = luns(probes)
    assert 'lun_ocfs2_clone' in codes(got[FREE]) and 'lun_ocfs2_clone' in codes(got[DATA])
    item = next(i for i in got[FREE]['refusals'] if i['code'] == 'lun_ocfs2_clone')
    assert item['uuid'] == DATA_UUID and DATA in item['message']


def test_every_name_of_a_map_and_of_its_paths_counts_for_its_wwid():
    p = domain()['node1']
    row = dict(p['ocfs2_devs']['rows'][0], uuid=DATA_UUID)
    dm = dm_of(1, DATA)
    p['ocfs2_devs']['rows'] = [dict(row, device=d) for d in (
        f'/dev/{dm}', f'/dev/mapper/{DATA}', f'/dev/disk/by-id/dm-uuid-mpath-{DATA}', '/dev/sdc', '/dev/sdm',
        '/dev/sdz')]
    got = E._ocfs2_rows_by_wwid(p)
    assert sorted(r['device'] for r in got[DATA]) == sorted(
        [f'/dev/{dm}', f'/dev/mapper/{DATA}', f'/dev/disk/by-id/dm-uuid-mpath-{DATA}', '/dev/sdc', '/dev/sdm'])
    assert [r['device'] for r in got[None]] == ['/dev/sdz']


def test_a_device_that_is_no_map_or_path_makes_no_clone():
    """It may be a path multipath did not take; only two WWIDs make a copy."""
    probes = domain()
    for p in probes.values():
        rows = p['ocfs2_devs']['rows']
        rows.append(dict(rows[0], device='/dev/sdz'))
    assert 'lun_ocfs2_clone' not in codes(luns(probes)[DATA])


def test_one_active_path_is_refused_with_its_reason():
    got = luns(domain(paths=1))
    item = next(i for i in got[FREE]['refusals'] if i['code'] == 'lun_single_path')
    assert item['active'] == 1 and 'at least 2' in item['message']
    assert {i['node'] for i in got[FREE]['refusals'] if i['code'] == 'lun_single_path'} == set(NODES)


def _mutate(fn, node='node2'):
    probes = domain()
    fn(probes[node])
    return luns(probes)[FREE]


def test_a_lun_missing_on_one_node_is_refused_for_that_node():
    def drop(p):
        p['blockdev']['maps'].pop(FREE)
        p['multipath']['devices'] = [d for d in p['multipath']['devices'] if d['wwid'] != FREE]
    lun = _mutate(drop, 'node3')
    assert codes(lun, 'node3') == {'lun_missing_on_node'} and not lun['eligible']


def test_a_different_size_or_serial_on_one_node_is_refused():
    lun = _mutate(lambda p: p['blockdev']['maps'][FREE].update(size_bytes=50 * 1024 ** 3))
    assert 'lun_size_differs' in codes(lun)
    lun = _mutate(lambda p: p['blockdev']['maps'][FREE]['slaves'][0].update(serial='ffffffffffffff0'))
    assert 'lun_identity_differs' in codes(lun)


@pytest.mark.parametrize('fn,code', [
    (lambda p: p['blockdev']['maps'][FREE]['holders'].append('dm-60'), 'lun_has_holders'),
    (lambda p: p['blockdev']['mounted'].append(p['blockdev']['maps'][FREE]['maj_min']), 'lun_mounted'),
    (lambda p: p['blockdev']['swaps'].append(f"/dev/{p['blockdev']['maps'][FREE]['dm']}"), 'lun_mounted'),
    (lambda p: p['pvs']['pvs'].append({'dev': 'sdi', 'vg': 'oldvg'}), 'lun_is_lvm_pv'),
    (lambda p: p['pvs']['pvs'].append({'dev': FREE, 'vg': 'oldvg'}), 'lun_is_lvm_pv'),
])
def test_what_holds_the_lun_on_one_node_refuses_it(fn, code):
    lun = _mutate(fn)
    assert code in codes(lun, 'node2') and not lun['eligible']


def _sig(lines):
    return lambda dm: lines


@pytest.mark.parametrize('sig,code', [
    (['wipefs | DEVICE OFFSET TYPE UUID LABEL', 'wipefs | dm-12 0x1fe PMBR', 'wipefs rc 0',
      'blkid | PTTYPE=gpt', 'blkid rc 0'], 'lun_has_partition_table'),
    (['wipefs | DEVICE OFFSET TYPE UUID LABEL', 'wipefs | dm-12 0x438 ext4 1234 data', 'wipefs rc 0',
      'blkid | TYPE=ext4', 'blkid rc 0'], 'lun_has_signature'),
    (['wipefs | ', 'wipefs rc 0', 'blkid | TYPE=VMFS_volume_member', 'blkid rc 0'], 'lun_has_signature'),
    (['wipefs hanging', 'blkid rc 2'], 'lun_unreadable'),
    (['wipefs rc 0', 'blkid rc 8'], 'lun_unreadable'),
])
def test_a_signature_or_a_signature_read_that_failed_refuses(sig, code):
    probes = domain()
    probes['node3'] = probe(3, free_sig=_sig(sig))
    lun = luns(probes)[FREE]
    assert code in codes(lun, 'node3') and not lun['eligible']


def test_a_health_probe_has_no_signatures_and_refuses_every_lun():
    got = luns(domain(full=False))
    assert not any(lun['eligible'] for lun in got.values())
    assert 'lun_unreadable' in codes(got[FREE], 'node1')


def test_a_node_that_could_not_be_read_refuses_every_lun():
    probes = domain()
    probes['node2'] = P.unreadable('no answer within 180 s', full=True, node='node2')
    got = luns(probes)
    assert not got[FREE]['eligible'] and 'lun_unreadable' in codes(got[FREE], 'node2')


def test_pvs_or_mounted_ocfs2_that_could_not_run_refuse():
    probes = domain()
    probes['node1']['pvs'] = {'state': 'unknown', 'error': 'pvs hangs', 'pvs': []}
    assert 'lun_unreadable' in codes(luns(probes)[FREE], 'node1')
    probes = domain()
    probes['node1']['ocfs2_devs'] = {'state': 'unknown', 'error': 'hangs', 'rows': []}
    assert 'lun_unreadable' in codes(luns(probes)[FREE], 'node1')
    # without ocfs2-tools there is nothing for mounted.ocfs2 to find; wipefs still reads it
    probes = domain()
    probes['node1']['ocfs2_devs'] = {'state': 'absent', 'error': None, 'rows': []}
    assert luns(probes)[FREE]['eligible']


def test_a_wwid_named_in_storage_cfg_is_refused():
    storages = STORAGES + [{'storage': 'rawlun', 'type': 'lvm', 'vgname': 'rawvg',
                            'base': f'sanlvm:0.0.6.scsi-{FREE}', 'content': 'images'}]
    item = next(i for i in luns(storages=storages)[FREE]['refusals'] if i['code'] == 'lun_in_storage_cfg')
    assert item['storage'] == 'rawlun'


def test_a_lun_on_a_target_proxmox_ve_hands_to_guests_is_refused():
    storages = STORAGES + [{'storage': 'direct', 'type': 'iscsi', 'portal': '192.0.2.50', 'target': TARGET,
                            'content': 'images'}]
    item = next(i for i in luns(storages=storages)[FREE]['refusals'] if i['code'] == 'lun_target_in_pve_iscsi')
    assert item['severity'] == 'refusal'
    storages[-1]['content'] = 'none'
    item = next(i for i in luns(storages=storages)[FREE]['refusals'] if i['code'] == 'lun_target_in_pve_iscsi')
    assert item['severity'] == 'warning'


def test_a_lun_used_by_another_cluster_or_domain_or_already_in_this_one():
    got = luns(foreign={FREE: 'storage.cfg of cluster c2 (storage veeam)'}, domain_wwids=[THICK])
    item = next(i for i in got[FREE]['refusals'] if i['code'] == 'lun_used_elsewhere')
    assert 'c2' in item['message']
    assert 'lun_in_domain' in codes(got[THICK])


# --- the deep check of one LUN ------------------------------------------------------------------

def deep(**over):
    res = P._deep_blank(None, FREE)
    res.update(readable=True, dm='dm-12', size_bytes=100 * 1024 ** 3, sector_size=512,
               head={'offset': 0, 'bytes': P.EDGE_BYTES, 'nonzero': 0},
               tail={'offset': 1, 'bytes': P.EDGE_BYTES, 'nonzero': 0},
               samples={'count': 256, 'read': 256, 'nonzero': [], 'failed': []},
               pr={'state': 'ok', 'keys': [], 'reservation': None},
               signatures={'state': 'ok', 'rows': [], 'blkid': {}})
    res.update(over)
    return res


def refusals(res, **kw):
    return {i['code'] for i in E.deep_check_items('node1', res, **kw) if i['severity'] == 'refusal'}


def test_a_clean_deep_check_refuses_nothing_and_still_names_masking():
    items = E.deep_check_items('node1', deep(), size_bytes=100 * 1024 ** 3)
    assert [i['code'] for i in items] == ['deep_masking']


@pytest.mark.parametrize('over,code', [
    ({'readable': False, 'error': 'no answer'}, 'deep_unreadable'),
    ({'dm': None}, 'deep_no_map'),
    ({'size_bytes': None}, 'deep_size_unknown'),
    ({'holders': ['dm-60']}, 'deep_holders'),
    ({'head': None}, 'deep_edges_unread'),
    ({'tail': {'offset': 1, 'bytes': 4096, 'nonzero': 0}}, 'deep_edges_unread'),
    ({'head': {'offset': 0, 'bytes': P.EDGE_BYTES, 'nonzero': 512}}, 'deep_head_not_zero'),
    ({'samples': {'count': 256, 'read': 255, 'nonzero': [], 'failed': [4096]}}, 'deep_samples_unread'),
    ({'samples': {'count': 256, 'read': 256, 'nonzero': [1048576], 'failed': []}}, 'deep_samples_not_zero'),
    ({'pr': {'state': 'unknown', 'keys': None, 'reservation': None}}, 'deep_pr_unknown'),
    ({'pr': {'state': 'ok', 'keys': ['0x1'], 'reservation': None}}, 'deep_pr_registrations'),
    ({'signatures': {'state': 'unknown', 'rows': [], 'blkid': {}}}, 'deep_signature_unread'),
    ({'signatures': {'state': 'ok', 'rows': [], 'blkid': {'PTTYPE': 'dos'}}}, 'deep_signature'),
])
def test_everything_the_deep_check_found_or_could_not_read_refuses(over, code):
    assert code in refusals(deep(**over))


def test_a_size_other_than_the_lun_list_showed_refuses():
    assert 'deep_size_differs' in refusals(deep(), size_bytes=50 * 1024 ** 3)


def test_a_lun_without_scsi3_reservations_is_a_warning_not_a_refusal():
    items = E.deep_check_items('node1', deep(pr={'state': 'unsupported', 'keys': None, 'reservation': None}))
    assert [(i['code'], i['severity']) for i in items if i['code'].startswith('deep_pr')] == \
        [('deep_pr_unsupported', 'warning')]


def test_a_deep_answer_that_did_not_come_whole_is_unreadable():
    head = [P.DEEP_HEADER, '~~s map', '|dm dm-12', '|size 107374182400', '|ss 512', '~~e map 0']
    res = P.parse_deep('\n'.join(head) + '\n', FREE)
    assert res['readable'] is False and 'deep_unreadable' in refusals(res)
    res = P.parse_deep('\n'.join([P.DEEP_HEADER, '~~s map', '|none', '~~e map 0', P.DEEP_SENTINEL]), FREE)
    assert res['readable'] is True and res['dm'] is None
    # a sample line that is not the script's makes the whole check unreadable
    text = '\n'.join(head + ['~~s samples', '|samples | at 0 1048576 zero 0', '|samples rc 0', '~~e samples 0',
                             P.DEEP_SENTINEL])
    assert P.parse_deep(text, FREE)['readable'] is False


# --- the deep check of several nodes ---------------------------------------------------------

class _Login:
    def __init__(self, node):
        self.node, self.closed = node, False

    def close(self):
        self.closed = True


def _clean(shell, wwid):
    return deep(wwid=wwid)


def test_a_node_whose_deep_check_outlasts_the_budget_is_unreadable_not_left_out(monkeypatch):
    import gevent

    def slow(shell, wwid):
        if shell.node == 'node2':
            gevent.sleep(2)
        return deep(wwid=wwid)
    monkeypatch.setattr(P, 'run_deep_check', slow)
    monkeypatch.setattr(P.nodejobs, 'budget', lambda count, each: 0.3)
    got = P.deep_check_nodes(None, NODES, FREE, opener=lambda mgr, node: _Login(node))
    assert set(got) == set(NODES)
    assert got['node1']['readable'] is True and got['node3']['readable'] is True
    assert got['node2']['readable'] is False and 'no answer within' in got['node2']['error']
    assert 'deep_unreadable' in refusals(got['node2'])


@pytest.mark.parametrize('opener,why', [
    (lambda mgr, node: None, 'no SSH login'),
    (lambda mgr, node: (_ for _ in ()).throw(RuntimeError('socket closed')), 'RuntimeError'),
])
def test_a_login_that_gives_no_shell_is_an_unreadable_deep_check(monkeypatch, opener, why):
    monkeypatch.setattr(P, 'run_deep_check', _clean)
    got = P.deep_check_nodes(None, ['node1'], FREE, opener=opener)
    assert got['node1']['readable'] is False and why in got['node1']['error']
    assert got['node1']['wwid'] == FREE and 'deep_unreadable' in refusals(got['node1'])


def test_every_deep_check_login_is_closed_again(monkeypatch):
    logins = []

    def opener(mgr, node):
        logins.append(_Login(node))
        return logins[-1]
    monkeypatch.setattr(P, 'run_deep_check', _clean)
    got = P.deep_check_nodes(None, NODES, FREE, opener=opener)
    assert all(r['readable'] for r in got.values()) and all(s.closed for s in logins) and len(logins) == 3
