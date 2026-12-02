"""The node files of a domain follow its regions in the order o2cb learnt them.

  a) regions_of reads d['regions'] by place, not by name or UUID: a removal leaves a gap,
     a region added again goes last, and cluster.conf, the generation and HB_WWIDS keep
     that order. No region, two at one place, a LUN or region twice: refused.
  b) domain.conf FORMAT 2 names the volume of every region LUN in the same order and takes
     one or two hashes of each kind; FORMAT 1 takes one each and no UUIDs. The files of a
     change (transition_to) carry the cluster.conf of the next state and a domain.conf
     both states pass: the region LUNs of both, the added ones last, both hashes.
  c) with_nodes and member_files give what a member gets when the node set changes:
     cluster.conf and domain.conf, never /etc/default/o2cb.
  d) <storeid>.conf is FORMAT 1 unless it holds the datastore offline; then FORMAT 2 with
     the offline keys in their order after MIN_SIZE, each checked.
  e) The reclaim file lists the datastores whose trim is off; the installer's list of
     paths has it, without .conf, and every node file and unit of a domain is named once.

MK Dec 2026
"""
import re

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_state as S
from _ocfs2_node import CLUSTER, DATA, DATA_UUID, HB, NODES, REGIONS

NODE_ROWS = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]
EXTRA = '3600140500000000000000000000e0009'
EXTRA_UUID = 'A0000000000000000000000000000009'


def domain(places, nodes=None):
    """A domain dict whose regions sit at the given places: [(wwid, uuid, place)]."""
    return {'name': CLUSTER, 'threshold': 61, 'nodes': nodes or NODE_ROWS,
            'regions': [{'wwid': w, 'uuid': u, 'role': 'heartbeat', 'position': p} for w, u, p in places]}


THREE = [(HB[0], REGIONS[0], 1), (HB[1], REGIONS[1], 2), (HB[2], REGIONS[2], 3)]


def _keys(text):
    return dict(line.split('=', 1) for line in text.splitlines() if '=' in line and not line.startswith('#'))


# --- a) the order ---------------------------------------------------------------------------

def test_the_regions_go_by_their_place_with_gaps_and_a_region_added_again_last():
    # the first was removed and added again: it went last, the gap at 1 stays
    d = domain([(HB[1], REGIONS[1], 2), (HB[0], REGIONS[0], 4), (HB[2], REGIONS[2], 3)])
    assert F.regions_of(d) == [(HB[1], REGIONS[1]), (HB[2], REGIONS[2]), (HB[0], REGIONS[0])]
    conf = F.domain_files(d)[F.CLUSTER_CONF]
    assert re.findall(r'region = (\w+)', conf) == [REGIONS[1], REGIONS[2], REGIONS[0]]
    assert F.generation(d) == F.sha256(conf) == F.sha256(F.cluster_conf(CLUSTER, NODE_ROWS,
                                                                         [REGIONS[1], REGIONS[2], REGIONS[0]]))
    assert F.generation(d) != F.generation(domain(THREE))
    assert _keys(F.domain_files(d)[F.DOMAIN_CONF])['HB_WWIDS'] == ','.join([HB[1], HB[2], HB[0]])
    # a dashed or lowercase UUID is the same region
    assert F.regions_of(domain([(HB[0], REGIONS[0].lower(), 7)])) == [(HB[0], REGIONS[0])]


@pytest.mark.parametrize('regions', [
    [], None, 'nope', [{'wwid': HB[0], 'uuid': REGIONS[0]}],
    [{'wwid': HB[0], 'uuid': REGIONS[0], 'position': 0}], [{'wwid': HB[0], 'uuid': REGIONS[0], 'position': '1'}],
    [{'wwid': HB[0], 'uuid': REGIONS[0], 'position': True}], [{'wwid': '/dev/sdb', 'uuid': REGIONS[0], 'position': 1}],
    [{'wwid': HB[0], 'uuid': 'xyz', 'position': 1}],
    [{'wwid': HB[0], 'uuid': REGIONS[0], 'position': 1}, {'wwid': HB[1], 'uuid': REGIONS[1], 'position': 1}],
    [{'wwid': HB[0], 'uuid': REGIONS[0], 'position': 1}, {'wwid': HB[0], 'uuid': REGIONS[1], 'position': 2}],
    [{'wwid': HB[0], 'uuid': REGIONS[0], 'position': 1}, {'wwid': HB[1], 'uuid': REGIONS[0], 'position': 2}],
    [{'wwid': f'36001405{i:025x}', 'uuid': f'{i:032X}', 'position': i + 1} for i in range(33)],
])
def test_regions_that_are_none_or_not_right_are_refused(regions):
    with pytest.raises(F.Ocfs2FilesError) as e:
        F.regions_of({'name': CLUSTER, 'regions': regions})
    assert e.value.field == 'regions'


def test_thirty_two_regions_are_the_most():
    d = domain([(f'36001405{i:025x}', f'{i:032X}', i + 1) for i in range(32)])
    assert len(F.regions_of(d)) == 32 and _keys(F.domain_files(d)[F.DOMAIN_CONF])['HB_WWIDS'].count(',') == 31


# --- b) domain.conf ------------------------------------------------------------------------

def test_format_two_names_the_volume_of_each_region_lun_in_the_same_order():
    d = domain([(HB[2], REGIONS[2], 1), (DATA, DATA_UUID, 5), (HB[0], REGIONS[0], 3)])
    text = F.domain_files(d, fmt=2, held=['ocfs2-tools'])[F.DOMAIN_CONF]
    conf = F.cluster_conf(CLUSTER, NODE_ROWS, [REGIONS[2], REGIONS[0], DATA_UUID])
    cfs = F.configfs_text(CLUSTER, 61, NODE_ROWS, [REGIONS[2], REGIONS[0], DATA_UUID])
    assert text == (F.HEADER + '\nFORMAT=2\n'
                    f'CLUSTER={CLUSTER}\nHB_WWIDS={HB[2]},{HB[0]},{DATA}\n'
                    f'REGION_UUIDS={REGIONS[2]},{REGIONS[0]},{DATA_UUID}\n'
                    f'TARGETS=\nHA_MAINTENANCE=1\nCONF_SHA256={F.sha256(conf)}\nCONFIGFS_SHA256={F.sha256(cfs)}\n'
                    'HELD=ocfs2-tools\n')
    # format 1 is the file of before, byte for byte
    one = F.domain_files(d, held=['ocfs2-tools'])[F.DOMAIN_CONF]
    assert one == text.replace('FORMAT=2', 'FORMAT=1').replace(f'REGION_UUIDS={REGIONS[2]},{REGIONS[0]},{DATA_UUID}\n',
                                                               '')


@pytest.mark.parametrize('kw', [
    {'fmt': 1, 'region_uuids': None, 'conf_sha256': ['0' * 64]},
    {'fmt': 1, 'region_uuids': None, 'configfs_sha256': ['1' * 64, '2' * 64]},
    {'fmt': 1, 'region_uuids': REGIONS},
    {'fmt': 2, 'region_uuids': None}, {'fmt': 2, 'region_uuids': REGIONS[:2]},
    {'fmt': 2, 'region_uuids': [REGIONS[0], REGIONS[0], REGIONS[1]]}, {'fmt': 2, 'region_uuids': ['x', 'y', 'z']},
    {'fmt': 2, 'conf_sha256': []}, {'fmt': 2, 'conf_sha256': ['0' * 64, '1' * 64, '2' * 64]},
    {'fmt': 2, 'conf_sha256': ['0' * 64, '0' * 64]}, {'fmt': 2, 'configfs_sha256': ['A' * 64]},
    {'fmt': 2, 'conf_sha256': '0' * 64 + ',' + '1' * 64}, {'fmt': 3}, {'fmt': '2'}, {'fmt': True},
])
def test_domain_conf_refuses_what_its_format_cannot_carry(kw):
    args = dict(conf_sha256='0' * 64, configfs_sha256='1' * 64, region_uuids=REGIONS, fmt=2)
    args.update(kw)
    with pytest.raises(F.Ocfs2FilesError):
        F.domain_conf(CLUSTER, HB, (), **args)


def test_format_two_takes_one_hash_or_two():
    one = F.domain_conf(CLUSTER, HB, (), conf_sha256='0' * 64, configfs_sha256=['1' * 64], region_uuids=REGIONS, fmt=2)
    two = F.domain_conf(CLUSTER, HB, (), conf_sha256=['0' * 64, 'a' * 64], configfs_sha256=('1' * 64, 'b' * 64),
                        region_uuids=REGIONS, fmt=2)
    assert _keys(one)['CONF_SHA256'] == '0' * 64 and _keys(one)['CONFIGFS_SHA256'] == '1' * 64
    assert _keys(two)['CONF_SHA256'] == '0' * 64 + ',' + 'a' * 64
    assert _keys(two)['CONFIGFS_SHA256'] == '1' * 64 + ',' + 'b' * 64


def test_the_files_of_a_change_hold_both_states_and_the_cluster_conf_of_the_next():
    now = domain(THREE)
    # the first leaves, a new one comes: the union keeps the old order, the new one last
    after = domain([(HB[1], REGIONS[1], 2), (HB[2], REGIONS[2], 3), (EXTRA, EXTRA_UUID, 4)])
    files = F.domain_files(now, fmt=2, transition_to=after)
    k = _keys(files[F.DOMAIN_CONF])
    assert k['HB_WWIDS'] == ','.join(HB + [EXTRA]) and k['REGION_UUIDS'] == ','.join(REGIONS + [EXTRA_UUID])
    assert k['CONF_SHA256'] == f'{F.generation(now)},{F.generation(after)}'
    cfs = [F.sha256(F.configfs_text(CLUSTER, 61, NODE_ROWS, [u for _w, u in F.regions_of(x)])) for x in (now, after)]
    assert k['CONFIGFS_SHA256'] == ','.join(cfs)
    assert files[F.CLUSTER_CONF] == F.domain_files(after)[F.CLUSTER_CONF]
    # the same region set in another order: one configfs hash (configfs sorts), two files
    turned = domain([(HB[1], REGIONS[1], 2), (HB[2], REGIONS[2], 3), (HB[0], REGIONS[0], 4)])
    k = _keys(F.domain_files(now, fmt=2, transition_to=turned)[F.DOMAIN_CONF])
    assert len(k['CONF_SHA256'].split(',')) == 2 and ',' not in k['CONFIGFS_SHA256']
    assert k['HB_WWIDS'] == ','.join(HB)
    # a node added: the regions stay, the hashes are both
    more = domain(THREE, NODE_ROWS + [{'node': 'node4', 'number': 4, 'ip': '192.0.2.14'}])
    k = _keys(F.domain_files(now, fmt=2, transition_to=more)[F.DOMAIN_CONF])
    assert k['HB_WWIDS'] == ','.join(HB) and k['CONF_SHA256'] == f'{F.generation(now)},{F.generation(more)}'


@pytest.mark.parametrize('change, fmt', [
    (lambda d: d, 1),                                                         # one hash cannot hold two states
    (lambda d: dict(d, name='ppzzzzzzzzzz'), 2), (lambda d: dict(d, threshold=31), 2),
    (lambda d: domain([(HB[0], EXTRA_UUID, 1)]), 2),                          # the LUN carries another region
    (lambda d: domain([(EXTRA, REGIONS[0], 1)]), 2),                          # the region on another LUN
    (lambda d: domain([(f'36001405{i:025x}', f'{i:032X}', i + 4) for i in range(30)]), 2),   # 33 LUNs at once
    (lambda d: 'next', 2),
])
def test_a_change_the_files_cannot_describe_is_refused(change, fmt):
    now = domain(THREE)
    with pytest.raises(F.Ocfs2FilesError):
        F.domain_files(now, fmt=fmt, transition_to=change(now))


# --- c) members -----------------------------------------------------------------------------

def test_a_member_gets_cluster_conf_and_domain_conf_of_the_new_node_set():
    now = domain(THREE)
    rows = NODE_ROWS[:2]
    nxt = F.with_nodes(now, rows)
    assert nxt['nodes'] == rows and nxt['nodes'] is not rows and now['nodes'] == NODE_ROWS
    files = F.member_files(now, (), ha_maintenance=True, held=(), fmt=2, transition_to=nxt)
    assert set(files) == {F.CLUSTER_CONF, F.DOMAIN_CONF}
    assert files[F.CLUSTER_CONF] == F.cluster_conf(CLUSTER, rows, REGIONS)
    assert _keys(files[F.DOMAIN_CONF])['CONF_SHA256'] == f'{F.generation(now)},{F.generation(nxt)}'
    assert set(F.member_files(nxt, (), ha_maintenance=False, held=())) == {F.CLUSTER_CONF, F.DOMAIN_CONF}
    for bad in ([], [{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'}, {'node': 'node2', 'number': 1,
                                                                         'ip': '192.0.2.12'}], 'node1'):
        with pytest.raises(F.Ocfs2FilesError):
            F.with_nodes(now, bad)


# --- d) <storeid>.conf ----------------------------------------------------------------------

HOLD = {'reason': 'fsck', 'id': '0123456789abcdef', 'since': 1764590400, 'mode': 'repair', 'node': 'node2',
        'remount': True, 'reenable': ['ocfsdata', 'ocfschain']}


def test_a_datastore_held_offline_is_format_two_with_its_keys_after_min_size():
    plain = F.datastore_conf('ocfsdata', wwid=DATA, fs_uuid=DATA_UUID, cluster=CLUSTER, min_size=5 * 2 ** 30)
    held = F.datastore_conf('ocfsdata', wwid=DATA, fs_uuid=DATA_UUID, cluster=CLUSTER, min_size=5 * 2 ** 30,
                            offline=HOLD)
    assert 'FORMAT=1\n' in plain and 'OFFLINE' not in plain
    assert held == plain.replace('FORMAT=1', 'FORMAT=2') + (
        'OFFLINE=fsck\nOFFLINE_ID=0123456789abcdef\nOFFLINE_SINCE=1764590400\nFSCK_MODE=repair\nFSCK_NODE=node2\n'
        'REMOUNT=1\nREENABLE=ocfsdata,ocfschain\n')
    slots = F.datastore_conf('ocfsdata', wwid=DATA, fs_uuid=DATA_UUID, cluster=CLUSTER, min_size=1,
                             offline=dict(HOLD, reason='slots', mode='check', remount=False, reenable=[]))
    assert slots.endswith('OFFLINE=slots\nOFFLINE_ID=0123456789abcdef\nOFFLINE_SINCE=1764590400\nFSCK_MODE=check\n'
                          'FSCK_NODE=node2\nREMOUNT=0\nREENABLE=\n')
    conf, line = F.datastore_files(CLUSTER, {'storeid': 'ocfsdata', 'wwid': DATA, 'fs_uuid': DATA_UUID,
                                             'size_bytes': 5 * 2 ** 30, 'localalloc_mb': 256}, offline=HOLD)
    assert conf['/etc/pegaprox/ocfs2/ocfsdata.conf'] == held and line == F.fstab_line('ocfsdata', DATA, 256)


@pytest.mark.parametrize('kw', [
    {'reason': 'grow'}, {'reason': None}, {'id': '0123456789ABCDEF'}, {'id': '0123'}, {'id': 12345},
    {'since': -1}, {'since': 10 ** 12}, {'since': '1764590400'}, {'since': True}, {'mode': 'force'},
    {'node': 'node2.example'}, {'node': 'node2\nOFFLINE=x'}, {'remount': 1}, {'reenable': 'ocfsdata'},
    {'reenable': ['ocfs data']}, {'reenable': ['a,b']}, {'reenable': ['ocfsdata', 'ocfsdata']},
    {'reenable': [f'store{i:02d}' for i in range(17)]}, {'reenable': {'ocfsdata': 1}}, {'extra': 1},
    {'node': None},
])
def test_an_offline_hold_a_node_script_would_not_read_is_refused(kw):
    hold = {k: v for k, v in dict(HOLD, **kw).items() if v is not None or k != 'node'}
    with pytest.raises(F.Ocfs2FilesError):
        F.datastore_conf('ocfsdata', wwid=DATA, fs_uuid=DATA_UUID, cluster=CLUSTER, min_size=1, offline=hold)


# --- e) the reclaim file and the lists ------------------------------------------------------

def test_the_reclaim_file_lists_the_datastores_whose_trim_is_off():
    stores = [{'storeid': 'zeta', 'space_reclaim': 'off'}, {'storeid': 'alpha', 'space_reclaim': 'daily'},
              {'storeid': 'beta', 'space_reclaim': 'off'}, {'storeid': 'gamma'}]
    assert F.reclaim_conf(stores) == F.HEADER + '\nFORMAT=1\nOFF=beta,zeta\n'
    assert F.reclaim_conf([]) == F.HEADER + '\nFORMAT=1\nOFF=\n'
    for bad in ([{'storeid': 'domain', 'space_reclaim': 'off'}], [{'storeid': 'a b', 'space_reclaim': 'off'}],
                [{'storeid': 'alpha', 'space_reclaim': 'weekly'}], [{'storeid': 'alpha'}, {'storeid': 'alpha'}],
                ['alpha']):
        with pytest.raises(F.Ocfs2FilesError):
            F.reclaim_conf(bad)


def test_every_node_file_and_unit_of_a_domain_is_named_once():
    assert F.RECLAIM_CONF == '/etc/pegaprox/ocfs2/reclaim' and F.RENDERED[F.RECLAIM_CONF] == 0o644
    # no .conf: the gate and the mount script would take it for a datastore
    assert not F.RECLAIM_CONF.endswith('.conf') and F.mode_of(F.RECLAIM_CONF) == 0o644
    assert set(F.NODE_FILES) == set(F.ALLOWED) and len(F.NODE_FILES) == len(set(F.NODE_FILES))
    assert {F.CLUSTER_CONF, F.O2CB_DEFAULTS, F.DOMAIN_CONF, F.BUNDLE_CONF, F.RECLAIM_CONF} <= set(F.NODE_FILES)
    units = [u for u, _how in F.NODE_UNITS]
    assert len(units) == len(set(units)) and all(how in F.NODE_UNIT_MODES for _u, how in F.NODE_UNITS)
    shipped = {p.rsplit('/', 1)[1] for _src, p, _m in F.BUNDLE_FILES}
    assert set(units) <= shipped
    assert {'pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-gate.service', 'pegaprox-ocfs2-retry.timer'} <= set(units)


def test_the_state_and_the_files_agree_on_the_limits():
    assert S.REGIONS_MAX == 32 and not hasattr(S, 'HB_LUNS_MAX')
    assert F.CONF_FORMATS == (1, 2) and F.HASHES_MAX == 2
    assert F.OFFLINE_REASONS == ('fsck', 'slots') and F.FSCK_MODES == ('check', 'repair')
