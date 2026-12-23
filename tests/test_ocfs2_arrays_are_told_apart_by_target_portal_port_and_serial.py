"""Which array a LUN sits on (ocfs2_regions.lun_arrays): LUNs that share an iSCSI target,
a portal, an FC node or port name, or the NAA 6 prefix of their WWID are one array; two
arrays read as one only cost a warning, one read as two would hide a fence. The group is
named after its first piece of evidence. An admin's name wins for its LUN and spreads to the
unnamed LUNs of the group; two names in one group stay and are flagged. A LUN nothing tells
apart is unknown and carries no region until it is named.

MK Dec 2026
"""
from pegaprox.core import ocfs2_regions as R

LUN1 = '3600140500000000000000000000a0001'
LUN2 = '3600140500000000000000000000a0002'
LUN3 = '3600140500000000000000000000a0003'
IQN1 = 'iqn.2005-10.org.example:one'
IQN2 = 'iqn.2005-10.org.example:two'
IQN3 = 'iqn.2005-10.org.example:three'


def probe(paths, sessions=(), rports=None, vendor=None):
    """paths {wwid: [device]}, sessions [(sid, target, portal, [device])], rports {name:
    (node_name, port_name, [device])}."""
    maps = {w: {'dm': f'dm-{k}', 'slaves': [{'name': d, 'vendor': vendor, 'model': 'M'} for d in ds]}
            for k, (w, ds) in enumerate(paths.items())}
    return {'readable': True, 'blockdev': {'state': 'ok', 'maps': maps},
            'iscsi_sys': {'state': 'ok', 'sessions': {f'session{sid}': {'target': t, 'devices': list(ds)}
                                                      for sid, t, _p, ds in sessions}},
            'iscsi': {'state': 'ok', 'sessions': [{'sid': sid, 'target': t, 'portal': p} for sid, t, p, _ds in
                                                  sessions]},
            'fc': {'state': 'ok', 'rports': {n: {'node_name': a, 'port_name': b, 'devices': list(ds)}
                                             for n, (a, b, ds) in (rports or {}).items()}}}


def test_two_targets_behind_one_portal_are_one_array():
    p = probe({LUN1: ['sda'], LUN2: ['sdb']}, [(1, IQN1, '192.0.2.50:3260,1', ['sda']),
                                           (2, IQN2, '192.0.2.50:3260,1', ['sdb'])])
    got = R.lun_arrays({'node1': p}, [LUN1, LUN2])
    assert got[LUN1]['key'] == got[LUN2]['key'] == f'iqn:{IQN1}'
    assert got[LUN1]['source'] == 'probe' and 'portal:192.0.2.50' in got[LUN1]['evidence']


def test_targets_on_their_own_portals_are_arrays_of_their_own():
    p = probe({LUN1: ['sda'], LUN2: ['sdb']}, [(1, IQN1, '192.0.2.50:3260,1', ['sda']),
                                           (2, IQN2, '192.0.2.60:3260,1', ['sdb'])])
    got = R.lun_arrays({'node1': p}, [LUN1, LUN2])
    assert got[LUN1]['key'] == f'iqn:{IQN1}' and got[LUN2]['key'] == f'iqn:{IQN2}'


def test_a_shared_path_on_another_node_joins_the_groups():
    a = probe({LUN1: ['sda'], LUN2: ['sdb']}, [(1, IQN1, '192.0.2.50:3260,1', ['sda']),
                                           (2, IQN2, '192.0.2.60:3260,1', ['sdb'])])
    b = probe({LUN2: ['sdc'], LUN3: ['sdd']}, [(1, IQN2, '192.0.2.60:3260,1', ['sdc']),
                                           (2, IQN3, '192.0.2.60:3260,1', ['sdd'])])
    got = R.lun_arrays({'node1': a, 'node2': b}, [LUN1, LUN2, LUN3])
    assert got[LUN2]['key'] == got[LUN3]['key'] != got[LUN1]['key']


def test_fc_node_names_tie_ports_together():
    p = probe({LUN1: ['sda'], LUN2: ['sdb']}, rports={
        'rport-1:0-0': ('0x5000000000000001', '0x5000000000000011', ['sda']),
        'rport-2:0-0': ('0x5000000000000001', '0x5000000000000012', ['sdb'])})
    got = R.lun_arrays({'node1': p}, [LUN1, LUN2])
    assert got[LUN1]['key'] == got[LUN2]['key'] == 'fcnode:0x5000000000000001'


def test_the_naa_prefix_and_vendor_tell_the_array_without_a_transport():
    p = probe({LUN1: ['sda'], LUN2: ['sdb']}, vendor='EXAMPLE')
    got = R.lun_arrays({'node1': p}, [LUN1, LUN2])
    assert got[LUN1]['key'] == got[LUN2]['key'] and got[LUN1]['key'].startswith('naa:EXAMPLE/M/')


def test_an_admin_name_spreads_to_its_group_and_two_names_stay_apart():
    p = probe({LUN1: ['sda'], LUN2: ['sdb'], LUN3: ['sdc']}, [(1, IQN1, '192.0.2.50:3260,1', ['sda', 'sdb', 'sdc'])])
    got = R.lun_arrays({'node1': p}, [LUN1, LUN2, LUN3], {LUN1: 'rack-a'})
    assert [got[w]['key'] for w in (LUN1, LUN2, LUN3)] == ['rack-a'] * 3
    assert {got[w]['source'] for w in (LUN1, LUN2, LUN3)} == {'admin'}
    got = R.lun_arrays({'node1': p}, [LUN1, LUN2, LUN3], {LUN1: 'rack-a', LUN2: 'rack-b'})
    assert (got[LUN1]['key'], got[LUN2]['key']) == ('rack-a', 'rack-b')
    assert got[LUN3]['source'] == 'probe' and got[LUN1]['conflict'] == ['rack-a', 'rack-b']


def test_a_lun_nothing_tells_apart_is_unknown_and_carries_no_region():
    p = probe({LUN1: ['sda']})
    got = R.lun_arrays({'node1': p}, [LUN1])
    assert got[LUN1]['unknown'] and got[LUN1]['source'] == 'unknown' and got[LUN1]['key'] == ''
    fit = R.lun_region_fitness({}, [], LUN1, None, array=got[LUN1])
    assert not fit['eligible'] and fit['why'] == ['region_array_unknown']
    named = R.lun_arrays({'node1': p}, [LUN1], {LUN1: 'rack-a'})[LUN1]
    assert R.lun_region_fitness({}, [], LUN1, None, array=named)['eligible']


def test_ipv6_and_tpgt_come_off_the_portal():
    assert R._portal('[2001:db8::5]:3260,1') == '[2001:db8::5]'
    assert R._portal('192.0.2.50:3260,1') == '192.0.2.50'
    assert R._portal('192.0.2.50') == '192.0.2.50'


def test_a_key_taken_from_the_paths_reads_as_words_and_a_name_stays_as_given():
    assert R.array_words(f'iqn:{IQN1}') == f'the array of target {IQN1}'
    assert R.array_words(f'iqn:{IQN1}', capital=True) == f'The array of target {IQN1}'
    assert R.array_words('portal:10.0.0.5:3260') == 'the array at portal 10.0.0.5:3260'
    assert R.array_words('array-a') == 'array-a' and R.array_words('') == 'one array'

