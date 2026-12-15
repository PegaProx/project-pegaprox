"""What dm-multipath really runs per map is read from the kernel's table (`dmsetup table`),
next to what multipathd says of maps, paths and the device entries that apply: path groups
and their selector, the hardware handler, queueing features, path priorities.

A table is a chain of counts. One that does not add up to the words of its line is not read
halfway: the whole part is unknown, as it is when one of the four reads fails.

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import DATA, HB, NodeRoot, bodies, stub

FRIENDLY = 'mpatha'


def sec(lines, rc=0):
    return {'state': 'ok' if rc == 0 else 'failed', 'rc': rc, 'lines': list(lines)}


@pytest.mark.parametrize('table,want', [
    # one group of both paths: what group_by_prio makes of a symmetric array
    ('0 209715200 multipath 1 queue_if_no_path 1 alua 1 1 service-time 0 2 2 8:32 1 1 8:192 1 1',
     {'features': ['queue_if_no_path'], 'hwhandler': 'alua', 'hw_args': [], 'init_pg': 1,
      'groups': [{'selector': 'service-time', 'selector_args': [], 'paths': ['8:32', '8:192']}]}),
    # failover: one path per group
    ('0 1048576 multipath 0 0 4 1 queue-length 0 1 1 8:16 1000 queue-length 0 1 1 8:32 1000 '
     'queue-length 0 1 1 8:48 1000 queue-length 0 1 1 8:64 1000',
     {'features': [], 'hwhandler': None, 'hw_args': [], 'init_pg': 1,
      'groups': [{'selector': 'queue-length', 'selector_args': [], 'paths': [p]} for p in ('8:16', '8:32', '8:48', '8:64')]}),
    # ALUA 2+2 with retain_attached_hw_handler and pg_init_retries
    ('0 2147483648 multipath 3 queue_if_no_path pg_init_retries 50 1 alua 2 2 service-time 0 2 2 8:16 1 1 8:32 1 1 '
     'service-time 0 2 2 8:48 1 1 8:64 1 1',
     {'features': ['queue_if_no_path', 'pg_init_retries', '50'], 'hwhandler': 'alua', 'hw_args': [], 'init_pg': 2,
      'groups': [{'selector': 'service-time', 'selector_args': [], 'paths': ['8:16', '8:32']},
                 {'selector': 'service-time', 'selector_args': [], 'paths': ['8:48', '8:64']}]}),
    # a handler with arguments, a selector with arguments of its own
    ('0 409600 multipath 1 retain_attached_hw_handler 2 rdac 1 2 1 queue-length 1 7 1 1 65:16 1 queue-length 0 1 1 65:32 1',
     {'features': ['retain_attached_hw_handler'], 'hwhandler': 'rdac', 'hw_args': ['1'], 'init_pg': 1,
      'groups': [{'selector': 'queue-length', 'selector_args': ['7'], 'paths': ['65:16']},
                 {'selector': 'queue-length', 'selector_args': [], 'paths': ['65:32']}]}),
])
def test_the_kernel_table_of_each_layout(table, want):
    assert P.parse_mpath_table(table) == want


@pytest.mark.parametrize('table', [
    '0 209715200 multipath 1 queue_if_no_path 1 alua 1 1 service-time 0 2 2 8:32 1 1',             # a path short
    '0 209715200 multipath 1 queue_if_no_path 1 alua 1 1 service-time 0 1 2 8:32 1 1 8:192 1 1',   # one too many
    '0 209715200 multipath 1 queue_if_no_path 1 alua 2 1 service-time 0 2 2 8:32 1 1 8:192 1 1',   # a group short
    '0 209715200 multipath 2 queue_if_no_path',
    '0 209715200 multipath 1 queue_if_no_path 1 alua 1 1 service-time 3 2 2 8:32 1 1 8:192 1 1',
    '0 209715200 multipath 1 queue_if_no_path 1 alua 1 1 service-time 0 2 2 sdc 1 1 sdm 1 1',      # no maj:min
    '0 209715200 linear 8:32 0',
    '0 209715200 multipath x queue_if_no_path',
    '',
])
def test_a_table_whose_counts_do_not_add_up_is_not_read_halfway(table):
    with pytest.raises(P._Odd):
        P.parse_mpath_table(table)
    lines = bodies(1)['mp_policy']
    at = next(k for k, ln in enumerate(lines) if ln.startswith(f't {DATA}: '))
    lines[at] = f't {DATA}: {table}'
    r = P.parse_mp_policy(sec(lines))
    assert r['state'] == 'unknown' and r['maps'] == {}


def test_maps_paths_and_device_entries_of_a_node():
    r = P.parse_mp_policy(sec(bodies(1)['mp_policy']))
    assert r['state'] == 'ok' and r['running'] is True
    m = r['maps'][DATA]
    assert m['name'] == DATA and m['hwhandler'] == 'alua' and m['features'] == ['queue_if_no_path']
    assert m['groups'] == [{'selector': 'service-time', 'selector_args': [], 'paths': ['8:32', '8:192']}]
    assert m['failback'] == 'immediate' and m['switch_grp'] == 0
    assert r['paths']['8:32'] == {'wwid': DATA, 'dev': 'sdc', 'prio': 50, 'checker': 'tur', 'dm_state': 'active'}
    assert r['devices'] == [{'vendor': 'EXAMPLE', 'product': 'iSCSI Disk', 'path_grouping_policy': 'group_by_prio',
                             'prio': 'alua', 'failback': 'immediate', 'no_path_retry': '6'}]
    assert r['multipaths'] == []


def test_a_friendly_map_name_is_joined_by_name_not_taken_for_the_wwid():
    lines = [ln.replace(f't {DATA}: ', f't {FRIENDLY}: ').replace(f'm {DATA}|{DATA}|', f'm {FRIENDLY}|{DATA}|')
             for ln in bodies(1)['mp_policy']]
    r = P.parse_mp_policy(sec(lines))
    assert r['maps'][DATA]['name'] == FRIENDLY and r['maps'][DATA]['groups'][0]['paths'] == ['8:32', '8:192']
    assert FRIENDLY not in r['maps']


def test_a_map_without_a_kernel_table_has_no_groups_and_no_maps_is_no_error():
    lines = [ln for ln in bodies(1)['mp_policy'] if not ln.startswith(f't {HB[0]}: ')]
    r = P.parse_mp_policy(sec(lines))
    assert r['maps'][HB[0]]['groups'] is None and r['maps'][HB[0]]['features'] is None
    assert r['maps'][HB[0]]['hwhandler'] == 'alua'
    r = P.parse_mp_policy(sec(['running 1', 't No devices found', 't_rc 0', 'm ok', 'm_rc 0', 'p ok', 'p_rc 0',
                               'c_rc 0']))
    assert r['state'] == 'ok' and r['maps'] == {} and r['paths'] == {} and r['devices'] == []
    r = P.parse_mp_policy(sec(['running 0']))
    assert r['state'] == 'ok' and r['running'] is False


@pytest.mark.parametrize('rc', ['t_rc', 'm_rc', 'p_rc', 'c_rc'])
def test_a_read_that_failed_makes_the_part_unknown(rc):
    lines = [ln.replace(f'{rc} 0', f'{rc} 1') for ln in bodies(1)['mp_policy']]
    assert P.parse_mp_policy(sec(lines))['state'] == 'unknown'
    lines = [ln for ln in bodies(1)['mp_policy'] if not ln.startswith(rc)]
    assert P.parse_mp_policy(sec(lines))['state'] == 'unknown'


@pytest.mark.parametrize('line', [
    'm a|b|c',                                        # fields missing
    f'm {DATA}|{DATA}|immediate|0|1 alua',            # the same map twice
    f'p {DATA}|sdc|8:32|50|tur|active',               # the same path twice
    f'p {DATA}|sdc|eight|50|tur|active',
    'c x 1 vendor "A"',
    'c d one vendor "A"',
    'q something',
    't nocolon 0 1 multipath 0 0 0 0',
])
def test_a_line_that_is_not_the_scripts_makes_the_part_unknown(line):
    assert P.parse_mp_policy(sec(bodies(1)['mp_policy'] + [line]))['state'] == 'unknown'


def test_odd_values_inside_a_line_stay_unknown_values():
    lines = bodies(1)['mp_policy'] + ['p 3600140500000000000000000000d0099|sdz|8:250|-|t ur|unknown;x']
    p = P.parse_mp_policy(sec(lines))['paths']['8:250']
    assert p['prio'] is None and p['checker'] is None and p['dm_state'] is None


def test_many_maps_are_read_whole():
    r = P.parse_mp_policy(sec(bodies(1, mp_extra=500)['mp_policy']))
    assert r['state'] == 'ok' and len(r['maps']) == 506 and len(r['paths']) == 12 + 2000
    alua = [m for w, m in r['maps'].items() if w not in (DATA,) and len(m['groups'] or ()) == 2]
    assert len(alua) == 500 and all(len(g['paths']) == 2 for m in alua for g in m['groups'])


@pytest.mark.skipif(not os.path.exists('/bin/bash') and not os.path.exists('/usr/bin/bash'), reason='needs bash')
def test_the_script_reads_tables_and_config_on_a_node(tmp_path):
    node = NodeRoot(tmp_path)
    node.probe_parts()
    res = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT)).stdout)
    r = res['mp_policy']
    assert r['state'] == 'ok' and r['maps'][DATA]['groups'][0]['paths'] == ['8:32', '8:192']
    assert r['devices'] == [{'vendor': 'EXAMPLE', 'product': 'iSCSI Disk', 'path_grouping_policy': 'group_by_prio'}]
    assert res['blockdev']['maps'][DATA]['slaves'][0]['access_state'] == 'active/optimized'
    # without dmsetup the part is absent, not empty
    os.unlink(os.path.join(node.bin, 'dmsetup'))
    assert P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT)).stdout)['mp_policy']['state'] == 'absent'
    # multipathd that does not run
    stub(node.bin, 'dmsetup', 'exit 0\n')
    real = os.path.join(node.bin, 'systemctl')
    with open(real) as fh:
        text = fh.read()
    with open(real, 'w') as fh:
        fh.write(text.replace('is-active) case "$2" in ocfs2.service)', 'is-active) case "$2" in multipathd|ocfs2.service)'))
    r = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT)).stdout)['mp_policy']
    assert r['state'] == 'ok' and r['running'] is False and r['maps'] == {}
