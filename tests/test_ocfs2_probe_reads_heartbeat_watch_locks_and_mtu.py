"""The probe parts that warn before a node fences or a guest stands still: the state file
of the heartbeat watch, the cluster lock waits of every OCFS2 and its DLM, the MTU towards
every portal and o2net peer, the I/O counters of the maps; and the node files the offline
work and the space reclaim leave behind (fsck result, trim state, fsck units).

Each is read strictly. A file or volume without its end line, a lock name that is none, a
line of another layout: the part is unknown, never "no waiter" or "nothing slow".

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import CLOCK, DATA, DATA_UUID, HB, PORTALS, REGIONS, bodies, dm_of, hbwatch_lines, lock_name


def sec(lines, rc=0):
    return {'state': 'ok' if rc == 0 else 'failed', 'rc': rc, 'lines': list(lines)}


def body(name, i=1, **kw):
    return bodies(i, **kw)[name]


# --- the heartbeat watch ----------------------------------------------------------------------

def test_the_watch_file_of_a_healthy_node():
    r = P.parse_hbwatch(sec(body('hbwatch')))
    assert r['state'] == 'ok' and r['present'] is True and r['clock'] == CLOCK and r['now'] == CLOCK - 4
    assert r['dead_ms'] == 120000 and r['o2hb'] is True and r['step'] == 2
    assert sorted(r['regions']) == REGIONS
    assert r['regions'][REGIONS[0]] == {'num': 0, 'cur': 1004, 'p1h': 2045, 'p24h': 2210, 't25': 0, 't50': 0,
                                        'n25': 0, 'n50': 0}
    assert (r['failed_last'], r['failed_max']) == (0, 0)


def test_peaks_times_and_a_failed_region_are_read_as_written():
    r = P.parse_hbwatch(sec(body('hbwatch', hbwatch={
        'regions': {REGIONS[1]: {'cur': 41200, 'p1h': 63000, 't25': CLOCK - 40, 't50': CLOCK - 20, 'n25': 3, 'n50': 1}},
        'failed': (CLOCK - 20, 1), 'dead_ms': '-'})))
    reg = r['regions'][REGIONS[1]]
    assert (reg['cur'], reg['p1h'], reg['t25'], reg['t50'], reg['n50']) == (41200, 63000, CLOCK - 40, CLOCK - 20, 1)
    assert r['failed_last'] == CLOCK - 20 and r['failed_max'] == 1 and r['dead_ms'] is None


def test_no_watch_file_is_said_and_is_no_unknown():
    r = P.parse_hbwatch(sec(body('hbwatch', hbwatch=False)))
    assert r['state'] == 'ok' and r['present'] is False and r['regions'] == {} and r['clock'] == CLOCK


@pytest.mark.parametrize('mutate', [
    lambda f: f[:-1],                                         # without its end line
    lambda f: f[:-1] + [f[6]],                                # its end line taken by a region
    lambda f: ['hbwatch 2'] + f[1:],                          # another version
    lambda f: f[:1] + f[2:],                                  # a key missing
    lambda f: f[:3] + [f[2]] + f[3:],                         # a key twice
    lambda f: f[:-1] + ['region nothex num 0 cur 1 p1h 1 p24h 1 t25 0 t50 0 n25 0 n50 0', 'end'],
    lambda f: f[:-1] + [f[6], 'end'],                         # one region twice
    lambda f: f[:-1] + ['region ' + REGIONS[0] + ' num 0 cur 1004', 'end'],
    lambda f: f[:-1] + ['hello', 'end'],
    lambda f: f + ['end'],
])
def test_a_watch_file_that_is_not_whole_is_unknown(mutate):
    lines = [f'clock {CLOCK}', 'file 1'] + ['w ' + ln for ln in mutate(hbwatch_lines(1))]
    r = P.parse_hbwatch(sec(lines))
    assert r['state'] == 'unknown' and r['regions'] == {} and r['present'] is None


def test_a_watch_answer_with_a_line_of_its_own_is_unknown():
    lines = [f'clock {CLOCK}', 'file 1'] + ['w ' + ln for ln in hbwatch_lines(1)] + ['stray']
    assert P.parse_hbwatch(sec(lines))['state'] == 'unknown'
    assert P.parse_hbwatch(sec(['file 1']))['state'] == 'unknown'
    assert P.parse_hbwatch(sec([f'clock {CLOCK}', 'file 0', 'w hbwatch 1']))['state'] == 'unknown'


# --- lock waits -------------------------------------------------------------------------------

WAITER = lock_name('M', 0x2c41, 0x5e)


def test_lock_waits_of_a_volume_with_the_oldest_first():
    r = P.parse_locks(sec(body('locks', waiters=[(WAITER, 31_250_000, 3, 5), (lock_name('W', 0x2c41), 900_000, 0, 3)])))
    assert r['state'] == 'ok' and r['fs_stats'] is True and r['now_us'] == CLOCK * 10 ** 6 and r['available']
    v = r['volumes'][DATA_UUID]
    assert (v['read'], v['cut'], v['lockres'], v['waiting'], v['odd']) == (True, False, 1520, 2, 0)
    assert v['totals'] == {'gets_pr': 18233, 'gets_ex': 40211, 'fail_pr': 0, 'fail_ex': 0, 'ns_pr': 4558250000,
                           'ns_ex': 30155500000}
    w = v['waiters'][0]
    assert w == {'name': WAITER, 'type': 'inode', 'inode': 0x2c41, 'age_us': 31_250_000, 'level': 'PR',
                 'requested': 'EX', 'blocking': 'IV', 'ro': 0, 'ex': 0}
    assert v['waiters'][1]['type'] == 'read/write' and v['waiters'][1]['level'] == 'NL'
    assert v['slow'][0]['max_ex_us'] == 41022 and v['slow'][0]['type'] == 'inode'
    d = r['dlm'][DATA_UUID]
    assert d['node'] == 1 and d['state'] == 'JOINED' and d['live_map'] == [1, 2, 3] and d['domain_map'] == [1, 2, 3]
    assert d['lockres'] == 1520 and d['lockres_total'] == 1874 and d['reco_state'] == 'INACTIVE'
    assert d['dead_node'] == 255 and d['reco_map'] == [] and d['lists']['Dirty'] == 'Empty'


def test_stats_off_and_no_clock_are_said_not_guessed():
    r = P.parse_locks(sec([ln.replace('fs_stats 1', 'fs_stats 0').replace(f'now {CLOCK * 10 ** 6}', 'now -')
                           for ln in body('locks', waiters=[(WAITER, -1, 3, 5)])]))
    assert r['fs_stats'] is False and r['now_us'] is None
    assert r['volumes'][DATA_UUID]['waiters'][0]['age_us'] is None
    assert P.parse_locks(sec(body('locks', fs_stats='-')))['fs_stats'] is None


def test_a_volume_read_in_part_or_not_at_all_says_so():
    lines = [ln.replace('count 1520 0 0 0 0', 'count 1520 0 0 0 1') for ln in body('locks')]
    v = P.parse_locks(sec(lines))['volumes'][DATA_UUID]
    assert v['cut'] is True and v['read'] is True
    other = 'E0000000000000000000000000000002'
    lines = body('locks')
    at = lines.index(f'dlm {DATA_UUID}')
    r = P.parse_locks(sec(lines[:at] + [f'fs {other}', 'over'] + lines[at:]))
    assert r['volumes'][other] == {'read': False, 'cut': True, 'lockres': None, 'waiting': None, 'busy': None,
                                   'odd': None, 'totals': None, 'waiters': [], 'slow': [], 'bytes': None}


@pytest.mark.parametrize('bad', [
    'wait M0000000000002c41 12 3 5 -1 0 0;reboot',            # a field too many
    'wait M00000?00000002c41 12 3 5 -1 0 0',                  # the awk made '?' of something
    'wait m0000000000000002c410000005e 12 3 5 -1 0 0',
    'wait M0 12 3 5 -1 0 0',
    'wait M0000000000000002c410000005e 12 7 5 -1 0 0',        # no DLM level
    'wait M0000000000000002c410000005e soon 3 5 -1 0 0',
    'slow M00000;id 1 2',
    'count 1 2 3',
    'tot 1 2',
    'mystery 1',
])
def test_a_lock_line_that_is_not_the_scripts_makes_the_part_unknown(bad):
    lines = body('locks')
    at = lines.index([ln for ln in lines if ln.startswith('end ')][0])
    r = P.parse_locks(sec(lines[:at] + [bad] + lines[at:]))
    assert r['state'] == 'unknown' and r['volumes'] == {}


def test_a_volume_without_its_end_line_is_unknown():
    lines = [ln for ln in body('locks') if not ln.startswith('end ')]
    assert P.parse_locks(sec(lines))['state'] == 'unknown'
    lines = body('locks')
    assert P.parse_locks(sec(lines[:lines.index([ln for ln in lines if ln.startswith('end ')][0])]))['state'] == 'unknown'
    assert P.parse_locks(sec([ln for ln in lines if not ln.startswith('now ')]))['state'] == 'unknown'


def test_a_dlm_state_line_of_another_layout_leaves_only_its_fields_unknown():
    lines = [ln.replace('= Recovery Pid: 4513  Master: 255  State: INACTIVE', '= Recovery Pid: 4513 (new layout)')
             for ln in body('locks')]
    r = P.parse_locks(sec(lines))
    d = r['dlm'][DATA_UUID]
    assert r['state'] == 'ok' and d['reco_state'] is None and d['reco_master'] is None and d['node'] == 1
    assert P.parse_locks(sec(body('locks') + ['= Unheard Of: 1']))['state'] == 'unknown'


@pytest.mark.parametrize('name,typ,inode', [
    (lock_name('M', 0x2c41, 0x5e), 'inode', 0x2c41), (lock_name('D', 77), 'data', 77), (lock_name('O', 5), 'open', 5),
    (lock_name('T', 0x10), 'refcount', 0x10), (lock_name('F', 9), 'flock', 9), (lock_name('S', 2), 'superblock', None),
    ('N0000000000001001' + '00002c41', 'dentry', None), (lock_name('P', 0), 'orphan scan', None),
    ('M00;id', None, None), ('Z000000' + '0' * 24, None, None), (None, None, None),
])
def test_lock_names_tell_their_type_and_inode(name, typ, inode):
    assert P.lock_type(name) == typ and P.lock_inode(name) == inode


# --- MTU --------------------------------------------------------------------------------------

def test_the_mtu_towards_portals_and_peers():
    r = P.parse_mtu(sec(body('mtu', mtu=9000, mtu_route={PORTALS[1]: 1400}, pings={'192.0.2.13': (0, 1)})))
    assert r['state'] == 'ok' and r['conns'] == {'session1': PORTALS[0], 'session3': PORTALS[1]}
    assert r['o2net'] == {'192.0.2.11': True, '192.0.2.12': False, '192.0.2.13': False}
    assert r['dst'][PORTALS[0]] == {'dev': 'vmbr0', 'mtu': 9000, 'route': None, 'lower': 9000, 'src': '192.0.2.11',
                                    'eff': 9000}
    # a route of its own, locked or not, is the smallest of the three
    assert r['dst'][PORTALS[1]]['route'] == 1400 and r['dst'][PORTALS[1]]['eff'] == 1400
    assert r['ping']['192.0.2.13'] == {'small': 0, 'large': 1} and r['ping_tool'] is True and r['more'] is False


def test_no_route_no_ping_tool_and_too_many_destinations():
    lines = ['conn session1 192.0.2.50', 'dst 192.0.2.50 none', 'ping -', 'more']
    r = P.parse_mtu(sec(lines))
    assert r['dst'] == {'192.0.2.50': None} and r['ping'] == {} and r['ping_tool'] is False and r['more'] is True
    r = P.parse_mtu(sec(['dst 192.0.2.50 dev vmbr0 mtu - route - lower - src -']))
    assert r['dst']['192.0.2.50']['eff'] is None


@pytest.mark.parametrize('line', [
    'dst 192.0.2.500 dev vmbr0 mtu 1500 route - lower - src -',
    'dst 192.0.2.50 dev vm;br0 mtu 1500 route - lower - src -',
    'dst 192.0.2.50 dev vmbr0 mtu big route - lower - src -',
    'dst 192.0.2.50 mtu 1500 dev vmbr0 route - lower - src -',
    'ping 192.0.2.99 0 0',                                     # a ping without its route
    'ping 192.0.2.50 0',
    'conn sessionX 192.0.2.50',
    'o2net me 1',
])
def test_an_mtu_line_that_is_not_the_scripts_makes_the_part_unknown(line):
    lines = body('mtu') + [line]
    assert P.parse_mtu(sec(lines))['state'] == 'unknown'


# --- what the fsck, trim and the watch leave on the node --------------------------------------

def test_fsck_results_and_offline_keys_in_the_node_files():
    r = P.parse_pp_conf(sec(body('pp_conf', offline={'OFFLINE': 'fsck', 'OFFLINE_ID': '00112233aabbccdd'},
                                 fsck_result={'FORMAT': '1', 'STATE': 'done', 'RC': '1', 'OFFLINE_ID': '00112233aabbccdd'})))
    assert r['files']['ocfsdata.conf']['OFFLINE'] == 'fsck'
    assert r['results'] == {'ocfsdata': {'FORMAT': '1', 'STATE': 'done', 'RC': '1', 'OFFLINE_ID': '00112233aabbccdd'}}
    assert P.parse_pp_conf(sec(['dir 0', 'result ocfsdata', 'kv STATE=running']))['results']['ocfsdata']['STATE'] == \
        'running'
    assert P.parse_pp_conf(sec(['dir 1', 'result ../etc', 'kv STATE=done']))['state'] == 'unknown'
    assert P.parse_pp_conf(sec(['dir 0', 'file domain.conf', 'kv CLUSTER=x']))['state'] == 'unknown'


def test_fsck_units_are_listed_and_a_listing_that_failed_is_said():
    r = P.parse_units(sec(body('units', fsck_units=[('ocfsdata', 'activating', 'start')])))
    assert r['fsck_units'] == {'ocfsdata': {'unit': 'pegaprox-ocfs2-fsck@ocfsdata.service', 'load': 'loaded',
                                            'active': 'activating', 'sub': 'start'}}
    assert r['fsck_known'] is True
    assert r['units']['pegaprox-ocfs2-hbwatch.service']['active'] == 'active'
    assert r['units']['pegaprox-ocfs2-trim.timer']['enabled'] == 'enabled'
    r = P.parse_units(sec([ln.replace('fsckinst_rc 0', 'fsckinst_rc 1') for ln in body('units')]))
    assert r['fsck_known'] is False
    # an answer without the line knows nothing of fsck units either
    assert P.parse_units(sec([ln for ln in body('units') if not ln.startswith('fsckinst_rc')]))['fsck_known'] is False
    lines = body('units') + ['fsckinst pegaprox-ocfs2-fsck@../x.service loaded active running']
    assert P.parse_units(sec(lines))['state'] == 'unknown'
    # two answers to one listing are none
    assert P.parse_units(sec(body('units') + ['fsckinst_rc 1']))['state'] == 'unknown'


def test_trim_states_per_datastore():
    r = P.parse_trim_state(sec(body('trim_state')))
    assert r['present'] is True and r['states']['ocfsdata']['RESULT'] == 'done'
    assert r['states']['ocfsdata']['LAST_BYTES'] == '91697037312' and r['states']['ocfsdata']['ERROR'] == ''
    r = P.parse_trim_state(sec(body('trim_state', trim=False)))
    assert r['state'] == 'ok' and r['present'] is False and r['states'] == {}
    for bad in (['dir 1', 'file ocfsdata.tmp', 'kv RESULT=done'], ['dir 1', 'file .x.state', 'kv A=1'],
                ['dir 0', 'file ocfsdata.state'], ['dir 1', 'kv RESULT=done'], ['dir 1', 'file a.state', 'cut'], []):
        assert P.parse_trim_state(sec(bad))['state'] == 'unknown', bad


def test_map_counters_with_the_boot_they_belong_to():
    r = P.parse_dmstat(sec(body('dmstat')))
    m = r['maps'][DATA]
    assert r['uptime_ms'] == 4711250 and r['boot_id'].startswith('0c7a4e2b')
    assert m['dm'] == dm_of(1, DATA) and m['writes'] == 40211 and m['write_ms'] == 61022 and m['flush_ms'] == 402
    assert set(r['maps']) >= set(HB)
    lines = body('dmstat')[:2] + [f'stat dm-7 {DATA} 1 2 3 4 5 6 7 8 9 10 11', f'stat dm-8 {HB[0]} -', 'done']
    r = P.parse_dmstat(sec(lines))
    assert r['maps'][DATA]['in_flight'] == 9 and r['maps'][DATA]['discards'] is None
    assert r['maps'][HB[0]]['writes'] is None and r['maps'][HB[0]]['dm'] == 'dm-8'


OTHER = '3600140500000000000000000000d0099'


@pytest.mark.parametrize('mutate', [
    lambda ls: ls[:-1],
    lambda ls: ls[:2] + [f'stat dm-99 {OTHER} 1 2 3'] + ls[2:],
    lambda ls: ls[:2] + [f'stat dm-99 {OTHER} ' + ' '.join(['1'] * 12)] + ls[2:],
    lambda ls: ls[:2] + [f'stat dm-7 {DATA} ' + ' '.join(['1'] * 11)] + ls[2:],     # one map twice
    lambda ls: ls[:2] + ['stat dm-7 ../x ' + ' '.join(['1'] * 11)] + ls[2:],
    lambda ls: [ln for ln in ls if not ln.startswith('boot ')],
    lambda ls: [ls[0]] + ls,
    lambda ls: ['up soon'] + ls[1:],
])
def test_map_counters_that_did_not_come_whole_are_unknown(mutate):
    assert P.parse_dmstat(sec(mutate(body('dmstat'))))['state'] == 'unknown'
