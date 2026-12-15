"""The heartbeat, o2net and thin array lines of the kernel log (core/ocfs2_watch.py).

  * each kind is at its own weight while its last line is new since the last look (with 30 s
    for the time a look takes), a warning for a day, then a note until the node reboots
  * a second node in the slot of one (heartbeat_slot_collision) is critical for that whole day
  * the lines of a region whose LUN is gone name that region
  * what a thin array says counts only on a path or map of the domain; a line naming no
    device counts, and says it may be about another LUN

MK Dec 2026
"""
import datetime

import pytest

import _ocfs2_node as N
from _ocfs2_fake_watch import MANAGED, NOW, SINCE, iso, look, of, watch
from pegaprox.core import ocfs2_watch as W

LINES = {
    'hb_write_hung': 'o2hb: node 2 hb write hung for 60s on region A0000000000000000000000000000002 (dm-9).',
    'hb_all_hung': 'o2hb: all nodes hb write hung, maybe region A0000000000000000000000000000002 (dm-9) is down.',
    'hb_write_timeout': '(kworker/1:1,88,1):o2hb_write_timeout:270 ERROR: Heartbeat write timeout to device dm-9 '
                        'after 120000 milliseconds',
    'hb_io_error': '(o2hb-A0000000,2213,0):o2hb_bio_end_io:276 ERROR: IO Error 10',
    'hb_other_node': '(o2hb-A0000000,2213,1):o2hb_check_own_slot:590 ERROR: Another node is heartbeating on '
                     'device (dm-7): expected(1:0x5f3a, 0x2c1b), ondisk(2:0x5f3b, 0x2c1b)',
    'o2net_idle': 'o2net: Connection to node node2 (num 2) at 192.0.2.12:7777 has been idle for 60.736 secs.',
    'o2net_no_conn': 'o2net: No connection established with node 2 after 60.0 seconds, check network.',
    'thin_soft_threshold': 'sd 7:0:0:1: [sdc] Warning! Received an indication that the LUN reached a thin '
                           'provisioning soft threshold.',
    'thin_space_exhausted': 'sd 7:0:0:1: [sdc] tag#12 Add. Sense: Space allocation failed write protect',
    'lun_lost_permanently': 'sd 7:0:0:1: [sdm] tag#3 Add. Sense: Logical unit not supported',
}
ROWS = {row[0]: row for row in W.KMSG_WATCH}


def _at(at, *lines, node=2, domain=None):
    probes = {node: {'kmsg_extra': [f'{iso(at)} {ln}' for ln in lines]}}
    its, unknown, _v, _c = watch(look(domain=domain, per_node=probes))
    assert unknown == []
    return [i for i in its if i['code'].startswith(('kmsg_', 'heartbeat_slot'))]


def test_every_kind_is_one_the_probe_counts():
    from pegaprox.core import ocfs2_probe as P
    kinds = [k for k, _p in P.KMSG_KINDS]
    assert set(ROWS) <= set(kinds) and set(ROWS) == set(LINES)
    for kind, line in LINES.items():
        assert next(k for k, p in P.KMSG_KINDS if p.search(line)) == kind, kind


@pytest.mark.parametrize('kind', sorted(LINES))
@pytest.mark.parametrize('when,age', [('new', 60), ('just before the last look', 320), ('today', 7200),
                                      ('days ago', 3 * 86400)])
def test_each_kind_ages_from_its_weight_to_a_note(kind, when, age):
    got = _at(NOW - age, LINES[kind])
    _kind, code, gravity, _what, _means = ROWS[kind]
    assert [i['code'] for i in got] == [code]
    it = got[0]
    recent = NOW - age >= SINCE - W.RECENT_SLACK_S
    if gravity == 'day':
        want = 'critical' if age < 86400 else 'info'
    elif recent:
        want = gravity
    else:
        want = 'warning' if age < 86400 else 'info'
    assert it['severity'] == want, (when, it['message'])
    assert it['node'] == 'node2' and it['count'] == 1 and it['at'] == NOW - age
    assert LINES[kind][:60] in it['message']


def test_the_window_is_the_last_look_and_the_time_a_look_takes():
    assert W.aged('critical', SINCE - 30, NOW, SINCE) == 'critical'
    assert W.aged('critical', SINCE - 31, NOW, SINCE) == 'warning'
    assert W.aged('critical', NOW - 86399, NOW, SINCE) == 'warning'
    assert W.aged('critical', NOW - 86400, NOW, SINCE) == 'info'
    assert W.aged('warning', NOW, NOW, SINCE) == 'warning'
    # no time on the line: the ring buffer has it since the boot
    assert W.aged('critical', None, NOW, SINCE) == 'warning' and W.aged('day', None, NOW, SINCE) == 'critical'
    # the first look reaches back one interval and a half
    lk = look(per_node={2: {'kmsg_extra': [f"{iso(NOW - 340)} {LINES['hb_write_timeout']}"]}}, since=None)
    its, _u, _v, _c = watch(lk)
    assert of(its, 'kmsg_hb_write_timeout')[0]['severity'] == 'critical'


def test_a_dead_region_names_its_lun_and_counts_every_line():
    lines = ['(o2hb-A0000000,2213,0):o2hb_bio_end_io:276 ERROR: IO Error 10',
             '(o2hb-A0000000,2213,0):o2hb_do_disk_heartbeat:1186 ERROR: status = -5',
             '(o2hb-A0000000,2213,0):o2hb_bio_end_io:276 ERROR: IO Error 10']
    got = _at(NOW - 20, *lines, domain=MANAGED)
    assert [(i['code'], i['severity'], i['count']) for i in got] == [('kmsg_hb_io_error', 'critical', 3)]
    assert f'region A0000000 (heartbeat LUN {N.HB[0]})' in got[0]['message']
    # a domain PegaProx does not manage names it by the device configfs gives the region
    got = _at(NOW - 20, *lines)
    assert f'region A0000000 ({N.HB[0]})' in got[0]['message']


def test_lines_from_before_the_domain_existed_are_not_about_it():
    born = dict(MANAGED, created_at=datetime.datetime.fromtimestamp(NOW - 600, datetime.timezone.utc)
                .isoformat(timespec='seconds'))
    line = '(o2hb-A0000000,2213,0):o2hb_bio_end_io:276 ERROR: IO Error 10'
    # a test cluster on the same node logged it ten minutes before the domain was made
    assert _at(NOW - 900, line, domain=born) == []
    assert [i['code'] for i in _at(NOW - 300, line, domain=born)] == ['kmsg_hb_io_error']


def test_a_heartbeat_thread_of_ten_digits_names_its_own_region_only():
    # a 7.0 kernel names the thread o2hb- and the first 10 hex digits of the region UUID
    names = {'1C14CAC7AC0000000000000000000001': (1, 'wwid-a'), '1C14CAC7AD0000000000000000000002': (2, 'wwid-b')}
    line = '(o2hb-1C14CAC7AC,87629,1):o2hb_do_disk_heartbeat:1172 ERROR: status = -5'
    assert W.hb_thread_regions([line], names) == ['region 1C14CAC7 (wwid-a)']
    # 8 digits, as older kernels write them, still find the region; here both start that way
    older = '(o2hb-1C14CAC7,87629,1):o2hb_do_disk_heartbeat:1172 ERROR: status = -5'
    assert W.hb_thread_regions([older], names) == ['region 1C14CAC7 (wwid-a)', 'region 1C14CAC7 (wwid-b)']
    # a thread of no region the domain has: one it no longer runs, never its thread name
    assert W.hb_thread_regions(['(o2hb-FFFFFFFFFF,1,1):o2hb_do_disk_heartbeat:1172 ERROR: status = -5'], names) == \
        ['a region the domain no longer runs']


def test_a_thin_array_counts_only_on_the_paths_of_the_domain():
    foreign = 'sd 8:0:0:0: [sdh] tag#3 Add. Sense: Space allocation failed write protect'
    assert _at(NOW - 20, foreign) == []
    mine = f'critical space allocation error, dev {N.dm_of(2, N.DATA)}, sector 8'
    got = _at(NOW - 20, foreign, LINES['thin_space_exhausted'], mine, 'critical space allocation error, dev dm-7, x')
    # dm-7 is the datastore's map on node1, on node2 it is no map of the domain
    assert [(i['code'], i['count']) for i in got] == [('kmsg_thin_space_exhausted', 2)]
    assert N.dm_of(2, N.DATA) in got[0]['message']
    unnamed = 'sd 7:0:0:1: Warning! Received an indication that the LUN reached a thin provisioning soft threshold.'
    got = _at(NOW - 20, unnamed)
    assert [(i['code'], i['severity']) for i in got] == [('kmsg_thin_soft_threshold', 'warning')]
    assert 'names no device' in got[0]['message']


def test_a_node_whose_maps_were_not_read_counts_every_thin_line():
    probes = N.domain(full=False, per_node={2: {'kmsg_extra': [
        f"{iso(NOW - 20)} sd 8:0:0:0: [sdh] tag#3 Add. Sense: Logical unit not supported"]}})
    probes['node2']['blockdev'] = dict(probes['node2']['blockdev'], state='unknown', error='cut short')
    its, _u, _v, _c = watch(look(probes))
    assert [i['severity'] for i in of(its, 'kmsg_lun_lost_permanently')] == ['critical']


def test_the_lines_of_a_healthy_node_say_nothing():
    its, unknown, _v, _c = watch(look())
    assert not [i for i in its if i['code'].startswith(('kmsg_', 'heartbeat_slot'))] and unknown == []
