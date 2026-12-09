"""What the kernel lines and the heartbeat watch tell of a region (core/ocfs2_watch.py).

  * mlog puts the task that runs into each line: the line of o2hb_bio_end_io carries whatever
    task completed the I/O (another region's heartbeat thread, ksoftirqd) and names no device,
    so it names no region; the lines the heartbeat thread logs itself do. With none of those
    the item says the lines do not name the region
  * a region is named by the start of its UUID and its LUN, as the other items name it, never
    by its place in the rows, which moves with every region change; one the domain no longer
    runs the same way where the rows still know its LUN, else as such, never by the ten
    characters of its thread name
  * a region that hung on every node that ran it is one item for the LUN, also when a node
    started it only afterwards (it rebooted, or was down): its watch saw nothing of the stall
    either way

MK Dec 2026
"""
import _ocfs2_fake_regions as FR
import _ocfs2_node as N
from _ocfs2_fake_watch import MANAGED, NOW, REGIONS, iso, look, of, watch
from _ocfs2_flows import CID, Cluster
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_state
from pegaprox.core import ocfs2_watch as W

# the lab's regions: hb2 failed, data1 and data2 wrote in time throughout
NAMES = {'3B7FD9AD8E8A416EA888B2F6D230811C': (6, 'hb2'), '77ABD1927D954F9486F72D80E67FB230': (4, 'data1'),
         'B8ACD944D0DA4D85952A18EA71D2D6A6': (5, 'data2')}
LAB = ['(o2hb-77ABD1927D,1915190,2):o2hb_bio_end_io:281 ERROR: IO Error 10',
       '(o2hb-B8ACD944D0,1915196,3):o2hb_bio_end_io:281 ERROR: IO Error 10',
       '(ksoftirqd/1,22,1):o2hb_bio_end_io:281 ERROR: IO Error 10',
       '(o2hb-3B7FD9AD8E,1915182,1):o2hb_do_disk_heartbeat:1119 ERROR: status = -5']


def test_an_io_error_names_only_the_region_whose_thread_logged_it():
    assert W.hb_thread_regions(LAB, NAMES) == ['region 3B7FD9AD (hb2)']
    assert W.hb_thread_regions(LAB[:3], NAMES) == []
    assert W.hb_thread_regions(['(o2hb-3B7FD9AD8E,1,0):o2hb_do_disk_heartbeat:1188 ERROR: Write error -5 on device '
                                '"dm-28"'], NAMES) == ['region 3B7FD9AD (hb2)']


def test_a_region_the_domain_removed_is_named_by_its_uuid_and_its_lun_where_the_rows_know_it():
    # the lab once the offline repair removed hb2: its thread had logged on
    now = {u: v for u, v in NAMES.items() if not u.startswith('3B7F')}
    said = W.hb_thread_regions(LAB, now, {'3B7FD9AD8E8A416EA888B2F6D230811C': 'hb2'})
    assert said == ['region 3B7FD9AD (hb2), which the domain no longer runs']
    # the first 8 characters, as every other item, never the 10 of the thread name
    assert all('3B7FD9AD8E' not in x for x in said)
    assert W.hb_thread_regions(LAB, now) == ['a region the domain no longer runs']
    two = LAB + ['(o2hb-C0FFEE0000,1,0):o2hb_do_disk_heartbeat:1119 ERROR: status = -5']
    assert W.hb_thread_regions(two, now) == ['2 regions the domain no longer runs']


def test_the_item_takes_what_the_rows_know_of_a_removed_region(db):
    # a heartbeat region a repair dropped leaves its row; the rows keep its LUN for the look
    FR.seed(Cluster(), regions=[N.HB[0], N.HB[1], N.HB[2]], heartbeat=list(N.HB), stores=(N.DATA,))
    gone = N.REGIONS[1]
    ocfs2_state.drop_regions(N.CLUSTER, CID, [gone])
    d = ocfs2_state.list_domains(CID)[0]
    target = H._managed_target(d)['domain']
    # and a datastore LUN without a place, which may have carried a region before
    assert target['former_regions'] == {gone: N.HB[1], N.DATA_UUID: N.DATA}
    # the lab's hb2 once the repair removed it, on its LUN as the rows keep it
    hb2 = '3B7FD9AD8E8A416EA888B2F6D230811C'
    line = f'(o2hb-{hb2[:10]},2213,0):o2hb_do_disk_heartbeat:1172 ERROR: status = -5'
    its, _u, _v, _c = watch(look(domain=dict(MANAGED, former_regions={hb2: N.HB[1]}),
                                 per_node={2: {'kmsg_extra': [f'{iso(NOW - 20)} {line}']}}))
    (it,) = of(its, 'kmsg_hb_io_error')
    assert f'heartbeat I/O error(s) (region 3B7FD9AD ({N.HB[1]}), which the domain no longer runs)' in it['message']
    its, _u, _v, _c = watch(look(domain=MANAGED, per_node={2: {'kmsg_extra': [f'{iso(NOW - 20)} {line}']}}))
    (it,) = of(its, 'kmsg_hb_io_error')
    assert 'heartbeat I/O error(s) (a region the domain no longer runs)' in it['message']


def _io(lines):
    probes = {2: {'kmsg_extra': [f'{iso(NOW - 20)} {ln}' for ln in lines]}}
    its, unknown, _v, _c = watch(look(domain=MANAGED, per_node=probes))
    assert unknown == []
    return of(its, 'kmsg_hb_io_error')


def test_lines_that_name_no_region_say_so():
    other = '(o2hb-A000000000,2213,0):o2hb_bio_end_io:276 ERROR: IO Error 10'
    (it,) = _io([other, '(ksoftirqd/0,15,0):o2hb_bio_end_io:276 ERROR: IO Error 10'])
    assert 'heartbeat I/O error(s) (of a heartbeat region the lines do not name)' in it['message']
    assert 'region A0000000' not in it['message'] and it['count'] == 2
    (it,) = _io([other, '(o2hb-A000000000,2213,0):o2hb_do_disk_heartbeat:1172 ERROR: status = -5'])
    assert f'region A0000000 (heartbeat LUN {N.HB[0]})' in it['message']
    # the same region under the same words whatever place the rows give it now
    moved = dict(MANAGED, regions=[dict(r, position=r['position'] + 10) for r in MANAGED['regions']])
    probes = {2: {'kmsg_extra': [f'{iso(NOW - 20)} (o2hb-A000000000,2213,0):o2hb_do_disk_heartbeat:1172 ERROR: '
                                 f'status = -5']}}
    its, _u, _v, _c = watch(look(domain=moved, per_node=probes))
    (again,) = of(its, 'kmsg_hb_io_error')
    assert f'region A0000000 (heartbeat LUN {N.HB[0]})' in again['message'] and 'region 11' not in again['message']


def test_a_node_that_started_the_region_after_the_stall_does_not_split_it():
    back = {'p1h': 445000, 'p24h': 445000, 't25': NOW - 60, 't50': NOW - 60, 'n25': 1, 'n50': 1, 'cur': 1300}
    started = f'{iso(NOW - 30)} o2hb: Heartbeat started on region {REGIONS[1]} (dm-9)'
    per = {1: {'hbwatch': {'regions': {REGIONS[1]: back}}}, 2: {'hbwatch': {'regions': {REGIONS[1]: back}}},
           3: {'kmsg_extra': [started]}}
    its, _u, _v, _c = watch(look(per_node=per))
    (hung,) = of(its, 'heartbeat_write_hung')
    assert hung['nodes'] == ['node1', 'node2'] and hung['severity'] == 'warning'
    assert 'on every node that ran it then (node3 started it only afterwards): look at the LUN' in hung['message']
    # a start before the stall is no reason: node3 ran it and wrote in time, the paths of each
    per[3] = {'kmsg_extra': [f'{iso(NOW - 900)} o2hb: Heartbeat started on region {REGIONS[1]} (dm-9)']}
    its, _u, _v, _c = watch(look(per_node=per))
    assert [(i['node'], 'only on' in i['message']) for i in of(its, 'heartbeat_write_hung')] == \
        [('node1', True), ('node2', True)]
