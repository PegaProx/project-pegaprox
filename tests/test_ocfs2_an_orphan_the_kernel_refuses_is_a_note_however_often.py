"""A deleted inode the orphan scan reads, and the kernel refuses (ocfs2_probe orphan_inode,
ocfs2_eval kmsg_items).

Kernels from 6.19 on refuse the link count of 0 of an inode that was deleted while still
open. The orphan scan reads such an inode every quarter of an hour or so on every node and
logs two lines each time: the refusal, which names the inode, and the status line of the
reader. Nothing is damaged; the inode and its space stay until a repair. So:

  * both lines are one note that names the inode, not an OCFS2 error warning
  * it stays a note however often it comes, and names each inode once
  * any other OCFS2 error still warns, the status line of another task too, and a refusal
    of an inode whose mode is 0 is no orphan

MK Dec 2026
"""
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import CLUSTER_NODES, DOMAIN, STORAGES, cluster_fw, domain

GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}


def _pair(t, inode=8257858, task='kworker/u16:0,252354'):
    return [f'2026-11-28T22:{t}:33,429446+01:00 ({task},2):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode '
            f'#{inode}: Corrupt state (nlink = 0 or mode = 33188) detected!',
            f'2026-11-28T22:{t}:33,429556+01:00 ({task},2):ocfs2_read_locked_inode:632 ERROR: status = -117']


def _items(lines):
    res = E.health(DOMAIN, domain(per_node={2: {'kmsg_extra': lines}}, **GOOD), storages=STORAGES,
                   cluster_nodes=CLUSTER_NODES)
    return [i for i in res['items'] if i['code'].startswith('kmsg_')]


def test_the_refusal_and_its_status_line_are_one_note_that_names_the_inode():
    (it,) = _items(_pair('10'))
    assert (it['code'], it['severity'], it['node'], it['count'], it['inodes']) == \
        ('kmsg_orphan_inode', 'info', 'node2', 1, [8257858])
    assert '#8257858' in it['message'] and 'No data is damaged' in it['message']
    assert 'Check filesystem with repair' in it['message'] and 'pending upstream' in it['message']


def test_it_stays_a_note_however_often_the_scan_comes_back():
    lines = [ln for t in ('10', '27', '49') for ln in _pair(t)] + _pair('55', inode=8257901)
    (it,) = _items(lines)
    assert (it['severity'], it['count'], it['inodes']) == ('info', 4, [8257858, 8257901])


def test_other_ocfs2_errors_still_warn():
    other = '2026-11-28T22:12:04,0+01:00 OCFS2: ERROR (device dm-10): ocfs2_validate_inode_block: bad inode'
    # the status line of another task, and a refused inode whose mode is 0
    stray = '2026-11-28T22:12:05,0+01:00 (kworker/u16:3,1771,1):ocfs2_read_locked_inode:632 ERROR: status = -117'
    zero = ('2026-11-28T22:12:06,0+01:00 (kworker/u16:0,252354,2):ocfs2_validate_inode_block:1479 ERROR: Invalid '
            'dinode #77: Corrupt state (nlink = 0 or mode = 0) detected!')
    got = {i['code']: i for i in _items(_pair('10') + [other, stray, zero])}
    assert set(got) == {'kmsg_orphan_inode', 'kmsg_ocfs2_error'}
    assert got['kmsg_ocfs2_error']['severity'] == 'warning' and got['kmsg_ocfs2_error']['count'] == 3
    assert got['kmsg_orphan_inode']['inodes'] == [8257858]


def test_the_probe_counts_the_pair_once():
    counts, last = P.kmsg_counts(_pair('10'))
    assert counts['orphan_inode'] == 1 and counts['ocfs2_error'] == 0
    assert 'Invalid dinode #8257858' in last['orphan_inode']
    # the status line of another task right after it is an error of its own
    counts, _last = P.kmsg_counts(_pair('10')[:1] + _pair('10', task='kworker/u16:3,1771')[1:])
    assert counts['orphan_inode'] == 1 and counts['ocfs2_error'] == 1
