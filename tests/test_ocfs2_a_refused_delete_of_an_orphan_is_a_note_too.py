"""A delete the kernel refuses for an orphaned inode (ocfs2_probe kmsg_counts and the window of
parse_kmsg, ocfs2_eval kmsg_items, the orphan helper of the kernel check's kmsg step and of
the grow's verify).

Kernels from 6.19 on refuse the link count of 0 of an orphaned inode wherever they read it.
The orphan scan logs the refusal and one status line of its reader; a delete that meets it
logs the refusal and three status lines of its task, one per function the -117 passes up
through (ocfs2_assign_bh, ocfs2_inode_lock_full_nested, ocfs2_delete_inode). The lines below
are what three lab nodes logged for an rm of such files, on both kernel builds they ran. So:

  * the four lines of a refused delete are one note, kmsg_orphan_inode, and no OCFS2 error:
    in the status, the kernel check and the grow alike
  * only those: a -117 of another task, another status of that task, a -117 of a task whose
    refusal came before another line of it, and the status lines after an OCFS2 error that
    names no task still count as OCFS2 errors
  * a full window whose oldest lines are status lines of a refused delete counts none of
    them; inside the window they count as before

MK Dec 2026
"""
import calendar
import os

import pytest

from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_probe as P
from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER_NODES, DATA, DATA_UUID, DOMAIN, STORAGES, cluster_fw, domain
from _ocfs2_scripts import STOREID, ScriptNode
from test_ocfs2_grow_step_finds_its_map_by_wwid_under_friendly_names import GrowNode

GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}

# an rm of four orphaned files: three status lines after each refusal
NODE1 = """\
2026-12-08T08:20:42,072976+01:00 (rm,357443,3):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #41287960: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:20:42,072991+01:00 (rm,357443,3):ocfs2_assign_bh:2417 ERROR: status = -117
2026-12-08T08:20:42,072994+01:00 (rm,357443,3):ocfs2_inode_lock_full_nested:2512 ERROR: status = -117
2026-12-08T08:20:42,072998+01:00 (rm,357443,3):ocfs2_delete_inode:1158 ERROR: status = -117
2026-12-08T08:20:42,085361+01:00 (rm,357443,0):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #24772876: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:20:42,085368+01:00 (rm,357443,0):ocfs2_assign_bh:2417 ERROR: status = -117
2026-12-08T08:20:42,085390+01:00 (rm,357443,0):ocfs2_inode_lock_full_nested:2512 ERROR: status = -117
2026-12-08T08:20:42,085393+01:00 (rm,357443,0):ocfs2_delete_inode:1158 ERROR: status = -117
2026-12-08T08:20:42,097657+01:00 (rm,357443,1):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #1490197: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:20:42,097665+01:00 (rm,357443,1):ocfs2_assign_bh:2417 ERROR: status = -117
2026-12-08T08:20:42,097668+01:00 (rm,357443,1):ocfs2_inode_lock_full_nested:2512 ERROR: status = -117
2026-12-08T08:20:42,097671+01:00 (rm,357443,1):ocfs2_delete_inode:1158 ERROR: status = -117
2026-12-08T08:20:42,106466+01:00 (rm,357443,2):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #41287939: Corrupt state (nlink = 0 or mode = 16877) detected!
2026-12-08T08:20:42,106475+01:00 (rm,357443,2):ocfs2_assign_bh:2417 ERROR: status = -117
2026-12-08T08:20:42,106479+01:00 (rm,357443,2):ocfs2_inode_lock_full_nested:2512 ERROR: status = -117
2026-12-08T08:20:42,106483+01:00 (rm,357443,2):ocfs2_delete_inode:1158 ERROR: status = -117
""".splitlines()
# another build (other line numbers), the trim of another node logged between
NODE2 = """\
2026-12-08T08:20:41,284898+01:00 (rm,270188,0):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #41287952: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:20:41,284913+01:00 (rm,270188,0):ocfs2_assign_bh:2418 ERROR: status = -117
2026-12-08T08:20:41,284916+01:00 (rm,270188,0):ocfs2_inode_lock_full_nested:2513 ERROR: status = -117
2026-12-08T08:20:41,284919+01:00 (rm,270188,0):ocfs2_delete_inode:1158 ERROR: status = -117
2026-12-08T08:20:42,496132+01:00 (fstrim,270229,0):ocfs2_trim_fs:7695 Wait for trim on device (252,10) to finish, which is running from another node.
2026-12-08T08:20:44,056721+01:00 (fstrim,270229,0):ocfs2_trim_fs:7710 The same trim on device (252,10) was just done from node (1), return.
""".splitlines()
# the older kernel: three deletes, then the orphan scan reads all six again
NODE3 = """\
2026-12-08T08:20:42,263383+01:00 (rm,3049301,3):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #41287960: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:20:42,263411+01:00 (rm,3049301,3):ocfs2_assign_bh:2417 ERROR: status = -117
2026-12-08T08:20:42,263415+01:00 (rm,3049301,3):ocfs2_inode_lock_full_nested:2512 ERROR: status = -117
2026-12-08T08:20:42,263419+01:00 (rm,3049301,3):ocfs2_delete_inode:1125 ERROR: status = -117
2026-12-08T08:20:42,270249+01:00 (rm,3049301,3):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #1490189: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:20:42,270262+01:00 (rm,3049301,3):ocfs2_assign_bh:2417 ERROR: status = -117
2026-12-08T08:20:42,270265+01:00 (rm,3049301,3):ocfs2_inode_lock_full_nested:2512 ERROR: status = -117
2026-12-08T08:20:42,270268+01:00 (rm,3049301,3):ocfs2_delete_inode:1125 ERROR: status = -117
2026-12-08T08:20:42,290351+01:00 (rm,3049301,0):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #1490197: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:20:42,290361+01:00 (rm,3049301,0):ocfs2_assign_bh:2417 ERROR: status = -117
2026-12-08T08:20:42,290364+01:00 (rm,3049301,0):ocfs2_inode_lock_full_nested:2512 ERROR: status = -117
2026-12-08T08:20:42,290368+01:00 (rm,3049301,0):ocfs2_delete_inode:1125 ERROR: status = -117
2026-12-08T08:20:44,953147+01:00 (fstrim,3049337,1):ocfs2_trim_fs:7695 Wait for trim on device (252,8) to finish, which is running from another node.
2026-12-08T08:20:45,054705+01:00 (fstrim,3049337,1):ocfs2_trim_fs:7710 The same trim on device (252,8) was just done from node (1), return.
2026-12-08T08:22:54,780276+01:00 (kworker/u16:6,3049325,1):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #41287952: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:22:54,780295+01:00 (kworker/u16:6,3049325,1):ocfs2_read_locked_inode:599 ERROR: status = -117
2026-12-08T08:22:54,782348+01:00 (kworker/u16:6,3049325,1):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #41287960: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:22:54,782354+01:00 (kworker/u16:6,3049325,1):ocfs2_read_locked_inode:599 ERROR: status = -117
2026-12-08T08:22:54,783487+01:00 (kworker/u16:6,3049325,1):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #1490189: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:22:54,783493+01:00 (kworker/u16:6,3049325,1):ocfs2_read_locked_inode:599 ERROR: status = -117
2026-12-08T08:22:54,784554+01:00 (kworker/u16:6,3049325,1):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #24772876: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:22:54,784560+01:00 (kworker/u16:6,3049325,1):ocfs2_read_locked_inode:599 ERROR: status = -117
2026-12-08T08:22:54,785653+01:00 (kworker/u16:6,3049325,1):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #1490197: Corrupt state (nlink = 0 or mode = 33188) detected!
2026-12-08T08:22:54,785667+01:00 (kworker/u16:6,3049325,1):ocfs2_read_locked_inode:599 ERROR: status = -117
2026-12-08T08:22:54,786751+01:00 (kworker/u16:6,3049325,1):ocfs2_validate_inode_block:1446 ERROR: Invalid dinode #41287939: Corrupt state (nlink = 0 or mode = 16877) detected!
2026-12-08T08:22:54,786756+01:00 (kworker/u16:6,3049325,1):ocfs2_read_locked_inode:599 ERROR: status = -117
""".splitlines()
LOGS = {'node1': NODE1, 'node2': NODE2, 'node3': NODE3}
# refused inodes per node: 4 deletes, 1 delete, 3 deletes and 6 reads of the orphan scan
REFUSED = {'node1': 4, 'node2': 1, 'node3': 9}
DELETE = NODE1[:4]
AT = '2026-12-08T08:21:00,000000+01:00'


def _counts(lines):
    counts, _last = P.kmsg_counts(lines)
    return counts['orphan_inode'], counts['ocfs2_error']


def _items():
    probes = domain(per_node={i: {'kmsg_extra': LOGS[f'node{i}']} for i in (1, 2, 3)}, **GOOD)
    res = E.health(DOMAIN, probes, storages=STORAGES, cluster_nodes=CLUSTER_NODES)
    return [i for i in res['items'] if i['code'].startswith('kmsg_')]


# --- the status ------------------------------------------------------------------------------

def test_each_lab_node_counts_its_refused_inodes_and_no_ocfs2_error():
    for n, lines in sorted(LOGS.items()):
        assert _counts(lines) == (REFUSED[n], 0), n


def test_the_status_shows_a_note_per_node_and_no_warning():
    got = _items()
    assert {i['code'] for i in got} == {'kmsg_orphan_inode'}, got
    by = {i['node']: i for i in got}
    assert {n: (i['severity'], i['count']) for n, i in by.items()} == {n: ('info', k) for n, k in REFUSED.items()}
    assert by['node1']['inodes'] == [1490197, 24772876, 41287939, 41287960]
    assert by['node3']['inodes'] == [1490189, 1490197, 24772876, 41287939, 41287952, 41287960]


def _line(task, func, status=-117, at=AT):
    return f'{at} ({task}):{func}:1158 ERROR: status = {status}'


def test_a_minus_117_of_another_task_still_counts():
    assert _counts(DELETE[:1] + [_line('rm,357444,3', 'ocfs2_delete_inode')] + DELETE[1:]) == (1, 1)


def test_another_status_of_that_task_counts_and_ends_what_belongs_to_the_refusal():
    # -5 is no refusal: it counts, and so does every -117 of the task after it
    lines = DELETE[:2] + [_line('rm,357443,3', 'ocfs2_inode_lock_full_nested', -5)] + DELETE[3:]
    assert _counts(lines) == (1, 2)


def test_a_minus_117_after_another_line_of_that_task_counts():
    other = f'{AT} (rm,357443,3):ocfs2_unlink:1307 ERROR: no directory entry for the inode'
    assert _counts(DELETE + [other, _line('rm,357443,3', 'ocfs2_delete_inode')]) == (1, 2)
    # a -117 that follows no refusal at all
    assert _counts([_line('rm,357443,3', 'ocfs2_delete_inode')]) == (0, 1)


def test_status_lines_after_an_ocfs2_error_that_names_no_task_count():
    untold = f'{AT} OCFS2: ERROR (device dm-10): ocfs2_validate_inode_block: Invalid dinode #77: signature = '
    assert _counts(DELETE[:2] + [untold] + DELETE[2:]) == (1, 3)


def test_two_tasks_refused_at_once_each_keep_their_own_lines():
    other = [ln.replace('(rm,357443,', '(kworker/u16:6,3049325,') for ln in NODE1[4:8]]
    mixed = [x for pair in zip(NODE1[:4], other) for x in pair]
    assert _counts(mixed) == (2, 0)


def _window(lines):
    return P.parse_kmsg({'state': 'ok', 'rc': 0, 'lines': lines + ['~~klog 0']})


def _filler(n):
    return [f'2026-12-08T08:30:{k % 60:02d},000000+01:00 o2net: Accepted connection from node node2 (num 2) at '
            f'192.0.2.12:7777' for k in range(n)]


def test_a_full_window_counts_none_of_the_status_lines_whose_refusal_dropped_out():
    # the oldest two of a refused delete, its refusal line and the first status line gone
    res = _window(DELETE[2:] + _filler(P.KMSG_KEEP - 2))
    assert res['state'] == 'ok' and res['full'] is True, res
    assert res['counts']['ocfs2_error'] == 0 and len(res['lines']) == P.KMSG_KEEP - 2
    # all three, with a line of another task between them
    res = _window(DELETE[1:2] + _filler(1) + DELETE[2:] + _filler(P.KMSG_KEEP - 4))
    assert res['counts']['ocfs2_error'] == 0, res['counts']
    # inside the window they count: nothing of theirs dropped out
    res = _window(DELETE[2:] + _filler(20))
    assert res['full'] is False and res['counts']['ocfs2_error'] == 2


def test_a_full_window_keeps_a_minus_117_of_another_function_at_its_start():
    res = _window([_line('rm,357443,3', 'ocfs2_unlink')] + _filler(P.KMSG_KEEP - 1))
    assert res['full'] is True and res['counts']['ocfs2_error'] == 1
    # and what that task logs after another line of it, or after an OCFS2 error that names no task
    res = _window(DELETE[3:] + [f'{AT} (rm,357443,3):ocfs2_unlink:1307 ERROR: x', DELETE[3]]
                  + _filler(P.KMSG_KEEP - 3))
    assert res['counts']['ocfs2_error'] == 2, res['counts']
    untold = f'{AT} OCFS2: ERROR (device dm-10): ocfs2_validate_inode_block: Invalid dinode #77: signature = '
    res = _window(DELETE[2:3] + [untold] + DELETE[3:] + _filler(P.KMSG_KEEP - 3))
    assert res['counts']['ocfs2_error'] == 2, res['counts']


# --- the kernel check's kmsg step, on the node through a real bash ------------------------------

@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path / 'node'))


def _kq(node, lines):
    path = os.path.join(node.state, 'dmesg')
    with open(path, 'w') as fh:
        fh.write(''.join(ln + '\n' for ln in lines))
    node.rec('dmesg', f'cat "{path}"\n')
    out = node.run_text(T.script('kq'), data=T.kq('kmsg').data, timeout=120)
    return T.parse(T.kq('kmsg'), out.returncode, out.stdout, out.stderr)


def test_the_kernel_check_counts_a_refused_delete_apart(node):
    for n, lines in sorted(LOGS.items()):
        res = _kq(node, lines)
        assert res['ok'] and (res['errors'], res['orphans']) == (0, REFUSED[n]), (n, res)


def test_the_kernel_check_still_counts_what_is_no_part_of_a_refusal(node):
    untold = f'{AT} OCFS2: ERROR (device dm-10): ocfs2_validate_inode_block: Invalid dinode #77: signature = '
    lines = (DELETE[:1] + [_line('rm,357444,3', 'ocfs2_delete_inode')] + DELETE[1:]
             + DELETE[:2] + [_line('rm,357443,3', 'ocfs2_inode_lock_full_nested', -5)] + DELETE[3:]
             + DELETE[:1] + [untold] + DELETE[1:2])
    res = _kq(node, lines)
    # another task's -117, the -5 and the -117 after it, the untold error and the status after it
    assert res['ok'] and (res['errors'], res['orphans']) == (5, 3), res
    # the status counts the same lines alike
    assert _counts(lines) == (3, 5)


# --- the grow's verify, on the node through a real bash -------------------------------------------

@pytest.fixture
def grow(tmp_path):
    return GrowNode(os.path.realpath(tmp_path / 'grow'))


def test_the_grow_counts_a_refused_delete_apart_from_the_lines_of_the_device(grow):
    dev = f'2026-12-08T08:20:43,000000+01:00 {grow.dm}: attempt to access beyond end of device'
    grow.set('dmesg', '\n'.join(NODE1 + [dev] + NODE2[:4]))
    since = calendar.timegm((2026, 12, 8, 7, 20, 0))
    call = T.grow_measure(DATA, STOREID, DATA_UUID, since=since)
    out = grow.run_text(T.script(call.step), data=call.data, timeout=120)
    res = T.parse(call, out.returncode, out.stdout, out.stderr)
    assert res['ok'] and (res['kmsg'], res['kmsg_orphans']) == (1, 5), res
    assert len(res['kmsg_lines']) == 1 and 'beyond end of device' in res['kmsg_lines'][0]
